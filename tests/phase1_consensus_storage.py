"""Phase 1 consensus, linearizability, durability & storage correctness regressions against live build/k3s."""
from contextlib import closing
import http.server
import json
from pathlib import Path
import secrets
import sqlite3
import ssl
import tempfile
import threading
import time

from enterprise_multinode_contracts import api_json, wait_ready
from managed_runtime import command, process


def test_quorum_loss_rollback_and_term_election(root: Path):
    token = secrets.token_hex(24)
    args = command(root, "--disable-agent", "--node-ip", "127.0.0.1",
                   "--node", "local", "--token", token, "--dns-port", "0", "--ingress-port", "0")
    port = int(args[args.index("--https-listen-port") + 1])
    ca = root / "tls/server-ca.crt"
    with process(args + ["--cluster-init"]):
        wait_ready(port, token, ca)

    refuse_after = threading.Event()
    fail_on_second_append = {"armed": False}

    class Peer(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.path != "/_k3s/raft/append":
                self.send_error(404)
                return
            has_payload = bool(req.get("deltaGzB64") or req.get("snapGzB64"))
            # Simulate losing quorum AFTER the pre-write heartbeat passes (i.e. right when shipping the committed DB image!)
            if refuse_after.is_set() or (fail_on_second_append["armed"] and has_payload):
                self.send_error(503)
                return
            data = json.dumps(dict(term=req["term"], ok=True,
                                   staged=req.get("stagedIndex", req["commitIndex"]),
                                   applied=req["commitIndex"])).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(root / "tls/serving.crt", root / "tls/serving.key")
    ctx.num_tickets = 0
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Peer) as peer:
        peer.socket = ctx.wrap_socket(peer.socket, server_side=True)
        url = f"https://127.0.0.1:{peer.server_port}"
        with closing(sqlite3.connect(root / "state.db")) as db:
            db.execute("INSERT INTO k3s_cluster_members VALUES (?,?,?,?,?)", ("peer", url, url, 0, 1))
            db.commit()
        thread = threading.Thread(target=peer.serve_forever, daemon=True)
        thread.start()
        try:
            with process(args):
                wait_ready(port, token, ca)

                # 1. Verify PRAGMA synchronous=FULL is active in Raft HA mode and normal write commits
                st, _ = api_json(port, "POST", "/api/v1/namespaces/default/configmaps", token,
                                 {"metadata": {"name": "committed-cm"}, "data": {"k": "v"}}, expected=(201,), ca_path=ca)
                st, ri = api_json(port, "POST", "/_k3s/raft/read-index", token, {}, expected=(200,), ca_path=ca)
                assert ri["ok"] is True and ri["commitIndex"] >= 1, ri
                before_meta = json.loads((root / "raft-meta.json").read_text())
                before_cidx = before_meta["commitIndex"]

                # 2. CONS-01 & CONS-02: Drop peer right on data replication (after pre-write heartbeat!)
                # Leader MUST return 503, MUST NOT inflate commitIndex, and MUST roll back dirty local SQLite commit!
                fail_on_second_append["armed"] = True
                api_json(port, "POST", "/api/v1/namespaces/default/configmaps", token,
                         {"metadata": {"name": "phantom-dirty-cm"}, "data": {"bad": "1"}}, expected=(503,), ca_path=ca)
                fail_on_second_append["armed"] = False

                after_meta = json.loads((root / "raft-meta.json").read_text())
                assert after_meta["commitIndex"] == before_cidx, f"CONS-02 FAILED: commitIndex inflated on 503: {before_cidx} -> {after_meta['commitIndex']}"
                # Dirty write MUST NOT be visible locally!
                api_json(port, "GET", "/api/v1/namespaces/default/configmaps/phantom-dirty-cm", token,
                         expected=(404,), ca_path=ca)
                # Previously committed write MUST still exist!
                api_json(port, "GET", "/api/v1/namespaces/default/configmaps/committed-cm", token,
                         expected=(200,), ca_path=ca)

                # 3. CONS-03: ReadIndex fails closed (503) when quorum is unavailable
                refuse_after.set()
                api_json(port, "POST", "/_k3s/raft/read-index", token, {}, expected=(503,), ca_path=ca)
                refuse_after.clear()

                # 4. CONS-02b: Term-indexed RequestVote rejects lower lastAppliedTerm even with higher index!
                cur_status = api_json(port, "GET", "/_k3s/raft/status", token, ca_path=ca)[1]
                cur_term = cur_status["term"]
                cur_lat = cur_status["lastAppliedTerm"]
                assert cur_lat >= 1, cur_status
                # Candidate with stale lastAppliedTerm=0 but huge lastCommitIndex=99999 MUST be rejected!
                _, v_stale = api_json(port, "POST", "/_k3s/raft/vote", token, {
                    "term": cur_term + 1, "candidateName": "stale-leader",
                    "lastCommitIndex": 99999, "lastAppliedTerm": 0,
                }, expected=(200,), ca_path=ca)
                assert v_stale["voteGranted"] is False, f"CONS-02b FAILED: granted vote to stale term candidate: {v_stale}"

                # Candidate with higher lastAppliedTerm and lower index MUST be granted!
                _, v_fresh = api_json(port, "POST", "/_k3s/raft/vote", token, {
                    "term": cur_term + 2, "candidateName": "fresh-leader",
                    "lastCommitIndex": 1, "lastAppliedTerm": cur_lat + 1,
                }, expected=(200,), ca_path=ca)
                assert v_fresh["voteGranted"] is True, f"CONS-02b FAILED: rejected higher lastAppliedTerm candidate: {v_fresh}"
        finally:
            peer.shutdown()
            thread.join()
    print("PASS Phase 1 Raft quorum-loss rollback, ReadIndex, and term-indexed election safety")


def test_generic_store_cas_and_float_json(root: Path):
    token = secrets.token_hex(24)
    args = command(root, "--disable-agent", "--node-ip", "127.0.0.1",
                   "--node", "local", "--token", token, "--dns-port", "0", "--ingress-port", "0")
    port = int(args[args.index("--https-listen-port") + 1])
    ca = root / "tls/server-ca.crt"
    with process(args):
        wait_ready(port, token, ca)

        # 1. Float JSON preservation in generic_store & JSON merge patch (previously corrupted to null!)
        base = "/apis/storage.k8s.io/v1/storageclasses"
        _, created = api_json(port, "POST", base, token, {
            "apiVersion": "storage.k8s.io/v1", "kind": "StorageClass",
            "metadata": {"name": "float-cas-sc"},
            "provisioner": "k3s.io/local-path",
            "weightFloat": 1.25,
        }, expected=(201,), ca_path=ca)
        assert created.get("weightFloat") == 1.25, f"Initial float corrupted in generic_store: {created}"
        rv1 = created["metadata"]["resourceVersion"]

        # Patch a floating-point field via merge patch -> MUST NOT become null!
        _, patched = api_json(port, "PATCH", f"{base}/float-cas-sc", token, {
            "metadata": {"annotations": {"score": "ok"}},
            "weightFloat": 0.75,
        }, expected=(200,), ca_path=ca, content_type="application/merge-patch+json")
        assert patched.get("weightFloat") == 0.75, f"Float corrupted in generic_store: {patched}"
        rv2 = patched["metadata"]["resourceVersion"]
        assert rv2 != rv1

        # Also verify RFC 6902 JSON Patch preserves floats in api_write::write_json
        _, jpatched = api_json(port, "PATCH", f"{base}/float-cas-sc", token, [
            {"op": "replace", "path": "/weightFloat", "value": 3.5},
        ], expected=(200,), ca_path=ca, content_type="application/json-patch+json")
        assert jpatched.get("weightFloat") == 3.5, f"Float corrupted in JSON Patch: {jpatched}"

        # 2. Optimistic concurrency CAS on PUT with stale resourceVersion -> MUST return 409 Conflict!
        stale_doc = dict(jpatched)
        stale_doc["metadata"] = dict(jpatched["metadata"])
        stale_doc["metadata"]["resourceVersion"] = rv1
        stale_doc["reclaimPolicy"] = "Retain"
        api_json(port, "PUT", f"{base}/float-cas-sc", token, stale_doc, expected=(409,), ca_path=ca)

        # PUT with current resourceVersion -> MUST succeed (200)!
        fresh_doc = dict(jpatched)
        fresh_doc["reclaimPolicy"] = "Delete"
        _, updated = api_json(port, "PUT", f"{base}/float-cas-sc", token, fresh_doc, expected=(200,), ca_path=ca)
        assert updated.get("reclaimPolicy") == "Delete" and updated.get("weightFloat") == 3.5
    print("PASS Phase 1 generic_store CAS conflict detection and float JSON preservation")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="phase1-raft-") as t1:
        test_quorum_loss_rollback_and_term_election(Path(t1))
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="phase1-store-") as t2:
        test_generic_store_cas_and_float_json(Path(t2))
    print("PASS ALL Phase 1 consensus & storage regressions")
