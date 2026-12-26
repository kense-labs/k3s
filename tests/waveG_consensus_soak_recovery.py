#!/usr/bin/env python3
"""Wave G Consensus Safety, Crash Recovery, Secret Rotation & Soak Hygiene Suite.

Verifies live `build/k3s` contracts for Wave G:
1. OIDC signing key (`_internal/oidc-key`) is atomically re-encrypted during
   `secrets-encrypt rotate-keys` so JWKS and existing/new SA tokens keep validating.
2. `etcd-snapshot save` rejects path traversal (`..`); `etcd-snapshot restore` succeeds
   over a corrupted `state.db`, purges `.raft-staged.db`, re-seeds `.raft-base.db` and
   `.raft-committed.db`, and resets `raft-meta.json` indices.
3. HA `secrets-encrypt` fails closed (non-zero exit, DB untouched) when `raft-meta.json`
   is enabled and the leader is unreachable.
4. Service single & collection DELETE removes `_internal/svc-status`, `_internal/svc-meta`,
   `_internal/ep-notready`, and auto-mirrored `endpointslices`; `k3s_watch_events` never
   accumulates `_internal/*` rows.
5. Raft bootstrap seeds `.raft-base.db` & `.raft-committed.db` (mode 0600), `/_k3s/raft/sync`
   serves the committed snapshot with `commitHash`, `/_k3s/raft/vote` enforces the monotonic
   active-leader guard window (`ELECTION_GUARD_MS`), and Phase-2 `/_k3s/raft/append` rejects
   cross-term staged snapshot application (`stagedTerm != commitTerm`).
"""
import base64
import hashlib
import http.client
import json
import os
import signal
import socket
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "k3s"


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def api(ctx, port, token, method, path, body=None, content_type="application/json", extra_headers=None):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    try:
        hdrs = {}
        if token is not None:
            hdrs["Authorization"] = f"Bearer {token}"
        if extra_headers:
            hdrs.update(extra_headers)
        raw = None
        if body is not None:
            raw = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            hdrs["Content-Type"] = content_type
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def start_server(dd: Path, port: int, extra_args=None, token="waveg-cluster-secret-0123456789"):
    args = [
        str(BIN), "server",
        "--data-dir", str(dd),
        "--bind-address", "127.0.0.1",
        "--https-listen-port", str(port),
        "--port", "0",
        "--dns-port", "0",
        "--ingress-port", "0",
        "--disable-agent",
        "--token", token,
    ]
    if extra_args:
        args.extend(extra_args)
    log = open(dd / "server.log", "wb")
    proc = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
    ca_path = dd / "tls" / "server-ca.crt"
    deadline = time.monotonic() + 25.0
    ctx = None
    while time.monotonic() < deadline:
        assert proc.poll() is None, f"server exited early: {(dd / 'server.log').read_text(errors='replace')[-2000:]}"
        if ca_path.exists():
            try:
                ctx = ssl.create_default_context(cafile=str(ca_path))
                st, _ = api(ctx, port, token, "GET", "/readyz")
                if st == 200:
                    return proc, log, ctx
            except Exception:
                pass
        time.sleep(0.15)
    proc.kill()
    raise RuntimeError(f"server did not become ready:\n{(dd / 'server.log').read_text(errors='replace')[-2000:]}")


def stop_server(proc, log):
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
    log.close()


def test_oidc_rotation_and_service_cleanup_and_snapshot_recovery():
    with tempfile.TemporaryDirectory(prefix="k3s-waveg-1-") as td:
        dd = Path(td)
        port = free_port()
        tok = "waveg-secret-tok-112233445566"
        proc, log, ctx = start_server(dd, port, token=tok)
        try:
            # 1. Create Secret + SA + mint ES256 token + fetch JWKS
            st, body = api(ctx, port, tok, "POST", "/api/v1/namespaces/default/secrets", {
                "apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "rot-sec"},
                "data": {"k": base64.b64encode(b"waveg-secret-val").decode()},
            })
            assert st == 201, (st, body)
            st, body = api(ctx, port, tok, "POST", "/api/v1/namespaces/default/serviceaccounts", {
                "apiVersion": "v1", "kind": "ServiceAccount",
                "metadata": {"name": "rot-sa"},
            })
            assert st == 201, (st, body)
            st, body = api(ctx, port, tok, "POST", "/api/v1/namespaces/default/serviceaccounts/rot-sa/token", {
                "apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
                "spec": {"audiences": ["https://kubernetes.default.svc"], "expirationSeconds": 3600},
            })
            assert st == 201, (st, body)
            sa_jwt = json.loads(body)["status"]["token"]
            st, jwks1_raw = api(ctx, port, tok, "GET", "/openid/v1/jwks")
            assert st == 200, (st, jwks1_raw)
            kid1 = json.loads(jwks1_raw)["keys"][0]["kid"]

            # 2. Create Services + status + mirrored endpoints, then delete via single & collection DELETE
            for idx, (sname, lbl) in enumerate([("svc-single", {"grp": "one"}), ("svc-coll-a", {"grp": "batch"}), ("svc-coll-b", {"grp": "batch"})]):
                st, body = api(ctx, port, tok, "POST", "/api/v1/namespaces/default/services", {
                    "apiVersion": "v1", "kind": "Service",
                    "metadata": {"name": sname, "labels": lbl},
                    "spec": {"type": "LoadBalancer", "ports": [{"port": 8081 + idx, "targetPort": 8080}]},
                })
                assert st == 201, (st, body)
                st, body = api(ctx, port, tok, "PUT", f"/api/v1/namespaces/default/services/{sname}/status", {
                    "apiVersion": "v1", "kind": "Service",
                    "metadata": {"name": sname},
                    "status": {"loadBalancer": {"ingress": [{"ip": "203.0.113.10"}]}},
                })
                assert st == 200, (st, body)
                st, body = api(ctx, port, tok, "POST", "/api/v1/namespaces/default/endpoints", {
                    "apiVersion": "v1", "kind": "Endpoints",
                    "metadata": {"name": sname},
                    "subsets": [{"addresses": [{"ip": "10.42.0.9"}], "ports": [{"port": 8080}]}],
                })
                assert st in (200, 201, 409), (st, body)

            st, body = api(ctx, port, tok, "DELETE", "/api/v1/namespaces/default/services/svc-single")
            assert st == 200, (st, body)
            st, body = api(ctx, port, tok, "DELETE", "/api/v1/namespaces/default/services?labelSelector=grp=batch")
            assert st == 200, (st, body)

            # Verify zero _internal/* watch events and zero leftover svc auxiliary docs
            con = sqlite3.connect(str(dd / "state.db"))
            try:
                internal_watch = con.execute("SELECT COUNT(*) FROM k3s_watch_events WHERE gvk_key LIKE '_internal/%'").fetchone()[0]
                assert internal_watch == 0, f"unexpected _internal/* watch events: {internal_watch}"
                leftover = con.execute(
                    "SELECT gvk_key, name FROM k3s_generic_docs WHERE (gvk_key LIKE '_internal/%' OR gvk_key = 'discovery.k8s.io/v1/endpointslices') AND name IN ('svc-single','svc-coll-a','svc-coll-b','svc-single-mirror','svc-coll-a-mirror','svc-coll-b-mirror')"
                ).fetchall()
                assert leftover == [], f"leftover service auxiliary rows: {leftover}"
            finally:
                con.close()
            print("PASS [1/5] Service single+collection DELETE auxiliary cleanup & zero _internal/* watch bloat")

            # 3. Path traversal rejection on `etcd-snapshot save`, plus valid snapshot save
            bad_save = subprocess.run(
                [str(BIN), "etcd-snapshot", "save", "--data-dir", str(dd), "--name", "../escape.db"],
                capture_output=True, text=True, timeout=15,
            )
            assert bad_save.returncode != 0, f"expected traversal rejection, got rc=0: {bad_save.stdout}"

            snap_file = dd / "snapshots" / "waveg-good.db"
            good_save = subprocess.run(
                [str(BIN), "etcd-snapshot", "save", "--data-dir", str(dd), "--name", str(snap_file)],
                capture_output=True, text=True, timeout=15,
            )
            assert good_save.returncode == 0 and snap_file.exists(), (good_save.returncode, good_save.stdout, good_save.stderr)

        finally:
            stop_server(proc, log)

        # 4. Run `secrets-encrypt rotate-keys` offline, restart server, verify OIDC key + SA token + Secret
        rot = subprocess.run(
            [str(BIN), "secrets-encrypt", "rotate-keys", "--data-dir", str(dd)],
            capture_output=True, text=True, timeout=20,
        )
        assert rot.returncode == 0, (rot.returncode, rot.stdout, rot.stderr)

        port2 = free_port()
        proc, log, ctx = start_server(dd, port2, token=tok)
        try:
            st, jwks2_raw = api(ctx, port2, tok, "GET", "/openid/v1/jwks")
            assert st == 200, (st, jwks2_raw)
            kid2 = json.loads(jwks2_raw)["keys"][0]["kid"]
            assert kid2 == kid1, f"OIDC key rotated unexpectedly: {kid1} != {kid2}"
            st, tr_raw = api(ctx, port2, tok, "POST", "/apis/authentication.k8s.io/v1/tokenreviews", {
                "apiVersion": "authentication.k8s.io/v1", "kind": "TokenReview",
                "spec": {"token": sa_jwt, "audiences": ["https://kubernetes.default.svc"]},
            })
            assert st in (200, 201) and json.loads(tr_raw)["status"]["authenticated"] is True, (st, tr_raw)
            st, sec_raw = api(ctx, port2, tok, "GET", "/api/v1/namespaces/default/secrets/rot-sec")
            assert st == 200 and base64.b64decode(json.loads(sec_raw)["data"]["k"]) == b"waveg-secret-val", (st, sec_raw)
            print("PASS [2/5] OIDC signing key & Secret atomically re-encrypted across secrets-encrypt rotate-keys")
        finally:
            stop_server(proc, log)

        # 5. Disaster-recovery restore over CORRUPTED state.db + stale Raft files
        (dd / "state.db").write_bytes(b"CORRUPT-SQLITE-HEADER-" * 100)
        (dd / ".raft-staged.db").write_bytes(b"stale-staged")
        (dd / ".raft-committed.db").write_bytes(b"stale-committed")
        (dd / "raft-meta.json").write_text(json.dumps({
            "enabled": True, "term": 7, "votedFor": "n1", "role": "follower",
            "selfName": "n1", "selfUrl": f"https://127.0.0.1:{free_port()}",
            "leaderName": "n2", "leaderUrl": f"https://127.0.0.1:{free_port()}",
            "commitIndex": 42, "lastApplied": 42, "lastAppliedTerm": 7,
            "stagedIndex": 43, "stagedTerm": 7, "lastRv": 99,
            "clusterSecret": tok, "peersCsv": "n1=https://127.0.0.1:1,n2=https://127.0.0.1:2",
        }))
        res = subprocess.run(
            [str(BIN), "etcd-snapshot", "restore", "--data-dir", str(dd), "--name", str(snap_file)],
            capture_output=True, text=True, timeout=20,
        )
        assert res.returncode == 0, f"restore over corrupt DB failed: {res.stdout}\n{res.stderr}"
        assert not (dd / ".raft-staged.db").exists(), ".raft-staged.db was not purged on restore"
        assert (dd / ".raft-committed.db").exists() and (dd / ".raft-base.db").exists(), "raft snapshots not re-seeded"
        rm = json.loads((dd / "raft-meta.json").read_text())
        assert rm["commitIndex"] == 0 and rm["stagedIndex"] == 0, f"raft-meta not reset: {rm}"
        con = sqlite3.connect(str(dd / "state.db"))
        try:
            assert con.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert con.execute("SELECT COUNT(*) FROM k3s_secrets WHERE name='rot-sec'").fetchone()[0] == 1
        finally:
            con.close()
        print("PASS [3/5] etcd-snapshot restore recovers corrupt state.db, purges .raft-staged.db & resets Raft meta")

        # 6. HA secrets-encrypt MUST fail closed when leader unreachable
        con = sqlite3.connect(str(dd / "state.db"))
        kid_before = con.execute("SELECT primary_key_id FROM k3s_enc_state").fetchone()[0]
        con.close()
        ha_rot = subprocess.run(
            [str(BIN), "secrets-encrypt", "rotate-keys", "--data-dir", str(dd)],
            capture_output=True, text=True, timeout=15,
        )
        assert ha_rot.returncode != 0, f"HA secrets-encrypt mutated follower DB locally when leader unreachable: {ha_rot.stdout}"
        con = sqlite3.connect(str(dd / "state.db"))
        kid_after = con.execute("SELECT primary_key_id FROM k3s_enc_state").fetchone()[0]
        con.close()
        assert kid_after == kid_before, f"enc_state mutated despite failed HA push: {kid_before} -> {kid_after}"
        print("PASS [4/5] HA secrets-encrypt fails closed when cluster leader is unreachable")


def test_raft_phase2_term_check_sync_and_election_guard():
    with tempfile.TemporaryDirectory(prefix="k3s-waveg-2-") as td:
        dd = Path(td)
        port = free_port()
        tok = "waveg-raft-secret-998877665544"
        proc, log, ctx = start_server(
            dd, port,
            extra_args=["--cluster-init", "--node-name", "raft-n1", "--node-ip", "127.0.0.1"],
            token=tok,
        )
        try:
            # Verify initial committed & base snapshots seeded with 0600 permissions
            for fn in (".raft-base.db", ".raft-committed.db"):
                p = dd / fn
                assert p.exists(), f"missing seeded {fn}"
                mode = p.stat().st_mode & 0o777
                assert mode == 0o600, f"{fn} mode {oct(mode)} != 0o600"

            # Create a ConfigMap to advance commitIndex >= 1
            st, body = api(ctx, port, tok, "POST", "/api/v1/namespaces/default/configmaps", {
                "apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "raft-cm-1"}, "data": {"a": "b"},
            })
            assert st == 201, (st, body)

            # Verify /_k3s/raft/sync returns committed snapshot & commitHash
            st, sync_raw = api(ctx, port, tok, "POST", "/_k3s/raft/sync", {"lastRv": 0})
            assert st == 200, (st, sync_raw)
            sdoc = json.loads(sync_raw)
            assert sdoc.get("commitIndex", 0) >= 1 and len(sdoc.get("commitHash", "")) == 64, sdoc
            assert len(sdoc.get("snapGzB64", "")) > 20, sdoc

            # Simulate higher-term leader heartbeat -> node steps down to follower with fresh monotonic hb_mono
            cur_term = sdoc["term"]
            st, app_raw = api(ctx, port, tok, "POST", "/_k3s/raft/append", {
                "term": cur_term + 1,
                "leaderName": "raft-n2",
                "leaderUrl": f"https://127.0.0.1:{free_port()}",
                "commitIndex": sdoc["commitIndex"],
                "commitTerm": cur_term,
                "lastAppliedTerm": cur_term,
            })
            assert st == 200 and json.loads(app_raw)["ok"] is True, (st, app_raw)

            # Immediately send /_k3s/raft/vote for term + 2 -> MUST be denied by monotonic ELECTION_GUARD_MS (1000ms)
            st, vote_raw = api(ctx, port, tok, "POST", "/_k3s/raft/vote", {
                "term": cur_term + 2,
                "candidateName": "raft-n3",
                "lastCommitIndex": sdoc["commitIndex"] + 10,
                "lastAppliedTerm": cur_term + 1,
            })
            assert st == 200, (st, vote_raw)
            vdoc = json.loads(vote_raw)
            assert vdoc.get("voteGranted") is False, f"active-leader election guard failed on /vote: {vdoc}"

            # Stage an uncommitted snapshot at commitIndex+1 under term+1 via Phase 1
            next_idx = sdoc["commitIndex"] + 1
            st, p1_raw = api(ctx, port, tok, "POST", "/_k3s/raft/append", {
                "term": cur_term + 1,
                "leaderName": "raft-n2",
                "leaderUrl": f"https://127.0.0.1:{free_port()}",
                "commitIndex": sdoc["commitIndex"],
                "stagedIndex": next_idx,
                "stagedTerm": cur_term + 1,
                "snapGzB64": sdoc["snapGzB64"],
            })
            assert st == 200 and json.loads(p1_raw)["ok"] is True, (st, p1_raw)

            # Now send Phase 2 commit claiming commitTerm = cur_term + 2 (MISMATCH with stagedTerm = cur_term + 1!)
            # MUST return ok=false and refuse applying cross-term .raft-staged.db!
            st, p2_raw = api(ctx, port, tok, "POST", "/_k3s/raft/append", {
                "term": cur_term + 2,
                "leaderName": "raft-n3",
                "leaderUrl": f"https://127.0.0.1:{free_port()}",
                "commitIndex": next_idx,
                "commitTerm": cur_term + 2,
                "lastAppliedTerm": cur_term + 2,
            })
            assert st == 200, (st, p2_raw)
            p2doc = json.loads(p2_raw)
            assert p2doc.get("ok") is False, f"Phase 2 applied cross-term staged snapshot: {p2doc}"
            assert p2doc.get("applied") == sdoc["commitIndex"], f"commitIndex advanced on cross-term mismatch: {p2doc}"
            print("PASS [5/5] Raft seeded committed snapshots, /sync digest, /vote active-leader guard & Phase-2 cross-term rejection")
        finally:
            stop_server(proc, log)


if __name__ == "__main__":
    assert BIN.exists(), f"missing binary: {BIN}"
    test_oidc_rotation_and_service_cleanup_and_snapshot_recovery()
    test_raft_phase2_term_check_sync_and_election_guard()
    print("=== ALL 5/5 WAVE G CONSENSUS, RECOVERY & SOAK HYGIENE SUITES PASSED ===")
