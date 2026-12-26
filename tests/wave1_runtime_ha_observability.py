"""Wave 1 Enterprise GA End-to-End Verification Suite:
1. Graceful termination (spec.terminationGracePeriodSeconds + ?gracePeriodSeconds override + negative rejection)
2. Dual-track CRI v1 mode (default strict krun vs --container-runtime-mode=cri accepting standard containerd CRI v1)
3. Worker Agent multi-control-plane HA failover + dynamic Raft controlPlanes discovery (SIGKILL primary Server)
4. Real Prometheus /metrics atomic counters, non-fabricated /metrics/resource, and post-response 4xx audit status codes
"""
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time

from bench_vs_go_k3s import stop_proc, make_ssl_ctx
from tls_dispatch import ports


def https_req(port: int, ssl_ctx, method: str, path: str, body: str = "", headers: dict | None = None):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ssl_ctx, timeout=10)
    try:
        hdrs = dict(headers or {})
        if body and "Content-Type" not in hdrs:
            hdrs["Content-Type"] = "application/json"
        conn.request(method, path, body=body.encode() if body else None, headers=hdrs)
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8", errors="replace")
    finally:
        conn.close()


def start_srv(binary: str, data_dir: Path, api_port: int, extra: list[str], wait_ready: bool = True):
    log = open(data_dir / "server.log", "wb")
    proc = subprocess.Popen(
        [
            binary, "server",
            "--data-dir", str(data_dir),
            "--https-listen-port", str(api_port),
            "--node-ip", "127.0.0.1",
            "--bind-address", "127.0.0.1",
            "--tls-san", "IP:127.0.0.1",
            "--dns-port", "0",
            "--ingress-port", "0",
            "--tick-ms", "250",
            *extra,
        ],
        stdout=log, stderr=log, start_new_session=True,
    )
    if not wait_ready:
        return proc, log
    ca_p = data_dir / "tls" / "server-ca.crt"
    crt_p = data_dir / "tls" / "client-admin.crt"
    key_p = data_dir / "tls" / "client-admin.key"
    deadline = time.monotonic() + 25.0
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"k3s exited early ({proc.returncode}):\n{(data_dir / 'server.log').read_text(errors='replace')}")
        if ca_p.exists() and crt_p.exists() and key_p.exists():
            try:
                ctx = make_ssl_ctx(str(ca_p), str(crt_p), str(key_p))
                st, _ = https_req(api_port, ctx, "GET", "/readyz")
                if st == 200:
                    return proc, log
            except Exception:
                pass
        time.sleep(0.1)
    raise RuntimeError(f"k3s not ready:\n{(data_dir / 'server.log').read_text(errors='replace')}")


def _pb_varint(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _pb_str(field_no: int, text: str) -> bytes:
    b = text.encode()
    return _pb_varint((field_no << 3) | 2) + _pb_varint(len(b)) + b


def _pb_msg(field_no: int, payload: bytes) -> bytes:
    return _pb_varint((field_no << 3) | 2) + _pb_varint(len(payload)) + payload


def _pb_bool(field_no: int, val: bool) -> bytes:
    return _pb_varint((field_no << 3) | 0) + _pb_varint(1 if val else 0)


def _h2_frame(ftype: int, flags: int, sid: int, payload: bytes) -> bytes:
    return len(payload).to_bytes(3, "big") + bytes([ftype, flags]) + sid.to_bytes(4, "big") + payload


class MockStandardCriHandler(socketserver.BaseRequestHandler):
    """Minimal HTTP/2 gRPC CRI v1 server speaking containerd Version + Status."""
    def handle(self):
        self.request.settimeout(5)
        # Read client HTTP/2 connection preface (24 bytes)
        preface = b""
        while len(preface) < 24:
            chunk = self.request.recv(24 - len(preface))
            if not chunk:
                return
            preface += chunk
        # Send empty server SETTINGS
        self.request.sendall(_h2_frame(4, 0, 0, b""))
        while True:
            hdr = b""
            while len(hdr) < 9:
                c = self.request.recv(9 - len(hdr))
                if not c:
                    return
                hdr += c
            flen = int.from_bytes(hdr[:3], "big")
            ftype = hdr[3]
            flags = hdr[4]
            sid = int.from_bytes(hdr[5:9], "big") & 0x7FFFFFFF
            body = b""
            while len(body) < flen:
                c = self.request.recv(flen - len(body))
                if not c:
                    return
                body += c
            if ftype == 4:  # SETTINGS
                if not (flags & 1):
                    self.request.sendall(_h2_frame(4, 1, 0, b""))
                continue
            if ftype == 1:  # HEADERS
                self._last_path = body
                continue
            if ftype == 0:  # DATA
                raw = getattr(self, "_last_path", b"")
                if b"Version" in raw:
                    msg = (
                        _pb_str(1, "0.1.0")
                        + _pb_str(2, self.server.runtime_name)
                        + _pb_str(3, self.server.runtime_version)
                        + _pb_str(4, self.server.api_version)
                    )
                elif b"Status" in raw:
                    c1 = _pb_str(1, "RuntimeReady") + _pb_bool(2, True)
                    c2 = _pb_str(1, "NetworkReady") + _pb_bool(2, True)
                    status_msg = _pb_msg(1, c1) + _pb_msg(1, c2)
                    msg = _pb_msg(1, status_msg)
                else:
                    msg = b""
                grpc_payload = b"\x00" + len(msg).to_bytes(4, "big") + msg
                # Literal HPACK :status 200 (0x88)
                self.request.sendall(_h2_frame(1, 0x04, sid, b"\x88"))
                self.request.sendall(_h2_frame(0, 0x00, sid, grpc_payload))
                # Trailers: grpc-status: 0
                trailer = b"\x00" + _pb_varint(11) + b"grpc-status" + _pb_varint(1) + b"0"
                self.request.sendall(_h2_frame(1, 0x05, sid, trailer))


def test_grace_metrics_and_audit(binary: str):
    """Test Wave 1.1 gracePeriodSeconds + Wave 1.3 real /metrics, /metrics/resource, and post-response 4xx audit."""
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="w1-obs-") as tmp:
        root = Path(tmp)
        audit_p = root / "audit.jsonl"
        api_p, _, _, _, sup_p = ports()
        proc, log = start_srv(binary, root, api_p, [
            "--node", "w1-node",
            "--token", "w1-secret-token-123456",
            "--audit-log", str(audit_p),
            "--supervisor-port", str(sup_p),
            "--container-runtime-endpoint", str(root / "absent.sock"),
        ])
        try:
            tls = root / "tls"
            ctx = make_ssl_ctx(str(tls / "server-ca.crt"), str(tls / "client-admin.crt"), str(tls / "client-admin.key"))

            # 1. Pod terminationGracePeriodSeconds persistence + negative rejection
            st, body = https_req(api_p, ctx, "POST", "/api/v1/namespaces/default/pods", json.dumps({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "grace-custom"},
                "spec": {"terminationGracePeriodSeconds": 12, "containers": [{"name": "app", "image": "demo:v1"}]},
            }))
            assert st == 201, (st, body)
            pod_doc = json.loads(body)
            assert pod_doc["spec"]["terminationGracePeriodSeconds"] == 12, pod_doc["spec"]

            st, body = https_req(api_p, ctx, "POST", "/api/v1/namespaces/default/pods", json.dumps({
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "grace-neg"},
                "spec": {"terminationGracePeriodSeconds": -1, "containers": [{"name": "app", "image": "demo:v1"}]},
            }))
            assert st in (400, 422), f"Expected 400/422 for negative terminationGracePeriodSeconds, got {st}: {body}"

            # DELETE with ?gracePeriodSeconds=7 and negative rejection
            st, _ = https_req(api_p, ctx, "DELETE", "/api/v1/namespaces/default/pods/grace-custom?gracePeriodSeconds=-5")
            assert st in (400, 422), f"Expected 400/422 for negative delete gracePeriodSeconds, got {st}"
            st, body = https_req(api_p, ctx, "DELETE", "/api/v1/namespaces/default/pods/grace-custom?gracePeriodSeconds=7")
            assert st == 200, (st, body)
            del_doc = json.loads(body)
            assert del_doc["metadata"].get("deletionGracePeriodSeconds") == 7, del_doc["metadata"]
            assert del_doc["spec"]["terminationGracePeriodSeconds"] == 7, del_doc["spec"]

            # 2. Trigger 404 Not Found and check post-response audit log captures real 404
            st, _ = https_req(api_p, ctx, "GET", "/api/v1/namespaces/default/configmaps/definitely-missing-cm")
            assert st == 404, st
            audit_rows = [json.loads(ln) for ln in audit_p.read_text().splitlines() if ln.strip()]
            codes_404 = [r["responseStatus"]["code"] for r in audit_rows if r.get("requestURI") == "/api/v1/namespaces/default/configmaps/definitely-missing-cm"]
            assert 404 in codes_404, f"Expected real 404 in post-response audit log, got {codes_404}"

            # 3. Real /metrics atomic counters + /metrics/resource non-fabricated values
            st, mtext = https_req(api_p, ctx, "GET", "/metrics")
            assert st == 200, st
            assert 'apiserver_request_total{code="2xx"}' in mtext, mtext
            assert 'apiserver_request_total{code="4xx"}' in mtext, mtext
            assert "apiserver_request_duration_microseconds_sum" in mtext, mtext
            assert "k3s_store_current_rv" in mtext, mtext
            # Verify 4xx counter actually incremented >= 3 (grace-neg, neg-del, missing-cm)
            c4 = 0
            for ln in mtext.splitlines():
                if ln.startswith('apiserver_request_total{code="4xx"} '):
                    c4 = int(ln.split()[-1])
            assert c4 >= 3, f"Expected >=3 4xx requests counted in /metrics, got {c4}\n{mtext}"

            st, rtext = https_req(api_p, ctx, "GET", "/metrics/resource")
            assert st == 200, st
            assert "node_memory_working_set_bytes 67108864 " not in rtext, f"Still fabricated 64Mi constant!\n{rtext}"
            assert " 4194304 " not in rtext, f"Still fabricated 4Mi constant!\n{rtext}"
            print("PASS Wave 1.1+1.3: terminationGracePeriodSeconds, ?gracePeriodSeconds, real /metrics & /metrics/resource, post-response 4xx audit")
        finally:
            stop_proc(proc)
            log.close()


def test_standard_cri_mode(binary: str):
    """Test Wave 1.1 dual-track CRI mode: strict krun default rejects containerd, --container-runtime-mode=cri accepts standard v1."""
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="w1-cri-") as tmp:
        root = Path(tmp)
        sock = root / "containerd.sock"
        with socketserver.ThreadingUnixStreamServer(str(sock), MockStandardCriHandler) as srv:
            srv.runtime_name = "containerd"
            srv.runtime_version = "1.7.20"
            srv.api_version = "v1"
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                # 1. Default strict krun mode MUST reject containerd
                d_strict = root / "strict"
                d_strict.mkdir()
                p1, _, _, _, sup1 = ports()
                r = subprocess.run([
                    binary, "server", "--data-dir", str(d_strict), "--https-listen-port", str(p1),
                    "--node-ip", "127.0.0.1", "--bind-address", "127.0.0.1", "--dns-port", "0", "--ingress-port", "0",
                    "--supervisor-port", str(sup1), "--container-runtime-endpoint", str(sock),
                ], capture_output=True, text=True, timeout=15)
                assert r.returncode != 0 and "krun CRI v1 required" in (r.stdout + r.stderr), (r.returncode, r.stdout, r.stderr)

                # 2. Explicit --container-runtime-mode=cri MUST accept containerd v1
                d_std = root / "std"
                d_std.mkdir()
                p2, _, _, _, sup2 = ports()
                proc, log = start_srv(binary, d_std, p2, [
                    "--node", "cri-node", "--token", "w1-cri-tok-123456",
                    "--supervisor-port", str(sup2),
                    "--container-runtime-mode", "cri",
                    "--container-runtime-endpoint", str(sock),
                ])
                try:
                    tls = d_std / "tls"
                    ctx = make_ssl_ctx(str(tls / "server-ca.crt"), str(tls / "client-admin.crt"), str(tls / "client-admin.key"))
                    st, body = https_req(p2, ctx, "GET", "/api/v1/nodes/cri-node")
                    assert st == 200, (st, body)
                    rt_ver = json.loads(body)["status"]["nodeInfo"]["containerRuntimeVersion"]
                    assert rt_ver == "containerd://1.7.20", f"Expected containerd://1.7.20, got {rt_ver}"
                finally:
                    stop_proc(proc)
                    log.close()

                # 3. Standard CRI mode MUST still reject non-v1 CRI API version
                srv.api_version = "v2"
                d_bad = root / "badv2"
                d_bad.mkdir()
                p3, _, _, _, sup3 = ports()
                r2 = subprocess.run([
                    binary, "server", "--data-dir", str(d_bad), "--https-listen-port", str(p3),
                    "--node-ip", "127.0.0.1", "--bind-address", "127.0.0.1", "--dns-port", "0", "--ingress-port", "0",
                    "--supervisor-port", str(sup3), "--container-runtime-mode", "cri",
                    "--container-runtime-endpoint", str(sock),
                ], capture_output=True, text=True, timeout=15)
                assert r2.returncode != 0 and "standard CRI v1 runtime required" in (r2.stdout + r2.stderr), (r2.returncode, r2.stdout, r2.stderr)
                print("PASS Wave 1.1: dual-track CRI mode (strict krun default + opt-in standard CRI v1 containerd://1.7.20 + v2 rejected)")
            finally:
                srv.shutdown()
                t.join(timeout=3)


def test_agent_multi_control_plane_failover(binary: str):
    """Test Wave 1.2: Worker Agent connects to 3-server Raft HA, discovers controlPlanes, survives primary server SIGKILL."""
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="w1-ha-agent-") as tmp:
        root = Path(tmp)
        d1, d2, d3, dag = root / "s1", root / "s2", root / "s3", root / "agent"
        for d in (d1, d2, d3, dag):
            d.mkdir()
        p1, _, _, _, sup1 = ports()
        p2, _, _, _, sup2 = ports()
        p3, _, _, _, sup3 = ports()
        tok = "w1-ha-cluster-secret-123456"
        procs = []
        logs = []
        sock = root / "agent-cri.sock"
        with socketserver.ThreadingUnixStreamServer(str(sock), MockStandardCriHandler) as cri_srv:
            cri_srv.runtime_name = "containerd"
            cri_srv.runtime_version = "1.7.20"
            cri_srv.api_version = "v1"
            ct = threading.Thread(target=cri_srv.serve_forever, daemon=True)
            ct.start()
            try:
                pr1, lg1 = start_srv(binary, d1, p1, [
                    "--cluster-init", "--node", "cp-1", "--token", tok,
                    "--disable-agent", "--container-runtime-mode", "cri", "--supervisor-port", str(sup1),
                ])
                procs.append(pr1); logs.append(lg1)
                ca_file = d1 / "tls/server-ca.crt"
                for dn, pn, nm, sp in ((d2, p2, "cp-2", sup2), (d3, p3, "cp-3", sup3)):
                    pr, lg = start_srv(binary, dn, pn, [
                        "--server", f"https://127.0.0.1:{p1}", "--ca-cert", str(ca_file),
                        "--node", nm, "--token", tok, "--disable-agent", "--container-runtime-mode", "cri", "--supervisor-port", str(sp),
                    ])
                    procs.append(pr); logs.append(lg)

                tls = d1 / "tls"
                ctx = make_ssl_ctx(str(ca_file), str(tls / "client-admin.crt"), str(tls / "client-admin.key"))

                # Wait for 3-voter Raft convergence
                dl = time.monotonic() + 20
                while time.monotonic() < dl:
                    st, body = https_req(p2, ctx, "GET", "/_k3s/raft/status")
                    if st == 200 and len(json.loads(body).get("peersCsv", "").split(",")) == 3:
                        break
                    time.sleep(0.1)

                # Start agent pointing ONLY to cp-1 initially (proves dynamic Raft controlPlanes discovery!)
                ag_log = open(dag / "agent.log", "wb")
                ag_proc = subprocess.Popen([
                    binary, "agent",
                    "--data-dir", str(dag),
                    "--server", f"https://127.0.0.1:{p1}",
                    "--ca-cert", str(ca_file),
                    "--token", tok,
                    "--node", "ha-worker-1",
                    "--node-ip", "127.0.0.1",
                    "--tick-ms", "250",
                    "--container-runtime-mode", "cri",
                    "--container-runtime-endpoint", str(sock),
                ], stdout=ag_log, stderr=ag_log, start_new_session=True)
                procs.append(ag_proc); logs.append(ag_log)

                # Verify agent registers Ready AND persists all 3 discovered Raft controlPlanes
                ep_file = dag / "agent-endpoints.txt"
                dl = time.monotonic() + 20
                while time.monotonic() < dl:
                    if ag_proc.poll() is not None:
                        raise RuntimeError(f"agent exited early:\n{(dag / 'agent.log').read_text(errors='replace')}")
                    if ep_file.exists():
                        eps = ep_file.read_text().strip()
                        if str(p1) in eps and str(p2) in eps and str(p3) in eps:
                            break
                    time.sleep(0.1)
                assert ep_file.exists() and str(p2) in ep_file.read_text() and str(p3) in ep_file.read_text(), \
                    f"Agent did not discover Raft controlPlanes: {ep_file.read_text() if ep_file.exists() else 'missing'}"

                # Record initial node resourceVersion on surviving cp-2
                st, nbody = https_req(p2, ctx, "GET", "/api/v1/nodes/ha-worker-1")
                assert st == 200, (st, nbody)
                rv_before = int(json.loads(nbody)["metadata"]["resourceVersion"])

                # SIGKILL cp-1 (the ONLY --server originally passed to the agent!)
                os.killpg(os.getpgid(pr1.pid), signal.SIGKILL)
                pr1.wait(timeout=5)

                # Verify agent stays alive and continues renewing heartbeats via surviving cp-2/cp-3!
                dl = time.monotonic() + 25
                renewed = False
                while time.monotonic() < dl:
                    assert ag_proc.poll() is None, f"Agent died after primary control plane SIGKILL!\n{(dag / 'agent.log').read_text(errors='replace')}"
                    for surv_p in (p2, p3):
                        try:
                            st, nb = https_req(surv_p, ctx, "GET", "/api/v1/nodes/ha-worker-1")
                            if st == 200:
                                nd = json.loads(nb)
                                rv_now = int(nd["metadata"]["resourceVersion"])
                                rdy = any(c["type"] == "Ready" and c["status"] == "True" for c in nd["status"]["conditions"])
                                if rdy and rv_now > rv_before:
                                    renewed = True
                                    break
                        except Exception:
                            pass
                    if renewed:
                        break
                    time.sleep(0.25)
                assert renewed, f"Agent failed to fail over to surviving control planes after cp-1 SIGKILL!\n{(dag / 'agent.log').read_text(errors='replace')}"

                # Also verify Raft metrics on surviving server!
                st, mtxt = https_req(p2, ctx, "GET", "/metrics")
                assert st == 200 and "k3s_raft_term " in mtxt and "k3s_raft_commit_index " in mtxt, mtxt
                print("PASS Wave 1.2: Agent dynamically discovered 3 Raft control planes and survived primary cp-1 SIGKILL with continuous heartbeats!")
            finally:
                for p in reversed(procs):
                    if p.poll() is None:
                        stop_proc(p)
                for l in logs:
                    l.close()
                cri_srv.shutdown()
                ct.join(timeout=3)


if __name__ == "__main__":
    binary = os.environ.get("K3S_BIN", str(Path(__file__).resolve().parents[1] / "build/k3s"))
    test_grace_metrics_and_audit(binary)
    test_standard_cri_mode(binary)
    test_agent_multi_control_plane_failover(binary)
    print("PASS ALL Wave 1 E2E checks!")
