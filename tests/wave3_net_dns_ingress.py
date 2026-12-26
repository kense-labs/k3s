#!/usr/bin/env python3
"""Wave 3 Enterprise GA E2E tests:
1. DNS Upstream Recursion + Cluster-Local No-Leak Gate (K3S_UPSTREAM_DNS)
2. Binary-Safe Raw TCP L4 Service Proxy (no HTTP/1.1 502/503 pollution on binary/DB ports)
3. Ingress PathType: Exact vs Segment-Boundary Prefix + Multi-Path Routing
"""
import json
import os
import pathlib
import socket
import sqlite3
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
K3S_BIN = pathlib.Path(os.environ.get("K3S_BIN", str(ROOT / "build" / "k3s")))
KRUN_BIN = pathlib.Path(os.environ.get("KRUN_BIN", str(ROOT / "build" / "runtime" / "krun")))
KNIX_BIN = pathlib.Path(os.environ.get("KRUN_KNIX_BIN", str(ROOT / "build" / "runtime" / "knix")))


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_dns_query(qname: str, txid: int = 0x4242, qtype: int = 1) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    q = bytearray()
    for lbl in qname.strip(".").split("."):
        b = lbl.encode()
        q.append(len(b))
        q.extend(b)
    q.append(0)
    q.extend(struct.pack("!HH", qtype, 1))
    return hdr + bytes(q)


def decode_qname(pkt: bytes) -> str:
    pos = 12
    parts = []
    while pos < len(pkt):
        ln = pkt[pos]
        pos += 1
        if ln == 0:
            break
        parts.append(pkt[pos:pos + ln].decode("ascii", "replace"))
        pos += ln
    return ".".join(parts).lower()


def start_mock_upstream_dns():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    port = sock.getsockname()[1]
    seen = []
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                pkt, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            qn = decode_qname(pkt)
            seen.append(qn)
            if qn == "upstream-demo.example.com":
                # Echo question + A record 203.0.113.77
                hdr = pkt[:2] + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
                q_end = 12
                while q_end < len(pkt) and pkt[q_end] != 0:
                    q_end += 1 + pkt[q_end]
                q_end += 5
                ans = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([203, 0, 113, 77])
                sock.sendto(hdr + pkt[12:q_end] + ans, addr)
            else:
                hdr = pkt[:2] + struct.pack("!HHHHH", 0x8183, 1, 0, 0, 0)
                sock.sendto(hdr + pkt[12:], addr)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return sock, port, seen, stop, t


def api_req(url: str, token: str, ctx: ssl.SSLContext, method: str = "GET", body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Authorization": f"Bearer {token}"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=10.0) as r:
            raw = r.read().decode("utf-8", "replace")
            return r.status, json.loads(raw) if raw.startswith(("{", "[")) else raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        return e.code, raw


def start_k3s(td: pathlib.Path, api_port: int, dns_port: int, ing_port: int, up_port: int, token: str):
    data_dir = td / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    log_path = td / "k3s.log"
    env = os.environ.copy()
    env["KRUN_BIN"] = str(KRUN_BIN)
    env["KRUN_KNIX_BIN"] = str(KNIX_BIN)
    env["K3S_UPSTREAM_DNS"] = f"127.0.0.1:{up_port}"
    cmd = [
        str(K3S_BIN), "server",
        f"--data-dir={data_dir}",
        f"--https-listen-port={api_port}",
        f"--dns-port={dns_port}",
        f"--ingress-port={ing_port}",
        f"--token={token}",
        "--node-name=wave3-node",
        "--disable=traefik",
    ]
    log_f = open(log_path, "wb")
    proc = subprocess.Popen(cmd, stdout=log_f, stderr=subprocess.STDOUT, env=env)
    ca_path = data_dir / "tls" / "server-ca.crt"
    deadline = time.time() + 25.0
    while time.time() < deadline:
        if proc.poll() is not None:
            log_f.close()
            raise RuntimeError(f"k3s exited early ({proc.returncode}):\n{log_path.read_text(errors='replace')}")
        if ca_path.exists() and ca_path.stat().st_size > 100:
            try:
                ctx = ssl.create_default_context(cafile=str(ca_path))
                ctx.check_hostname = False
                st, _ = api_req(f"https://127.0.0.1:{api_port}/healthz", token, ctx)
                if st == 200:
                    return proc, log_f, ctx
            except Exception:
                pass
        time.sleep(0.25)
    proc.terminate()
    log_f.close()
    raise RuntimeError(f"k3s did not become ready:\n{log_path.read_text(errors='replace')}")


def dns_udp_query(dns_port: int, qname: str, txid: int) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3.0)
        s.sendto(build_dns_query(qname, txid=txid), ("127.0.0.1", dns_port))
        resp, _ = s.recvfrom(4096)
        return resp


def test_dns_upstream_recursion(dns_port: int, seen: list):
    print("[wave3] 1. Testing DNS upstream recursion + cluster.local no-leak gate...")
    # External name -> forwarded to mock upstream -> 203.0.113.77
    resp = dns_udp_query(dns_port, "upstream-demo.example.com", 0x1122)
    assert resp[:2] == b"\x11\x22", f"txid mismatch: {resp[:2]!r}"
    assert (resp[3] & 0x0f) == 0, f"expected NOERROR, got rcode={resp[3] & 0x0f}"
    assert resp[-4:] == bytes([203, 0, 113, 77]), f"expected 203.0.113.77, got {list(resp[-4:])}"
    assert "upstream-demo.example.com" in seen

    # Cluster-local nonexistent name -> NXDOMAIN locally, NEVER leaked to upstream!
    resp_c = dns_udp_query(dns_port, "absent.default.svc.cluster.local", 0x3344)
    assert (resp_c[3] & 0x0f) == 3, f"expected NXDOMAIN for absent cluster.local, got {resp_c[3] & 0x0f}"
    assert not any("cluster.local" in q for q in seen), f"cluster.local leaked to upstream: {seen}"

    # Existing cluster service -> resolved locally (10.43.0.1)
    resp_k = dns_udp_query(dns_port, "kubernetes.default.svc.cluster.local", 0x5566)
    assert (resp_k[3] & 0x0f) == 0 and resp_k[-4:] == bytes([10, 43, 0, 1]), f"kubernetes DNS failed: {list(resp_k[-4:])}"
    print("[wave3]   DNS upstream recursion & no-leak PASS")


def test_binary_safe_l4_proxy(base: str, token: str, ctx: ssl.SSLContext):
    print("[wave3] 2. Testing binary-safe raw TCP L4 Service proxy...")
    svc_url = f"{base}/api/v1/namespaces/default/services"
    np_redis = free_tcp_port()
    if np_redis < 30000 or np_redis > 32767:
        np_redis = 31639
    np_http = 31640

    st, r = api_req(svc_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "redis-bin", "namespace": "default"},
        "spec": {"type": "NodePort", "selector": {"app": "none"},
                 "ports": [{"port": 6379, "targetPort": 6379, "nodePort": np_redis}]},
    })
    assert st == 201, f"create redis svc failed: {st} {r}"
    st, r = api_req(svc_url, token, ctx, "POST", {
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "web-l4", "namespace": "default"},
        "spec": {"type": "NodePort", "selector": {"app": "none"},
                 "ports": [{"port": 80, "targetPort": 80, "nodePort": np_http}]},
    })
    assert st == 201, f"create web svc failed: {st} {r}"

    # Wait for NodePort listeners to bind
    for p in (np_redis, np_http):
        deadline = time.time() + 10.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", p), timeout=0.5):
                    break
            except OSError:
                time.sleep(0.15)

    # Redis port 6379 with binary/RESP bytes -> MUST NOT receive HTTP/1.1 bytes!
    with socket.create_connection(("127.0.0.1", np_redis), timeout=3.0) as s:
        s.settimeout(2.0)
        s.sendall(b"*1\r\n$4\r\nPING\r\n")
        data = s.recv(1024)
    assert data == b"", f"binary Redis port polluted with HTTP bytes: {data!r}"

    # Port 80 receiving binary TLS ClientHello bytes -> MUST NOT receive HTTP/1.1 bytes!
    with socket.create_connection(("127.0.0.1", np_http), timeout=3.0) as s:
        s.settimeout(2.0)
        s.sendall(b"\x16\x03\x01\x00\x05hello")
        data = s.recv(1024)
    assert data == b"", f"binary TLS ClientHello polluted with HTTP bytes: {data!r}"

    # Port 80 receiving plain HTTP GET -> preserves HTTP 503 for HTTP clients
    with socket.create_connection(("127.0.0.1", np_http), timeout=3.0) as s:
        s.settimeout(2.0)
        s.sendall(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
        data = s.recv(1024)
    assert b"503 Service Unavailable" in data, f"expected HTTP 503 for HTTP GET, got {data!r}"
    print("[wave3]   Binary-safe L4 Service proxy PASS")


def raw_http_status(port: int, host: str, path: str) -> int:
    with socket.create_connection(("127.0.0.1", port), timeout=3.0) as s:
        s.settimeout(3.0)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        raw = b""
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            raw += chunk
    line = raw.split(b"\r\n", 1)[0].decode("ascii", "replace")
    return int(line.split(" ")[1])


def test_ingress_exact_and_prefix(base: str, ing_port: int, db_path: pathlib.Path, token: str, ctx: ssl.SSLContext):
    print("[wave3] 3. Testing Ingress PathType Exact vs segment-boundary Prefix...")
    svc_url = f"{base}/api/v1/namespaces/default/services"
    for sn in ("svc-exact", "svc-api"):
        st, r = api_req(svc_url, token, ctx, "POST", {
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"name": sn, "namespace": "default"},
            "spec": {"type": "ClusterIP", "selector": {"app": sn}, "ports": [{"port": 80, "targetPort": 8080}]},
        })
        assert st == 201, f"create {sn} failed: {st} {r}"
    # Seed endpoint addresses so matched Ingress routes attempt backend dial (-> 502) while unmatched routes return 404.
    with sqlite3.connect(str(db_path)) as db:
        now_ms = int(time.time() * 1000)
        for sn in ("svc-exact", "svc-api"):
            db.execute(
                "INSERT OR REPLACE INTO k3s_endpoints (id, namespace, name, addresses_json, port, rv, version, updated_at_ms) "
                "VALUES (?, 'default', ?, '[{\"ip\":\"10.42.0.99\",\"uid\":\"pod_closed\"}]', 8080, 1, 1, ?)",
                (f"ep_{sn}", sn, now_ms),
            )
        db.commit()
    ing_url = f"{base}/apis/networking.k8s.io/v1/namespaces/default/ingresses"
    st, r = api_req(ing_url, token, ctx, "POST", {
        "apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
        "metadata": {"name": "wave3-ing", "namespace": "default"},
        "spec": {
            "rules": [{
                "host": "app.example.local",
                "http": {
                    "paths": [
                        {
                            "path": "/exact-only",
                            "pathType": "Exact",
                            "backend": {"service": {"name": "svc-exact", "port": {"number": 80}}},
                        },
                        {
                            "path": "/api",
                            "pathType": "Prefix",
                            "backend": {"service": {"name": "svc-api", "port": {"number": 80}}},
                        },
                    ]
                },
            }]
        },
    })
    assert st == 201, f"create ingress failed: {st} {r}"

    # Wait for ingress listener
    deadline = time.time() + 10.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", ing_port), timeout=0.5):
                break
        except OSError:
            time.sleep(0.15)

    # Exact match '/exact-only' routes to backend (no endpoints -> 502, NOT 404!)
    assert raw_http_status(ing_port, "app.example.local", "/exact-only") == 502
    assert raw_http_status(ing_port, "app.example.local", "/exact-only?foo=bar") == 502
    # Exact MUST NOT match '/exact-only/sub' -> 404!
    assert raw_http_status(ing_port, "app.example.local", "/exact-only/sub") == 404
    # Prefix '/api' matches '/api' and '/api/v1' (502), MUST NOT match '/apiv2' (404)!
    assert raw_http_status(ing_port, "app.example.local", "/api") == 502
    assert raw_http_status(ing_port, "app.example.local", "/api/v1") == 502
    assert raw_http_status(ing_port, "app.example.local", "/apiv2") == 404
    print("[wave3]   Ingress PathType Exact + segment-boundary Prefix PASS")


def main():
    up_sock, up_port, seen, up_stop, up_thread = start_mock_upstream_dns()
    try:
        with tempfile.TemporaryDirectory(prefix="k3s-wave3-") as td_s:
            td = pathlib.Path(td_s)
            api_port = free_tcp_port()
            dns_port = free_udp_port()
            ing_port = free_tcp_port()
            token = "wave3-secret-token"
            proc, log_f, ctx = start_k3s(td, api_port, dns_port, ing_port, up_port, token)
            base = f"https://127.0.0.1:{api_port}"
            try:
                test_dns_upstream_recursion(dns_port, seen)
                test_binary_safe_l4_proxy(base, token, ctx)
                test_ingress_exact_and_prefix(base, ing_port, td / "data" / "state.db", token, ctx)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
                log_f.close()
    finally:
        up_stop.set()
        up_sock.close()
        up_thread.join(timeout=2)
    print("=== WAVE 3 ALL E2E TESTS PASSED ===")


if __name__ == "__main__":
    main()
