#!/usr/bin/env python3
"""Wave K E2E verification: HTTP/2 (h2) ALPN + stream multiplexing + curl nghttp2,
strict X.509 EKU/CA mTLS verification (k-crypto-tls), and PostgreSQL full-stack
wire-protocol DDL/migration/TLS fail-closed verification (kboot-orm + schema.k)."""

import http.client
import json
import os
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "build" / "k3s"
H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_until(fn, timeout=15.0, interval=0.15, desc="condition"):
    t0 = time.time()
    last = None
    while time.time() - t0 < timeout:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:
            last = repr(e)
        time.sleep(interval)
    raise AssertionError(f"Timed out waiting for {desc} (last={last!r})")


def make_ssl_ctx(ca_path, cert_path=None, key_path=None):
    ctx = ssl.create_default_context(cafile=str(ca_path))
    ctx.check_hostname = False
    if cert_path is not None and key_path is not None:
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def api_json(ctx, port, tok, method, path, body=None, content_type="application/json"):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    hdrs = {}
    if tok:
        hdrs["Authorization"] = f"Bearer {tok}"
    payload = None
    if body is not None:
        payload = json.dumps(body).encode() if isinstance(body, (dict, list)) else body.encode()
        hdrs["Content-Type"] = content_type
    conn.request(method, path, body=payload, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    try:
        return resp.status, json.loads(raw.decode() or "{}")
    except Exception:
        return resp.status, {"_raw": raw.decode(errors="replace")}


# ---------------------------------------------------------------------------
# Minimal HTTP/2 frame & HPACK literal helpers for concurrent stream testing
# ---------------------------------------------------------------------------

def hpack_lit_str(s: bytes) -> bytes:
    n = len(s)
    if n < 127:
        return bytes([n]) + s
    out = bytearray([0x7f])
    rem = n - 127
    while rem >= 128:
        out.append((rem & 0x7f) | 0x80)
        rem >>= 7
    out.append(rem)
    out.extend(s)
    return bytes(out)


def hpack_encode_req(method: str, path: str, headers=None) -> bytes:
    out = bytearray()
    if method == "GET":
        out.append(0x82)  # static 2 (:method GET)
    elif method == "POST":
        out.append(0x83)  # static 3 (:method POST)
    else:
        out.append(0x02)
        out.extend(hpack_lit_str(method.encode()))
    out.append(0x87)  # static 7 (:scheme https)
    out.append(0x04)  # literal without indexing, static 4 (:path)
    out.extend(hpack_lit_str(path.encode()))
    out.append(0x01)  # static 1 (:authority)
    out.extend(hpack_lit_str(b"127.0.0.1"))
    for k, v in (headers or []):
        out.append(0x00)
        out.extend(hpack_lit_str(k.lower().encode()))
        out.extend(hpack_lit_str(v.encode()))
    return bytes(out)


def h2_frame(ftype: int, flags: int, sid: int, payload: bytes = b"") -> bytes:
    n = len(payload)
    hdr = bytes([(n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff, ftype, flags]) + struct.pack("!I", sid & 0x7fffffff)
    return hdr + payload


def recv_exact(sock, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def h2_read_frame(sock):
    hdr = recv_exact(sock, 9)
    flen = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
    ftype = hdr[3]
    flags = hdr[4]
    sid = struct.unpack("!I", hdr[5:9])[0] & 0x7fffffff
    pl = recv_exact(sock, flen) if flen > 0 else b""
    return ftype, flags, sid, pl


def hpack_extract_status(hblock: bytes) -> int:
    if not hblock:
        return 0
    b0 = hblock[0]
    static_map = {0x88: 200, 0x89: 204, 0x8a: 206, 0x8b: 304, 0x8c: 400, 0x8d: 404, 0x8e: 500}
    if b0 in static_map:
        return static_map[b0]
    if b0 == 0x08 and len(hblock) >= 2:
        slen = hblock[1] & 0x7f
        return int(hblock[2:2 + slen].decode())
    return 0


# ---------------------------------------------------------------------------
# Minimal PostgreSQL v3 wire-protocol test harness (captures DDL + worker conns)
# ---------------------------------------------------------------------------

class MockPgServer:
    def __init__(self, reject_ssl=True):
        self.reject_ssl = reject_ssl
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(32)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stop_ev = threading.Event()
        self.lock = threading.Lock()
        self.conn_count = 0
        self.ssl_requests = 0
        self.queries = []
        self.threads = []
        self.accept_t = threading.Thread(target=self._accept_loop, daemon=True)
        self.accept_t.start()

    def _accept_loop(self):
        while not self.stop_ev.is_set():
            try:
                cfd, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_conn, args=(cfd,), daemon=True)
            t.start()
            self.threads.append(t)

    @staticmethod
    def _pg_msg(tag: bytes, body: bytes) -> bytes:
        return tag + struct.pack("!I", 4 + len(body)) + body

    def _handle_conn(self, cfd):
        cfd.settimeout(3.0)
        try:
            # Handle optional SSLRequest (code 80877103) followed by StartupMessage (196608)
            while True:
                hdr = recv_exact(cfd, 8)
                mlen, code = struct.unpack("!II", hdr)
                if code == 80877103:
                    with self.lock:
                        self.ssl_requests += 1
                    cfd.sendall(b"N")
                    continue
                if mlen > 8:
                    _ = recv_exact(cfd, mlen - 8)
                break
            with self.lock:
                self.conn_count += 1
            # AuthenticationOk + ReadyForQuery('I')
            cfd.sendall(
                self._pg_msg(b"R", struct.pack("!I", 0))
                + self._pg_msg(b"Z", b"I")
            )
            in_tx = b"I"
            while not self.stop_ev.is_set():
                try:
                    t_b = recv_exact(cfd, 1)
                except (socket.timeout, EOFError, OSError):
                    break
                if t_b == b"X":  # Terminate
                    break
                mlen = struct.unpack("!I", recv_exact(cfd, 4))[0]
                body = recv_exact(cfd, mlen - 4) if mlen > 4 else b""
                if t_b == b"Q":  # Simple Query
                    sql = body.rstrip(b"\x00").decode(errors="replace")
                    with self.lock:
                        self.queries.append(("Q", sql))
                    up = sql.strip().upper()
                    if up.startswith("BEGIN"):
                        in_tx = b"T"
                    elif up.startswith("COMMIT") or up.startswith("ROLLBACK"):
                        in_tx = b"I"
                    cfd.sendall(
                        self._pg_msg(b"C", b"SELECT 1\x00")
                        + self._pg_msg(b"Z", in_tx)
                    )
                elif t_b == b"P":  # Parse
                    # stmt_name\0 query\0 int16 nparams ...
                    parts = body.split(b"\x00", 2)
                    sql = parts[1].decode(errors="replace") if len(parts) >= 2 else ""
                    with self.lock:
                        self.queries.append(("P", sql))
                    self._last_sql = sql
                    cfd.sendall(self._pg_msg(b"1", b""))
                elif t_b == b"B":  # Bind
                    cfd.sendall(self._pg_msg(b"2", b""))
                elif t_b == b"D":  # Describe
                    cfd.sendall(self._pg_msg(b"n", b""))
                elif t_b == b"E":  # Execute
                    sql = getattr(self, "_last_sql", "").strip().upper()
                    if "FROM K3S_SEQ" in sql or "RETURNING RV" in sql:
                        rd = struct.pack("!H", 1) + b"rv\x00" + struct.pack("!IhIhih", 0, 0, 20, 8, -1, 0)
                        dr = struct.pack("!HI", 1, 1) + b"1"
                        cfd.sendall(
                            self._pg_msg(b"T", rd)
                            + self._pg_msg(b"D", dr)
                            + self._pg_msg(b"C", b"SELECT 1\x00")
                        )
                    elif sql.startswith("INSERT"):
                        cfd.sendall(self._pg_msg(b"C", b"INSERT 0 1\x00"))
                    elif sql.startswith("UPDATE"):
                        cfd.sendall(self._pg_msg(b"C", b"UPDATE 1\x00"))
                    elif sql.startswith("DELETE"):
                        cfd.sendall(self._pg_msg(b"C", b"DELETE 1\x00"))
                    else:
                        cfd.sendall(self._pg_msg(b"C", b"SELECT 0\x00"))
                elif t_b == b"S":  # Sync
                    cfd.sendall(self._pg_msg(b"Z", in_tx))
        except Exception:
            pass
        finally:
            try:
                cfd.close()
            except Exception:
                pass

    def close(self):
        self.stop_ev.set()
        try:
            self.sock.close()
        except Exception:
            pass
        self.accept_t.join(timeout=2)


def sign_client_cert(dd: Path, ca_crt: Path, ca_key: Path, name: str, subj: str, eku: str):
    key = dd / f"{name}.key"
    csr = dd / f"{name}.csr"
    crt = dd / f"{name}.crt"
    ext = dd / f"{name}.ext"
    ext.write_text(f"basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage={eku}\n")
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key)], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "req", "-new", "-key", str(key), "-subj", subj, "-out", str(csr)], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(
        ["openssl", "x509", "-req", "-sha256", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
         "-CAcreateserial", "-out", str(crt), "-days", "1", "-extfile", str(ext)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return crt, key


def test_wave_k():
    assert BIN.exists(), f"missing binary {BIN}"

    with tempfile.TemporaryDirectory(prefix="k3s-waveK-") as td:
        dd = Path(td)
        api_port = free_tcp_port()
        http_port = free_tcp_port()
        dns_port = free_tcp_port()
        tok = "wavek-secret-token"
        proc = subprocess.Popen(
            [
                str(BIN), "server",
                "--data-dir", str(dd),
                "--bind-address", "127.0.0.1",
                "--node-ip", "127.0.0.1",
                "--https-listen-port", str(api_port),
                "--port", str(http_port),
                "--dns-port", str(dns_port),
                "--ingress-port", "0",
                "--token", tok,
                "--node", "wavek-node",
                "--disable-agent",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            ca = dd / "tls" / "server-ca.crt"
            ca_key = dd / "tls" / "server-ca.key"
            client_crt = dd / "tls" / "client-admin.crt"
            client_key = dd / "tls" / "client-admin.key"
            wait_until(lambda: ca.exists() and ca.stat().st_size > 0, timeout=15.0, desc="server-ca.crt")
            ctx = make_ssl_ctx(ca, client_crt, client_key)
            wait_until(lambda: api_json(ctx, api_port, tok, "GET", "/readyz")[0] == 200, timeout=15.0, desc="/readyz")

            # ------------------------------------------------------------------
            # 1. Live curl --http2 (real nghttp2 + RFC 7541 Huffman HPACK)
            # ------------------------------------------------------------------
            r_curl = subprocess.run(
                ["curl", "--http2", "-sS", "-i", "--cacert", str(ca), "--cert", str(client_crt), "--key", str(client_key),
                 "-H", f"Authorization: Bearer {tok}",
                 f"https://127.0.0.1:{api_port}/readyz"],
                capture_output=True, text=True, timeout=10,
            )
            assert r_curl.returncode == 0, f"curl --http2 failed: {r_curl.stderr}"
            assert "HTTP/2 200" in r_curl.stdout and "ok" in r_curl.stdout, f"Expected HTTP/2 200 ok, got: {r_curl.stdout!r}"

            r_post = subprocess.run(
                ["curl", "--http2", "-sS", "-i", "--cacert", str(ca), "--cert", str(client_crt), "--key", str(client_key),
                 "-H", f"Authorization: Bearer {tok}",
                 "-H", "Content-Type: application/json",
                 "-X", "POST",
                 "-d", '{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"h2-curl-cm"},"data":{"proto":"h2"}}',
                 f"https://127.0.0.1:{api_port}/api/v1/namespaces/default/configmaps"],
                capture_output=True, text=True, timeout=10,
            )
            assert r_post.returncode == 0 and "HTTP/2 201" in r_post.stdout and '"h2-curl-cm"' in r_post.stdout, (
                f"curl --http2 POST failed: {r_post.stdout!r} {r_post.stderr!r}"
            )
            print("[PASS] 1. Real curl --http2 (nghttp2 + RFC 7541 Huffman HPACK) GET /readyz & POST ConfigMap")

            # ------------------------------------------------------------------
            # 2. Raw TLS 1.3 ALPN h2 + Concurrent Multiplexed Streams (1, 3, 5) + PING + Security
            # ------------------------------------------------------------------
            h2_ctx = make_ssl_ctx(ca, client_crt, client_key)
            h2_ctx.set_alpn_protocols(["h2"])

            # Apply a peer SETTINGS_MAX_CONCURRENT_STREAMS value and refuse a
            # second active request instead of silently using the server default.
            with socket.create_connection(("127.0.0.1", api_port), timeout=8.0) as limited_raw:
                with h2_ctx.wrap_socket(limited_raw, server_hostname="127.0.0.1") as limited:
                    limited.settimeout(8.0)
                    limited.sendall(H2_PREFACE + h2_frame(0x4, 0, 0, struct.pack("!HI", 0x3, 1)))
                    ft, fl, sid, _ = h2_read_frame(limited)
                    assert ft == 0x4 and sid == 0 and (fl & 0x1) == 0
                    limited.sendall(h2_frame(0x4, 0x1, 0, b""))
                    limited.sendall(
                        h2_frame(0x1, 0x05, 1, hpack_encode_req("GET", "/readyz", [("authorization", f"Bearer {tok}")])) +
                        h2_frame(0x1, 0x05, 3, hpack_encode_req("GET", "/readyz", [("authorization", f"Bearer {tok}")]))
                    )
                    saw_refused = False
                    saw_first_response = False
                    for _ in range(8):
                        ft, fl, sid, pl = h2_read_frame(limited)
                        if ft == 0x3 and sid == 3:
                            assert len(pl) == 4 and struct.unpack("!I", pl)[0] == 7
                            saw_refused = True
                        elif ft == 0x1 and sid == 1:
                            saw_first_response = True
                        if saw_refused and saw_first_response:
                            break
                    assert saw_refused and saw_first_response, "peer MAX_CONCURRENT_STREAMS was ignored"

            # An invalid peer MAX_FRAME_SIZE must fail the connection before
            # any request is accepted.
            with socket.create_connection(("127.0.0.1", api_port), timeout=8.0) as bad_raw:
                with h2_ctx.wrap_socket(bad_raw, server_hostname="127.0.0.1") as bad:
                    bad.settimeout(8.0)
                    bad.sendall(H2_PREFACE + h2_frame(0x4, 0, 0, struct.pack("!HI", 0x5, 1024)))
                    ft, fl, sid, _ = h2_read_frame(bad)
                    assert ft == 0x4 and sid == 0 and (fl & 0x1) == 0
                    bad.sendall(h2_frame(0x4, 0x1, 0, b""))
                    ft, _, sid, pl = h2_read_frame(bad)
                    assert ft == 0x7 and sid == 0 and len(pl) >= 8
                    assert struct.unpack("!I", pl[4:8])[0] == 1, "invalid SETTINGS was not rejected"

            # SETTINGS_MAX_HEADER_LIST_SIZE must bound the decompressed RFC
            # 7541 list size, including pseudo-header overhead.
            with socket.create_connection(("127.0.0.1", api_port), timeout=8.0) as hdr_raw:
                with h2_ctx.wrap_socket(hdr_raw, server_hostname="127.0.0.1") as hdr:
                    hdr.settimeout(8.0)
                    hdr.sendall(H2_PREFACE + h2_frame(0x4, 0, 0, struct.pack("!HI", 0x6, 64)))
                    ft, fl, sid, _ = h2_read_frame(hdr)
                    assert ft == 0x4 and sid == 0 and (fl & 0x1) == 0
                    hdr.sendall(h2_frame(0x4, 0x1, 0, b""))
                    hdr.sendall(h2_frame(0x1, 0x05, 1, hpack_encode_req(
                        "GET", "/readyz", [("authorization", f"Bearer {tok}")]
                    )))
                    saw_header_limit = False
                    for _ in range(4):
                        ft, _, sid, pl = h2_read_frame(hdr)
                        if ft == 0x7 and sid == 0 and len(pl) >= 8:
                            assert struct.unpack("!I", pl[4:8])[0] == 9, "header-list overflow was not rejected"
                            saw_header_limit = True
                            break
                    assert saw_header_limit, "SETTINGS_MAX_HEADER_LIST_SIZE was ignored"

            # A valid peer MAX_FRAME_SIZE is used for server DATA frames. The
            # response is larger than the default 16 KiB frame size.
            large_body = json.dumps({
                "apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "h2-settings-large"},
                "data": {"blob": "x" * 20000},
            }).encode()
            with socket.create_connection(("127.0.0.1", api_port), timeout=8.0) as sized_raw:
                with h2_ctx.wrap_socket(sized_raw, server_hostname="127.0.0.1") as sized:
                    sized.settimeout(8.0)
                    sized.sendall(H2_PREFACE + h2_frame(0x4, 0, 0, struct.pack("!HI", 0x5, 32768)))
                    ft, fl, sid, _ = h2_read_frame(sized)
                    assert ft == 0x4 and sid == 0 and (fl & 0x1) == 0
                    sized.sendall(h2_frame(0x4, 0x1, 0, b""))
                    sized.sendall(h2_frame(0x1, 0x04, 1, hpack_encode_req(
                        "POST", "/api/v1/namespaces/default/configmaps",
                        [("authorization", f"Bearer {tok}"), ("content-type", "application/json")]
                    )))
                    sized.sendall(h2_frame(0x0, 0x00, 1, large_body[:16000]))
                    sized.sendall(h2_frame(0x0, 0x01, 1, large_body[16000:]))
                    max_data = 0
                    response_body = bytearray()
                    done = False
                    while not done:
                        ft, fl, sid, pl = h2_read_frame(sized)
                        if ft == 0x0 and sid == 1:
                            max_data = max(max_data, len(pl))
                            response_body.extend(pl)
                            done = (fl & 0x1) != 0
                    assert max_data > 16384 and b"h2-settings-large" in response_body, (
                        f"peer MAX_FRAME_SIZE was ignored: max_data={max_data}"
                    )

            # A small peer INITIAL_WINDOW_SIZE must pause server DATA until
            # both the connection and stream windows receive WINDOW_UPDATE.
            # This exercises the macOS CRI-facing h2 response path under the
            # same flow-control behavior used by kubelet ContainerStatus.
            with socket.create_connection(("127.0.0.1", api_port), timeout=8.0) as flow_raw:
                with h2_ctx.wrap_socket(flow_raw, server_hostname="127.0.0.1") as flow:
                    flow.settimeout(8.0)
                    flow.sendall(H2_PREFACE + h2_frame(0x4, 0, 0, struct.pack("!HI", 0x4, 1024)))
                    ft, fl, sid, _ = h2_read_frame(flow)
                    assert ft == 0x4 and sid == 0 and (fl & 0x1) == 0
                    flow.sendall(h2_frame(0x4, 0x1, 0, b""))
                    flow.sendall(h2_frame(0x1, 0x05, 1, hpack_encode_req(
                        "GET", "/api/v1/namespaces/default/configmaps/h2-settings-large",
                        [("authorization", f"Bearer {tok}")]
                    )))
                    flow_body = bytearray()
                    flow_data_sizes = []
                    flow_update_sent = False
                    flow_done = False
                    while not flow_done:
                        ft, fl, sid, pl = h2_read_frame(flow)
                        if ft == 0x0 and sid == 1:
                            flow_data_sizes.append(len(pl))
                            flow_body.extend(pl)
                            if not flow_update_sent:
                                assert len(pl) <= 1024, (
                                    f"initial stream window was ignored: first DATA={len(pl)}"
                                )
                                flow.sendall(
                                    h2_frame(0x8, 0, 0, struct.pack("!I", 32768)) +
                                    h2_frame(0x8, 0, 1, struct.pack("!I", 32768))
                                )
                                flow_update_sent = True
                            flow_done = (fl & 0x1) != 0
                    assert flow_update_sent and flow_data_sizes and b"h2-settings-large" in flow_body, (
                        f"flow-control response failed: updates={flow_update_sent} sizes={flow_data_sizes}"
                    )
                    assert max(flow_data_sizes) <= 16384, (
                        f"flow-control response exceeded frame cap: {flow_data_sizes}"
                    )

            # Watch responses use the same connection and stream windows as
            # unary responses. The initial ConfigMap event is larger than the
            # peer's 1 KiB stream window, so the server must pause until both
            # WINDOW_UPDATE frames arrive before ending the watch.
            with socket.create_connection(("127.0.0.1", api_port), timeout=8.0) as watch_raw:
                with h2_ctx.wrap_socket(watch_raw, server_hostname="127.0.0.1") as watch_sock:
                    watch_sock.settimeout(8.0)
                    watch_sock.sendall(H2_PREFACE + h2_frame(0x4, 0, 0, struct.pack("!HI", 0x4, 1024)))
                    ft, fl, sid, _ = h2_read_frame(watch_sock)
                    assert ft == 0x4 and sid == 0 and (fl & 0x1) == 0
                    watch_sock.sendall(h2_frame(0x4, 0x1, 0, b""))
                    watch_sock.sendall(h2_frame(0x1, 0x05, 1, hpack_encode_req(
                        "GET", "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=0&timeoutSeconds=1",
                        [("authorization", f"Bearer {tok}")]
                    )))
                    watch_body = bytearray()
                    watch_data_sizes = []
                    watch_updates_sent = False
                    watch_done = False
                    while not watch_done:
                        ft, fl, sid, pl = h2_read_frame(watch_sock)
                        if ft == 0x1 and sid == 1:
                            assert hpack_extract_status(pl) == 200, f"watch status was not 200: {pl!r}"
                        elif ft == 0x0 and sid == 1:
                            watch_data_sizes.append(len(pl))
                            watch_body.extend(pl)
                            if not watch_updates_sent:
                                assert len(pl) <= 1024, f"watch initial window was ignored: {len(pl)}"
                                watch_sock.sendall(
                                    h2_frame(0x8, 0, 0, struct.pack("!I", 32768)) +
                                    h2_frame(0x8, 0, 1, struct.pack("!I", 32768))
                                )
                                watch_updates_sent = True
                            watch_done = (fl & 0x1) != 0
                    assert watch_updates_sent and watch_data_sizes and b"h2-settings-large" in watch_body, (
                        f"watch flow-control response failed: updates={watch_updates_sent} sizes={watch_data_sizes}"
                    )
                    assert max(watch_data_sizes) <= 16384, (
                        f"watch response exceeded frame cap: {watch_data_sizes}"
                    )

            # A long-lived watch must yield a batch of completed sibling
            # streams on the same HTTP/2 connection. Before the fairness fix,
            # /readyz waited for the watch timeout and made CRI ContainerStatus
            # appear unavailable on macOS ClusterIP paths. Include a write so
            # the scheduler cannot satisfy fairness only for read-only paths.
            with socket.create_connection(("127.0.0.1", api_port), timeout=8.0) as fair_raw:
                with h2_ctx.wrap_socket(fair_raw, server_hostname="127.0.0.1") as fair_sock:
                    fair_sock.settimeout(8.0)
                    fair_sock.sendall(H2_PREFACE + h2_frame(0x4, 0, 0, b""))
                    ft, fl, sid, _ = h2_read_frame(fair_sock)
                    assert ft == 0x4 and sid == 0 and (fl & 0x1) == 0
                    fair_sock.sendall(h2_frame(0x4, 0x1, 0, b""))
                    fair_sock.sendall(h2_frame(0x1, 0x05, 1, hpack_encode_req(
                        "GET", "/api/v1/namespaces/default/configmaps?watch=true&resourceVersion=0&timeoutSeconds=8",
                        [("authorization", f"Bearer {tok}")]
                    )))
                    while True:
                        ft, fl, sid, pl = h2_read_frame(fair_sock)
                        if ft == 0x1 and sid == 1:
                            assert hpack_extract_status(pl) == 200, f"fairness watch status was not 200: {pl!r}"
                            break
                    started = time.monotonic()
                    fair_body_name = "h2-fairness-write"
                    fair_write_body = json.dumps({
                        "apiVersion": "v1", "kind": "ConfigMap",
                        "metadata": {"name": fair_body_name},
                        "data": {"source": "watch-fairness"},
                    }).encode()
                    fair_streams = {
                        3: ("GET", "/readyz"),
                        5: ("GET", "/readyz"),
                        7: ("GET", "/readyz"),
                        9: ("GET", "/readyz"),
                        11: ("GET", "/readyz"),
                        13: ("GET", "/readyz"),
                        15: ("GET", "/api/v1/namespaces"),
                        17: ("POST", "/api/v1/namespaces/default/configmaps"),
                    }
                    fair_wire = bytearray()
                    for fair_sid, (fair_method, fair_path) in fair_streams.items():
                        fair_headers = [("authorization", f"Bearer {tok}")]
                        if fair_method == "POST":
                            fair_headers.append(("content-type", "application/json"))
                        fair_flags = 0x05 if fair_method == "GET" else 0x04
                        fair_wire += h2_frame(0x1, fair_flags, fair_sid,
                                              hpack_encode_req(fair_method, fair_path, fair_headers))
                    fair_wire += h2_frame(0x0, 0x01, 17, fair_write_body)
                    fair_sock.sendall(bytes(fair_wire))
                    fair_responses = {}
                    fair_done = set()
                    while len(fair_done) < len(fair_streams):
                        ft, fl, sid, pl = h2_read_frame(fair_sock)
                        if sid not in fair_streams:
                            continue
                        if ft == 0x1:
                            fair_responses.setdefault(sid, [hpack_extract_status(pl), bytearray()])
                            if fl & 0x1:
                                fair_done.add(sid)
                        elif ft == 0x0:
                            fair_responses.setdefault(sid, [0, bytearray()])[1].extend(pl)
                            if fl & 0x1:
                                fair_done.add(sid)
                    elapsed = time.monotonic() - started
                    assert set(fair_responses) == set(fair_streams), fair_responses
                    for fair_sid in (3, 5, 7, 9, 11, 13, 15):
                        fair_status, fair_body = fair_responses[fair_sid]
                        assert fair_status == 200, f"watch fairness stream {fair_sid} status={fair_status}"
                    fair_status, fair_body = fair_responses[17]
                    assert fair_status == 201 and fair_body_name.encode() in fair_body, (
                        f"watch fairness write failed: status={fair_status} body={fair_body!r}"
                    )
                    assert elapsed < 2.0, (
                        f"sibling streams waited behind long-lived watch: elapsed={elapsed:.3f}s"
                    )
                    print(f"[PASS] HTTP/2 watch fairness 8 sibling streams latency={elapsed:.3f}s")

            with socket.create_connection(("127.0.0.1", api_port), timeout=8.0) as raw_s:
                with h2_ctx.wrap_socket(raw_s, server_hostname="127.0.0.1") as ts:
                    assert ts.selected_alpn_protocol() == "h2", f"ALPN did not negotiate h2: {ts.selected_alpn_protocol()}"
                    ts.settimeout(8.0)
                    ts.sendall(H2_PREFACE + h2_frame(0x4, 0, 0, b""))  # empty client SETTINGS
                    # Read server SETTINGS and reply with SETTINGS ACK
                    ft, fl, sid, _ = h2_read_frame(ts)
                    assert ft == 0x4 and sid == 0 and (fl & 0x1) == 0, f"expected server SETTINGS, got {(ft, fl, sid)}"
                    ts.sendall(h2_frame(0x4, 0x1, 0, b""))

                    # Send PING and verify exact 8-byte PING ACK
                    ping_opaque = b"WAVEK123"
                    ts.sendall(h2_frame(0x6, 0, 0, ping_opaque))

                    # Interleave 3 concurrent streams BEFORE closing streams 3 & 5:
                    # Stream 1: GET /readyz (END_STREAM)
                    # Stream 3: POST ConfigMap h2-mux-a (HEADERS, then DATA interleaved!)
                    # Stream 5: POST ConfigMap h2-mux-b (HEADERS, then DATA interleaved!)
                    # Stream 7: A client-supplied X-K3s-Client-CN cannot replace the
                    # verified mTLS identity on this authenticated TLS connection.
                    body_a = json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "h2-mux-a"}, "data": {"s": "3"}}).encode()
                    body_b = json.dumps({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "h2-mux-b"}, "data": {"s": "5"}}).encode()
                    auth_h = [("authorization", f"Bearer {tok}"), ("content-type", "application/json")]
                    wire = bytearray()
                    wire += h2_frame(0x1, 0x05, 1, hpack_encode_req("GET", "/readyz", [("authorization", f"Bearer {tok}")]))
                    wire += h2_frame(0x1, 0x04, 3, hpack_encode_req("POST", "/api/v1/namespaces/default/configmaps", auth_h))
                    wire += h2_frame(0x1, 0x04, 5, hpack_encode_req("POST", "/api/v1/namespaces/default/configmaps", auth_h))
                    wire += h2_frame(0x1, 0x05, 7, hpack_encode_req("GET", "/api/v1/namespaces", [("x-k3s-client-cn", "system:admin")]))
                    # Interleave DATA halves across streams 5 and 3 out of order!
                    wire += h2_frame(0x0, 0x00, 5, body_b[:25])
                    wire += h2_frame(0x0, 0x00, 3, body_a[:25])
                    wire += h2_frame(0x0, 0x01, 5, body_b[25:])
                    wire += h2_frame(0x0, 0x01, 3, body_a[25:])
                    ts.sendall(bytes(wire))

                    got_ping = False
                    res_status = {}
                    res_body = {1: bytearray(), 3: bytearray(), 5: bytearray(), 7: bytearray()}
                    done_streams = set()
                    while len(done_streams) < 4 or not got_ping:
                        ft, fl, sid, pl = h2_read_frame(ts)
                        if ft == 0x6 and (fl & 0x1) != 0:
                            assert pl == ping_opaque, f"PING ACK mismatch: {pl!r}"
                            got_ping = True
                        elif ft == 0x1 and sid in res_body:
                            res_status[sid] = hpack_extract_status(pl)
                            if fl & 0x1:
                                done_streams.add(sid)
                        elif ft == 0x0 and sid in res_body:
                            res_body[sid].extend(pl)
                            if fl & 0x1:
                                done_streams.add(sid)
                    assert res_status[1] == 200 and b"ok" in res_body[1], f"stream 1 failed: {res_status[1]} {res_body[1]!r}"
                    assert res_status[3] == 201 and b"h2-mux-a" in res_body[3], f"stream 3 failed: {res_status[3]} {res_body[3]!r}"
                    assert res_status[5] == 201 and b"h2-mux-b" in res_body[5], f"stream 5 failed: {res_status[5]} {res_body[5]!r}"
                    assert res_status[7] == 200, f"stream 7 verified mTLS identity failed: {res_status[7]}"
                    ts.sendall(h2_frame(0x7, 0, 0, struct.pack("!II", 7, 0)))  # GOAWAY

            # The same untrusted header on the loopback plaintext listener must
            # never authenticate a request by itself.
            plain = http.client.HTTPConnection("127.0.0.1", http_port, timeout=5)
            try:
                plain.request("GET", "/api/v1/namespaces", headers={"X-K3s-Client-CN": "system:admin"})
                plain_resp = plain.getresponse()
                plain_resp.read()
                assert plain_resp.status == 401, (
                    f"plaintext spoofed X-K3s-Client-CN must be 401, got {plain_resp.status}"
                )
            finally:
                plain.close()

            # Verify both multiplexed ConfigMaps persisted in datastore
            for nm in ("h2-mux-a", "h2-mux-b", "h2-curl-cm"):
                st, cm = api_json(ctx, api_port, tok, "GET", f"/api/v1/namespaces/default/configmaps/{nm}")
                assert st == 200 and cm.get("metadata", {}).get("name") == nm, f"Missing {nm}: {st} {cm}"
            print("[PASS] 2. HTTP/2 ALPN h2 concurrent stream multiplexing (streams 1/3/5/7), PING ACK & X-K3s-* strip")

            # ------------------------------------------------------------------
            # 3. Strict X.509 mTLS verification (k-crypto-tls@75cfb93)
            # ------------------------------------------------------------------
            # (a) Valid client cert (EKU=clientAuth) signed by cluster CA -> 200 without Bearer token
            good_crt, good_key = sign_client_cert(dd, ca, ca_key, "good-cli", "/CN=system:admin/O=system:masters", "clientAuth")
            m_ctx = make_ssl_ctx(ca)
            m_ctx.load_cert_chain(certfile=str(good_crt), keyfile=str(good_key))
            st_ok, ns_list = api_json(m_ctx, api_port, None, "GET", "/api/v1/namespaces")
            assert st_ok == 200 and "items" in ns_list, f"Valid mTLS clientAuth cert failed: {st_ok} {ns_list}"

            # (b) Wrong EKU (serverAuth only, NO clientAuth) signed by SAME cluster CA -> MUST be rejected!
            bad_eku_crt, bad_eku_key = sign_client_cert(dd, ca, ca_key, "bad-eku", "/CN=system:admin/O=system:masters", "serverAuth")
            b_ctx = make_ssl_ctx(ca)
            b_ctx.load_cert_chain(certfile=str(bad_eku_crt), keyfile=str(bad_eku_key))
            rejected_eku = False
            try:
                st_b, _ = api_json(b_ctx, api_port, None, "GET", "/api/v1/namespaces")
                if st_b in (401, 403):
                    rejected_eku = True
            except Exception:
                rejected_eku = True
            assert rejected_eku, "Client cert with serverAuth-only EKU must be rejected by k-crypto-tls!"

            # (c) Rogue CA cert -> MUST be rejected!
            rogue_key = dd / "rogue-ca.key"
            rogue_crt = dd / "rogue-ca.crt"
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(rogue_key)], check=True, stderr=subprocess.DEVNULL)
            subprocess.run(["openssl", "req", "-x509", "-new", "-key", str(rogue_key), "-subj", "/CN=rogue-ca", "-days", "1", "-out", str(rogue_crt)], check=True, stderr=subprocess.DEVNULL)
            r_crt, r_key = sign_client_cert(dd, rogue_crt, rogue_key, "rogue-cli", "/CN=system:admin/O=system:masters", "clientAuth")
            r_ctx = make_ssl_ctx(ca)
            r_ctx.load_cert_chain(certfile=str(r_crt), keyfile=str(r_key))
            rejected_rogue = False
            try:
                st_r, _ = api_json(r_ctx, api_port, None, "GET", "/api/v1/namespaces")
                if st_r in (401, 403):
                    rejected_rogue = True
            except Exception:
                rejected_rogue = True
            assert rejected_rogue, "Client cert signed by untrusted rogue CA must be rejected!"
            print("[PASS] 3. Strict X.509 mTLS verification (valid clientAuth 200, wrong EKU rejected, rogue CA rejected)")

        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    # ------------------------------------------------------------------
    # 4. PostgreSQL Full-Stack Wire Verification (kboot-orm + schema.k + workers)
    # ------------------------------------------------------------------
    mock_pg = MockPgServer(reject_ssl=True)
    try:
        # 4a. sslmode=require MUST fail closed when server replies 'N' (no cleartext downgrade!)
        with tempfile.TemporaryDirectory(prefix="k3s-pg-req-") as td_req:
            p_req = subprocess.run(
                [
                    str(BIN), "server",
                    "--data-dir", td_req,
                    "--bind-address", "127.0.0.1",
                    "--https-listen-port", str(free_tcp_port()),
                    "--port", "0", "--dns-port", "0", "--ingress-port", "0",
                    "--disable-agent",
                    "--datastore-endpoint", f"postgres://k3s:secret@127.0.0.1:{mock_pg.port}/k3s?sslmode=require",
                ],
                capture_output=True, text=True, timeout=10,
            )
            assert p_req.returncode != 0, "sslmode=require must fail closed when PG declines TLS!"
            assert mock_pg.ssl_requests >= 1, "k3s did not send PostgreSQL SSLRequest!"
            assert mock_pg.conn_count == 0, "sslmode=require must NEVER send StartupMessage after 'N'!"

        # 4b. sslmode=disable against PG wire server: capture full migrate_all DDL, triggers,
        #     idempotent ADD COLUMN IF NOT EXISTS, seed SQL, and verify worker threads open PG!
        with tempfile.TemporaryDirectory(prefix="k3s-pg-dis-") as td_dis:
            pg_api = free_tcp_port()
            pg_dns = free_tcp_port()
            p_pg = subprocess.Popen(
                [
                    str(BIN), "server",
                    "--data-dir", td_dis,
                    "--bind-address", "127.0.0.1",
                    "--https-listen-port", str(pg_api),
                    "--port", "0",
                    "--dns-port", str(pg_dns),
                    "--ingress-port", "0",
                    "--disable-agent",
                    "--token", "pg-tok",
                    "--datastore-endpoint", f"postgres://k3s:secret@127.0.0.1:{mock_pg.port}/k3s?sslmode=disable",
                ],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                # Wait until migrate_all + worker threads have opened connections to mock PG
                wait_until(
                    lambda: (len(mock_pg.queries) >= 35 and mock_pg.conn_count >= 2) or (p_pg.poll() is not None),
                    timeout=10.0, desc="PG migrations + worker connections",
                )
            finally:
                if p_pg.poll() is None:
                    p_pg.send_signal(signal.SIGTERM)
                    try:
                        p_pg.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        p_pg.kill()
                        p_pg.wait(timeout=5)

            with mock_pg.lock:
                all_sql = [sql for _, sql in mock_pg.queries]
                conns = mock_pg.conn_count

            joined = "\n".join(all_sql)
            assert "CREATE TABLE IF NOT EXISTS k3s_pods" in joined, "PG DDL missing k3s_pods!"
            assert "BIGINT" in joined, "PG DDL must translate INTEGER -> BIGINT!"
            assert "INTEGER" not in joined, "PG DDL still contains 32-bit SQLite INTEGER!"
            assert "CREATE OR REPLACE FUNCTION k3s_fn_deployment_status_rv()" in joined, "Missing PG PL/pgSQL deployment trigger!"
            assert "CREATE OR REPLACE FUNCTION k3s_fn_queue_pvc_reclaim()" in joined, "Missing PG PL/pgSQL pvc reclaim trigger!"
            assert "ADD COLUMN IF NOT EXISTS" in joined, "PG column migrations must use ADD COLUMN IF NOT EXISTS!"
            assert "EXTRACT(EPOCH FROM NOW())::BIGINT * 1000" in joined, "PG seed SQL must use EXTRACT(EPOCH FROM NOW())!"
            for forbidden in ("sqlite_master", "strftime(", "WHERE 0", "INSERT OR REPLACE", "INSERT OR IGNORE", "PRAGMA "):
                assert forbidden not in joined, f"SQLite-only construct {forbidden!r} leaked onto PostgreSQL wire!"
            assert conns >= 2, f"Expected main + worker threads to open PostgreSQL via db_open_url, got {conns} connections"
            assert not (Path(td_dis) / "state.db").exists(), "PostgreSQL mode must not create local state.db!"
            print(f"[PASS] 4. PostgreSQL full-stack wire verification (sslmode=require fail-closed, {len(all_sql)} PG queries, {conns} PG worker conns, 0 SQLite leaks)")
    finally:
        mock_pg.close()

    print("ALL WAVE K TESTS PASSED (4/4)")


if __name__ == "__main__":
    test_wave_k()
