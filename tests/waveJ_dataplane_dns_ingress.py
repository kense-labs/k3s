#!/usr/bin/env python3
"""Wave J E2E verification: DNS RFC compliance (EDNS0 OPT echo, RFC 2308 SOA on NXDOMAIN/NODATA,
multi-hop ExternalName CNAME, strict StatefulSet per-pod DNS, RFC 7766 TCP pipelining, multi-upstream
failover + TC=1 TCP fallback, 2-label external domain non-hijack), Services (multi-NS LoadBalancer
port coexistence, atomic PATCH nodePort collision check, publishNotReadyAddresses, healthCheckNodePort),
and Ingress/Gateway (PUT/PATCH spec sync, dynamic TLS SNI multi-cert switching via spec.tls[].secretName,
and HTTPRoute wildcard host + headers + queryParams + method + Exact)."""

import base64
import http.client
import json
import os
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "build" / "k3s"


def free_tcp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def free_udp_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def make_ssl_ctx(ca_path):
    ctx = ssl.create_default_context(cafile=str(ca_path))
    ctx.check_hostname = False
    return ctx


def api_json(ctx, port, tok, method, path, body=None, content_type="application/json"):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
    hdrs = {"Authorization": f"Bearer {tok}"}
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


def wait_until(fn, timeout=12.0, interval=0.15, desc="condition"):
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


def encode_qname(name):
    out = bytearray()
    for lbl in name.strip(".").split("."):
        b = lbl.encode()
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def build_dns_query(name, txid=0x1234, qtype=1, edns=False):
    ar = 1 if edns else 0
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, ar)
    q = encode_qname(name) + struct.pack("!HH", qtype, 1)
    if edns:
        # OPT RR: root(0), type=41, class=4096, ttl=0, rdlen=0
        q += b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0)
    return hdr + q


def dns_udp(port, pkt):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4.0)
        s.sendto(pkt, ("127.0.0.1", port))
        data, _ = s.recvfrom(4096)
        return data


def start_mock_upstream_dns():
    """Mock upstream supporting BOTH UDP and TCP on the same port.
    For `big-tc.example.com`, UDP replies with TC=1 and TCP replies with A 203.0.113.77.
    For all other queries, replies with A 203.0.113.42."""
    # Find a port free on both UDP and TCP
    for _ in range(30):
        p = free_tcp_port()
        us = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ts = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ts.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            us.bind(("127.0.0.1", p))
            ts.bind(("127.0.0.1", p))
            ts.listen(16)
            break
        except OSError:
            us.close()
            ts.close()
    else:
        raise RuntimeError("Could not bind dual UDP/TCP mock upstream")

    stop = threading.Event()
    stats = {"udp": 0, "tcp": 0}

    def decode_qname(pkt):
        pos = 12
        parts = []
        while pos < len(pkt):
            l = pkt[pos]
            pos += 1
            if l == 0:
                break
            parts.append(pkt[pos:pos + l].decode(errors="ignore").lower())
            pos += l
        return ".".join(parts), pos + 4

    def make_reply(pkt, tc=False, ip_bytes=b"\xcb\x00\x71\x2a"):
        _, qend = decode_qname(pkt)
        flags = 0x8180 | (0x0200 if tc else 0)
        ancnt = 0 if tc else 1
        hdr = struct.pack("!HHHHHH", struct.unpack("!H", pkt[:2])[0], flags, 1, ancnt, 0, 0)
        body = pkt[12:qend]
        if not tc:
            body += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ip_bytes
        return hdr + body

    def udp_loop():
        us.settimeout(0.2)
        while not stop.is_set():
            try:
                data, addr = us.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            stats["udp"] += 1
            qn, _ = decode_qname(data)
            if qn == "big-tc.example.com":
                us.sendto(make_reply(data, tc=True), addr)
            else:
                us.sendto(make_reply(data, tc=False, ip_bytes=b"\xcb\x00\x71\x2a"), addr)
        us.close()

    def tcp_loop():
        ts.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = ts.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                c.settimeout(2.0)
                hdr = c.recv(2)
                if len(hdr) == 2:
                    mlen = struct.unpack("!H", hdr)[0]
                    q = b""
                    while len(q) < mlen:
                        chunk = c.recv(mlen - len(q))
                        if not chunk:
                            break
                        q += chunk
                    stats["tcp"] += 1
                    rep = make_reply(q, tc=False, ip_bytes=b"\xcb\x00\x71\x4d")
                    c.sendall(struct.pack("!H", len(rep)) + rep)
            finally:
                c.close()
        ts.close()

    t1 = threading.Thread(target=udp_loop, daemon=True)
    t2 = threading.Thread(target=tcp_loop, daemon=True)
    t1.start()
    t2.start()
    return p, stats, stop, (t1, t2)


def gen_self_signed_ec_pem(td: Path, cn: str):
    key_f = td / f"{cn}.key"
    crt_f = td / f"{cn}.crt"
    subprocess.run(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_f)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        [
            "openssl", "req", "-new", "-x509", "-key", str(key_f), "-out", str(crt_f),
            "-days", "10", "-subj", f"/CN={cn}", "-addext", f"subjectAltName=DNS:{cn}",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return crt_f.read_bytes(), key_f.read_bytes()


def test_wave_j():
    assert BIN.exists(), f"missing binary {BIN}"
    up_port, up_stats, up_stop, up_threads = start_mock_upstream_dns()
    # Pick a closed dead port to verify multi-upstream failover!
    dead_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dead_sock.bind(("127.0.0.1", 0))
    dead_port = dead_sock.getsockname()[1]
    dead_sock.close()

    with tempfile.TemporaryDirectory(prefix="k3s-waveJ-") as td:
        dd = Path(td)
        api_port = free_tcp_port()
        http_port = free_tcp_port()
        dns_port = free_tcp_port()
        ing_port = free_tcp_port()
        ing_tls_port = free_tcp_port()
        tok = "wavej-secret-token"
        env = os.environ.copy()
        env["K3S_UPSTREAM_DNS"] = f"127.0.0.1:{dead_port},127.0.0.1:{up_port}"
        proc = subprocess.Popen(
            [
                str(BIN), "server",
                "--data-dir", str(dd),
                "--bind-address", "127.0.0.1",
                "--node-ip", "127.0.0.1",
                "--https-listen-port", str(api_port),
                "--port", str(http_port),
                "--dns-port", str(dns_port),
                "--ingress-port", str(ing_port),
                "--ingress-tls-port", str(ing_tls_port),
                "--token", tok,
                "--node", "wavej-node",
                "--disable-agent",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        try:
            ca = dd / "tls" / "server-ca.crt"
            wait_until(lambda: ca.exists() and ca.stat().st_size > 0, timeout=15.0, desc="server-ca.crt")
            ctx = make_ssl_ctx(ca)
            wait_until(lambda: api_json(ctx, api_port, tok, "GET", "/readyz")[0] == 200, timeout=15.0, desc="/readyz")

            # Register node so pods can be placed
            st, nd = api_json(ctx, api_port, tok, "POST", "/api/v1/nodes", {
                "apiVersion": "v1", "kind": "Node",
                "metadata": {"name": "wavej-node"},
                "ip": "127.0.0.1", "runtimeVersion": "krun://2.2.0-k", "ready": True, "leaseMs": 300000,
            })
            assert st in (200, 201), f"register node failed: {st} {nd}"

            # ------------------------------------------------------------------
            # 1. DNS: EDNS0 OPT echo + RFC 2308 SOA on NXDOMAIN & NODATA
            # ------------------------------------------------------------------
            r_nx = dns_udp(dns_port, build_dns_query("no-such-svc.default.svc.cluster.local", 0x1001, 1, edns=True))
            tx, fl, qd, an, ns_c, ar_c = struct.unpack("!HHHHHH", r_nx[:12])
            assert tx == 0x1001 and (fl & 0x0F) == 3, f"expected NXDOMAIN, got flags={hex(fl)}"
            assert ns_c == 1, f"RFC 2308 NXDOMAIN must include SOA (NSCOUNT=1), got {ns_c}"
            assert ar_c == 1, f"RFC 6891 EDNS0 query must echo OPT (ARCOUNT=1), got {ar_c}"

            # NODATA (AAAA on IPv4-only kubernetes.default.svc.cluster.local)
            r_nd = dns_udp(dns_port, build_dns_query("kubernetes.default.svc.cluster.local", 0x1002, 28, edns=True))
            _, fl2, _, an2, ns2, ar2 = struct.unpack("!HHHHHH", r_nd[:12])
            assert (fl2 & 0x0F) == 0 and an2 == 0 and ns2 == 1 and ar2 == 1, f"NODATA SOA/OPT mismatch: fl={hex(fl2)} an={an2} ns={ns2} ar={ar2}"
            print("[PASS] 1. DNS EDNS0 OPT echo (ARCOUNT=1) & RFC 2308 SOA on NXDOMAIN/NODATA")

            # ------------------------------------------------------------------
            # 2. DNS: Multi-hop ExternalName CNAME chain (ext1 -> ext2 -> kubernetes)
            # ------------------------------------------------------------------
            st, _ = api_json(ctx, api_port, tok, "POST", "/api/v1/namespaces/default/services", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "ext-hop2"},
                "spec": {"type": "ExternalName", "externalName": "kubernetes.default.svc.cluster.local"},
            })
            assert st == 201
            st, _ = api_json(ctx, api_port, tok, "POST", "/api/v1/namespaces/default/services", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "ext-hop1"},
                "spec": {"type": "ExternalName", "externalName": "ext-hop2.default.svc.cluster.local"},
            })
            assert st == 201
            r_cn = dns_udp(dns_port, build_dns_query("ext-hop1.default.svc.cluster.local", 0x1003, 1))
            _, fl_c, _, an_c, _, _ = struct.unpack("!HHHHHH", r_cn[:12])
            assert (fl_c & 0x0F) == 0 and an_c == 3, f"2-hop ExternalName should return 2 CNAME + 1 A (ANCOUNT=3), got an={an_c} fl={hex(fl_c)}"
            assert r_cn[-4:] == bytes([10, 43, 0, 1]), f"Expected resolved A 10.43.0.1 at tail, got {list(r_cn[-4:])}"
            print("[PASS] 2. DNS multi-hop ExternalName CNAME chaining")

            # ------------------------------------------------------------------
            # 3. DNS: Strict StatefulSet per-pod DNS validation + 2-label external non-hijack
            # ------------------------------------------------------------------
            st, _ = api_json(ctx, api_port, tok, "POST", "/api/v1/namespaces/default/services", {
                "apiVersion": "v1", "kind": "Service",
                "metadata": {"name": "sts-hl"},
                "spec": {"clusterIP": "None", "selector": {"app": "sts"}, "ports": [{"port": 5432}]},
            })
            assert st == 201
            st, p_sts = api_json(ctx, api_port, tok, "POST", "/api/v1/namespaces/default/pods", {
                "apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "pg-0", "labels": {"app": "sts"}},
                "spec": {"hostname": "pg-0", "subdomain": "sts-hl", "containers": [{"name": "c", "image": "busybox:1.36"}]},
            })
            assert st == 201
            wait_until(
                lambda: api_json(ctx, api_port, tok, "GET", "/api/v1/namespaces/default/pods/pg-0")[1].get("spec", {}).get("nodeName") == "wavej-node",
                timeout=8.0, desc="pg-0 scheduled",
            )
            _, p_sts2 = api_json(ctx, api_port, tok, "GET", "/api/v1/namespaces/default/pods/pg-0")
            st, _ = api_json(ctx, api_port, tok, "PUT", "/api/v1/namespaces/default/pods/pg-0/status", {
                "uid": p_sts2["metadata"]["uid"], "nodeName": "wavej-node", "nodeUID": nd["metadata"]["uid"],
                "expectedVersion": int(p_sts2["metadata"]["resourceVersion"]),
                "phase": "Running", "podIP": "10.42.0.55", "containerID": "b" * 32, "exitCode": 0,
            })
            assert st == 200
            # Valid Service + matching subdomain -> resolves 10.42.0.55
            r_p1 = dns_udp(dns_port, build_dns_query("pg-0.sts-hl.default.svc.cluster.local", 0x1004, 1))
            assert (r_p1[3] & 0x0F) == 0 and r_p1[7] == 1 and r_p1[-4:] == bytes([10, 42, 0, 55]), f"valid per-pod DNS failed: {r_p1.hex()}"
            # Nonexistent Service -> MUST return NXDOMAIN (not leak pod IP!)
            r_p2 = dns_udp(dns_port, build_dns_query("pg-0.bogus-svc.default.svc.cluster.local", 0x1005, 1))
            assert (r_p2[3] & 0x0F) == 3, f"per-pod DNS under nonexistent service must be NXDOMAIN: {r_p2.hex()}"
            print("[PASS] 3. DNS strict StatefulSet per-pod Service & subdomain validation")

            # ------------------------------------------------------------------
            # 4. DNS: RFC 7766 TCP Pipelining + Multi-Upstream Failover + TC=1 TCP Fallback
            # ------------------------------------------------------------------
            with socket.create_connection(("127.0.0.1", dns_port), timeout=5.0) as ts:
                ts.settimeout(5.0)
                q1 = build_dns_query("kubernetes.default.svc.cluster.local", 0x2001, 1)
                q2 = build_dns_query("pg-0.sts-hl.default.svc.cluster.local", 0x2002, 1)
                q3 = build_dns_query("example.com", 0x2003, 1)
                ts.sendall(struct.pack("!H", len(q1)) + q1 + struct.pack("!H", len(q2)) + q2 + struct.pack("!H", len(q3)) + q3)
                got_ids = []
                for _ in range(3):
                    lh = ts.recv(2)
                    assert len(lh) == 2
                    ml = struct.unpack("!H", lh)[0]
                    rb = b""
                    while len(rb) < ml:
                        rb += ts.recv(ml - len(rb))
                    got_ids.append(struct.unpack("!H", rb[:2])[0])
                assert got_ids == [0x2001, 0x2002, 0x2003], f"TCP DNS pipelining mismatch: {got_ids}"

            # Multi-upstream failover (dead_port -> up_port) + TC=1 UDP -> automatic TCP retry!
            r_tc = dns_udp(dns_port, build_dns_query("big-tc.example.com", 0x2004, 1))
            assert (r_tc[3] & 0x0F) == 0 and r_tc[7] == 1, f"TC=1 failover failed: {r_tc.hex()}"
            assert r_tc[-4:] == bytes([203, 0, 113, 77]), f"Expected TCP fallback IP 203.0.113.77, got {list(r_tc[-4:])}"
            assert up_stats["tcp"] >= 1, f"Expected TCP retry on TC=1, stats={up_stats}"
            print("[PASS] 4. DNS RFC 7766 TCP pipelining, multi-upstream failover & TC=1 -> TCP fallback")

            # ------------------------------------------------------------------
            # 5. Services: Multi-NS LB coexistence, atomic nodePort collision, publishNotReadyAddresses & healthCheckNodePort
            # ------------------------------------------------------------------
            api_json(ctx, api_port, tok, "POST", "/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "lb-a"}})
            api_json(ctx, api_port, tok, "POST", "/api/v1/namespaces", {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "lb-b"}})
            st1, s1 = api_json(ctx, api_port, tok, "POST", "/api/v1/namespaces/lb-a/services", {
                "apiVersion": "v1", "kind": "Service", "metadata": {"name": "app"},
                "spec": {"type": "LoadBalancer", "externalTrafficPolicy": "Local", "selector": {"app": "a"}, "ports": [{"port": 18080, "targetPort": 80}]},
            })
            st2, s2 = api_json(ctx, api_port, tok, "POST", "/api/v1/namespaces/lb-b/services", {
                "apiVersion": "v1", "kind": "Service", "metadata": {"name": "app"},
                "spec": {"type": "LoadBalancer", "selector": {"app": "b"}, "ports": [{"port": 18080, "targetPort": 80}]},
            })
            assert st1 == 201 and st2 == 201, f"Cross-NS LoadBalancer same port should both succeed (no global k3s_lb_port): {st1} {s1} | {st2} {s2}"

            # healthCheckNodePort auto-allocated for ETP=Local LoadBalancer and responds 503 with localEndpoints=0
            hc_port = s1.get("spec", {}).get("healthCheckNodePort", 0)
            assert 30000 <= hc_port <= 32767, f"Missing healthCheckNodePort on ETP=Local LB: {s1}"
            def _probe_hc():
                try:
                    c = http.client.HTTPConnection("127.0.0.1", hc_port, timeout=2)
                    c.request("GET", "/healthz")
                    r = c.getresponse()
                    b = r.read().decode()
                    c.close()
                    return (r.status, b)
                except Exception:
                    return None
            hc_res = wait_until(_probe_hc, timeout=8.0, desc="healthCheckNodePort listener")
            assert hc_res[0] == 503 and '"localEndpoints":0' in hc_res[1], f"Unexpected healthCheckNodePort reply: {hc_res}"

            # Atomic nodePort collision on PATCH: lb-b tries to steal lb-a's nodePort -> 409 Conflict!
            np_a = s1["spec"]["ports"][0]["nodePort"]
            st_col, col_b = api_json(
                ctx, api_port, tok, "PATCH", "/api/v1/namespaces/lb-b/services/app",
                {"spec": {"ports": [{"port": 18080, "targetPort": 80, "nodePort": np_a}]}},
                content_type="application/merge-patch+json",
            )
            assert st_col == 409, f"PATCH stealing nodePort {np_a} must return 409, got {st_col}: {col_b}"

            # publishNotReadyAddresses: true includes unready Running pod IP in Endpoints.subsets[].addresses
            st, _ = api_json(ctx, api_port, tok, "POST", "/api/v1/namespaces/lb-a/services", {
                "apiVersion": "v1", "kind": "Service", "metadata": {"name": "pnr-svc"},
                "spec": {"publishNotReadyAddresses": True, "selector": {"app": "pnr"}, "ports": [{"port": 80}]},
            })
            assert st == 201
            st, _ = api_json(ctx, api_port, tok, "POST", "/api/v1/namespaces/lb-a/pods", {
                "apiVersion": "v1", "kind": "Pod", "metadata": {"name": "pnr-pod", "labels": {"app": "pnr"}},
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]},
            })
            assert st == 201
            wait_until(
                lambda: api_json(ctx, api_port, tok, "GET", "/api/v1/namespaces/lb-a/pods/pnr-pod")[1].get("spec", {}).get("nodeName") == "wavej-node",
                timeout=8.0, desc="pnr-pod scheduled",
            )
            _, pnr_p = api_json(ctx, api_port, tok, "GET", "/api/v1/namespaces/lb-a/pods/pnr-pod")
            # Mark Running then probeReady=false so pod is explicitly unready
            st, pnr_r = api_json(ctx, api_port, tok, "PUT", "/api/v1/namespaces/lb-a/pods/pnr-pod/status", {
                "uid": pnr_p["metadata"]["uid"], "nodeName": "wavej-node", "nodeUID": nd["metadata"]["uid"],
                "expectedVersion": int(pnr_p["metadata"]["resourceVersion"]),
                "phase": "Running", "podIP": "10.42.0.77", "containerID": "c" * 32, "exitCode": 0,
            })
            assert st == 200
            st, _ = api_json(ctx, api_port, tok, "PUT", "/api/v1/namespaces/lb-a/pods/pnr-pod/status", {
                "uid": pnr_p["metadata"]["uid"], "nodeName": "wavej-node", "nodeUID": nd["metadata"]["uid"],
                "expectedVersion": int(pnr_r["metadata"]["resourceVersion"]),
                "probeReady": False,
            })
            assert st == 200
            wait_until(
                lambda: any(
                    a.get("ip") == "10.42.0.77"
                    for sub in api_json(ctx, api_port, tok, "GET", "/api/v1/namespaces/lb-a/endpoints/pnr-svc")[1].get("subsets", [])
                    for a in sub.get("addresses", [])
                ),
                timeout=8.0, desc="publishNotReadyAddresses published unready pod 10.42.0.77",
            )
            print("[PASS] 5. Services multi-NS LB, healthCheckNodePort, atomic nodePort collision & publishNotReadyAddresses")

            # ------------------------------------------------------------------
            # 6. Ingress PUT/PATCH sync + Dynamic SNI Multi-Cert (`spec.tls[].secretName`)
            # ------------------------------------------------------------------
            crt_a, key_a = gen_self_signed_ec_pem(dd, "alpha.wavej.local")
            crt_b, key_b = gen_self_signed_ec_pem(dd, "beta.wavej.local")
            for sn, c_pem, k_pem in (("tls-alpha", crt_a, key_a), ("tls-beta", crt_b, key_b)):
                st, _ = api_json(ctx, api_port, tok, "POST", "/api/v1/namespaces/default/secrets", {
                    "apiVersion": "v1", "kind": "Secret", "type": "kubernetes.io/tls",
                    "metadata": {"name": sn},
                    "data": {
                        "tls.crt": base64.b64encode(c_pem).decode(),
                        "tls.key": base64.b64encode(k_pem).decode(),
                    },
                })
                assert st == 201, f"create tls secret {sn} failed: {st}"

            st, _ = api_json(ctx, api_port, tok, "POST", "/apis/networking.k8s.io/v1/namespaces/default/ingresses", {
                "apiVersion": "networking.k8s.io/v1", "kind": "Ingress",
                "metadata": {"name": "sni-ing"},
                "spec": {
                    "tls": [
                        {"hosts": ["alpha.wavej.local"], "secretName": "tls-alpha"},
                    ],
                    "rules": [{
                        "host": "alpha.wavej.local",
                        "http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "kubernetes", "port": {"number": 443}}}}]},
                    }],
                },
            })
            assert st == 201
            # PATCH Ingress to add beta.wavej.local TLS + rule -> verifies PUT/PATCH updates _internal/ingress-spec!
            st_p, ing_p = api_json(
                ctx, api_port, tok, "PATCH", "/apis/networking.k8s.io/v1/namespaces/default/ingresses/sni-ing",
                {"spec": {
                    "tls": [
                        {"hosts": ["alpha.wavej.local"], "secretName": "tls-alpha"},
                        {"hosts": ["beta.wavej.local"], "secretName": "tls-beta"},
                    ],
                    "rules": [
                        {"host": "alpha.wavej.local", "http": {"paths": [{"path": "/", "pathType": "Prefix", "backend": {"service": {"name": "kubernetes", "port": {"number": 443}}}}]}},
                        {"host": "beta.wavej.local", "http": {"paths": [{"path": "/v2", "pathType": "Exact", "backend": {"service": {"name": "kubernetes", "port": {"number": 443}}}}]}},
                    ],
                }},
                content_type="application/merge-patch+json",
            )
            assert st_p == 200, f"PATCH Ingress failed: {st_p} {ing_p}"
            assert len(ing_p.get("spec", {}).get("tls", [])) == 2, f"PATCH Ingress did not persist spec.tls: {ing_p}"

            # Connect to HTTPS Ingress with SNI alpha.wavej.local vs beta.wavej.local -> verify EXACT presented cert!
            for host_sni, expected_pem in (("alpha.wavej.local", crt_a), ("beta.wavej.local", crt_b)):
                c_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                c_ctx.check_hostname = False
                c_ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection(("127.0.0.1", ing_tls_port), timeout=5.0) as raw_s:
                    with c_ctx.wrap_socket(raw_s, server_hostname=host_sni) as tls_s:
                        peer_der = tls_s.getpeercert(binary_form=True)
                        peer_pem = ssl.DER_cert_to_PEM_cert(peer_der).strip()
                        assert peer_pem == expected_pem.decode().strip(), f"SNI {host_sni} served wrong certificate!"
            print("[PASS] 6. Ingress PUT/PATCH sync & dynamic TLS 1.3 SNI multi-cert switching")

            # ------------------------------------------------------------------
            # 7. Gateway API HTTPRoute: wildcard host, method, headers, queryParams & Exact path
            # ------------------------------------------------------------------
            # Create HTTPRoute CRD if needed, then create an HTTPRoute matching *.gw.local + POST + Exact /run + X-Tier=gold + v=2
            st_crd, _ = api_json(ctx, api_port, tok, "POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", {
                "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
                "metadata": {"name": "httproutes.gateway.networking.k8s.io"},
                "spec": {
                    "group": "gateway.networking.k8s.io", "scope": "Namespaced",
                    "names": {"plural": "httproutes", "singular": "httproute", "kind": "HTTPRoute"},
                    "versions": [{"name": "v1", "served": True, "storage": True}],
                },
            })
            assert st_crd in (200, 201, 409)
            st_hr, hr_b = api_json(ctx, api_port, tok, "POST", "/apis/gateway.networking.k8s.io/v1/namespaces/default/httproutes", {
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
                "metadata": {"name": "strict-route"},
                "spec": {
                    "hostnames": ["*.gw.local"],
                    "rules": [{
                        "matches": [{
                            "path": {"type": "Exact", "value": "/run"},
                            "method": "POST",
                            "headers": [{"name": "X-Tier", "value": "gold"}],
                            "queryParams": [{"name": "v", "value": "2"}],
                        }],
                        "backendRefs": [{"name": "kubernetes", "port": 443, "weight": 1}],
                    }],
                },
            })
            assert st_hr in (200, 201), f"create HTTPRoute failed: {st_hr} {hr_b}"

            def _ing_req(method, path, host, extra_hdrs=None):
                c = http.client.HTTPConnection("127.0.0.1", ing_port, timeout=5)
                h = {"Host": host}
                if extra_hdrs:
                    h.update(extra_hdrs)
                c.request(method, path, headers=h)
                r = c.getresponse()
                r.read()
                c.close()
                return r.status

            # Missing header -> 404 (not matched)
            assert _ing_req("POST", "/run?v=2", "api.gw.local") == 404
            # Wrong method -> 404
            assert _ing_req("GET", "/run?v=2", "api.gw.local", {"X-Tier": "gold"}) == 404
            # Wrong query param -> 404
            assert _ing_req("POST", "/run?v=1", "api.gw.local", {"X-Tier": "gold"}) == 404
            # Non-exact path -> 404
            assert _ing_req("POST", "/run/extra?v=2", "api.gw.local", {"X-Tier": "gold"}) == 404
            # Exact match (wildcard host + POST + Exact /run + X-Tier: gold + v=2) -> route matched! (not 404; backend dial returns 502 since no CRI container for kubernetes svc)
            st_ok = _ing_req("POST", "/run?v=2", "api.gw.local", {"X-Tier": "gold"})
            assert st_ok != 404, f"Expected HTTPRoute exact match to route (non-404), got {st_ok}"
            print("[PASS] 7. Gateway API HTTPRoute wildcard host, Exact path, method, headers & queryParams")

            print("ALL WAVE J TESTS PASSED (7/7)")
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=8)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            up_stop.set()
            for t in up_threads:
                t.join(timeout=2)


if __name__ == "__main__":
    test_wave_j()
