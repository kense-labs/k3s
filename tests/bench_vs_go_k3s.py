#!/usr/bin/env python3
"""
Apples-to-apples Linux performance benchmark: K3s (K Edition) vs Go K3s (v1.37.x).
Runs both servers in isolated temp data-dirs on non-default ports using identical
TLS 1.3 + mTLS client-certificate authentication (zero side effects on host networking).
"""

import base64
import concurrent.futures
import hashlib
import http.client
import json
import os
import platform
import re
import shutil
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time


def pct(vals, p):
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return s[idx]


def proc_tree_pids(root_pid):
    pids = {root_pid}
    changed = True
    while changed:
        changed = False
        try:
            entries = os.listdir("/proc")
        except Exception:
            break
        for name in entries:
            if not name.isdigit():
                continue
            pid = int(name)
            if pid in pids:
                continue
            try:
                with open(f"/proc/{pid}/status", "r") as f:
                    for ln in f:
                        if ln.startswith("PPid:"):
                            ppid = int(ln.split()[1])
                            if ppid in pids:
                                pids.add(pid)
                                changed = True
                            break
            except Exception:
                pass
    return pids


def read_mem_stats(root_pid):
    rss_kb = 0
    hwm_kb = 0
    pss_kb = 0
    threads = 0
    pids = proc_tree_pids(root_pid)
    for pid in pids:
        try:
            with open(f"/proc/{pid}/status", "r") as f:
                for ln in f:
                    if ln.startswith("VmRSS:"):
                        rss_kb += int(ln.split()[1])
                    elif ln.startswith("VmHWM:"):
                        hwm_kb += int(ln.split()[1])
                    elif ln.startswith("Threads:"):
                        threads += int(ln.split()[1])
        except Exception:
            pass
        try:
            with open(f"/proc/{pid}/smaps_rollup", "r") as f:
                for ln in f:
                    if ln.startswith("Pss:"):
                        pss_kb += int(ln.split()[1])
                        break
        except Exception:
            pass
    return {
        "procs": len(pids),
        "threads": threads,
        "rss_mb": round(rss_kb / 1024.0, 2),
        "hwm_mb": round(hwm_kb / 1024.0, 2),
        "pss_mb": round(pss_kb / 1024.0, 2),
    }


def dir_size_bytes(path):
    total = 0
    for r, _, fs in os.walk(path):
        for f in fs:
            try:
                total += os.path.getsize(os.path.join(r, f))
            except Exception:
                pass
    return total


def extract_kubeconfig_mtls(kc_path, out_dir):
    txt = open(kc_path, "r").read()
    def grab(key):
        m = re.search(rf"{key}:\s*([A-Za-z0-9+/=]+)", txt)
        if not m:
            raise RuntimeError(f"Missing {key} in {kc_path}")
        return base64.b64decode(m.group(1))
    ca_p = os.path.join(out_dir, "ca.crt")
    crt_p = os.path.join(out_dir, "cli.crt")
    key_p = os.path.join(out_dir, "cli.key")
    open(ca_p, "wb").write(grab("certificate-authority-data"))
    open(crt_p, "wb").write(grab("client-certificate-data"))
    open(key_p, "wb").write(grab("client-key-data"))
    return ca_p, crt_p, key_p


def make_ssl_ctx(ca_p, crt_p, key_p):
    # Pin the ephemeral CA and verify the loopback SAN. Historical K builds
    # lack key identifiers required by Python 3.13's default strict profile.
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=ca_p)
    ctx.load_cert_chain(certfile=crt_p, keyfile=key_p)
    return ctx


def https_one(port, ctx, method, path, body=None, headers=None):
    hdrs = {"Accept": "application/json", "Connection": "close"}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
    t0 = time.perf_counter()
    try:
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        dt = (time.perf_counter() - t0) * 1000.0
        return resp.status, data, dt
    finally:
        conn.close()


def measure_resumption(port, ctx, n):
    session = None
    lats = []
    offered = 0
    for attempt in range(n + 1):
        started = time.perf_counter()
        with socket.create_connection(("127.0.0.1", port), timeout=15) as raw:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            with ctx.wrap_socket(raw, server_hostname="127.0.0.1", session=session) as tls:
                tls.sendall(b"GET /api/v1/namespaces HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                            b"Accept: application/json\r\nConnection: close\r\n\r\n")
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    response.read()
                    if response.status != 200:
                        raise RuntimeError(f"Resumption GET returned {response.status}")
                if tls.session_reused:
                    lats.append((time.perf_counter() - started) * 1000)
                offered += int(session is not None)
                session = tls.session
                if not session.has_ticket:
                    session = None
                    if attempt == 0:
                        break
        if attempt == 0:
            start = time.perf_counter()
    return {"attempts": attempt, "offered": offered, "resumed": len(lats),
            "resumed_p50_ms": round(statistics.median(lats), 2) if lats else None,
            "resumed_qps": round(n / (time.perf_counter() - start), 1) if len(lats) == n else None}


def https_keepalive_batch(port, ctx, method, path, n):
    lats = []
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
    t_all = time.perf_counter()
    for _ in range(n):
        t0 = time.perf_counter()
        try:
            conn.request(method, path, headers={"Accept": "application/json"})
            resp = conn.getresponse()
            _ = resp.read()
            status = resp.status
        except Exception:
            conn.close()
            conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
            conn.request(method, path, headers={"Accept": "application/json"})
            resp = conn.getresponse()
            _ = resp.read()
            status = resp.status
        if status != 200:
            raise RuntimeError(f"Unexpected status {status} on {method} {path}")
        lats.append((time.perf_counter() - t0) * 1000.0)
    wall = time.perf_counter() - t_all
    conn.close()
    return lats, wall


def https_ka_req(conn_box, port, ctx, method, path, body=None):
    hdrs = {"Accept": "application/json"}
    if body is not None:
        hdrs["Content-Type"] = "application/json"
    if conn_box[0] is None:
        conn_box[0] = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
    t0 = time.perf_counter()
    try:
        conn_box[0].request(method, path, body=body, headers=hdrs)
        resp = conn_box[0].getresponse()
        data = resp.read()
    except Exception:
        try:
            conn_box[0].close()
        except Exception:
            pass
        conn_box[0] = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=15)
        conn_box[0].request(method, path, body=body, headers=hdrs)
        resp = conn_box[0].getresponse()
        data = resp.read()
    dt = (time.perf_counter() - t0) * 1000.0
    return resp.status, data, dt


def stop_proc(proc):
    if proc is None:
        return
    try:
        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
    except Exception:
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=8)
    except Exception:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        try:
            proc.wait(timeout=5)
        except Exception:
            pass


def start_k3s_k(bin_path, data_dir, https_port, http_port, dns_port, ing_port, extra_args=()):
    log_f = open(os.path.join(data_dir, "server.log"), "wb")
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        [
            bin_path, "server",
            "--data-dir", data_dir,
            "--https-listen-port", str(https_port),
            "--port", str(http_port),
            "--dns-port", str(dns_port),
            "--ingress-port", str(ing_port),
            "--audit-log", os.path.join(data_dir, "audit.jsonl"),
            "--node", "bench-k3s-k",
            "--token", "bench-admin-token-123456",
            "--enc-key", "0123456789abcdef0123456789abcdef",
            "--tick-ms", "5000",
            *extra_args,
        ],
        stdout=log_f, stderr=log_f, start_new_session=True,
    )
    ca_p = os.path.join(data_dir, "tls", "server-ca.crt")
    crt_p = os.path.join(data_dir, "tls", "client-admin.crt")
    key_p = os.path.join(data_dir, "tls", "client-admin.key")
    deadline = t0 + 30.0
    ctx = None
    while time.perf_counter() < deadline:
        if os.path.exists(ca_p) and os.path.exists(crt_p) and os.path.exists(key_p):
            try:
                if ctx is None:
                    ctx = make_ssl_ctx(ca_p, crt_p, key_p)
                st, _, _ = https_one(https_port, ctx, "GET", "/api/v1/namespaces")
                if st == 200:
                    ready_ms = (time.perf_counter() - t0) * 1000.0
                    return proc, log_f, ctx, ready_ms
            except Exception:
                pass
        time.sleep(0.01)
    stop_proc(proc)
    log_f.close()
    raise RuntimeError("k3s-k failed to become ready:\n" + open(os.path.join(data_dir, "server.log")).read())


def start_k3s_go(bin_path, data_dir, https_port, extra_args=()):
    log_f = open(os.path.join(data_dir, "server.log"), "wb")
    kc_p = os.path.join(data_dir, "k3s.yaml")
    pem_dir = os.path.join(data_dir, "bench-pems")
    os.makedirs(pem_dir, exist_ok=True)
    t0 = time.perf_counter()
    proc = subprocess.Popen(
        [
            bin_path, "server",
            "--disable-agent",
            "--bind-address", "127.0.0.1",
            "--https-listen-port", str(https_port),
            "--data-dir", data_dir,
            "--write-kubeconfig", kc_p,
            "--token", "bench-admin-token-123456",
            "--disable", "coredns",
            "--disable", "traefik",
            "--disable", "servicelb",
            "--disable", "local-storage",
            "--disable", "metrics-server",
            "--secrets-encryption",
            *extra_args,
        ],
        stdout=log_f, stderr=log_f, start_new_session=True,
    )
    deadline = t0 + 90.0
    ctx = None
    while time.perf_counter() < deadline:
        if os.path.exists(kc_p) and os.path.getsize(kc_p) > 200:
            try:
                if ctx is None:
                    ca_p, crt_p, key_p = extract_kubeconfig_mtls(kc_p, pem_dir)
                    ctx = make_ssl_ctx(ca_p, crt_p, key_p)
                st, _, _ = https_one(https_port, ctx, "GET", "/api/v1/namespaces")
                if st == 200:
                    ready_ms = (time.perf_counter() - t0) * 1000.0
                    return proc, log_f, ctx, ready_ms
            except Exception:
                pass
        if proc.poll() is not None:
            break
        time.sleep(0.01)
    stop_proc(proc)
    log_f.close()
    tail = open(os.path.join(data_dir, "server.log"), errors="replace").read()[-2000:]
    raise RuntimeError("k3s-go failed to become ready:\n" + tail)


def run_suite(label, bin_path, kind, https_port, cold_trials, extra_args=()):
    res = {
        "label": label,
        "binary_bytes": os.path.getsize(bin_path),
        "cold_start_trials_ms": [],
    }

    # 1. Cold start trials (all except last torn down immediately; last kept for API benchmarks)
    proc = log_f = ctx = tmp_keep = None
    for i in range(cold_trials):
        tmp = tempfile.mkdtemp(prefix=f"k3s-bench-{kind}-t{i}-")
        data_dir = os.path.join(tmp, "data")
        os.makedirs(data_dir, exist_ok=True)
        if kind == "k":
            p, lf, c, ms = start_k3s_k(bin_path, data_dir, https_port, https_port + 1000, https_port + 2000, https_port + 3000, extra_args)
        else:
            p, lf, c, ms = start_k3s_go(bin_path, data_dir, https_port)
        res["cold_start_trials_ms"].append(round(ms, 1))
        if i < cold_trials - 1:
            stop_proc(p)
            lf.close()
            shutil.rmtree(tmp, ignore_errors=True)
            time.sleep(0.3)
        else:
            proc, log_f, ctx, tmp_keep = p, lf, c, tmp

    res["cold_start_median_ms"] = round(statistics.median(res["cold_start_trials_ms"]), 1)

    try:
        # Let memory settle briefly
        time.sleep(1.0)
        res["idle_mem"] = read_mem_stats(proc.pid)

        # Warmup
        for _ in range(10):
            st, _, _ = https_one(https_port, ctx, "GET", "/api/v1/namespaces")
            assert st == 200

        # 2. Fresh-TLS Sequential Read (200 reqs)
        lats = []
        t0 = time.perf_counter()
        for _ in range(200):
            st, _, dt = https_one(https_port, ctx, "GET", "/api/v1/namespaces")
            assert st == 200, f"GET /namespaces -> {st}"
            lats.append(dt)
        wall = time.perf_counter() - t0
        res["read_fresh_tls_1t"] = {
            "n": 200,
            "qps": round(200.0 / wall, 1),
            "p50_ms": round(pct(lats, 50), 2),
            "p95_ms": round(pct(lats, 95), 2),
            "p99_ms": round(pct(lats, 99), 2),
        }

        # 3. Persistent/Keep-Alive Sequential Read (500 reqs)
        ka_lats, ka_wall = https_keepalive_batch(https_port, ctx, "GET", "/api/v1/namespaces", 500)
        res["read_keepalive_1t"] = {
            "n": 500,
            "qps": round(500.0 / ka_wall, 1),
            "p50_ms": round(pct(ka_lats, 50), 2),
            "p95_ms": round(pct(ka_lats, 95), 2),
            "p99_ms": round(pct(ka_lats, 99), 2),
        }

        for workers in (8, 32):
            t0 = time.perf_counter()
            conc_lats = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
                futs = [ex.submit(https_keepalive_batch, https_port, ctx, "GET", "/api/v1/namespaces", 100) for _ in range(workers)]
                for f in futs:
                    ls, _ = f.result()
                    conc_lats.extend(ls)
            wall = time.perf_counter() - t0
            res[f"read_concurrent_{workers}t"] = {
                "max_ms": round(max(conc_lats), 2),
                "n": len(conc_lats),
                "qps": round(len(conc_lats) / wall, 1),
                "p50_ms": round(pct(conc_lats, 50), 2),
                "p95_ms": round(pct(conc_lats, 95), 2),
                "p99_ms": round(pct(conc_lats, 99), 2),
            }

        res["read_tls_resumption_1t"] = measure_resumption(https_port, ctx, 200)

        # 5. ConfigMap Write (100 POSTs) + Point Read (100 GETs) + List (50 LISTs) over persistent TLS 1.3 + mTLS
        conn_box = [None]
        cm_w_lats = []
        t0 = time.perf_counter()
        for i in range(100):
            payload = json.dumps({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": f"bench-cm-{i}", "namespace": "default"},
                "data": {"k1": f"val-{i}", "k2": "x" * 128},
            }).encode()
            st, _, dt = https_ka_req(conn_box, https_port, ctx, "POST", "/api/v1/namespaces/default/configmaps", payload)
            assert st in (200, 201), f"POST cm -> {st}"
            cm_w_lats.append(dt)
        wall = time.perf_counter() - t0
        res["cm_create_100"] = {
            "n": 100,
            "qps": round(100.0 / wall, 1),
            "p50_ms": round(pct(cm_w_lats, 50), 2),
            "p95_ms": round(pct(cm_w_lats, 95), 2),
            "p99_ms": round(pct(cm_w_lats, 99), 2),
        }

        cm_r_lats = []
        t0 = time.perf_counter()
        for i in range(100):
            st, _, dt = https_ka_req(conn_box, https_port, ctx, "GET", f"/api/v1/namespaces/default/configmaps/bench-cm-{i}")
            assert st == 200, f"GET cm -> {st}"
            cm_r_lats.append(dt)
        wall = time.perf_counter() - t0
        res["cm_get_100"] = {
            "n": 100,
            "qps": round(100.0 / wall, 1),
            "p50_ms": round(pct(cm_r_lats, 50), 2),
            "p95_ms": round(pct(cm_r_lats, 95), 2),
            "p99_ms": round(pct(cm_r_lats, 99), 2),
        }

        cm_l_lats = []
        t0 = time.perf_counter()
        for _ in range(50):
            st, _, dt = https_ka_req(conn_box, https_port, ctx, "GET", "/api/v1/namespaces/default/configmaps")
            assert st == 200, f"LIST cm -> {st}"
            cm_l_lats.append(dt)
        wall = time.perf_counter() - t0
        res["cm_list_50"] = {
            "n": 50,
            "qps": round(50.0 / wall, 1),
            "p50_ms": round(pct(cm_l_lats, 50), 2),
            "p95_ms": round(pct(cm_l_lats, 95), 2),
            "p99_ms": round(pct(cm_l_lats, 99), 2),
        }

        # 6. Encrypted-at-Rest Secret Write (50 POSTs) + Read (50 GETs) over persistent TLS 1.3 + mTLS
        sec_w_lats = []
        b64_val = base64.b64encode(b"super-secret-benchmark-payload-0123456789").decode()
        t0 = time.perf_counter()
        for i in range(50):
            payload = json.dumps({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": f"bench-sec-{i}", "namespace": "default"},
                "type": "Opaque",
                "data": {"token": b64_val},
            }).encode()
            st, _, dt = https_ka_req(conn_box, https_port, ctx, "POST", "/api/v1/namespaces/default/secrets", payload)
            assert st in (200, 201), f"POST secret -> {st}"
            sec_w_lats.append(dt)
        wall = time.perf_counter() - t0
        res["secret_create_50"] = {
            "n": 50,
            "qps": round(50.0 / wall, 1),
            "p50_ms": round(pct(sec_w_lats, 50), 2),
            "p95_ms": round(pct(sec_w_lats, 95), 2),
            "p99_ms": round(pct(sec_w_lats, 99), 2),
        }

        sec_r_lats = []
        t0 = time.perf_counter()
        for i in range(50):
            st, body, dt = https_ka_req(conn_box, https_port, ctx, "GET", f"/api/v1/namespaces/default/secrets/bench-sec-{i}")
            assert st == 200 and b64_val.encode() in body, f"GET secret -> {st}"
            sec_r_lats.append(dt)
        wall = time.perf_counter() - t0
        res["secret_get_50"] = {
            "n": 50,
            "qps": round(50.0 / wall, 1),
            "p50_ms": round(pct(sec_r_lats, 50), 2),
            "p95_ms": round(pct(sec_r_lats, 95), 2),
            "p99_ms": round(pct(sec_r_lats, 99), 2),
        }
        if conn_box[0] is not None:
            conn_box[0].close()

        # Post-load memory & disk footprint
        res["post_load_mem"] = read_mem_stats(proc.pid)
        res["data_dir_bytes"] = dir_size_bytes(os.path.join(tmp_keep, "data"))
    finally:
        stop_proc(proc)
        log_f.close()
        shutil.rmtree(tmp_keep, ignore_errors=True)

    return res


def main():
    if len(sys.argv) < 3:
        print("usage: bench_vs_go_k3s.py <k3s-k-bin> <k3s-go-bin>", file=sys.stderr)
        sys.exit(2)
    k_bin, go_bin = sys.argv[1], sys.argv[2]

    host_info = {
        "os": platform.platform(),
        "arch": platform.machine(),
        "cpus": os.cpu_count(),
    }
    try:
        for ln in open("/proc/cpuinfo"):
            if ln.startswith("model name"):
                host_info["cpu_model"] = ln.split(":", 1)[1].strip()
                break
    except Exception:
        pass
    try:
        for ln in open("/proc/meminfo"):
            if ln.startswith("MemTotal:"):
                host_info["ram_gb"] = round(int(ln.split()[1]) / (1024 * 1024), 1)
                break
    except Exception:
        pass

    with tempfile.TemporaryDirectory() as empty:
        k_res = run_suite("k3s-k", k_bin, "k", 26443, cold_trials=3,
                          extra_args=["--container-runtime-endpoint", os.path.join(empty, "absent.sock")])
    go_res = run_suite("k3s-go", go_bin, "go", 26444, cold_trials=3)
    for binary, row in [(k_bin,k_res),(go_bin,go_res)]:
        with open(binary, "rb") as stream:
            row["sha256"] = hashlib.sha256(stream.read()).hexdigest()

    out = {"host": host_info, "k3s_k": k_res, "k3s_go": go_res}
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
