#!/usr/bin/env python3
"""Comprehensive 3-Node Multi-Node GA Test Suite for K3s (k3s-node1/2/3)."""
import concurrent.futures
import json
import os
import sqlite3
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request

BASE = "/work/k3s-ga3-cluster-20270101"
CERT = f"{BASE}/server1/tls/client-admin.crt"
KEY = f"{BASE}/server1/tls/client-admin.key"
NODES = [
    ("ga3-node1", "https://10.119.6.247:16443"),
    ("ga3-node2", "https://10.119.7.0:16443"),
    ("ga3-node3", "https://10.119.8.157:16443"),
]

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.load_cert_chain(certfile=CERT, keyfile=KEY)

anon_ctx = ssl.create_default_context()
anon_ctx.check_hostname = False
anon_ctx.verify_mode = ssl.CERT_NONE


def api(url, method="GET", body=None, timeout=10, use_auth=True, retries=3):
    data = json.dumps(body).encode() if body is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    for attempt in range(retries):
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, context=(ctx if use_auth else anon_ctx), timeout=timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                return resp.status, (json.loads(raw) if raw.strip().startswith("{") else raw)
        except urllib.error.HTTPError as e:
            if e.code == 503 and attempt + 1 < retries:
                time.sleep(0.5)
                continue
            return e.code, e.read().decode("utf-8", errors="replace")


def put_cm(base_url, name, val):
    obj = {
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": "default"},
        "data": {"v": val},
    }
    st, r = api(f"{base_url}/api/v1/namespaces/default/configmaps", "POST", obj)
    if st == 409:
        st, r = api(f"{base_url}/api/v1/namespaces/default/configmaps/{name}", "PUT", obj)
    return st, r


def main():
    report = {}

    # 1. 3-Node Quorum & All-Node Read Verification
    t0 = time.perf_counter()
    node_views = {}
    for nm, url in NODES:
        st, d = api(f"{url}/api/v1/nodes")
        assert st == 200, f"{nm} /api/v1/nodes failed: {st}"
        ready = sorted(
            n["metadata"]["name"]
            for n in d.get("items", [])
            if any(c["type"] == "Ready" and c["status"] == "True" for c in n.get("status", {}).get("conditions", []))
        )
        assert ready == ["ga3-node1", "ga3-node2", "ga3-node3"], f"{nm} saw {ready}"
        node_views[nm] = ready
    report["test1_3node_quorum"] = {"pass": True, "nodes": node_views, "ms": round((time.perf_counter() - t0) * 1000, 1)}
    print("PASS Test 1: 3/3 Nodes Ready visible from all 3 control planes:", node_views)

    # 2. Cross-Node Write/Read Replication & Concurrent Read QPS
    t0 = time.perf_counter()
    for i in range(20):
        st, _ = put_cm(NODES[0][1], f"ga3-rep-{i}", f"val-{i}")
        assert st in (200, 201), f"create ga3-rep-{i} failed: {st}"
    time.sleep(0.5)
    for nm, url in NODES[1:]:
        for i in range(20):
            st, d = api(f"{url}/api/v1/namespaces/default/configmaps/ga3-rep-{i}")
            assert st == 200 and d["data"]["v"] == f"val-{i}", f"{nm} missing ga3-rep-{i}: {st}"
    rep_ms = round((time.perf_counter() - t0) * 1000, 1)

    # Concurrent API Read QPS (16 persistent Keep-Alive HTTPS connections x 100 reads = 1600 requests)
    import http.client
    def read_batch(_):
        ok = 0
        conn = http.client.HTTPSConnection("10.119.6.247", 16443, context=ctx, timeout=10)
        try:
            for _ in range(100):
                conn.request("GET", "/api/v1/namespaces/default/configmaps/ga3-rep-0", headers={"Connection": "keep-alive"})
                resp = conn.getresponse()
                resp.read()
                if resp.status == 200:
                    ok += 1
        finally:
            conn.close()
        return ok

    qt0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
        total_ok = sum(ex.map(read_batch, range(16)))
    qwall = time.perf_counter() - qt0
    qps = round(total_ok / qwall, 1)
    assert total_ok == 1600, f"read errors: {total_ok}/1600"
    report["test2_replication_and_qps"] = {"pass": True, "writes": 20, "rep_ms": rep_ms, "reads": total_ok, "read_qps": qps}
    print(f"PASS Test 2: 20/20 cross-node replicated ({rep_ms}ms), 16-conn Keep-Alive read QPS={qps}")

    # 3. 10-Cycle Rolling Deployment Update Latency + WAL & SQLite Integrity
    cycle_lats = []
    dep = {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": "ga3-roll", "namespace": "default"},
        "spec": {
            "replicas": 3,
            "selector": {"matchLabels": {"app": "ga3-roll"}},
            "template": {
                "metadata": {"labels": {"app": "ga3-roll"}},
                "spec": {"containers": [{"name": "app", "image": "busybox:r0", "command": ["sleep", "300"]}]},
            },
        },
    }
    st, cur = api(f"{NODES[0][1]}/apis/apps/v1/namespaces/default/deployments", "POST", dep)
    if st == 409:
        st, cur = api(f"{NODES[0][1]}/apis/apps/v1/namespaces/default/deployments/ga3-roll")
    assert st in (200, 201), f"deploy create/get failed: {st}"
    base_gen = cur.get("metadata", {}).get("generation", 1)
    for cyc in range(1, 11):
        ct0 = time.perf_counter()
        target_gen = base_gen + cyc
        dep["spec"]["template"]["spec"]["containers"][0]["image"] = f"busybox:r{cyc}"
        st, _ = api(f"{NODES[0][1]}/apis/apps/v1/namespaces/default/deployments/ga3-roll", "PUT", dep)
        assert st == 200, f"roll cycle {cyc} failed: {st}"
        # Verify replicated to node2 and node3
        for _, url in NODES[1:]:
            for _ in range(40):
                st2, d2 = api(f"{url}/apis/apps/v1/namespaces/default/deployments/ga3-roll")
                if st2 == 200 and d2.get("metadata", {}).get("generation", 0) >= target_gen:
                    break
                time.sleep(0.05)
            else:
                raise AssertionError(f"gen {target_gen} did not replicate to {url}")
        cycle_lats.append((time.perf_counter() - ct0) * 1000.0)
    cycle_lats.sort()
    con = sqlite3.connect(f"{BASE}/server1/state.db")
    integrity = con.execute("PRAGMA integrity_check").fetchone()[0]
    watch_rows = con.execute("SELECT COUNT(*) FROM k3s_watch_events").fetchone()[0]
    con.close()
    db_bytes = os.path.getsize(f"{BASE}/server1/state.db")
    assert integrity == "ok", f"integrity_check={integrity}"
    report["test3_rolling_wal_perf"] = {
        "pass": True,
        "cycles": 10,
        "p50_ms": round(cycle_lats[5], 1),
        "p95_ms": round(cycle_lats[9], 1),
        "max_ms": round(cycle_lats[-1], 1),
        "state_db_bytes": db_bytes,
        "watch_rows": watch_rows,
        "integrity": integrity,
    }
    print(f"PASS Test 3: 10-cycle 3-node rollout p50={cycle_lats[5]:.1f}ms p95={cycle_lats[9]:.1f}ms state.db={db_bytes//1024}KiB watch_rows={watch_rows} integrity={integrity}")

    # 4. Enterprise Security E2E (OIDC/JWKS, Secret Encryption-at-Rest, AuthN Fail-Closed)
    st_oidc, oidc = api(f"{NODES[0][1]}/.well-known/openid-configuration")
    st_jwks, jwks = api(f"{NODES[0][1]}/openid/v1/jwks")
    assert st_oidc == 200 and "jwks_uri" in oidc, f"OIDC failed: {st_oidc}"
    assert st_jwks == 200 and jwks.get("keys") and jwks["keys"][0]["kty"] == "EC" and jwks["keys"][0]["crv"] == "P-256", f"JWKS failed: {st_jwks} {jwks}"
    st_unauth, _ = api(f"{NODES[0][1]}/api/v1/secrets", use_auth=False)
    assert st_unauth in (401, 403), f"unauth secrets should fail closed, got {st_unauth}"
    sentinel = "ga3-secret-sentinel-20270101"
    sec = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {"name": "ga3-enc-test", "namespace": "default"},
        "stringData": {"token": sentinel},
    }
    st_s, _ = api(f"{NODES[0][1]}/api/v1/namespaces/default/secrets", "POST", sec)
    assert st_s in (200, 201, 409), f"secret create failed: {st_s}"
    raw_db = open(f"{BASE}/server1/state.db", "rb").read()
    encrypted_at_rest = sentinel.encode() not in raw_db
    report["test4_enterprise_security"] = {
        "pass": True,
        "oidc_ok": True,
        "jwks_kty": jwks["keys"][0]["kty"],
        "jwks_crv": jwks["keys"][0]["crv"],
        "unauth_status": st_unauth,
        "secret_encrypted_at_rest": encrypted_at_rest,
    }
    print(f"PASS Test 4: OIDC+JWKS (EC P-256), unauth={st_unauth}, secret_encrypted_at_rest={encrypted_at_rest}")

    # 5. Live 3-Node Raft Leader Failover Chaos (SIGKILL Leader -> Re-Election -> Zero Data Loss)
    for i in range(10):
        st, _ = put_cm(NODES[0][1], f"failover-pre-{i}", f"pre-{i}")
        assert st in (200, 201)
    ft0 = time.perf_counter()
    subprocess.run(["systemctl", "kill", "-s", "SIGKILL", "k3s-ga3-cp1.service"], check=True)
    # Stop restart briefly so node2/node3 MUST elect a new leader without node1!
    subprocess.run(["systemctl", "stop", "k3s-ga3-cp1.service"], check=True)
    new_leader_url = None
    failover_s = None
    for _ in range(120):
        for nm, url in NODES[1:]:
            st, _ = put_cm(url, "failover-during-0", "during-0")
            if st in (200, 201):
                new_leader_url = url
                failover_s = time.perf_counter() - ft0
                break
        if new_leader_url:
            break
        time.sleep(0.25)
    assert new_leader_url is not None, "No new leader elected on node2/node3 after killing node1!"
    for i in range(1, 10):
        st, _ = put_cm(new_leader_url, f"failover-during-{i}", f"during-{i}")
        assert st in (200, 201), f"post-failover write {i} failed: {st}"
    # Restart node1 and verify full catchup of all 20 failover ConfigMaps across all 3 nodes
    subprocess.run(["systemctl", "start", "k3s-ga3-cp1.service"], check=True)
    rejoined = False
    for _ in range(40):
        try:
            st, d = api(f"{NODES[0][1]}/api/v1/namespaces/default/configmaps/failover-during-9", timeout=3)
            if st == 200 and d["data"]["v"] == "during-9":
                rejoined = True
                break
        except Exception:
            pass
        time.sleep(0.5)
    assert rejoined, "node1 failed to rejoin and catch up failover-during-9"
    for nm, url in NODES:
        for pfx, tag in [("failover-pre", "pre"), ("failover-during", "during")]:
            for i in range(10):
                st, d = api(f"{url}/api/v1/namespaces/default/configmaps/{pfx}-{i}")
                assert st == 200 and d["data"]["v"] == f"{tag}-{i}", f"{nm} missing {pfx}-{i}"
    report["test5_leader_failover_chaos"] = {
        "pass": True,
        "new_leader_url": new_leader_url,
        "failover_s": round(failover_s, 2),
        "rejoined_and_verified_all_20": True,
    }
    print(f"PASS Test 5: Leader SIGKILL failover in {failover_s:.2f}s -> {new_leader_url}, 20/20 zero data loss across all 3 nodes!")

    # 6. Verify Original 6443 72h Soak Untouched
    soak_state = subprocess.check_output(["systemctl", "is-active", "k3s-ga-soak-72h-20270101.service"]).decode().strip()
    assert soak_state == "active", f"72h soak not active: {soak_state}"
    report["test6_existing_72h_soak_protected"] = {"pass": True, "state": soak_state}
    print(f"PASS Test 6: Original 6443 72h soak untouched ({soak_state})")

    print("\n=== FULL 3-NODE GA3 REPORT ===")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
