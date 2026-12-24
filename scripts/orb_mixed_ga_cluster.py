#!/usr/bin/env python3
"""Provision and verify a 3-node mixed-architecture (Linux x86_64 + Linux arm64)
K3s Enterprise GA Raft HA cluster on local OrbStack VMs.

Topology:
  - k3s-ga-x64  (linux/amd64) : Raft Voting Control-Plane Server 1 (--disable-agent)
  - k3s-ga-arm1 (linux/arm64) : Raft Voting Control-Plane Server 2 + krun/knix Worker
  - k3s-ga-arm2 (linux/arm64) : Raft Voting Control-Plane Server 3 + krun/knix Worker
"""
import base64
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
GA_DIR = ROOT / "build/ga"
CLUSTER_DIR = GA_DIR / "mixed-cluster"
ORB = "/usr/local/bin/orb"

NODES = [
    {"vm": "k3s-ga-x64",  "name": "k3s-ga-x64",  "arch": "x86_64", "agent": False, "bin": str(GA_DIR / "x86_64/k3s/build/k3s")},
    {"vm": "k3s-ga-arm1", "name": "k3s-ga-arm1", "arch": "arm64",  "agent": True,  "bin": str(GA_DIR / "arm64/k3s/build/k3s")},
    {"vm": "k3s-ga-arm2", "name": "k3s-ga-arm2", "arch": "arm64",  "agent": True,  "bin": str(GA_DIR / "arm64/k3s/build/k3s")},
]
PORT = 6443
DNS_PORT = 10053
STATE_ROOT = "/tmp/k3s-ga-mixed"


def orb_run(vm: str, script: str, timeout: int = 60) -> str:
    res = subprocess.run([ORB, "run", "-m", vm, "bash", "-lc", script],
                         text=True, capture_output=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(f"[{vm}] exit {res.returncode}\nSTDOUT:\n{res.stdout[-600:]}\nSTDERR:\n{res.stderr[-600:]}")
    return res.stdout.strip()


def vm_ip(vm: str) -> str:
    return orb_run(vm, "hostname -I | awk '{print $1}'")


def api_req(ip: str, port: int, method: str, path: str, token: str, ca_path: Path,
            body=None, content_type: str = "application/json", timeout: float = 15.0) -> tuple[int, bytes]:
    url = f"https://{ip}:{port}{path}"
    data = None
    headers = {"Authorization": f"Bearer {token}"}
    if body is not None:
        data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    ctx = ssl.create_default_context(cafile=str(ca_path))
    ctx.check_hostname = False
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def api_json(ip: str, port: int, method: str, path: str, token: str, ca_path: Path,
             body=None, expected=(200,), content_type: str = "application/json"):
    st, raw = api_req(ip, port, method, path, token, ca_path, body=body, content_type=content_type)
    assert st in expected, f"{method} https://{ip}:{port}{path} -> {st} (expected {expected}): {raw[:300]!r}"
    return st, json.loads(raw) if raw else {}


def wait_until(fn, desc: str, timeout: float = 40.0, interval: float = 0.25):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            v = fn()
            if v:
                return v
        except Exception as e:
            last = e
        time.sleep(interval)
    raise AssertionError(f"timeout waiting for {desc} (last={last})")


def start_node(node: dict, token: str, bootstrap: bool, seed_url: str = "", ca_pem: str = ""):
    vm = node["vm"]
    ip = node["ip"]
    flags = [
        node["bin"], "server",
        "--data-dir", f"{STATE_ROOT}/data",
        "--node", node["name"],
        "--node-ip", ip,
        "--bind-address", ip,
        "--https-listen-port", str(PORT),
        "--tls-san", f"IP:{ip}",
        "--token", token,
        "--tick-ms", "250",
        "--ingress-port", "0",
    ]
    if node["agent"]:
        flags += ["--dns-port", str(DNS_PORT)]
    else:
        flags += ["--disable-agent", "--dns-port", "0"]
    if bootstrap:
        flags += ["--cluster-init"]
    else:
        flags += ["--server", seed_url, "--ca-cert", f"{STATE_ROOT}/ca.crt"]

    ca_setup = ""
    if ca_pem:
        b64 = base64.b64encode(ca_pem.encode()).decode()
        ca_setup = f"echo '{b64}' | base64 -d > {STATE_ROOT}/ca.crt\n"

    cmd_str = " ".join(flags)
    orb_run(vm, f"""
set -euo pipefail
mkdir -p {STATE_ROOT}
{ca_setup}
sudo systemctl reset-failed k3s-ga-mixed.service 2>/dev/null || true
sudo systemd-run --quiet --unit=k3s-ga-mixed --property=StandardOutput=append:{STATE_ROOT}/k3s.log --property=StandardError=append:{STATE_ROOT}/k3s.log --working-directory={STATE_ROOT} {cmd_str}
""")


def stop_node(node: dict, sig: str = "KILL"):
    orb_run(node["vm"], f"""
if sudo systemctl is-active --quiet k3s-ga-mixed.service 2>/dev/null; then
  if [ "{sig}" = "KILL" ]; then
    sudo systemctl kill -s SIGKILL k3s-ga-mixed.service 2>/dev/null || true
  fi
  sudo systemctl stop k3s-ga-mixed.service 2>/dev/null || true
fi
sudo systemctl reset-failed k3s-ga-mixed.service 2>/dev/null || true
""")


def build_dns_query(name: str, qtype: int = 1) -> bytes:
    header = struct.pack("!HHHHHH", 0x4321, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def parse_dns_a_records(pkt: bytes) -> tuple[int, list[str]]:
    rcode = pkt[3] & 0x0F
    ancount = struct.unpack("!H", pkt[6:8])[0]
    pos = 12
    while pos < len(pkt) and pkt[pos] != 0:
        pos += 1 + pkt[pos]
    pos += 5
    ips = []
    for _ in range(ancount):
        if pkt[pos] & 0xC0 == 0xC0:
            pos += 2
        else:
            while pos < len(pkt) and pkt[pos] != 0:
                pos += 1 + pkt[pos]
            pos += 1
        rtype, _, _, rdlen = struct.unpack("!HHIH", pkt[pos:pos + 10])
        pos += 10
        if rtype == 1 and rdlen == 4:
            ips.append(".".join(str(b) for b in pkt[pos:pos + 4]))
        pos += rdlen
    return rcode, ips


def main():
    CLUSTER_DIR.mkdir(parents=True, exist_ok=True)
    report = {"cluster": "orbstack-mixed-x86_64-arm64", "drills": {}}

    # 1. Discover OrbStack private IPv4 addresses & clean any previous state
    for n in NODES:
        n["ip"] = vm_ip(n["vm"])
        stop_node(n, "KILL")
        orb_run(n["vm"], f"sudo rm -rf {STATE_ROOT} && mkdir -p {STATE_ROOT}")
    print("Cluster nodes:", [(n["name"], n["arch"], n["ip"], "agent" if n["agent"] else "control-only") for n in NODES], flush=True)
    report["nodes"] = [{k: n[k] for k in ("name", "arch", "ip", "agent")} for n in NODES]

    token = secrets.token_hex(24)
    ca_path = CLUSTER_DIR / "server-ca.crt"
    seed = NODES[0]  # k3s-ga-x64 bootstraps the mixed cluster!
    seed_url = f"https://{seed['ip']}:{PORT}"

    # 2. Bootstrap Node 1 (x86_64) with --cluster-init
    start_node(seed, token, bootstrap=True)
    wait_until(lambda: orb_run(seed["vm"], f"sudo test -s {STATE_ROOT}/data/tls/server-ca.crt && echo ok") == "ok",
               "seed x86_64 CA bootstrap", timeout=30)
    ca_pem = orb_run(seed["vm"], f"sudo cat {STATE_ROOT}/data/tls/server-ca.crt") + "\n"
    ca_path.write_text(ca_pem)
    wait_until(lambda: api_req(seed["ip"], PORT, "GET", "/readyz", token, ca_path)[0] == 200,
               "seed x86_64 /readyz", timeout=30)
    print(f"[OK] Node 1 bootstrapped: {seed['name']} ({seed['arch']}) at {seed_url}", flush=True)

    # 3. Join Node 2 (arm64) and Node 3 (arm64) as Raft voting servers + krun/knix agents
    for n in NODES[1:]:
        start_node(n, token, bootstrap=False, seed_url=seed_url, ca_pem=ca_pem)
        wait_until(lambda n=n: api_req(n["ip"], PORT, "GET", "/readyz", token, ca_path)[0] == 200,
                   f"{n['name']} /readyz", timeout=45)
        print(f"[OK] Joined {n['name']} ({n['arch']}) at https://{n['ip']}:{PORT}", flush=True)

    # Write host-usable kubeconfig pointing to x86_64 server IP (and save token)
    kube_raw = orb_run(seed["vm"], f"sudo cat {STATE_ROOT}/data/kubeconfig.yaml")
    kube_raw = kube_raw.replace(f"https://127.0.0.1:{PORT}", seed_url)
    kube_path = CLUSTER_DIR / "kubeconfig.yaml"
    kube_path.write_text(kube_raw + "\n")
    (CLUSTER_DIR / "token").write_text(token + "\n")

    # 4. Drill A: Verify 3-node Mixed-Arch Raft Convergence + ReadIndex + Ready Workers
    def check_raft_converged(active_nodes):
        states = {}
        for n in active_nodes:
            _, st = api_json(n["ip"], PORT, "GET", "/_k3s/raft/status", token, ca_path)
            states[n["name"]] = st
        leaders = [name for name, st in states.items() if st.get("role") == "leader"]
        terms = {st.get("term") for st in states.values()}
        if len(leaders) == 1 and len(terms) == 1 and all(st.get("leaderName") == leaders[0] for st in states.values()):
            return leaders[0], states
        return None

    leader_name, states = wait_until(lambda: check_raft_converged(NODES), "3-node mixed Raft convergence", timeout=30)
    leader = next(n for n in NODES if n["name"] == leader_name)
    _, ri = api_json(leader["ip"], PORT, "GET", "/_k3s/raft/read-index", token, ca_path)
    assert ri.get("ok") is True and ri["term"] == states[leader_name]["term"], ri
    print(f"[PASS Drill A1] 3-voter Mixed Raft converged: leader={leader_name} ({leader['arch']}) term={ri['term']} commitIndex={ri['commitIndex']}", flush=True)

    # Wait for both arm64 krun/knix agent nodes to register Ready
    def agents_ready():
        _, nl = api_json(leader["ip"], PORT, "GET", "/api/v1/nodes", token, ca_path)
        ready_map = {}
        for item in nl["items"]:
            nm = item["metadata"]["name"]
            arch = item.get("status", {}).get("nodeInfo", {}).get("architecture", "")
            rdy = any(c["type"] == "Ready" and c["status"] == "True" for c in item.get("status", {}).get("conditions", []))
            ready_map[nm] = (rdy, arch)
        if all(ready_map.get(n["name"], (False, ""))[0] for n in NODES if n["agent"]):
            return ready_map
        return None

    ready_nodes = wait_until(agents_ready, "both arm64 krun/knix nodes Ready", timeout=30)
    print(f"[PASS Drill A2] Worker nodes Ready: {ready_nodes}", flush=True)
    report["drills"]["A_convergence"] = {"leader": leader_name, "term": ri["term"], "ready_nodes": ready_nodes}

    # 5. Drill B: Cross-Arch Writes + Leader SIGKILL Failover + Zero Write Loss + Rejoin
    # Write 10 ConfigMaps via x86_64 Leader + 10 via arm64 Follower forwarding (verifies Phase 0 HMAC mTLS forward!)
    follower_arm = NODES[1]
    for i in range(10):
        api_json(seed["ip"], PORT, "POST", "/api/v1/namespaces/default/configmaps", token, ca_path,
                 {"metadata": {"name": f"mixed-x64-{i}"}, "data": {"src": "x86_64", "idx": str(i)}}, expected=(201,))
    for i in range(10):
        api_json(follower_arm["ip"], PORT, "POST", "/api/v1/namespaces/default/configmaps", token, ca_path,
                 {"metadata": {"name": f"mixed-arm-{i}"}, "data": {"src": "arm64-fwd", "idx": str(i)}}, expected=(201,))

    # Also write a 32 KiB Helm-scale encrypted Secret across mixed Raft!
    big_b64 = base64.b64encode(b"MIXED-GA-SECRET-" * 1500).decode()
    api_json(seed["ip"], PORT, "POST", "/api/v1/namespaces/default/secrets", token, ca_path,
             {"metadata": {"name": "sh.helm.release.v1.mixed.v1"}, "type": "Opaque", "data": {"release": big_b64}}, expected=(201,))

    # SIGKILL the x86_64 Leader -> measure failover to arm64!
    t_kill = time.monotonic()
    stop_node(leader, "KILL")
    survivors = [n for n in NODES if n["name"] != leader["name"]]
    new_leader_name, _ = wait_until(lambda: check_raft_converged(survivors), "failover after x86_64 Leader SIGKILL", timeout=20)
    failover_s = round(time.monotonic() - t_kill, 3)
    new_leader = next(n for n in survivors if n["name"] == new_leader_name)
    assert new_leader["arch"] == "arm64", f"Expected arm64 failover leader, got {new_leader}"

    # Verify ZERO writes lost on new arm64 Leader
    _, cms_after = api_json(new_leader["ip"], PORT, "GET", "/api/v1/namespaces/default/configmaps", token, ca_path)
    cm_names = {c["metadata"]["name"] for c in cms_after["items"]}
    for i in range(10):
        assert f"mixed-x64-{i}" in cm_names and f"mixed-arm-{i}" in cm_names, f"Lost write {i}!"
    _, sec_after = api_json(new_leader["ip"], PORT, "GET", "/api/v1/namespaces/default/secrets/sh.helm.release.v1.mixed.v1", token, ca_path)
    assert sec_after["data"]["release"] == big_b64, "32 KiB Secret corrupted across failover!"

    # Write 10 more ConfigMaps while x86_64 is offline
    for i in range(10):
        api_json(new_leader["ip"], PORT, "POST", "/api/v1/namespaces/default/configmaps", token, ca_path,
                 {"metadata": {"name": f"post-failover-{i}"}, "data": {"phase": "2of3"}}, expected=(201,))

    # Restart killed x86_64 node -> verify rejoin & full catch-up of all 30 ConfigMaps + 32 KiB Secret!
    t_rejoin = time.monotonic()
    start_node(leader, token, bootstrap=False, seed_url=f"https://{new_leader['ip']}:{PORT}", ca_pem=ca_pem)
    wait_until(lambda: api_req(leader["ip"], PORT, "GET", "/readyz", token, ca_path)[0] == 200,
               "restarted x86_64 /readyz", timeout=30)
    wait_until(lambda: check_raft_converged(NODES), "3-node convergence after x86_64 rejoin", timeout=25)
    def x64_caught_up():
        st, raw = api_req(leader["ip"], PORT, "GET", "/api/v1/namespaces/default/configmaps/post-failover-9", token, ca_path)
        return st == 200
    wait_until(x64_caught_up, "x86_64 catch-up of post-failover writes", timeout=20)
    rejoin_s = round(time.monotonic() - t_rejoin, 3)
    print(f"[PASS Drill B] x86_64 Leader SIGKILL -> arm64 ({new_leader_name}) failover in {failover_s}s, 0/30 writes lost, x86_64 rejoined & caught up in {rejoin_s}s!", flush=True)
    report["drills"]["B_failover"] = {
        "killed_leader": leader["name"], "new_leader": new_leader_name,
        "failover_sec": failover_s, "rejoin_sec": rejoin_s, "lost_writes": 0, "verified_writes": 31,
    }

    # 6. Drill C: Multi-Node Real knix Containers across arm1 & arm2 + Headless Multi-A DNS + Service Proxy
    # Prepare and load demo container image onto BOTH arm64 nodes
    sys.path.insert(0, str(ROOT / "tests"))
    from managed_runtime import prepare_image
    os.environ["K3S_GUEST_ELF"] = str(GA_DIR / "arm64/guest.elf")
    img_dir = CLUSTER_DIR / "img"
    img_dir.mkdir(exist_ok=True)
    tag = prepare_image(img_dir)
    tar_path = img_dir / "demo.tar"
    gw_arm = str(GA_DIR / "arm64/gateway")
    for n in NODES[1:]:
        orb_run(n["vm"], f"sudo {gw_arm} cri load {tar_path} --tag {tag} --state-dir {STATE_ROOT}/data/krun")

    # Schedule real knix Pod on k3s-ga-arm1 and real knix Pod on k3s-ga-arm2 via x86_64 API endpoint!
    for idx, n in enumerate(NODES[1:]):
        pod_name = f"knix-echo-{idx}"
        api_json(seed["ip"], PORT, "POST", "/api/v1/namespaces/default/pods", token, ca_path, {
            "apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": pod_name, "labels": {"app": "knix-echo"}},
            "spec": {
                "nodeSelector": {"kubernetes.io/hostname": n["name"]},
                "securityContext": {"runAsUser": 405, "runAsGroup": 100},
                "containers": [{
                    "name": "main", "image": tag,
                    "command": ["/bin/hello", "serve"],
                    "ports": [{"containerPort": 8040, "hostPort": 18040 + idx}],
                }],
            },
        }, expected=(201,))

    pod_ips = {}
    for idx, n in enumerate(NODES[1:]):
        pod_name = f"knix-echo-{idx}"
        def pod_running(pn=pod_name, node_name=n["name"]):
            _, p = api_json(new_leader["ip"], PORT, "GET", f"/api/v1/namespaces/default/pods/{pn}", token, ca_path)
            if p.get("status", {}).get("phase") == "Running" and p.get("status", {}).get("podIP"):
                assert p["spec"]["nodeName"] == node_name, p
                return p["status"]["podIP"]
            return None
        pod_ips[pod_name] = wait_until(pod_running, f"{pod_name} Running on {n['name']}", timeout=45)

    # Verify live TCP echo on BOTH remote arm64 VMs directly via hostPort (retry while guest binds 8040)!
    for idx, n in enumerate(NODES[1:]):
        def try_echo(ip=n["ip"], hport=18040 + idx, node_name=n["name"]):
            try:
                with socket.create_connection((ip, hport), timeout=3) as s:
                    s.settimeout(3)
                    msg = f"hello-{node_name}".encode()
                    s.sendall(msg)
                    s.shutdown(socket.SHUT_WR)
                    got = s.recv(1024)
                    return got == msg
            except OSError:
                return False
        wait_until(try_echo, f"TCP echo on {n['name']}:{18040 + idx}", timeout=20)

    # Create ClusterIP + Headless Services selecting both cross-VM knix pods
    api_json(seed["ip"], PORT, "POST", "/api/v1/namespaces/default/services", token, ca_path, {
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"name": "knix-hl"},
        "spec": {"clusterIP": "None", "selector": {"app": "knix-echo"}, "ports": [{"port": 80, "targetPort": 8040}]},
    }, expected=(201,))
    def hl_eps_ready():
        st, raw = api_req(new_leader["ip"], PORT, "GET", "/api/v1/namespaces/default/endpoints/knix-hl", token, ca_path)
        if st != 200:
            return None
        ep = json.loads(raw)
        addrs = [a["ip"] for s in (ep.get("subsets") or []) for a in (s.get("addresses") or [])]
        return addrs if len(addrs) == 2 else None
    ep_ips = wait_until(hl_eps_ready, "2 cross-VM endpoints for knix-hl", timeout=25)

    # Query built-in UDP DNS on k3s-ga-arm1 for Headless Service multi-A record -> MUST return BOTH cross-VM Pod IPs!
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
        udp.settimeout(4.0)
        udp.sendto(build_dns_query("knix-hl.default.svc.cluster.local", 1), (NODES[1]["ip"], DNS_PORT))
        pkt, _ = udp.recvfrom(1024)
    rcode, dns_ips = parse_dns_a_records(pkt)
    assert rcode == 0 and sorted(dns_ips) == sorted(ep_ips), f"Headless DNS mismatch: rcode={rcode} dns={dns_ips} eps={ep_ips}"

    # Verify PDB 50% on our 2 live Running cross-VM pods!
    _, pdb = api_json(seed["ip"], PORT, "POST", "/apis/policy/v1/namespaces/default/poddisruptionbudgets", token, ca_path, {
        "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
        "metadata": {"name": "knix-echo-pdb"},
        "spec": {"minAvailable": "50%", "selector": {"matchLabels": {"app": "knix-echo"}}},
    }, expected=(201,))
    assert pdb["status"]["expectedPods"] == 2 and pdb["status"]["desiredHealthy"] == 1 and pdb["status"]["disruptionsAllowed"] == 1, pdb["status"]

    print(f"[PASS Drill C] Real multi-node knix Pods Running on arm1+arm2 ({pod_ips}), TCP echo OK, Headless multi-A DNS OK ({dns_ips}), PDB 50% OK!", flush=True)
    report["drills"]["C_workloads_and_dns"] = {"pod_ips": pod_ips, "headless_dns_ips": sorted(dns_ips), "pdb_status": pdb["status"]}

    # 7. Drill D: Online Compressed Snapshot Save + Restore DR on arm64 Leader
    snap_out = orb_run(new_leader["vm"], f"""
set -euo pipefail
sudo {new_leader['bin']} etcd-snapshot save --data-dir {STATE_ROOT}/data --name {STATE_ROOT}/dr-backup.db --snapshot-compress
sudo rm -rf {STATE_ROOT}/dr-restored && sudo mkdir -p {STATE_ROOT}/dr-restored
sudo {new_leader['bin']} etcd-snapshot restore --db {STATE_ROOT}/dr-restored/state.db --name {STATE_ROOT}/dr-backup.db.gz
sudo sqlite3 {STATE_ROOT}/dr-restored/state.db "PRAGMA integrity_check; SELECT COUNT(*) FROM k3s_configmaps WHERE name LIKE 'mixed-%' OR name LIKE 'post-failover-%';"
""")
    lines = [l.strip() for l in snap_out.splitlines() if l.strip()]
    assert "ok" in lines and "30" in lines, f"DR restore check failed: {lines}"
    print(f"[PASS Drill D] Online gzip snapshot save & DR restore verified: integrity=ok, restored_cms=30/30", flush=True)
    report["drills"]["D_dr_snapshot"] = {"integrity": "ok", "restored_cms": 30}

    # 8. Host kubectl verification against live mixed cluster!
    kout = subprocess.check_output(["kubectl", "--kubeconfig", str(kube_path), "get", "nodes,pods,svc,pdb", "-o", "wide"], text=True)
    print("\n=== Live Mixed-Arch Cluster (`kubectl get nodes,pods,svc,pdb -o wide`) ===\n" + kout, flush=True)
    report["kubectl_wide"] = kout
    (CLUSTER_DIR / "ga-mixed-cluster-report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"PASS ALL MIXED-ARCH ENTERPRISE GA DRILLS! Kubeconfig: {kube_path}", flush=True)


if __name__ == "__main__":
    main()
