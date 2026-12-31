"""Three live Raft servers and one agent on loopback. Diagnostic only, no GA verdict."""
import argparse
from contextlib import ExitStack, closing
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import time

from cluster_soak import GUEST, NS, PODS
from enterprise_multinode_contracts import api_json, wait_ready
from managed_runtime import BIN, count, free_port, issue, prepare_image, process, until

NODES = ("k3s-cp-1", "k3s-cp-2", "k3s-cp-3", "k3s-worker")
APP = "soak-multinode"


def measure(root, stack, cycles, seed_mib):
    token = secrets.token_hex(24)
    ports = []
    servers = []
    ca = root/NODES[0]/"tls/server-ca.crt"
    tag = prepare_image(root)
    for index, node in enumerate(NODES):
        data = root/node
        images = data/"agent/images"
        images.mkdir(parents=True)
        (images/"demo.tar").write_bytes((root/"demo.tar").read_bytes())
        args = [BIN, "server" if index < 3 else "agent", "--node", node,
                "--data-dir", data, "--node-ip", "127.0.0.1", "--tick-ms", "200",
                "--pod-cidr", f"10.88.{11+index}.0/24", "--kubelet-port", str(free_port())]
        if index:
            args.extend(["--server", f"https://127.0.0.1:{ports[0]}", "--ca-cert", ca])
        else:
            args.append("--cluster-init")
        if index < 3:
            ports.append(free_port())
            args.extend(["--https-listen-port", str(ports[-1]), "--dns-port", "0",
                         "--ingress-port", "0", "--token", token])
        else:
            args.extend(["--token", issue(root/NODES[0], node)])
        proc = stack.enter_context(process(args, private_group=True, shutdown_timeout=15))
        if index < 3:
            servers.append(proc)
            wait_ready(ports[-1], token, ca)
            if index == 0 and seed_mib:
                # Populate via the API before joining peers. Never modify live SQLite files.
                for n in range(2*seed_mib):
                    api_json(ports[0], "POST", NS+"configmaps", token,
                             {"metadata": {"name": f"seed-{n}"},
                              "data": {"payload": "a" * 524288}}, expected=(201,), ca_path=ca)

    def call(path, method="GET", body=None, expected=(200,), port=ports[0]):
        return api_json(port, method, path, token, body, expected=expected, ca_path=ca)[1]

    def ready():
        nodes = call("/api/v1/nodes")["items"]
        return len(nodes) == 4 and {n["metadata"]["name"] for n in nodes
                                    if any(c["type"] == "Ready" and c["status"] == "True"
                                           for c in n["status"]["conditions"])} == set(NODES)

    until(ready, "four Ready nodes")
    call(NS+"services", "POST", {"metadata": {"name": APP}, "spec": {"selector": {"app": APP},
         "ports": [{"port": 80, "targetPort": 8040}]}}, (201,))
    names = {}

    def launch(i):
        name = f"mn-{i:08d}"
        node = NODES[i % 4]
        call(PODS, "POST", {"metadata": {"name": name, "labels": {"app": APP}},
             "spec": {"restartPolicy": "Never", "nodeName": node,
                      "containers": [dict(GUEST, image=tag)]}}, (201,))
        names[name] = node

    def verify():
        result = call("/k3s/reconcile", "POST", {})
        timings.append(result["raft_timing_ns"])
        for port in ports:
            members = call("/db/info", port=port)["members"]
            assert sorted(m["name"] for m in members) == list(NODES[:3])
        pods = call(PODS)["items"]
        if not ready() or len(pods) != len(names) or any(p["status"]["phase"] != "Running" for p in pods):
            return False
        if {p["metadata"]["name"]: p["spec"]["nodeName"] for p in pods} != names:
            return False
        if not pods:
            return all(count(str(root/node/"krun/cri.sock")) == 0 for node in NODES)
        endpoints = call(NS+"endpoints/"+APP)
        addresses = [a for s in endpoints.get("subsets", []) for a in s.get("addresses", [])]
        return sorted((a["pod"], a["uid"], a["ip"]) for a in addresses) == sorted(
            (p["metadata"]["name"], p["metadata"]["uid"], p["status"]["podIP"]) for p in pods)

    def counters():
        meta = json.loads((root/NODES[0]/"raft-meta.json").read_text())
        assert meta["role"] == "leader"
        io = []
        for proc in servers:
            path = Path(f"/proc/{proc.pid}/io")
            if path.exists():
                io.append(int(dict(line.split(": ") for line in path.read_text().splitlines())["write_bytes"]))
        return meta["commitIndex"], io

    timings = []
    for i in range(16):
        launch(i)
    until(verify, "initial Pod convergence")
    print(json.dumps(dict(scope="loopback", sha256=hashlib.sha256(BIN.read_bytes()).hexdigest(),
                          replicas=16, image_bytes=(root/NODES[0]/".raft-base.db").stat().st_size)), flush=True)
    for i in range(cycles):
        timings.clear()
        previous, before = counters()
        victim = next(iter(names))
        start = time.monotonic()
        call(PODS+"/"+victim, "DELETE", expected=(200, 202))
        deleted = time.monotonic()
        del names[victim]
        until(lambda: all(p["metadata"]["name"] != victim for p in call(PODS)["items"]), "old Pod")
        absent = time.monotonic()
        launch(i+16)
        launched = time.monotonic()
        until(verify, "replacement convergence")
        end = time.monotonic()
        current, after = counters()
        assert current > previous and len(before) == len(after)
        print(json.dumps(dict(cycle=i+1, node=NODES[i%4], delete_s=deleted-start,
                              wait_pod_absent_s=absent-deleted, launch_s=launched-absent,
                              verify_s=end-launched, through_verify_s=end-start, commits=current-previous,
                              write_bytes=[a-b for a,b in zip(after,before)], reconcile_ns=timings)), flush=True)
    for name in names:
        call(PODS+"/"+name, "DELETE", expected=(200, 202))
    names.clear()
    until(verify, "empty API and four empty CRI inventories")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, default=16)
    parser.add_argument("--seed-mib", type=int, default=0)
    options = parser.parse_args()
    if options.cycles < 1 or options.seed_mib < 0:
        parser.error("positive cycle count and nonnegative seed size required")
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="raft-rotation-") as tmp:
        with ExitStack() as stack:
            measure(Path(tmp), stack, options.cycles, options.seed_mib)
        for node in NODES[:3]:
            with closing(sqlite3.connect((Path(tmp)/node/"state.db").as_uri()+"?mode=ro", uri=True)) as db:
                assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        print(json.dumps(dict(remaining=0, integrity="ok", cycles=options.cycles)))
