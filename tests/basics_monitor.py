"""Collect independent node readiness evidence during an upstream basics run."""
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def check(items, suffix):
    names = {f"{role}-0-{suffix}" for role in ("server", "agent")}
    result = {}
    for node in items:
        name, status = node["metadata"]["name"], node["status"]
        runtime = status["nodeInfo"]["containerRuntimeVersion"]
        ready = any(c["type"] == "Ready" and c["status"] == "True" for c in status["conditions"])
        if not ready or not runtime.startswith("krun://"):
            return None
        ips = [a["address"] for a in status["addresses"] if a["type"] == "InternalIP"]
        if len(ips) != 1:
            return None
        result[name] = dict(ready=ready, runtime=runtime, ip=ips[0])
    if len(items) == 2 and result.keys() == names and len({v["ip"] for v in result.values()}) == 2:
        return result


def main(folder, output):
    deadline = time.monotonic() + 100
    while time.monotonic() < deadline:
        time.sleep(1)
        for path in folder.glob("k3s-test-*/kubeconfig.yaml"):
            try:
                query = subprocess.run([os.environ["KUBECTL"], "--kubeconfig", str(path),
                                        "--request-timeout=3s", "get", "nodes", "-o", "json"],
                                       capture_output=True, timeout=6)
            except subprocess.TimeoutExpired:
                continue
            if query.returncode:
                continue
            nodes = check(json.loads(query.stdout)["items"], path.parent.name.lower())
            if nodes:
                output.write_text(json.dumps(nodes, indent=2)+"\n")
                print("Both upstream Docker nodes report Ready with krun")
                return
    raise SystemExit("Missing two-node readiness evidence")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
