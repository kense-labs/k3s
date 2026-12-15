"""Compare two embedded knix builds in a fresh Linux PID and network namespace."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile
import time

from api_contracts import Api
from bench_vs_go_k3s import proc_tree_pids
from cri_inventory import count
from managed_runtime import free_port

PODS = "/api/v1/namespaces/default/pods"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def memory(pid):
    by_process = {}
    selected = proc_tree_pids(pid)
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            name = (entry / "comm").read_text().strip()
        except FileNotFoundError:
            continue
        if name.startswith(("krun", "knix")):
            selected.update(proc_tree_pids(int(entry.name)))
    pss = rss = 0
    for process in selected:
        role = Path(f"/proc/{process}/comm").read_text().strip()
        info = Path(f"/proc/{process}/smaps_rollup").read_text()
        for line in info.splitlines():
            if line.startswith("Rss:"):
                rss += int(line.split()[1])
            if line.startswith("Pss:"):
                kib = int(line.split()[1])
                pss += kib
                by_process[role] = by_process.get(role, 0) + kib
    assert pss and len(selected) >= 2
    return dict(pss_kib=by_process, processes=len(selected),
                rss_mib=round(rss / 1024, 2), pss_mib=round(pss / 1024, 2))


def trial(binary, args, iteration):
    with tempfile.TemporaryDirectory(prefix="pods-", dir="/tmp") as folder:
        root = Path(folder)
        runtime = root / "krun"
        port = free_port()
        cmd = [binary, "server", "--data-dir", root, "--tick-ms", "200",
               "--node", "bench-node", "--https-listen-port", str(port)]
        subprocess.run([args.gateway, "cri", "load", args.image, "--state-dir", runtime,
                        "--tag", "alpine:3.10"], check=True, stdout=subprocess.DEVNULL, timeout=20)
        record = dict(round=iteration, version="current",
                      binary_sha256=digest(binary.read_bytes()), pods=args.pods)
        api = None
        start = time.monotonic()
        with subprocess.Popen(cmd, stdout=subprocess.DEVNULL) as proc:
            def wait(check, reason, since):
                while time.monotonic() - since < 30 and proc.poll() is None:
                    if check():
                        return round((time.monotonic() - since) * 1000, 2)
                    time.sleep(.01)
                raise RuntimeError((reason, proc.poll()))

            def ready():
                nonlocal api
                try:
                    if not api:
                        api = Api(port, root / "tls")
                    nodes = api.call("/api/v1/nodes")["items"]
                    return any(c["type"] == "Ready" and c["status"] == "True"
                               for node in nodes for c in node["status"]["conditions"])
                except OSError:
                    if api:
                        api.conn.close()
                    api = None
                    return False

            try:
                record["node_ready_ms"] = wait(ready, "node ready", start)
                time.sleep(.3)
                record["idle"] = memory(proc.pid)
                paths = []
                t0 = time.monotonic()
                for i in range(args.pods):
                    name = f"pod-{i}"
                    api.create(PODS, name, spec={"restartPolicy": "Never", "containers": [
                        {"name": name, "image": "alpine:3.10", "command": ["/bin/sh", "-c"],
                         "args": [f"echo live-{i}; exec sleep 60"]}]})
                    paths.append(PODS + "/" + name)

                def running():
                    pods = api.call(PODS)["items"]
                    return len(pods) == args.pods and all(p["status"]["phase"] == "Running" for p in pods)

                record["running_ms"] = wait(running, "running", t0)

                def log_ok(i, path):
                    api.conn.request("GET", path + "/log")
                    r = api.conn.getresponse()
                    data = r.read()
                    return r.status == 200 and data.strip() == f"live-{i}".encode()

                record["logs_ms"] = wait(lambda: all(log_ok(i, p) for i, p in enumerate(paths)), "logs", t0)
                time.sleep(.3)
                record["loaded"] = memory(proc.pid)
                assert count(str(runtime / "cri.sock")) == 2 * args.pods
                t0 = time.monotonic()
                for path in paths:
                    api.call(path, "DELETE", status=(200, 202))
                record["delete_ms"] = wait(lambda: not api.call(PODS)["items"], "delete", t0)
                assert count(str(runtime / "cri.sock")) == 0
            finally:
                if api:
                    api.conn.close()
                proc.terminate()
                try:
                    proc.wait(8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
            assert proc.returncode == 0, proc.returncode
        return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "after", "before_runtime", "after_runtime", "image"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--pods", type=int, default=4)
    args = parser.parse_args()
    if Path("/proc/1/comm").read_text().strip() != "bash":
        parser.error("run under unshare --pid --fork --mount-proc with bash as PID 1")
    if args.rounds <= 0 or args.rounds % 2 or args.pods <= 0:
        parser.error("use an even number of rounds and a positive pod count")
    args.gateway = args.after_runtime / "krun"
    gateway = args.gateway.read_bytes()
    bootstrap = args.gateway.with_name("knix-bootstrap").read_bytes()
    versions = {}
    for version in ("before", "after"):
        binary = getattr(args, version)
        contents = binary.read_bytes()
        payload = (getattr(args, version + "_runtime") / "knix").read_bytes()
        if any(blob not in contents for blob in (gateway, bootstrap, payload)):
            parser.error(f"embedded runtime mismatch in {binary}")
        versions[version] = digest(payload)
    if versions["before"] == versions["after"]:
        parser.error("identical knix builds")
    samples = []
    for i in range(args.rounds):
        for version in (reversed(versions) if i % 2 else versions):
            row = trial(getattr(args, version), args, i + 1)
            row["version"] = version
            samples.append(row)
    print(json.dumps(dict(krun_sha256=digest(gateway), bootstrap_sha256=digest(bootstrap),
                          knix_sha256=versions, archive_sha256=digest(args.image.read_bytes()),
                          samples=samples), indent=2))


if __name__ == "__main__":
    main()
