"""Inspect a four-host ECS candidate without changing services or exposing addresses."""
import argparse
import concurrent.futures
import inspect
import ipaddress
import json
from pathlib import Path
import re
import subprocess

SSH = ["ssh", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=8"]


def inspect_host(binary, runtime):
    import hashlib
    import os
    import platform
    import time

    def read(path):
        return Path(path).read_text().strip()

    def command(*args):
        return subprocess.check_output(args, timeout=5, text=True).strip()

    def cpu():
        return list(map(int, read("/proc/stat").splitlines()[0].split()[1:9]))

    def digest(path):
        if not os.access(path, os.X_OK):
            raise ValueError("candidate is not executable")
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()

    interface, = command("ip", "-4", "-o", "addr", "show", "dev", "eth0", "scope", "global").splitlines()
    info = dict(line.split(":", 1) for line in read("/proc/meminfo").splitlines())
    volume = os.statvfs(binary)
    before = cpu()
    time.sleep(1)
    after = cpu()
    return dict(address=interface.split()[3], arch=platform.machine(), kernel=platform.release(),
                utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                synced=command("timedatectl", "show", "-p", "NTPSynchronized", "--value") == "yes",
                cpu=next(line.split(":", 1)[1].strip() for line in read("/proc/cpuinfo").splitlines()
                         if line.startswith("model name")),
                cpus=len(os.sched_getaffinity(0)), load=os.getloadavg(),
                steal_fraction_1s=(after[7]-before[7])/(sum(after)-sum(before)),
                memory_kib=int(info["MemTotal"].split()[0]), available_kib=int(info["MemAvailable"].split()[0]),
                free_bytes=volume.f_bavail * volume.f_frsize,
                thp=read("/sys/kernel/mm/transparent_hugepage/enabled"),
                mtu=int(read("/sys/class/net/eth0/mtu")),
                controllers=read("/sys/fs/cgroup/cgroup.controllers").split(),
                propagation=command("findmnt", "-no", "PROPAGATION", "/"),
                sha256=dict(k3s=digest(binary), krun=digest(Path(runtime)/"krun"),
                            knix=digest(Path(runtime)/"knix")))


def collect(relay, node, binary, runtime):
    cmd = [*SSH, relay, " ".join([*SSH, node, '"python3 -IB -"'])]
    body = "import subprocess, json\nfrom pathlib import Path\n" + inspect.getsource(inspect_host)
    body += f"\nprint(json.dumps(inspect_host({binary!r}, {runtime!r})))\n"
    proc = subprocess.run(cmd, input=body, text=True, capture_output=True, timeout=35)
    if proc.returncode:
        raise RuntimeError(f"{node} failed inventory with exit {proc.returncode}")
    return json.loads(proc.stdout)


def validate(records, expected):
    ips = set()
    runtimes = set()
    for node, row in records.items():
        addr = ipaddress.IPv4Interface(row.pop("address")).ip
        if not any(addr in ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")):
            raise ValueError(f"{node} needs a private address")
        ips.add(addr)
        if not row["synced"] or not {"cpu", "memory", "pids"} <= set(row["controllers"]):
            raise ValueError(f"{node} clock or cgroup controllers unavailable")
        if row["sha256"]["k3s"] != expected:
            raise ValueError(f"{node} candidate mismatch")
        runtimes.add((row["arch"], row["sha256"]["krun"], row["sha256"]["knix"]))
    if len(ips) != 4 or len(runtimes) != 1:
        raise ValueError("need four distinct addresses and a single runtime/architecture pair")
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="private JSON with relay, sha256, runtime and hosts (alias to binary)")
    args = parser.parse_args()
    config = json.loads(args.manifest.read_text())
    hosts = config["hosts"]
    if len(hosts) != 4 or not all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", name)
                                  for name in [config["relay"], *hosts]):
        parser.error("expected four SSH aliases and relay")
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        records = dict(zip(hosts, pool.map(lambda node: collect(config["relay"], node, hosts[node],
                                                                config["runtime"]), hosts)))
    print(json.dumps(validate(records, config["sha256"]), indent=2))


if __name__ == "__main__":
    main()
