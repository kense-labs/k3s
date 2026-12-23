"""Linux smaps breakdown. Mapping size alone does not identify its allocator."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time

from managed_runtime import command, free_port, process, serving, until
from bench_pod_burst import group_path, members


def summarize(lines):
    groups = Counter()
    counts = Counter()
    anonymous = Counter()
    huge = 0
    current = None
    for line in lines:
        if re.match(r"^[0-9a-f]+-[0-9a-f]+ ", line):
            if current is not None:
                raise ValueError("missing smaps RSS")
            fields = line.split(maxsplit=5)
            lo, hi = (int(v, 16) for v in fields[0].split("-"))
            size = (hi-lo)//1024
            if int(fields[4]):
                current = "file"
            elif len(fields) > 5:
                current = fields[5] if fields[5] in ("[heap]", "[stack]") else "namedOther"
            elif size in (2048, 8192):
                current = f"anonymous{size}KiB"
            else:
                current = "anonymousOther"
        elif line.startswith("Rss:"):
            if current is None or line.split()[2] != "kB":
                raise ValueError("invalid smaps RSS")
            resident = int(line.split()[1])
            groups[current] += resident
            if current == "anonymousOther" and resident:
                anonymous[size] += resident
            counts[current] += 1
            current = None
        elif line.startswith("AnonHugePages:"):
            huge += int(line.split()[1])
    if current is not None or sum(groups.values()) <= 0:
        raise ValueError("incomplete smaps")
    return dict(rssKiB=sum(groups.values()), residentKiB=groups, mappings=counts, anonHugeKiB=huge,
                largestAnonymousGroupsKiB=anonymous.most_common(12))


def measure(binary, group):
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        root = Path(tmp)
        args = command(root, "--node-ip", "127.0.0.1", "--dns-port", str(free_port()), "--ingress-port", "0")
        args[0] = str(binary)
        port = int(args[args.index("--https-listen-port")+1])
        with process(args) as child:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root, port), "startup", child)
            time.sleep(2)
            gateway, = members(group) - {os.getpid(), child.pid}
            data = {name: summarize(Path(f"/proc/{pid}/smaps").read_text().splitlines())
                    for name, pid in (("server", child.pid), ("gateway", gateway))}
        if members(group) != {os.getpid()}:
            raise RuntimeError("surviving processes")
    return dict(sha256=digest, **data)


if __name__ == "__main__":
    group = group_path()
    if not __debug__ or members(group) != {os.getpid()} or len(sys.argv) < 2:
        raise RuntimeError("requires assertions, a dedicated unit and binary paths")
    for path in sys.argv[1:]:
        print(json.dumps(measure(Path(path).resolve(strict=True), group)), flush=True)
