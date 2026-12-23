"""Validate three rotating runs at 128 simultaneous mTLS connections per binary."""
import argparse
import json
from pathlib import Path
import re
from statistics import median

from report_pod_burst import require


def summarize(rows, digests):
    require(len(digests) == len(set(digests)) == 3 and
            all(re.fullmatch("[a-f0-9]{64}", d) for d in digests), "expected three builds")
    require(len(rows) == 9, "incomplete rotation")
    stages = ("idle", "opened", "drained")
    processes = ("server", "gateway")
    metrics = ("rss_kib", "pss_kib", "fds", "threads")
    for i, row in enumerate(rows):
        require(row["trial"] == i//3+1 and row["sha256"] == digests[(i//3+i%3)%3],
                "unexpected trial order or digest")
        for stage in stages:
            require(set(row[stage]) == set(processes), "unexpected process")
            for name in processes:
                data = row[stage][name]
                require(data["processes"] == 1 and all(type(data[k]) is int and data[k]>0 for k in metrics)
                        and data["rss_kib"] >= data["pss_kib"], "invalid process sample")
                counts = data["fd_types"]
                require(all(type(v) is int and v >= 0 for v in counts.values()) and
                        sum(counts.values()) == data["fds"], "inconsistent FD sample")
        require(row["opened"]["server"]["fd_types"]["socket"] >=
                row["idle"]["server"]["fd_types"]["socket"] + 128, "missing simultaneous sockets")
    out = {}
    for digest in digests:
        samples = [row for row in rows if row["sha256"]==digest]
        out[digest] = {
            name: dict(medians={stage:{k:median(row[stage][name][k] for row in samples)
                                       for k in metrics} for stage in stages},
                       fdDeltas=[row["drained"][name]["fds"]-row["idle"][name]["fds"] for row in samples])
            for name in processes}
    return out


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path",type=Path)
    parser.add_argument("digests",nargs=3)
    args = parser.parse_args()
    result = summarize(list(map(json.loads,args.path.read_text().splitlines())),args.digests)
    print(json.dumps(result,indent=2))
    if any(d > 0 for build in result.values() for process in build.values() for d in process["fdDeltas"]):
        raise SystemExit("FD growth after close")
