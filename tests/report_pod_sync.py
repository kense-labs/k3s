"""Estimate overlap of sync calls with a single Pod burst, not a causal speedup."""
import argparse
from collections import defaultdict
import json
from pathlib import Path

from report_pod_burst import require, summarize


def covered(intervals):
    end = total = 0
    for a, b in sorted(intervals):
        total += max(0, b-max(a, end))
        end = max(end, b)
    return total


def report(output, trace, count, digest):
    image, brief, raw = output
    require(image.startswith("loaded sha256:"), "missing image load")
    row, = summarize([brief, raw], count, 1, digest)
    run = json.loads(raw)
    start = run["start_monotonic_ns"]
    stop = start + round(row["ready_s"]*1e9)
    require(0 < start < stop <= run["list_monotonic_ns"], "invalid burst interval")
    require(trace[0] == "ready", "missing trace start")
    groups = defaultdict(list)
    exits = []
    for line in trace[1:]:
        if not line.strip():
            continue
        end, name, event, elapsed, rc = line.split()
        require(event in ("tracepoint:syscalls:sys_exit_fsync","tracepoint:syscalls:sys_exit_fdatasync")
                and rc == "0" and 0 < int(elapsed) < int(end), "invalid sync event")
        end = int(end)
        exits.append(end)
        a, b = max(start, end-int(elapsed)), min(stop, end)
        if a < b:
            groups[name].append((a, b))
    require(exits and min(exits) < start and max(exits) > stop and "krun" in groups,
            "missing runtime or incomplete trace window")
    return dict(sha256=digest, pods=count, durationNs=stop-start,
                syncUnionNs=covered([v for vs in groups.values() for v in vs]),
                processes={k:dict(calls=len(v), unionNs=covered(v), sumNs=sum(b-a for a,b in v))
                           for k,v in sorted(groups.items())})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output",type=Path)
    p.add_argument("trace",type=Path)
    p.add_argument("count",type=int)
    p.add_argument("sha256")
    args = p.parse_args()
    print(json.dumps(report(args.output.read_text().splitlines(), args.trace.read_text().splitlines(),
                            args.count, args.sha256),indent=2))
