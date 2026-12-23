"""Validate --trace-latency totals and separate dispatch lag from subsequent work."""
import argparse
import gzip
import json
from pathlib import Path

import bench_vs_go_k3s as bench
from bench_efficiency import timeline


def inspect(run):
    result = {}
    rate, seconds = run["rate"], run["seconds"]
    every, limit = run["write_every"], run["p99_limit_ms"]
    expected = rate * seconds
    for kind in ("k", "go"):
        row = run["rows"][kind]
        points = timeline(((i, *p) for i, p in enumerate(row["dispatch_and_total_ms"])), expected)
        totals = [total for _, total in points]
        writes = totals[every-1::every] if every else []
        if (row["n"] != expected or row["writes"] != len(writes)
                or row["p99_ms"] != bench.pct(totals, 99)
                or row["p999_ms"] != bench.pct(totals, 99.9)
                or row["max_ms"] != max(totals)
                or row["write_p99_ms"] != bench.pct(writes, 99)):
            raise ValueError("trace contradicts recorded latency")
        result[kind] = {}
        for label in ("read", "write"):
            selected = [(i, lag, total) for i, (lag, total) in enumerate(points)
                        if bool(every and (i + 1) % every == 0) == (label == "write")]
            if not selected:
                continue
            slow = [(i, lag, total) for i, lag, total in selected if total > limit]
            result[kind][label] = dict(
                n=len(selected), above_limit=len(slow),
                late_before_dispatch=sum(lag > limit for _, lag, _ in slow),
                slow_after_dispatch=sum(total - lag > limit for _, lag, total in slow),
                dispatch_p99_ms=bench.pct([lag for _, lag, _ in selected], 99),
                subsequent_p99_ms=bench.pct([total - lag for _, lag, total in selected], 99),
                total_p99_ms=bench.pct([total for _, _, total in selected], 99),
                seconds_affected=len({i // rate for i, _, _ in slow}))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    path = parser.parse_args().report
    with (gzip.open if path.suffix == ".gz" else open)(path, "rt") as source:
        print(json.dumps(inspect(json.load(source)), indent=2))
