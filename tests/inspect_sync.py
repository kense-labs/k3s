"""Correlate request intervals with fsync/fdatasync in a diagnostic process tree.

Overlap establishes timing only. It does not identify the file, prove causation,
or imply that a write is durable. Concurrent calls count once per nanosecond.
"""
import argparse
import gzip
import json
import re
from pathlib import Path

from inspect_latency import inspect

EVENT = re.compile(r"\s*(\d+)\s+(\d+)\.(\d{9}):\s+syscalls:sys_(enter|exit)_(f(?:data)?sync):\s+(.+)")


def intervals(lines):
    pending = {}
    spans = []
    for line in lines:
        match = EVENT.fullmatch(line.rstrip())
        if not match:
            raise ValueError("unexpected perf event")
        tid, seconds, nanos, action, call, value = match.groups()
        stamp = int(seconds) * 10**9 + int(nanos)
        if action == "enter":
            if tid in pending or not value.startswith("fd:"):
                raise ValueError("invalid sync entry")
            pending[tid] = call, stamp
        else:
            kind, begin = pending.pop(tid, (None, None))
            if kind != call or stamp < begin or int(value, 0) != 0:
                raise ValueError("unmatched or failed sync")
            spans.append((begin, stamp))
    if pending or not spans:
        raise ValueError("incomplete sync trace")
    return sorted(spans)


def overlap(points, start, rate, every, limit, spans):
    merged = []
    for left, right in spans:
        if merged and left <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], right)
        else:
            merged.append([left, right])
    result = {}
    for label in ("read", "write"):
        count = slow = concurrent = slow_concurrent = slow_majority = 0
        index = 0
        for i, (delay, elapsed) in enumerate(points):
            if ((i+1) % every == 0) != (label == "write"):
                continue
            count += 1
            due = start + round(i * 10**9 / rate)
            begin = due + round(delay * 10**6)
            end = due + round(elapsed * 10**6)
            # Due times are ordered, but dispatch can be delayed out of order.
            while index < len(merged) and merged[index][1] <= due:
                index += 1
            covered = 0
            for j in range(index, len(merged)):
                left, right = merged[j]
                if left >= end:
                    break
                covered += max(0, min(end, right) - max(begin, left))
            concurrent += covered > 0
            if elapsed > limit:
                slow += 1
                slow_concurrent += covered > 0
                slow_majority += 2 * covered > end - due
        result[label] = dict(n=count, overlapping=concurrent, slow=slow,
                             slow_overlapping=slow_concurrent, slow_majority=slow_majority)
    return result


def correlate(report, lines):
    inspect(report)
    spans = intervals(lines)
    result = {}
    if report["write_every"] <= 0:
        raise ValueError("mixed workload required")
    last = 0
    for kind, row in report["rows"].items():
        start = row["sample_start_mono_ns"]
        if type(start) is not int or start <= last:
            raise ValueError("invalid measurement clock")
        points = row["dispatch_and_total_ms"]
        last = start + max(round(i*10**9/report["rate"] + total*10**6)
                           for i, (_, total) in enumerate(points))
        selected = [(a, b) for a, b in spans if a < last and b > start]
        if not selected:
            raise ValueError("missing sync evidence in sample")
        result[kind] = dict(calls=len(selected), **overlap(
            points, start, report["rate"], report["write_every"], report["p99_limit_ms"], selected))
    return result


def read(path):
    return (gzip.open if path.suffix == ".gz" else open)(path, "rt")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("events", type=Path)
    args = parser.parse_args()
    with read(args.report) as report, read(args.events) as events:
        print(json.dumps(correlate(json.load(report), events), indent=2))
