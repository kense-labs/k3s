"""Reconcile monotonic server intervals with a traced 250 QPS ConfigMap mix."""
import argparse
from bisect import bisect_left
from collections import Counter
import gzip
import json
from pathlib import Path

from bench_efficiency import timeline
from bench_vs_go_k3s import pct


STAGES = ("dispatch_lag", "before_router", "router_before_command", "before_begin",
          "begin", "transaction", "commit", "after_commit", "router_after_command", "after_router")


def analyze(row, events, *, commit_waits=False, header=False, frames=False):
    header = header or frames
    files = {}
    labels = ("sync", "off_cpu", "header_sync") if header else ("sync", "off_cpu")
    if next(events, "").strip() != "ready":
        raise ValueError("probe not ready")
    intervals = []
    keys = {}
    waits = {}
    for line in events:
        if not line.strip():
            if any(rest.strip() for rest in events):
                raise ValueError("unexpected gap in event stream")
            break
        if frames and line.startswith("file "):
            tid, entry, frame, same_fd, after_header = map(int, line.split()[1:])
            if frame < 0 or same_fd not in (0,1) or after_header not in (0,1):
                raise ValueError("invalid file event")
            files.setdefault((tid, entry), []).append((frame, same_fd, after_header))
            continue
        if (header or commit_waits) and line.startswith("aux "):
            tid, entry, *sample = map(int, line.split()[1:])
            if len(sample) != len(labels) or (header and sample[2] > sample[0]):
                raise ValueError("invalid sync accounting")
            if (tid, entry) in waits or min(sample) < 0:
                raise ValueError("invalid commit sample")
            waits[tid, entry] = sample
            continue
        tid, *stamps = map(int, line.split())
        if tid <= 0 or len(stamps) != 8 or min(stamps) <= 0 or stamps != sorted(stamps):
            raise ValueError("invalid server interval")
        key = tid, stamps[0]
        if key in keys or stamps[-1] == stamps[0]:
            raise ValueError("duplicate or empty server interval")
        keys[key] = stamps
        intervals.append((stamps, key))
    intervals.sort()
    if header or commit_waits:
        if waits.keys() != keys.keys():
            raise ValueError("incomplete commit samples")
        for key, stamps in keys.items():
            if max(waits[key]) > stamps[5] - stamps[4]:
                raise ValueError("wait exceeds commit")
    if frames:
        if files.keys() != {k for k,v in waits.items() if v[0]}:
            raise ValueError("missing sync event")
        for key, calls in files.items():
            if bool(waits[key][2]) != any(h for _,_,h in calls):
                raise ValueError("header sync mismatch")
    ordered_keys = [key for _, key in intervals]
    intervals = [stamps for stamps, _ in intervals]
    # One seed, 750 warmup writes, then exactly 1500 measured writes.
    if len(intervals) != 2251 or (row["n"], row["writes"]) != (15000, 1500):
        raise ValueError("incomplete write population")
    start = row["sample_start_mono_ns"]
    entries = [s[0] for s in intervals]
    if bisect_left(entries, start) != 751 or max(s[-1] for s in intervals[:751]) >= start:
        raise ValueError("wrong warmup boundary")
    points = timeline(((i,*p) for i,p in enumerate(row["dispatch_and_total_ms"])), 15000)
    # A slow request can enclose a faster write from another client. Assign
    # forced edges first, refusing traces with multiple possible assignments.
    pending = {}
    matched = {}
    used = set()
    durations = []
    totals = []
    for i in range(9, 15000, 10):
        lag, total = points[i]
        due = start + i * 4_000_000
        sent, done = (due + round(ms * 1e6) for ms in (lag,total))
        candidates = [j for j in range(bisect_left(entries, sent), bisect_left(entries, done))
                      if intervals[j][-1] <= done]
        pending[i] = set(candidates)
    while pending:
        previous = len(pending)
        for i, options in list(pending.items()):
            options.difference_update(used)
            if not options:
                raise ValueError(f"missing server interval for request {i}")
            if len(options) == 1:
                j, = options
                used.add(j)
                matched[i] = j
                del pending[i]
        if len(pending) == previous:
            raise ValueError("ambiguous client/server timing")
    for i,j in matched.items():
        lag, total = points[i]
        due = start + i * 4_000_000
        sent, done = (due + round(ms * 1e6) for ms in (lag,total))
        marks = [due, sent, *intervals[j], done]
        durations.append([(b-a)/1e6 for a,b in zip(marks,marks[1:])])
        totals.append(total)
    if used != set(range(751,2251)) or pct(totals, 99) != row["write_p99_ms"]:
        raise ValueError("missing write or inconsistent P99")
    slow = [values for values, total in zip(durations, totals) if total > 3.5]
    largest = Counter(STAGES[v.index(max(v))] for v in slow)
    if any(len(v) != len(STAGES) for v in durations):
        raise ValueError("stage count mismatch")
    result = dict(n=len(durations), p99_ms=pct(totals,99), above_limit=len(slow),
                largest_stage_when_slow=dict(largest),
                stages={label:dict(p50_ms=pct(col,50),p99_ms=pct(col,99),max_ms=max(col),
                                   above_limit=sum(x>3.5 for x in col))
                        for label,col in zip(STAGES,zip(*durations))})
    if header or commit_waits:
        commits = [v[STAGES.index("commit")] for v in durations]
        result["commit_waits"] = {}
        for pos, label in enumerate(labels):
            samples = [waits[ordered_keys[j]][pos]/1e6 for j in matched.values()]
            result["commit_waits"][label] = dict(
                observed=sum(x > 0 for x in samples), max_ms=max(samples),
                slow_commits_with_wait=sum(c > 3.5 and x > 0 for c,x in zip(commits,samples)),
                slow_commits_majority=sum(c > 3.5 and x > c/2 for c,x in zip(commits,samples)))
    if frames:
        slow = [files.get(ordered_keys[j], []) for j,c in zip(matched.values(),commits)
                if c > 3.5]
        result["slow_commit_files"] = slow
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--commit-waits", action="store_true")
    parser.add_argument("--header", action="store_true")
    parser.add_argument("--frames", action="store_true")
    args = parser.parse_args()
    d = args.directory
    with gzip.open(d/"report.json.gz","rt") as report, gzip.open(d/"events.txt.gz","rt") as events:
        print(json.dumps(analyze(json.load(report),events,commit_waits=args.commit_waits,header=args.header,frames=args.frames),indent=2))
