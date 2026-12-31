"""Summarize completed rotations, separately from the driver's full-run verdict."""
from collections import Counter
import json
import math
from pathlib import Path


def summarize(rows, *, local=False):
    if not rows:
        raise ValueError("no completed rotations")
    result = {"cycles": len(rows), "slowest": max(rows, key=lambda row: row["through_verify_s"])}
    stages = ("delete_s", "wait_pod_absent_s", "launch_s", "verify_s")
    for key in (*stages, "through_verify_s"):
        values = sorted(row[key] for row in rows)
        if not all(math.isfinite(v) and v >= 0 for v in values):
            raise ValueError(f"invalid {key}")
        result[key] = {f"p{p}": values[math.ceil(p*len(rows)/100)-1] for p in (50, 95, 99)}
        result[key]["max"] = values[-1]
    # Use the same cycles for every stage, including ties at the cutoff.
    tail = [row for row in rows if row["through_verify_s"] >= result["through_verify_s"]["p99"]]
    result["at_or_above_p99"] = dict(
        cycles=len(tail),
        mean_s={key: round(math.fsum(row[key] for row in tail) / len(tail), 6)
                for key in (*stages, "through_verify_s")})
    if local:
        if not all(row.get("cycle") == i and "offset_s" in row for i, row in enumerate(rows, 1)):
            raise ValueError("expected consecutive local cycles")
        result["scope"] = "local"
        return result
    # The trace only retains individual requests lasting at least 0.5 s.
    # Their durations are already included in the rotation, not extra time.
    if all("slow_calls" in row for row in rows):
        durations = []
        phases = dict.fromkeys(("admission", "write_slot", "dispatch", "post_dispatch"), 0)
        measured = missing = 0
        for row in rows:
            calls = [seconds for _, method, path, seconds in row["slow_calls"]
                     if method == "POST" and path == "/k3s/reconcile"]
            if not all(type(v) in (float, int) and math.isfinite(v) and v >= .5 for v in calls):
                raise ValueError("invalid slow reconcile duration")
            durations.append(round(sum(calls), 4))
            samples = row.get("slow_reconcile_ns", [None] * len(calls))
            if not isinstance(samples, list) or len(samples) != len(calls):
                raise ValueError("unmatched slow reconcile timings")
            for duration, sample in zip(calls, samples):
                if sample is None:
                    missing += 1
                    continue
                # The client records seconds rounded to four decimal places.
                if (not isinstance(sample, dict) or sample.keys() != phases.keys()
                        or any(type(v) is not int or v < 0 for v in sample.values())
                        or sum(sample.values()) > round(duration * 1e9) + 50_000):
                    raise ValueError("invalid slow reconcile timings")
                measured += 1
                for key, value in sample.items():
                    phases[key] += value
        if measured or missing:
            result["slow_reconcile_timing"] = dict(measured=measured, missing=missing,
                                                   total_ns=phases if measured else None)
        result["slow_reconcile"] = {
            "cycles": sum(v > 0 for v in durations),
            "total_s": round(sum(durations), 4),
            "max_per_cycle_s": max(durations),
            "in_slowest_cycle_s": durations[rows.index(result["slowest"])],
        }
    result["slowest_call_per_cycle"] = dict(Counter(
        row["slow_path"].split("/mn-")[0] for row in rows))
    return result


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local", action="store_true", help="cluster_soak.py --trace output")
    parser.add_argument("paths", nargs="+")
    args = parser.parse_args()
    for arg in args.paths:
        with Path(arg).open() as trace:
            records = [json.loads(line) for line in trace if line.endswith("\n")]
        print(json.dumps({"path": arg, **summarize(records, local=args.local)}, sort_keys=True))
