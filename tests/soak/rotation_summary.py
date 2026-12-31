"""Summarize completed rotations, separately from the driver's full-run verdict."""
from collections import Counter
import json
import math
from pathlib import Path
import sys


def summarize(rows):
    if not rows:
        raise ValueError("no completed rotations")
    result = {"cycles": len(rows), "slowest": max(rows, key=lambda row: row["through_verify_s"])}
    for key in ("delete_s", "wait_pod_absent_s", "launch_s", "verify_s", "through_verify_s"):
        values = sorted(row[key] for row in rows)
        if not all(math.isfinite(v) and v >= 0 for v in values):
            raise ValueError(f"invalid {key}")
        result[key] = {f"p{p}": values[math.ceil(p*len(rows)/100)-1] for p in (50, 95, 99)}
        result[key]["max"] = values[-1]
    result["slowest_call_per_cycle"] = dict(Counter(
        row["slow_path"].split("/mn-")[0] for row in rows))
    return result


if __name__ == "__main__":
    for arg in sys.argv[1:]:
        with Path(arg).open() as trace:
            records = [json.loads(line) for line in trace if line.endswith("\n")]
        print(json.dumps({"path": arg, **summarize(records)}, sort_keys=True))
