"""Recompute a five-pair efficiency gate from original bench_efficiency JSON outputs."""
import argparse
import json
import math
from pathlib import Path
import re

from bench_efficiency import compare


def check(runs, write_every, rate=250):
    if len(runs) != 5:
        raise ValueError("need five independent pairs")
    identities = set()
    observations = set()
    results = []
    for i, run in enumerate(runs):
        rows = run["rows"]
        if list(rows) != (["go", "k"] if i % 2 == 0 else ["k", "go"]):
            raise ValueError("expected Go first in odd rounds and K first in even rounds")
        if (run["rate"], run["clients"], run["write_every"], run["seconds"],
            run["warmup"], run["p99_limit_ms"]) != (rate, 8, write_every, 60, 30, 3.5):
            raise ValueError("different workload or service objective")
        identities.add((run["arch"], run["kernel"], run["cpus"],
                        rows["k"]["sha256"], rows["go"]["sha256"]))
        for kind, row in rows.items():
            if not re.fullmatch("[a-f0-9]{64}", row["sha256"]):
                raise ValueError("invalid binary hash")
            n = rate * 60
            if row["n"] != n or row["writes"] != (n // write_every if write_every else 0):
                raise ValueError("incomplete sample")
            sample = (kind, row["cpu_s"], row["seconds"], row["pss_mib"])
            if sample in observations:
                raise ValueError("reused measurement")
            observations.add(sample)
            if not all(math.isfinite(v) and v > 0 for v in sample[1:]):
                raise ValueError("invalid resource measurement")
            for key, value in (("qps", n / row["seconds"]),
                               ("requests_per_cpu_s", n / row["cpu_s"]),
                               ("qps_per_mib", n / row["seconds"] / row["pss_mib"])):
                if not math.isclose(row[key], value, rel_tol=1e-12):
                    raise ValueError("inconsistent " + key)
        result = compare(rows, rate, 3.5)
        if any(run[key] != value for key, value in result.items()):
            raise ValueError("inconsistent gate")
        results.append(result)
    if len(identities) != 1 or rows["k"]["sha256"] == rows["go"]["sha256"]:
        raise ValueError("different environment or invalid pair")
    return all(r["both_5x"] for r in results)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--prefix", default="candidate")
    args = parser.parse_args()
    passed = True
    for label, interval in (("read", 0), ("mixed", 10)):
        files = [args.folder / f"{args.prefix}-{label}-{i}.json" for i in range(1, 6)]
        ok = check([json.loads(p.read_text()) for p in files], interval)
        print(label, "PASS" if ok else "FAIL")
        passed &= ok
    raise SystemExit(0 if passed else 1)
