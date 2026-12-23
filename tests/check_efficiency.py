"""Recompute a five-pair efficiency gate from original bench_efficiency JSON outputs."""
import argparse
import json
import math
from pathlib import Path
import re

from bench_efficiency import compare


def identity(run):
    return (run["arch"], run["kernel"], run["cpus"],
            run["rows"]["k"]["sha256"], run["rows"]["go"]["sha256"],
            run.get("audit_both"), "audit_counts" in run["rows"]["k"])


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
        if "audit_both" in run and type(run["audit_both"]) is not bool:
            raise ValueError("invalid audit mode")
        identities.add(identity(run))
        for kind, row in rows.items():
            if "dispatch_and_total_ms" in row:
                raise ValueError("diagnostic runs cannot qualify")
            if not re.fullmatch("[a-f0-9]{64}", row["sha256"]):
                raise ValueError("invalid binary hash")
            n = rate * 60
            if row["n"] != n or row["writes"] != (n // write_every if write_every else 0):
                raise ValueError("incomplete sample")
            expected_audit = kind == "k" or run.get("audit_both",False)
            if "audit_both" in run or "audit_counts" in row:
                if expected_audit != ("audit_counts" in row):
                    raise ValueError("missing or unexpected audit counts")
                if expected_audit:
                    counts = row["audit_counts"]
                    if (counts != {"GET":n-row["writes"],"POST":row["writes"]}
                            or any(type(x) is not int for x in counts.values())):
                        raise ValueError("inconsistent audit counts")
            sample = (kind, row["cpu_s"], row["seconds"], row["pss_mib"])
            if sample in observations:
                raise ValueError("reused measurement")
            observations.add(sample)
            if not all(math.isfinite(v) and v > 0 for v in sample[1:]):
                raise ValueError("invalid resource measurement")
            if not (row["pss_mib"] <= row["peak_pss_mib"] < math.inf and
                    0 < row["p99_ms"] <= row["p999_ms"] <= row["max_ms"] < math.inf and
                    0 <= row["write_p99_ms"] <= row["max_ms"] and
                    bool(row["write_p99_ms"]) == bool(write_every)):
                raise ValueError("inconsistent peak or latency measurement")
            for key, value in (("qps", n / row["seconds"]),
                               ("requests_per_cpu_s", n / row["cpu_s"]),
                               ("qps_per_mib", n / row["seconds"] / row["pss_mib"])):
                if not math.isclose(row[key], value, rel_tol=1e-12):
                    raise ValueError("inconsistent " + key)
        result = compare(rows, rate, 3.5)
        if (any(run[key] != value for key, value in result.items()) or
                ("ratios" in run) != result["slo_met"]):
            raise ValueError("inconsistent gate")
        results.append(result)
    if len(identities) != 1 or rows["k"]["sha256"] == rows["go"]["sha256"]:
        raise ValueError("different environment or invalid pair")
    return all(r["both_5x"] for r in results)


def check_series(read, mixed):
    results = (check(read, 0), check(mixed, 10))
    if identity(read[0]) != identity(mixed[0]):
        raise ValueError("read and mixed must use the same environment and binaries")
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--prefix", default="candidate")
    parser.add_argument("--audit-both", action="store_true",
                        help="require a separate two-sided audit campaign")
    args = parser.parse_args()
    series = []
    for label in ("read", "mixed"):
        files = [args.folder / f"{args.prefix}-{label}-{i}.json" for i in range(1, 6)]
        series.append([json.loads(p.read_text()) for p in files])
    if any(run.get("audit_both",False) is not args.audit_both for runs in series for run in runs):
        raise SystemExit("audit mode mismatch")
    results = check_series(*series)
    for label, ok in zip(("read", "mixed"), results):
        print(label, "PASS" if ok else "FAIL")
    raise SystemExit(0 if all(results) else 1)
