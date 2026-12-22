"""Compare two K compilers over the same deployment postconditions on macOS/Linux."""
import argparse
import json
from pathlib import Path
import resource
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
FUNCTION = "workload_ctx::deployment_reconcile_delta"


def measure(exe, entry, cached):
    command = [exe, "verify", entry, "--solver", "builtin", "--stats", "--json", "--only", FUNCTION]
    if not cached:
        command.append("--no-cache")
    start = resource.getrusage(resource.RUSAGE_CHILDREN)
    now = time.perf_counter()
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=180)
    elapsed = time.perf_counter() - now
    end = resource.getrusage(resource.RUSAGE_CHILDREN)
    if result.returncode:
        raise SystemExit(result.stderr + result.stdout)
    doc = json.loads(result.stdout)
    summary = doc["summary"]
    function, = doc["functions"]
    clauses = {ob["clause"] for ob in function["obligations"]
               if ob["kind"] == "ensures" and ob["tier"] == "SMT-Verified"}
    if not (doc["ok"] and doc["solver"] == "builtin" and function["name"] == FUNCTION
            and clauses == {"delta", "bounded_cleanup"} and summary["smt_verified"] == 2):
        raise SystemExit(f"Unexpected proof scope or result for {exe} {entry}")
    cpu = (end.ru_utime - start.ru_utime) + (end.ru_stime - start.ru_stime)
    return dict(ms=round(1000 * elapsed, 2), cpu_ms=round(1000 * cpu, 2),
                hits=summary["cached_hits"], assumed=summary["assumed_ffi"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    opts = parser.parse_args()
    compilers = [("before", opts.before.resolve()), ("after", opts.after.resolve())]
    for entry in ("verify_workload.k", "main.k"):
        for _, exe in compilers:
            measure(exe, entry, True)
        for trial in range(1, 6):
            for label, exe in (compilers if trial % 2 else reversed(compilers)):
                for cached in (bool(trial % 2), not bool(trial % 2)):
                    result = measure(exe, entry, cached)
                    if result["hits"] != (2 if cached else 0):
                        raise SystemExit(f"Unexpected cache hits for {label} {entry}: {result}")
                    print(json.dumps(dict(compiler=label, entry=entry, mode="warm" if cached else "no-cache",
                                          trial=trial, **result)), flush=True)


if __name__ == "__main__":
    main()
