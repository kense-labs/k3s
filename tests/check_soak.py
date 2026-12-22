"""Check the 72-hour run against its pinned binary. Exit 2 for incomplete evidence."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
from statistics import median
import sys


def verify_unit_empty(unit, membership=None, root=Path("/sys/fs/cgroup")):
    # Executed by the last process of a dedicated systemd-run service. Check
    # before systemd removes survivors, including reparented grandchildren.
    if not unit.startswith("k3s-local-soak") or "/" in unit or not unit.endswith(".service"):
        raise ValueError("expected a dedicated soak service")
    if membership is None:
        membership = Path("/proc/self/cgroup").read_text()
    paths = [line[3:] for line in membership.splitlines() if line.startswith("0::/")]
    if len(paths) != 1 or Path(paths[0]).name != unit or ".." in Path(paths[0]).parts:
        raise ValueError("wrong soak cgroup")
    group = root / paths[0].lstrip("/")
    pending = [group]
    pids = set()
    while pending:
        current = pending.pop()
        pids.update(map(int, (current/"cgroup.procs").read_text().split()))
        pending.extend(child for child in current.iterdir() if child.is_dir())
    if pids != {os.getpid()}:
        raise ValueError(f"unexpected processes in soak unit: {sorted(pids - {os.getpid()})}")


def check_stability(samples):
    """Flag sustained growth at constant replica count. RSS alone cannot prove leak freedom."""
    day = 24 * 3600
    for key in ("server_fds", "server_threads", "server_rss_kib"):
        # Split by measured time rather than row count, excluding startup and final drain.
        levels = [median(row[key] for row in samples if start <= row["seconds"] < start + day)
                  for start in (0, day, 2 * day)]
        if levels[0] < levels[1] < levels[2] or (key != "server_rss_kib" and levels[2] > levels[0]):
            raise ValueError(f"persistent growth in {key}, daily medians {levels}")


def check(folder, binary=None, *, resources=False, stability=False):
    resources = resources or stability
    expected = hashlib.sha256((folder/"k3s").read_bytes()).hexdigest()
    if binary is not None and hashlib.sha256(binary.read_bytes()).hexdigest() != expected:
        raise ValueError("soak binary differs from release candidate")
    lines = (folder/"log").read_text().splitlines()
    if any(line.startswith("Traceback ") for line in lines):
        raise ValueError("soak runner failed")
    records = [json.loads(line) for line in lines if line.startswith("{")]
    if not records:
        return "waiting for initial replicas"
    initial, *samples = records
    if not isinstance(initial,dict):
        raise ValueError("invalid initial record")
    if initial.get("sha256") != expected or initial.get("replicas") != 16:
        raise ValueError("unexpected binary or replica count")
    def validate_resources(row):
        for key in ("server_rss_kib", "server_threads", "server_fds"):
            if type(row.get(key)) is not int or row[key] <= 0:
                raise ValueError(f"invalid resource sample: {key}")

    if resources:
        validate_resources(initial)
    seconds = cycles = 0
    for i, sample in enumerate(samples):
        if (not isinstance(sample,dict) or type(sample.get("seconds")) not in (int,float)
                or not math.isfinite(sample["seconds"]) or type(sample.get("cycles")) is not int):
            raise ValueError("invalid counters")
        if sample["seconds"] < seconds or sample["cycles"] < cycles:
            raise ValueError("counter moved backwards")
        # Reporter runs every 60 seconds plus one churn cycle. Reject gaps over two intervals.
        if stability and sample["seconds"] - seconds > 120:
            raise ValueError("resource sampling gap exceeds two minutes")
        if resources and "remaining" not in sample:
            validate_resources(sample)
            if sample["cycles"] <= cycles or sample["seconds"] <= seconds:
                raise ValueError("no progress in resource sample")
        if "remaining" in sample and i != len(samples)-1:
            raise ValueError("multiple runs in log")
        seconds, cycles = sample["seconds"], sample["cycles"]
    if not samples or "remaining" not in samples[-1]:
        return f"incomplete after {seconds}s, {cycles} cycles"
    final = samples[-1]
    if (seconds < 259200 or cycles < 1 or len(samples)<2 or final.get("interrupted") is not False
            or type(final["remaining"]) is not int or final["remaining"] != 0 or final.get("integrity") != "ok"):
        raise ValueError("duration, cleanup or integrity check failed")
    if stability:
        check_stability(samples[:-1])
    return None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",nargs="?",type=Path,default=Path("build/ga/soak-72h"))
    parser.add_argument("--binary",type=Path,help="require the exact candidate executable")
    parser.add_argument("--unit", help="check remaining processes from inside the dedicated unit")
    parser.add_argument("--resources", action="store_true", help="require control-plane resource samples")
    parser.add_argument("--stability", action="store_true", help="require continuous samples and check daily medians")
    args = parser.parse_args()
    try:
        if args.unit:
            verify_unit_empty(args.unit)
        status = check(args.folder,args.binary,resources=args.resources, stability=args.stability or bool(args.unit))
    except (OSError, KeyError, ValueError, TypeError) as error:
        sys.exit(f"FAIL {error}")
    print(status or "PASS 72-hour soak")
    sys.exit(2 if status else 0)
