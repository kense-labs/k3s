"""Check the 72-hour run against its pinned binary. Exit 2 for incomplete evidence."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import sys


def check(folder, binary=None):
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
    seconds = cycles = 0
    for i, sample in enumerate(samples):
        if (not isinstance(sample,dict) or type(sample.get("seconds")) not in (int,float)
                or not math.isfinite(sample["seconds"]) or type(sample.get("cycles")) is not int):
            raise ValueError("invalid counters")
        if sample["seconds"] < seconds or sample["cycles"] < cycles:
            raise ValueError("counter moved backwards")
        if "remaining" in sample and i != len(samples)-1:
            raise ValueError("multiple runs in log")
        seconds, cycles = sample["seconds"], sample["cycles"]
    if not samples or "remaining" not in samples[-1]:
        return f"incomplete after {seconds}s, {cycles} cycles"
    final = samples[-1]
    if (seconds < 259200 or cycles < 1 or len(samples)<2 or final.get("interrupted") is not False
            or type(final["remaining"]) is not int or final["remaining"] != 0 or final.get("integrity") != "ok"):
        raise ValueError("duration, cleanup or integrity check failed")
    return None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",nargs="?",type=Path,default=Path("build/ga/soak-72h"))
    parser.add_argument("--binary",type=Path,help="require the exact candidate executable")
    args = parser.parse_args()
    try:
        status = check(args.folder,args.binary)
    except (OSError, KeyError, ValueError, TypeError) as error:
        sys.exit(f"FAIL {error}")
    print(status or "PASS 72-hour soak")
    sys.exit(2 if status else 0)
