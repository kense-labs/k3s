"""Collect or check two fresh, independent Linux coverage reports for one CI run."""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

import coverage_live as cov

ARCHES = {"x86_64": 62, "aarch64": 183}


def revision():
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=cov.ROOT, text=True).strip()

    if git("status", "--porcelain", "--untracked-files=normal"):
        raise SystemExit("Use a clean checkout for Linux coverage")
    return git("rev-parse", "HEAD")


def target():
    machine = platform.machine()
    triple = subprocess.check_output(["gcc", "-dumpmachine"], text=True).strip()
    if (platform.system() != "Linux" or machine not in ARCHES or
            triple.split("-")[0] != machine or "linux" not in triple.split("-")):
        raise SystemExit(f"Expected matching Linux host and GCC target, got {machine}, {triple}")
    return machine


def collect(run, commit):
    arch = target()
    output = cov.ROOT / "build" / f"coverage-linux-{arch}.json"
    if output.exists():
        raise SystemExit(f"Archive previous report first: {output}")
    for key in ("K3S_GO_ROOT", "KRUN_BIN", "KRUN_KNIX_BIN"):
        if not os.getenv(key):
            raise SystemExit(f"Missing {key}")
    raw = cov.ROOT / "build/live-coverage.json"
    if raw.exists():
        raise SystemExit(f"Archive previous report first: {raw}")
    subprocess.run([sys.executable, "-B", "tests/coverage_live.py"], cwd=cov.ROOT,
                   env=dict(os.environ, RUNS="3"), check=True)
    report = json.loads(raw.read_text())
    if revision() != commit:
        raise SystemExit("Checkout changed during coverage collection")
    report["campaign"] = dict(run=run, commit=commit, arch=arch, runs=3)
    validate(report, run, commit, arch)
    with output.open("x") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
    print(output)


def validate(report, run, commit, arch):
    if report.get("campaign") != dict(run=run, commit=commit, arch=arch, runs=3):
        raise SystemExit(f"Wrong run, commit, repetition count or architecture for {arch}")
    if report.get("elf_machine") != ARCHES[arch]:
        raise SystemExit(f"Wrong instrumented ELF architecture for {arch}")
    cov.check_full(report)
    print(arch, "live", report["live_hit"], "fault-only", report["hit"] - report["live_hit"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, help="unique shared CI run ID, including attempt")
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--collect", action="store_true")
    modes.add_argument("--check", nargs=2, type=Path, metavar=("X86_64", "AARCH64"))
    args = parser.parse_args()
    if not args.run.strip():
        parser.error("empty run ID")
    commit = revision()
    if args.collect:
        collect(args.run, commit)
    else:
        for arch, path in zip(ARCHES, args.check):
            validate(json.loads(path.read_text()), args.run, commit, arch)
        print("PASS both Linux mapped-line reports", commit, args.run)


if __name__ == "__main__":
    main()
