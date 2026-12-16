"""Inventory upstream Ginkgo registrations. Dry runs are never test evidence."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import subprocess

from build_go_assertions import REV

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT/"tests/go_specs.jsonl"
INVENTORY_SHA256 = "7c81193aa873cc1d3d715ab73ef475b95bf17176af29655a72dfcdbe7b07b2a3"
ARCHES = {"x86_64": 62, "aarch64": 183}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def cases(report, suite, dry):
    config = report["SuiteConfig"]
    require(config["DryRun"] is dry, f"{suite}: wrong dry-run mode")
    require(report["SuiteSucceeded"] is True and not report["SuiteHasProgrammaticFocus"]
            and not report.get("SpecialSuiteFailureReasons"), f"{suite}: failed or focused suite")
    require(not any(config.get(k) for k in ("FocusStrings", "SkipStrings", "FocusFiles",
                "SkipFiles", "LabelFilter", "SemVerFilter")), f"{suite}: filtered run")
    result = {}
    for spec in report["SpecReports"]:
        if spec["LeafNodeType"] != "It":
            continue
        loc = spec["LeafNodeLocation"]
        path = Path(loc["FileName"])
        require(path.parent.parts[-3:] == ("tests", *suite.split("/")), f"{suite}: foreign test")
        key = (suite, path.name, loc["LineNumber"], *spec["ContainerHierarchyTexts"], spec["LeafNodeText"])
        require(key not in result, f"duplicate spec {key}")
        state = spec["State"]
        if not dry:
            split = suite == "docker/conformance" and spec["LeafNodeText"] in (
                "should run parallel conformance tests", "should run serial conformance tests")
            require(state == "passed" or (split and state == "skipped"), f"{key}: {state}")
            if state == "passed":
                require(spec["NumAttempts"] == 1 and spec["RunTime"] > 0, f"{key}: retried or empty")
        result[key] = state
    require(len(result) == report["PreRunStats"]["TotalSpecs"] > 0, f"{suite}: missing specs")
    return result


def inventory(upstream):
    def git(*args):
        return subprocess.check_output(["git", *args], text=True, cwd=upstream).strip()
    require(git("rev-parse", "HEAD") == REV and not git("status", "--porcelain", "-uno"),
            f"Expected unmodified Go tree at {REV}")
    suites = {p.parent for kind in ("docker", "e2e")
              for p in (upstream/"tests"/kind).rglob("*_test.go")}
    require(len(suites) == 37, "upstream package count changed")
    rows = []
    for folder in sorted(suites):
        suite = folder.relative_to(upstream/"tests").as_posix()
        report, = json.loads((folder/"inventory.json").read_text())
        rows.extend(cases(report, suite, True))
    return sorted(rows)


def baseline():
    source = BASE.read_text()
    require(hashlib.sha256(source.encode()).hexdigest() == INVENTORY_SHA256,
            "unreviewed upstream inventory change")
    rows = [tuple(json.loads(line)) for line in source.splitlines()]
    require(len(rows) == 432 and rows == sorted(set(rows)), "empty or duplicate inventory")
    return rows


def complete_suite(report, suite, rows):
    expected = {row for row in rows if row[0] == suite}
    statuses = cases(report, suite, False)
    require(statuses.keys() == expected, f"{suite}: registration mismatch")
    require(set(statuses.values()) == {"passed"}, f"{suite}: incomplete run")
    return len(statuses)


def check_installer(folder):
    # The upstream suite uses a placeholder binary. Bind its evidence to the
    # actual installer in this release, independently of the server ELF.
    inputs = (folder/"inputs.sha256").read_text().splitlines()
    require(len(inputs) == 2, f"{folder}: expected suite and installer digests")
    digest = hashlib.sha256((ROOT/"install.sh").read_bytes()).hexdigest()
    fields = inputs[1].split(maxsplit=1)
    require(len(fields) == 2 and fields[0] == digest and Path(fields[1]).name == "install.sh",
            f"{folder}: wrong installer")


def check(root, rows, run, commit):
    groups = collections.defaultdict(set)
    for row in rows:
        groups[row[0]].add(row)
    gaps = []
    for arch, machine in ARCHES.items():
        folder = root/arch
        meta = json.loads((folder/"campaign.json").read_text())
        binary = (folder/"k3s").read_bytes()
        require(binary[:6] == b"\x7fELF\x02\x01" and int.from_bytes(binary[18:20], "little") == machine,
                f"{arch}: wrong ELF")
        require(meta == dict(upstream=REV, commit=commit, run=run, arch=arch, runtime="krun",
                             sha256=hashlib.sha256(binary).hexdigest()), f"{arch}: wrong campaign")
        total = 0
        for suite, expected in groups.items():
            reports = sorted((folder/suite).glob("*.json"))
            if reports and suite == "docker/selinux":
                check_installer(folder/suite)
            passed = set()
            for path in reports:
                report, = json.loads(path.read_text())
                statuses = cases(report, suite, False)
                require(statuses.keys() == expected, f"{path}: registration mismatch")
                # Upstream conformance intentionally splits serial and parallel runs.
                # A skip alone never earns credit. Do not union across architectures.
                passed.update(k for k, v in statuses.items() if v == "passed")
            total += len(passed)
            if passed != expected:
                gaps.append(f"{arch}/{suite}: {len(expected-passed)} missing or skipped")
        print(f"{arch} {total}/{len(rows)} upstream Ginkgo cases with passing evidence")
    require(not gaps, "\n".join(gaps))


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    mode = cli.add_mutually_exclusive_group(required=True)
    mode.add_argument("--discover", type=Path)
    mode.add_argument("--check", type=Path)
    mode.add_argument("--suite-report", nargs=2, metavar=("SUITE", "REPORT"))
    mode.add_argument("--summary", action="store_true")
    cli.add_argument("--run")
    args = cli.parse_args()
    if args.discover:
        for row in inventory(args.discover):
            print(json.dumps(row, ensure_ascii=False))
        return
    rows = baseline()
    if args.suite_report:
        suite, path = args.suite_report
        report, = json.loads(Path(path).read_text())
        count = complete_suite(report, suite, rows)
        print(f"{suite}: {count}/{count} passed (single report only)")
        return
    if args.summary:
        for suite, n in sorted(collections.Counter(r[0] for r in rows).items()):
            print(suite, n)
        print(len(rows), "registrations per architecture. No execution credit.")
        return
    require(args.run and args.run.strip(), "missing run ID")
    require(not subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT), "dirty checkout")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    check(args.check, rows, args.run, commit)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError) as exc:
        raise SystemExit(f"Upstream parity incomplete: {exc}")
