"""Check a single unfiltered v1.37.3 Conformance run from a trusted runner."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "tests/conformance-v1.37.3.txt"
# registry.k8s.io/conformance:v1.37.3 --list-tests, sorted [Conformance] names
INDEX = "sha256:538e0c8a9a07739b9f5de902c512f7cc49d6bda94c7dd2f3ce72179cdd170a8f"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def inventory():
    require(digest(INVENTORY) == "6dd5298020fe708ea64cb4b8c03147b028beb0169710528f6eded8b843b6454e",
            "official inventory changed")
    names = set(INVENTORY.read_text().splitlines())
    require(len(names) == 462 and sum("[Serial]" in n for n in names) == 29, "wrong inventory")
    return names


def check_xml(root):
    names = inventory()
    suites = root.findall("testsuite")
    require(root.tag == "testsuites" and len(suites) == 1, "expected one Ginkgo suite")
    suite = suites[0]
    require(suite.get("name") == "Kubernetes e2e suite", "wrong suite")
    for node in (root, suite):
        require(node.get("failures") == node.get("errors") == "0", "suite failed")
    props = {}
    for prop in suite.findall("properties/property"):
        key = prop.get("name")
        require(key not in props, f"duplicate property {key}")
        props[key] = prop.get("value")
    for key, value in {"DryRun": "false", "SuiteSucceeded": "true", "FlakeAttempts": "0",
                       "SuiteHasProgrammaticFocus": "false", "FocusStrings": r"\[Conformance\]",
                       "SkipStrings": "", "SkipFiles": "", "FocusFiles": "", "LabelFilter": ""}.items():
        require(props.get(key) == value, f"unexpected or missing {key}")
    seen = set()
    for case in suite.findall("testcase"):
        label = case.attrib["name"]
        require(case.find("failure") is None and case.find("error") is None, label)
        if "[Conformance]" not in label:
            continue
        name = label.removeprefix("[It] ")
        require(label.startswith("[It] ") and name in names and name not in seen, label)
        require(case.get("status") == "passed" and case.find("skipped") is None, label)
        duration = float(case.attrib["time"])
        require(math.isfinite(duration) and duration > 0, f"invalid duration {label}")
        seen.add(name)
    require(seen == names, f"missing {len(names - seen)} specs")


def check(folder, binary, commit, arch, run):
    report = folder / "junit_01.xml"
    log = folder / "e2e.log"
    meta = json.loads((folder / "campaign.json").read_text())
    require(re.fullmatch("[0-9a-f]{40}", commit) and run.strip(), "invalid campaign")
    elf = binary.read_bytes()[:20]
    require(elf[:6] == b"\x7fELF\x02\x01" and
            int.from_bytes(elf[18:20], "little") == {"aarch64": 183, "x86_64": 62}[arch],
            "invalid Linux candidate architecture")
    expected = dict(commit=commit, arch=arch, run=run, image=INDEX, sha256=digest(binary),
                    junit_sha256=digest(report), log_sha256=digest(log))
    require(meta == expected, "campaign identity or digest mismatch")
    output = re.sub(r"\x1b\[[0-9;]*m", "", log.read_text(errors="replace"))
    require(re.findall(r"Ran (\d+) of (\d+) Specs", output) == [("462", "3206")] and
            re.search(r"SUCCESS!.*462 Passed.*0 Failed.*0 Pending", output), "incomplete log")
    check_xml(ET.parse(report).getroot())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--arch", required=True, choices=["aarch64", "x86_64"])
    parser.add_argument("--run", required=True)
    try:
        check(**vars(parser.parse_args()))
    except (ValueError, OSError, KeyError, ET.ParseError) as exc:
        raise SystemExit(f"FAIL {exc}")
    print("PASS single-run v1.37.3 Conformance evidence 462/462")
