"""Compare fresh managed servers. Retain failed immediate LISTs as failed trials."""
import argparse
import json
from pathlib import Path
import re
from statistics import median

from report_pod_burst import duration, require, summarize


def compare(folder, builds, *, fixed_runtime=False):
    require(len(builds) == 2 and all(re.fullmatch("[0-9]+", label) for label in builds),
            "need two runtime labels")
    base, candidate = builds
    for label, triplet in builds.items():
        require(len(triplet) == 3 and all(re.fullmatch("[0-9a-f]{64}", x) for x in triplet),
                "expected server, gateway and knix digests")
    require(builds[base][0] != builds[candidate][0] and
            (builds[base][1] == builds[candidate][1]) == fixed_runtime and
            builds[base][2] == builds[candidate][2], "wrong runtime comparison")
    order = [f"{rev}-{i}" for i in range(1, 6)
             for rev in (list(builds) if i % 2 else reversed(builds))]
    timeline = (folder/"timeline").read_text().splitlines()
    require(len(timeline) == 61 and timeline[-1] == "finished", "incomplete campaign")
    images, seen, runs = set(), set(), {}
    for i, label in enumerate(order):
        rev = label.split("-")[0]
        stamp, load, key, *files = timeline[6*i:6*i+6]
        require(key == label and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", stamp)
                and len(load.split()) == 5, "incorrect order or timestamp")
        for entry, digest, binary in zip(files, builds[rev], ("k3s","krun","knix")):
            require(entry.startswith(digest+"  ") and entry.endswith("/"+binary), "binary mismatch")
        lines = (folder/("out"+key)).read_text().splitlines()
        status = (folder/("status"+key)).read_text().splitlines()
        require(len(lines) in (3,4) and re.fullmatch(r"loaded sha256:[0-9a-f]{64} \(\d+ bytes\)",lines[0]),
                "missing guest evidence")
        images.add(lines[0])
        raw = json.loads(lines[2])
        require(raw["sha256"] == builds[rev][0], "wrong server")
        if "failed" in raw:
            require(len(lines) == 4 and raw["failed"] == "immediate Running"
                    and raw["observed"] == raw["expected"] == 100 and raw["pending"],
                    "unexpected failure")
            evidence = json.loads(lines[3])
            affected = evidence["affected"]
            require(affected and len(affected) == len(raw["pending"])
                    and evidence["inventory_count"] == 200 and abs(evidence["clock_drift_ns"]) <= 2_000_000,
                    "missing failed Pod evidence")
            require({(r["name"],r["phase"]) for r in raw["pending"]} ==
                    {(r["name"],r["api_phase"]) for r in affected.values()}, "unmatched failure")
            for uid, r in affected.items():
                require(uid and uid == r["uid"] and uid not in seen and r["api_phase"] != "Running",
                        "repeated or incorrect Pod")
                seen.add(uid)
            brief = json.loads(lines[1])
            require(duration(brief["ready_s"]) and duration(brief["accepted_s"])
                    and brief["ready_s"] >= brief["accepted_s"], "invalid failed timing")
            runs[key] = dict(passed=False, failure=raw["failed"], affected=len(affected),
                             lastReplySeconds=brief["ready_s"])
        else:
            row, = summarize(lines[1:], 100, 1, builds[rev][0])
            for sample in raw["samples"]:
                require(sample["uid"] not in seen, "replayed Pod UID")
                seen.add(sample["uid"])
            if fixed_runtime:
                for stage in ("before", "populated", "after"):
                    value = raw[stage]["server"]["pss_kib"]
                    require(type(value) is int and value > 0, "invalid server PSS")
                    row[stage+"ServerPssKiB"] = value
            passed = all(v <= 0 for v in row["fd_delta"].values())
            runs[key] = dict(passed=passed, lastReplySeconds=row["ready_s"], **row)
        if runs[key]["passed"]:
            require(status == ["Result=success","ExecMainStatus=0","ActiveState=inactive"],"unexpected exit")
        else:
            require(status[:2] == ["Result=exit-code","ExecMainStatus=1"] and len(status)==3
                    and status[2] in ("ActiveState=failed","ActiveState=deactivating"),
                    "missing failed exit")
            error = (folder/("err"+key)).read_text().rstrip()
            require(error.endswith("AssertionError" if "failed" in raw else
                                   "RuntimeError: FD count above initial level after drain"),"unexpected cause")
    require(len(images) == 1, "guest image changed")
    passed = all(row["passed"] for row in runs.values())
    result = dict(builds=builds, runs=runs, passed=passed)
    if fixed_runtime:
        result["fixedRuntime"] = True
        if passed:
            result["medianAfterDeltaKiB"] = median(
                runs[f"{candidate}-{i}"]["afterServerPssKiB"]-runs[f"{base}-{i}"]["afterServerPssKiB"]
                for i in range(1,6))
    if passed:
        result["medianPairedDeltaSeconds"] = median(
            runs[f"{candidate}-{i}"]["ready_s"]-runs[f"{base}-{i}"]["ready_s"] for i in range(1,6))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",type=Path)
    parser.add_argument("--fixed-runtime", action="store_true",
                        help="require identical krun and knix, compare server PSS")
    args = parser.parse_args()
    result = compare(args.folder,json.loads((args.folder/"builds.json").read_text()), fixed_runtime=args.fixed_runtime)
    print(json.dumps(result,indent=2))
    if not result["passed"]:
        raise SystemExit("failed runtime pair, no speedup claim")
