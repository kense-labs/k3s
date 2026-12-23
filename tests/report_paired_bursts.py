"""Recompute alternating, two-round Pod diagnostics without discarding failed pairs."""
import argparse
import json
from pathlib import Path
import re
from statistics import median

from report_pod_burst import require, summarize


def campaign(folder, builds):
    require(len(builds) == 2 and len(set(builds.values())) == 2, "need two distinct builds")
    require(all(re.fullmatch(r"\d+", label) for label in builds), "invalid trial label")
    order = [f"{rev}-{pair}" for pair in range(1, 6)
             for rev in (list(builds) if pair % 2 else reversed(builds))]
    timeline = (folder / "timeline").read_text().splitlines()
    require(timeline[-1:] == ["finished"], "unfinished campaign")
    require([line for line in timeline if re.fullmatch(r"\d+-\d+", line)] == order,
            "missing or reordered pair")
    expected = [json.loads(line) for line in timeline if line.startswith("{")]
    actual, output, owners, images = [], {}, set(), set()
    require(len(timeline) == 51, "missing clock, load or trial record")
    for index, name in enumerate(order):
        stamp, load, label = timeline[index*5:index*5+3]
        require(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", stamp)
                and len(load.split()) == 5 and label == name, "invalid trial boundary")
    for key in order:
        rev, _ = key.split("-")
        raw = (folder / ("out-" + key)).read_text().splitlines()
        require(len(raw) == 5, "incomplete two-round trial")
        images.add(raw[0])
        require(re.fullmatch(r"loaded sha256:[a-f0-9]{64} \(\d+ bytes\)", raw[0]), "image identity missing")
        rows = list(summarize(raw[1:], 100, 2, builds[rev]))
        actual.extend(json.loads(line) for line in raw[1::2])
        encoded_rows = raw[2::2]
        require(len(rows) == len(encoded_rows) == 2, "mismatched round count")
        for row, encoded in zip(rows, encoded_rows):
            run = json.loads(encoded)
            for pod in run["samples"]:
                require(pod["uid"] not in owners, "duplicate Pod across trials")
                owners.add(pod["uid"])
            for stage in ("before", "after"):
                server = run[stage]["server"]
                for metric in ("threads", "pss_kib", "fds"):
                    value = server[metric]
                    require(type(value) is int and value > 0, "invalid process measurement")
                    row[stage+"_"+metric] = value
        growth = any(delta > 0 for row in rows for delta in row["fd_delta"].values())
        status = (folder / ("status-" + key)).read_text().splitlines()
        if growth:
            require(status == ["Result=exit-code", "ExecMainStatus=1", "ActiveState=failed"] and
                    (folder / ("err-" + key)).read_text().rstrip().endswith(
                        "RuntimeError: FD count above initial level after drain"), "unexplained failure")
        else:
            require(status == ["Result=success", "ExecMainStatus=0", "ActiveState=inactive"],
                    "unexplained nonzero exit")
        output[key] = rows
    require(len(images) == 1, "guest image changed")
    require(actual == expected, "timing summaries disagree")
    base, candidate = builds
    deltas = []
    for i in range(1, 6):
        def average(rev):
            return sum(r["ready_s"] for r in output[f"{rev}-{i}"]) / 2
        deltas.append(average(candidate) - average(base))
    return dict(builds=builds, runs=output, paired_mean_delta_s=deltas,
                median_pair_delta_s=median(deltas), worst_pair_delta_s=max(deltas))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("base", help="numeric run label=SHA256")
    parser.add_argument("candidate", help="numeric run label=SHA256")
    args = parser.parse_args()
    result = campaign(args.folder, dict(pair.split("=", 1) for pair in (args.base, args.candidate)))
    print(json.dumps(result, indent=2))
    if any(v > 0 for rows in result["runs"].values() for r in rows for v in r["fd_delta"].values()):
        raise SystemExit("FD growth detected, diagnostic comparison only")
