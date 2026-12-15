"""Attribute managed end-to-end coverage without overwriting the server gate."""
from collections import Counter
import gzip
import json
from pathlib import Path
import platform

from coverage_live import ROOT, validate

# Global initializers can produce positive line counters even in cli.k when
# none of its functions were compiled. Require matching function entry counts.
TARGETS = {
    "src/application/kubelet_service.k": [("start_scheduled_pod_checked", "fn start_scheduled_pod_checked(")],
    "src/infrastructure/cri_runtime.k": [
        ("start_pinned_pod", "fn start_pinned_pod("),
        ("container_logs_pinned", "fn container_logs(rt: const RuntimeClient&, cid: const u8[:], expected_uid: const u8[:], node: const u8[:], out: u8[>..]&, expected_image:"),
    ],
    "src/domain/runtime_ctx.k": [("pinned_image", "fn pinned_image(")],
}


def read_counts():
    calls, lines = Counter(), Counter()
    if platform.system() == "Linux":
        with gzip.open("worker.gcov.json.gz") as stream:
            for entry in json.load(stream)["files"]:
                path = Path(entry["file"]).resolve()
                for fn in entry["functions"]:
                    calls[path,fn["start_line"]] += fn["execution_count"]
                for row in entry["lines"]:
                    lines[path,row["line_number"]] += row["count"]
    else:
        path = None
        for row in Path("worker.c.gcov").read_text().splitlines():
            if row.startswith("file:"):
                path = Path(row[5:]).resolve()
            elif path and row.startswith(("lcount:", "function:")):
                number, value, *_ = row.partition(":")[2].split(",")
                counts = calls if row.startswith("function:") else lines
                counts[path,int(number)] += int(value)
    return calls, lines


def compare(baseline, calls, lines):
    missed = validate(baseline)
    extra = {}
    for name, functions in TARGETS.items():
        path = ROOT/name
        source = path.read_text().splitlines()
        details = {}
        for label, prefix in functions:
            start, = [n for n,s in enumerate(source,1) if s.startswith(prefix)]
            end = source.index("}",start)+1
            if calls[path,start] <= 0:
                raise SystemExit("Missing function coverage for "+label)
            mapped = sorted(n for (f,n),c in lines.items() if f == path and start <= n <= end)
            hit = [n for n in mapped if lines[path,n] > 0]
            details[label] = dict(calls=calls[path,start], hit=len(hit), total=len(mapped), lines=hit)
            print(name, label, "calls", calls[path,start], "hit", len(hit), "/", len(mapped), "lines", hit)
        extra[name] = dict(sha256=baseline["files"][name]["sha256"], functions=details)
    covered = sum(fn["hit"] for f in extra.values() for fn in f["functions"].values())
    return dict(system=platform.system(), machine=platform.machine(),
                suites=["managed_e2e", "managed_identity_e2e"], server_missed=missed,
                covered=covered, files=extra)


if __name__ == "__main__":
    report = compare(json.loads((ROOT/"build/live-coverage.json").read_text()), *read_counts())
    (ROOT/"build/managed-coverage.json").write_text(json.dumps(report,indent=2)+"\n")
