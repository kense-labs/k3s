"""Audit a four-node 72h soak snapshot. Exit 2 means incomplete evidence."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re

from rotation_summary import summarize

CP = [f"k3s-cp-{i}" for i in range(1, 4)]
NODES = CP + ["k3s-worker-1"]
COUNTS = dict.fromkeys(NODES, 4)
ARTIFACTS = ("k3s", "cri-probe", "soak_cri.py", "krun", "knix", "knix-bootstrap")
DURATION = 72 * 3600


def require(ok, message):
    if not ok:
        raise ValueError(message)


def number(value):
    require(type(value) in (int, float) and math.isfinite(value) and value >= 0,
            f"invalid measurement {value!r}")
    return value


def unique(pairs):
    row = dict(pairs)
    require(len(row) == len(pairs), "duplicate JSON key")
    return row


def rows(path):
    with path.open() as source:
        for index, line in enumerate(source, 1):
            require(line.endswith("\n"), f"{path}:{index} truncated")
            row = json.loads(line, object_pairs_hook=unique)
            require(isinstance(row, dict) and not row.get("error"), f"{path}:{index} error")
            yield row


def service_identity(lines):
    fields = unique([line.split("=", 1) for line in lines if "=" in line])
    require(fields["NRestarts"] == "0" and re.fullmatch("[0-9a-f]{32}", fields["InvocationID"]),
            "invalid service identity or restart")
    return int(fields["MainPID"]), fields["InvocationID"]


def manifest(folder, require_service):
    lines = (folder / "manifest").read_text().splitlines()
    hashes = {}
    for line in lines:
        match = re.fullmatch(r"([a-f0-9]{64})  (.+)", line)
        if match:
            digest, path = match.groups()
            key = Path(path).name
            if key in ARTIFACTS:
                require(hashes.setdefault(key, digest) == digest, f"{folder} conflicting {key}")
    require(set(hashes) == set(ARTIFACTS), f"{folder} missing artifacts")
    identity = service_identity(lines[2:6])
    snapshot = folder / "service"
    if require_service or snapshot.exists():
        current = snapshot.read_text().splitlines()
        require("ActiveState=active" in current and identity == service_identity(current),
                f"{folder} stopped or replaced")
    return hashes, lines[1], identity[0]


def observe(folder, kind, start, end, gap, check):
    path = folder / (kind + ".jsonl")
    previous = None
    count = 0
    require((folder / (kind + ".err")).stat().st_size == 0, f"{path} observer stderr")
    for row in rows(path):
        t = number(row["time_ms"])/1000 if kind == "lease" else number(row["time"])
        if not start <= t <= end:
            continue
        require(previous is None or t > previous, f"{path} clock regression at {t}")
        require(t - (previous or start) <= gap, f"{path} sampling gap at {t}")
        require(check(row), f"{path} unhealthy at {t}")
        previous = t
        count += 1
    require(count and end - previous <= gap, f"{path} missing or stale")
    return count


def windows(trace):
    # Assign a rotation to the five-minute window in which deletion began.
    groups = {}
    for row in trace:
        offset = int((row["start"] - trace[0]["start"]) // 300) * 300
        groups.setdefault(offset, []).append(row)
    for offset, group in groups.items():
        summary = summarize(group)
        del summary["slowest"], summary["slowest_call_per_cycle"]
        yield dict(offset_s=offset, **summary)


def audit(root, expected, runtime, require_service=False):
    primary = root / "node1"
    require((primary / "errors").stat().st_size == 0, "driver stderr")
    first, *reports = rows(primary / "log")
    require(first["sha256"] == expected and first["replicas"] == 16 and
            first["topology"] == dict(control_planes=CP, worker=NODES[-1]), "wrong candidate/topology")
    complete = bool(reports and "integrity" in reports[-1])
    final = reports.pop() if complete else None
    cycles = seconds = worst = 0
    for row in [first, *reports]:
        require(row["node_counts"] == COUNTS and row["ready_nodes"] == 4 and
                row["raft_members"] == 3, "cluster degraded")
        if row is not first:
            require(row["pod_count"] == 16 and number(row["cycles"]) > cycles and
                    number(row["seconds"]) > seconds and number(row["worst_s"]) >= worst,
                    "invalid progress")
            cycles, seconds, worst = row["cycles"], row["seconds"], row["worst_s"]
    trace = list(rows(primary / "rotations.jsonl"))
    require(trace and type(cycles) is int and 0 < cycles <= len(trace), "missing rotations or progress")
    start = previous = number(trace[0]["start"])
    for i, row in enumerate(trace):
        victim = i if i < 16 else i + 15
        require(row["victim"] == f"mn-{victim:08d}" and row["pod"] == f"mn-{i+31:08d}"
                and row["node"] == NODES[i % 4] and row["errors"] == {}, f"rotation {i} failed")
        begin, finish = number(row["start"]), number(row["end"])
        require(0 <= begin - previous <= 120 and finish > begin and
                abs(finish - begin - number(row["through_verify_s"])) < 1, f"rotation {i} timing")
        previous = finish
    stats = summarize(trace)
    intervals = {w["offset_s"]: w for w in windows(trace)}
    elapsed = previous - start
    require(abs(seconds - (trace[cycles-1]["end"] - start)) <= 5 and elapsed-seconds <= 180,
            "progress and trace out of sync")
    if complete:
        require(final["integrity"] == "ok" and final["remaining"] == 0 and
                final["interrupted"] is False and final["raft_members"] == 3 and
                final["cycles"] == len(trace) and number(final["seconds"]) >= DURATION and
                elapsed >= DURATION - 2 and number(final["worst_s"]) >= worst and
                final["worst_s"] + .001 >= stats["through_verify_s"]["max"], "failed final verdict")
        worst = final["worst_s"]
    end = min(previous, start + DURATION)
    counts = {"cluster": observe(primary, "samples", start, end, 120, lambda r:
              r["abnormal"] is False and sorted(r["members"]) == CP and sorted(r["ready"]) == NODES)}
    reference = None
    commits = {}
    for i in range(1, 5):
        folder = root / f"node{i}"
        hashes, unit, pid = manifest(folder, require_service)
        if reference is None:
            reference = hashes
            bundle = b"".join(bytes.fromhex(hashes[key]) for key in ARTIFACTS[3:])
            require(hashes["k3s"] == expected and hashlib.sha256(bundle).hexdigest() == runtime,
                    "wrong binary or runtime")
        require(hashes == reference and pid > 0 and
                unit == ("k3s-rolefix-worker.service" if i == 4 else f"k3s-rolefix-cp{i}.service"),
                f"{folder} identity mismatch")
        node = counts[folder.name] = {}

        baseline = {}
        window_start = {}

        def resources(row):
            written = number(row["write_bytes"])
            require(written >= baseline.get("last", 0), f"{folder} write counter regression")
            baseline["last"] = written
            node["written_bytes"] = written - baseline.setdefault("start", written)
            for key in ("server_rss_kib", "server_fds", "server_threads"):
                value = number(row[key])
                if value == 0:
                    return False
                node["peak_" + key] = max(node.get("peak_" + key, 0), value)
            if i <= 3:
                index, applied = number(row["commit_index"]), number(row["applied"])
                digest = row["commit_hash"]
                require(re.fullmatch("[0-9a-f]{64}", digest) and
                        commits.setdefault(index, digest) == digest, f"conflicting Raft commit {index}")
                require(index >= node.get("commit_index", 0) and
                        node.get("applied", 0) <= applied <= index, f"{folder} Raft regression")
                node.update(commit_index=index, applied=applied)
                advances = index - baseline.setdefault("index", index)
                node["commits"] = advances
                if advances:
                    node["bytes_per_commit"] = round(node["written_bytes"] / advances)
                offset = int((row["time"] - start) // 300) * 300
                if offset in intervals:
                    interval = intervals[offset]
                    interval.setdefault("last_db_bytes", {})[folder.name] = number(row["db_bytes"])
                    first_index, first_bytes = window_start.setdefault(offset, (index, written))
                    if index > first_index:
                        interval.setdefault("bytes_per_commit", {})[folder.name] = round(
                            (written - first_bytes) / (index - first_index))
            return row["pid"] == pid and row["unit"] == unit and row["sha256"] == expected

        def cri(row):
            elapsed_ms = number(row["elapsed_ms"])
            node["max_cri_ms"] = max(node.get("max_cri_ms", 0), elapsed_ms)
            return row["ready"] is True and type(row["code"]) is int and row["code"] == 0 and elapsed_ms <= 20000

        def lease(row):
            remaining = number(row["remaining_ms"])
            node["min_lease_ms"] = min(node.get("min_lease_ms", remaining), remaining)
            return row["ready"] == 1 and remaining > 0 and row["expires_ms"] > row["time_ms"]

        node["resources"] = observe(folder, "resources", start, end, 120, resources)
        node["cri"] = observe(folder, "cri", start, end, 600, cri)
        if i <= 3:
            node["lease"] = observe(folder, "lease", start, end, 10, lease)
    return dict(status="PASS" if complete else "INCOMPLETE", observed_s=round(elapsed, 3),
                driver_worst_s=worst, samples=counts, artifacts=reference, rotations=stats, windows=list(intervals.values()))


def apply_slo(result, limits):
    # Nearest-rank percentiles cover deletion through verification. For the
    # ceiling include driver overhead and any completed but unreported cycles.
    keys = ("p95_s", "p99_s", "max_s")
    require(isinstance(limits, dict) and set(limits) == set(keys), "expected p95_s, p99_s, max_s")
    p95, p99, maximum = (number(limits[k]) for k in keys)
    require(0 < p95 <= p99 <= maximum, "unordered latency limits")
    trace = result["rotations"]["through_verify_s"]
    observed = dict(p95_s=trace["p95"], p99_s=trace["p99"],
                    max_s=max(trace["max"], result["driver_worst_s"]))
    exceeded = [k for k in keys if observed[k] > limits[k]]
    violations = []
    for window in result["windows"]:
        values = window["through_verify_s"]
        over = [key for key in keys if values[key[:-2]] > limits[key]]
        if over:
            violations.append(dict(offset_s=window["offset_s"], exceeded=over))
    result["slo"] = dict(limits=limits, observed=observed, exceeded=exceeded,
                         windows_exceeded=violations)
    # Percentiles can change before completion. Preserve the incomplete status.
    if result["status"] == "PASS" and (exceeded or violations):
        result["status"] = "FAIL"
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--runtime", required=True)
    parser.add_argument("--require-service", action="store_true",
                        help="require live systemd invocation evidence for every node")
    parser.add_argument("--slo", type=Path, help="approved Pod rotation limits in seconds (JSON)")
    args = parser.parse_args()
    try:
        result = audit(args.root, args.sha256, args.runtime, args.require_service or args.slo is not None)
        if args.slo is not None:
            apply_slo(result, json.loads(args.slo.read_text(), object_pairs_hook=unique))
    except (ValueError, OSError, KeyError, IndexError, TypeError, OverflowError) as exc:
        print(json.dumps(dict(status="FAIL", reason=str(exc))))
        raise SystemExit(1)
    print(json.dumps(result, allow_nan=False))
    if result["status"] == "FAIL":
        raise SystemExit(1)
    raise SystemExit(0 if result["status"] == "PASS" else 2)
