"""Correlate krun audit timestamps for a single Pod burst, after sampling."""
from datetime import datetime, timezone
import json
import re
import time


def clock_pair():
    before = time.monotonic_ns()
    wall = time.time_ns()
    after = time.monotonic_ns()
    if after - before > 1_000_000:
        raise ValueError("imprecise clock sample")
    return (before + after) // 2, wall


def timestamp_ns(value):
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.(\d{9})Z", value)
    if not match:
        raise ValueError("invalid audit timestamp")
    at = datetime.fromisoformat(match[1]).replace(tzinfo=timezone.utc)
    return int(at.timestamp()) * 10**9 + int(match[2])


def correlate(lines, inventory, samples, start, end):
    elapsed = end[0] - start[0]
    drift = end[1] - start[1] - elapsed
    if elapsed <= 0 or abs(drift) > 2_000_000:
        raise ValueError("clock discontinuity")
    owners = inventory["ListPodSandboxOwners"]
    containers = inventory["runtimeIds"]
    uids = {row["uid"] for row in samples}
    if (not uids or not all(uids) or len(uids) != len(samples)
            or len(owners) != len(uids) or len(containers) != len(uids)
            or {uid for _, uid in owners} != uids or {uid for uid, _ in containers} != uids):
        raise ValueError("inconsistent Pod owners")
    expected = {("RunPodSandbox", sid): uid for sid, uid in owners if sid}
    for uid, runtime_id in containers:
        if not runtime_id.startswith("krun://") or not runtime_id[7:]:
            raise ValueError("invalid container ID")
        for event in ("CreateContainer", "StartContainer"):
            expected[event, runtime_id[7:]] = uid
    if len(expected) != 3 * len(samples):
        raise ValueError("nonunique runtime IDs")
    events = {uid: {} for uid in uids}
    for line in lines:
        row = json.loads(line)
        key = row["event"], row["resource_id"]
        if key not in expected:
            continue
        item = events[expected[key]]
        if row["schema"] != "krun.audit.v1" or key[0] in item:
            raise ValueError("unexpected or duplicate event")
        item[key[0]] = timestamp_ns(row["ts"]) - start[1]
    for sample in samples:
        item = events[sample["uid"]]
        if len(item) != 3:
            raise ValueError("incomplete CRI audit")
        sandbox, create, launch = (item[key] for key in
                                   ("RunPodSandbox", "CreateContainer", "StartContainer"))
        if not 0 <= sandbox <= create <= launch <= end[1] - start[1]:
            raise ValueError("invalid CRI chronology")
        sample.update(sandbox_ns=sandbox, create_ns=create, launch_ns=launch)
    return drift
