#!/usr/bin/env python3
"""Read-only sidecar for the 72h soak. Start with the log offset of this run."""
import argparse
import json
import time
from collections import Counter
from pathlib import Path

from ga_multinode_dataplane import api_json
from ga_multinode_scale import CONTROL_PLANES, NODES


def sample(wal, previous):
    size = wal.stat().st_size if wal.exists() else 0
    row = {"time": int(time.time()), "wal_bytes": size, "wal_delta": size - previous}
    try:
        nodes = api_json("/api/v1/nodes")["items"]
        pods = api_json("/api/v1/namespaces/default/pods")["items"]
        members = sorted(m["name"] for m in api_json("/db/info")["members"])
        ready = sorted(n["metadata"]["name"] for n in nodes if any(
            c["type"] == "Ready" and c["status"] == "True"
            for c in n["status"]["conditions"]))
        cohort = [p for p in pods if p["metadata"].get("labels", {}).get("app") == "soak-multinode"]
        distribution = Counter(p["spec"].get("nodeName", "") for p in cohort)
        phases = Counter(p.get("status", {}).get("phase", "") for p in cohort)
        row.update(ready=ready, members=members, node_counts=distribution, phases=phases,
                   abnormal=ready != NODES or members != sorted(CONTROL_PLANES) or bool(phases["Failed"]))
    except Exception as error:
        row.update(abnormal=True, error=str(error))
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("wal", type=Path)
    parser.add_argument("--offset", type=int, required=True)
    args = parser.parse_args()
    previous = args.wal.stat().st_size if args.wal.exists() else 0
    with args.log.open() as log:
        log.seek(args.offset)
        while True:
            row = sample(args.wal, previous)
            previous = row["wal_bytes"]
            done = False
            while True:
                pos = log.tell()
                line = log.readline()
                if not line.endswith("\n"):
                    log.seek(pos)
                    break
                try:
                    report = json.loads(line)
                except json.JSONDecodeError:
                    row.update(abnormal=True, diagnostic=line.strip())
                    done = True
                    break
                row["report"] = report
                if "node_counts" in report:
                    row["abnormal"] |= (report["node_counts"] != dict.fromkeys(NODES, 4)
                                        or report["ready_nodes"] != 4 or report["raft_members"] != 3)
                if "interrupted" in report:
                    done = True
                    row["abnormal"] |= (report["interrupted"] or report["seconds"] < 259200
                                        or report["remaining"] != 0 or report["integrity"] != "ok"
                                        or report["raft_members"] != 3)
            print(json.dumps(row, sort_keys=True), flush=True)
            if done:
                break
            time.sleep(60)


if __name__ == "__main__":
    main()
