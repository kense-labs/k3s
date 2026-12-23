"""Recompute Pod diagnostics. Never certify a Sandbox controller or WarmPool run."""
import argparse
import json
import math
from pathlib import Path
import re


def require(ok, message):
    if not ok:
        raise ValueError(message)


def duration(v):
    return type(v) in (int,float) and math.isfinite(v) and v >= 0


def summarize(lines, count, rounds, digest):
    require(re.fullmatch("[0-9a-f]{64}",digest), "invalid binary digest")
    require(1 <= count <= 100 and 1 <= rounds <= 5, "out of range")
    data = [json.loads(line) for line in lines]
    require(len(data) == 2*rounds, "incomplete campaign")
    owners = set()
    for i in range(rounds):
        brief, run = data[2*i:2*i+2]
        require(run["sha256"] == digest and run["round"] == i+1 and run["n"] == count
                and run["scope"] == "parallel Pod POST to unique HTTP reply", "wrong build or scope")
        require(type(run["clock_drift_ns"]) is int and abs(run["clock_drift_ns"]) <= 2_000_000,
                "clock discontinuity")
        rows = sorted(run["samples"],key=lambda r:r["sandbox_ns"])
        require(len(rows) == count and {r["name"] for r in rows} == {f"guest-{j}" for j in range(count)},
                "wrong guest set")
        for r in rows:
            require(isinstance(r["uid"],str) and r["uid"] and r["uid"] not in owners, "repeated Pod UID")
            owners.add(r["uid"])
            require(duration(r["accepted_s"]) and duration(r["reply_s"])
                    and r["accepted_s"] <= r["reply_s"], "invalid request timing")
            a,b,c = (r[k] for k in ("sandbox_ns","create_ns","launch_ns"))
            require(all(type(v) is int for v in (a,b,c)) and 0 <= a <= b <= c, "invalid CRI timestamps")
        accepted = max(r["accepted_s"] for r in rows)
        ready = max(r["reply_s"] for r in rows)
        require(brief == dict(accepted_s=accepted,ready_s=ready) and run["ready_s"] == ready,
                "inconsistent request summary")
        require(duration(run["drain_s"]), "invalid drain")
        workload = sum(v["pss_kib"] for k,v in run["populated"].items() if k not in ("server","gateway"))
        require(workload > 0 and run["pss_mib_per_pod"] == workload/1024/count, "inconsistent PSS")
        growth = {}
        for who in ("server","gateway"):
            for key in ("before","populated","after"):
                record = run[key][who]
                require(all(type(v) is int and v >= 0 for v in record["fd_types"].values())
                        and record["fds"] == sum(record["fd_types"].values()), "inconsistent FD count")
            growth[who] = run["after"][who]["fds"] - run["before"][who]["fds"]
        gaps = [b["sandbox_ns"]-a["launch_ns"] for a,b in zip(rows,rows[1:])]
        # The audit event follows persistence, not process creation. Compare
        # only observed timestamps. The 3 ms margin covers the clock sampling
        # and drift tolerances, but cannot rule out transient wall clock steps.
        leads = [r["launch_ns"] - round(r["reply_s"]*1e9) for r in rows]
        yield dict(reply_before_audit_over_3ms=sum(v > 3_000_000 for v in leads),
                   max_reply_lead_ns=max(0, max(leads)),
                   round=i+1, accepted_s=accepted, ready_s=ready,
                   sandbox_to_create_sum_s=sum(r["create_ns"]-r["sandbox_ns"] for r in rows)/1e9,
                   create_to_launch_sum_s=sum(r["launch_ns"]-r["create_ns"] for r in rows)/1e9,
                   overlapping_neighbors=sum(g < 0 for g in gaps), drain_s=run["drain_s"],
                   pss_mib_per_pod=workload/1024/count, fd_delta=growth)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path",type=Path)
    parser.add_argument("sha256")
    parser.add_argument("--count",type=int,default=100)
    parser.add_argument("--rounds",type=int,default=2)
    args = parser.parse_args()
    with args.path.open() as fp:
        result = list(summarize(fp,args.count,args.rounds,args.sha256))
    print(json.dumps(result,indent=2))
    if any(delta > 0 for row in result for delta in row["fd_delta"].values()):
        raise SystemExit("FD count above initial level after drain")
