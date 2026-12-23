"""Decompose ConfigMap create latency in an isolated diagnostic run."""
import argparse
import json
import math
from pathlib import Path
from types import SimpleNamespace

from bench_efficiency import bench, measure

PARAMS = dict(rate=250, clients=8, seconds=60, warmup=30, write_every=10, trace_latency=True)
ACCESS = ("identity", "namespace", "audit")
FRONT = ("routing", "access", "quota", "admission")
PHASES = ("begin", "revision", "publish", "commit", "command")


def unique_assignment(options, count):
    """Accept only a forced bijection. Never break ties by arrival order."""
    if len(options) != count:
        raise ValueError("missing write")
    remaining = {i:set(choices) for i,choices in enumerate(options)}
    assigned = {}
    while remaining:
        forced = {i:next(iter(c)) for i,c in remaining.items() if len(c)==1}
        used = set(forced.values())
        if not forced or len(used)!=len(forced) or any(not c for c in remaining.values()):
            raise ValueError("ambiguous or repeated write")
        assigned.update(forced)
        remaining = {i:c-used for i,c in remaining.items() if i not in forced}
    if set(assigned.values()) != set(range(count)):
        raise ValueError("incomplete assignment")
    return assigned


def summarize(row, events, params=PARAMS, *, front=False, access_detail=False):
    expected = PHASES + FRONT if front else PHASES
    if access_detail:
        if not front:
            raise ValueError("missing router instrumentation")
        expected += ACCESS
    points = row["dispatch_and_total_ms"]
    rate, every = params["rate"], params["write_every"]
    start = row["sample_start_mono_ns"]
    if type(start) is not int or start<=0 or len(points) != rate * params["seconds"] or len(points) != row["n"]:
        raise ValueError("incomplete client sample")
    requests = []
    for i, (lag, total) in enumerate(points):
        if not (0 <= lag <= total < math.inf):
            raise ValueError("invalid latency")
        if (i+1) % every == 0:
            due = start + round(i * 1e9 / rate)
            requests.append((due+round(lag*1e6),due+round(total*1e6),lag,total))
    if not requests or len(requests) != row["writes"] or bench.pct([x[3] for x in requests],99) != row["write_p99_ms"]:
        raise ValueError("write accounting")
    # Output order across CPUs is not chronological. Match by TID and containment.
    by_tid = {}
    for line in events:
        if not line.strip():
            continue
        tid, kind, left, right = line.split()
        a,b = int(left),int(right)
        if kind not in expected or not 0 < a < b or int(tid)<=0:
            raise ValueError("invalid probe span")
        if b >= start:
            by_tid.setdefault(int(tid),[]).append((a,b,kind))
    samples = []
    commands = []
    for spans in by_tid.values():
        nested = {}
        for a,b,kind in sorted(spans,key=lambda x:x[1]):
            if kind in nested:
                raise ValueError("duplicate phase")
            nested[kind] = a,b
            if kind != "command":
                continue
            if set(nested) != set(expected):
                raise ValueError("missing phase")
            begin,rev,publish,commit = [nested[k] for k in PHASES[:4]]
            times = [a,*begin,*rev,publish[0],*commit,publish[1],b]
            prefix = [nested[k] for k in FRONT] if front else []
            if front:
                if prefix[0][1] != prefix[1][0]:
                    raise ValueError("disconnected route")
                times = [t for pair in prefix for t in pair] + times
            detail = [nested[k] for k in ACCESS] if access_detail else []
            if detail:
                bounds = [prefix[1][0], *(v for pair in detail for v in pair), prefix[1][1]]
                if sorted(bounds) != bounds:
                    raise ValueError("access check out of order")
            if sorted(times) != times:
                raise ValueError("invalid phase order")
            matches = [i for i,(left,right,_,_) in enumerate(requests) if left <= times[0] and b <= right]
            commands.append((matches,a,b,begin,rev,publish,commit,prefix,detail))
            nested = {}
        if nested:
            raise ValueError("orphan phases")
    assignment = unique_assignment([c[0] for c in commands],len(requests))
    for j,(_,a,b,begin,rev,publish,commit,prefix,detail) in enumerate(commands):
        idx = assignment[j]
        left,right,lag,total = requests[idx]
        samples.append(dict(dispatch=lag, before=(a-left)/1e6,
            lookup=(begin[0]-a)/1e6, begin=(begin[1]-begin[0])/1e6,
            beforeRevision=(rev[0]-begin[1])/1e6, revision=(rev[1]-rev[0])/1e6,
            update=(publish[0]-rev[1])/1e6,
            outbox=(commit[0]-publish[0])/1e6, commit=(commit[1]-commit[0])/1e6,
            notify=(publish[1]-commit[1])/1e6, finish=(b-publish[1])/1e6,
            after=(right-b)/1e6,
            command=(b-a)/1e6,total=total))
        if front:
            routing,access,quota,admission = prefix
            samples[-1].update(
                toRouter=(routing[0]-left)/1e6,
                routing=(routing[1]-routing[0])/1e6,
                access=(access[1]-access[0])/1e6,
                toQuota=(quota[0]-access[1])/1e6,
                quota=(quota[1]-quota[0])/1e6,
                toAdmission=(admission[0]-quota[1])/1e6,
                admission=(admission[1]-admission[0])/1e6,
                toCommand=(a-admission[1])/1e6)
        if detail:
            samples[-1].update({k:(y-x)/1e6 for k,(x,y) in zip(ACCESS,detail)})
            samples[-1]["accessOther"] = (access[1]-access[0]-sum(y-x for x,y in detail))/1e6
    slow = [s for s in samples if s["total"] > 3.5]
    return dict(sha256=row["sha256"],writes=len(samples),slow=len(slow),
                p99Ms={k:bench.pct([s[k] for s in samples],99) for k in samples[0]},
                slowMajority={k:sum(2*s[k]>s["total"] for s in slow) for k in samples[0]})


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("action",choices=["measure","report"])
    parser.add_argument("path",type=Path)
    args=parser.parse_args()
    if args.action=="measure":
        data=measure("k",str(args.path),SimpleNamespace(**PARAMS))
    else:
        row=json.loads((args.path/"trace.json").read_text())
        lines=(args.path/"events").read_text().splitlines()
        if not lines or lines[0] not in ("ready","ready-v2","ready-v3") or (args.path/"probe.log").stat().st_size:
            raise ValueError("probe setup or loss")
        data=summarize(row,lines[1:],front=lines[0]!="ready",access_detail=lines[0]=="ready-v3")
    print(json.dumps(data,indent=2))
