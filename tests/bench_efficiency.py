"""Equal offered load, validated ConfigMap reads and optional writes. Run via bench_isolated.sh."""
import argparse
import os
import contextlib
import concurrent.futures
import hashlib
import http.client
import json
import math
from pathlib import Path
import platform
import tempfile
import time

import bench_vs_go_k3s as bench

BASE = "/api/v1/namespaces/default/configmaps"
NAME = "efficiency"
DATA = {"payload": "k" * 1024}


def counters(group):
    stats = dict(line.split() for line in (group/"cpu.stat").read_text().splitlines())
    return int(stats["usage_usec"])


def pss(group, server):
    pids = set(map(int, (group/"cgroup.procs").read_text().split()))
    if not pids or pids != bench.proc_tree_pids(server):
        raise RuntimeError("incomplete process accounting")
    total = 0
    for pid in pids:
        lines = Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines()
        total += int(next(line for line in lines if line.startswith("Pss:")).split()[1])
    if total <= 0:
        raise RuntimeError("no PSS measurement")
    return total / 1024


def client(port, ctx, start, lane, args, seconds, phase):
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    latencies = []
    writes = []
    trace = [] if args.trace_latency and phase == "sample" else None
    try:
        for seq in range(lane, args.rate * seconds, args.clients):
            due = start + seq / args.rate
            delay = due - time.monotonic()
            if delay > 0:
                time.sleep(delay)
            if trace is not None:
                dispatch = time.monotonic()
            write = args.write_every and (seq + 1) % args.write_every == 0
            name = f"{phase}-{seq}" if write else NAME
            if write:
                body = json.dumps(dict(apiVersion="v1", kind="ConfigMap", data=DATA,
                                       metadata={"name": name, "namespace": "default"}))
                conn.request("POST", BASE, body, {"Content-Type": "application/json"})
            else:
                conn.request("GET", BASE + "/" + NAME, headers={"Accept": "application/json"})
            response = conn.getresponse()
            payload = response.read()
            elapsed = (time.monotonic() - due) * 1000
            if trace is not None:
                trace.append((seq, (dispatch - due) * 1000, elapsed))
            obj = json.loads(payload)
            if (response.status != (201 if write else 200) or obj["metadata"]["name"] != name
                    or obj["metadata"]["namespace"] != "default" or obj["data"] != DATA):
                raise RuntimeError("unexpected ConfigMap response")
            latencies.append(elapsed)
            if write:
                writes.append(elapsed)
    finally:
        conn.close()
    return latencies, writes, trace


def timeline(points, expected):
    """Index by scheduled sequence. Dispatch includes any previous request backlog."""
    ordered = sorted(points)
    if len(ordered) != expected:
        raise ValueError("incomplete trace")
    for i, (seq, lag, elapsed) in enumerate(ordered):
        if i != seq or not (0 <= lag <= elapsed < math.inf):
            raise ValueError("invalid trace")
    return [[lag, elapsed] for _, lag, elapsed in ordered]


@contextlib.contextmanager
def accounting_group():
    group = Path(tempfile.mkdtemp(dir="/sys/fs/cgroup", prefix="k3-bench-"))
    try:
        yield group
    finally:
        group.rmdir()


def audit_counts(lines, reads, creates):
    """Validate sample-only audit totals outside the timed interval."""
    counts = {"GET": 0, "POST": 0}
    paths = {"GET": BASE + "/" + NAME, "POST": BASE}
    for line in lines:
        event = json.loads(line)
        if event["resource"] != "configmaps":
            continue
        method = event["verb"]
        if (method not in paths or event["requestURI"] != paths[method]
                or event["kind"] != "Event" or event["stage"] != "ResponseComplete"
                or event["authMethod"] != "mtls" or not line.endswith(b"\n")):
            raise ValueError("unexpected ConfigMap audit record")
        counts[method] += 1
    if counts != {"GET": reads, "POST": creates}:
        raise ValueError(f"ConfigMap audit counts differ from responses: {counts}")
    return counts


def go_audit_options(tmp):
    policy = Path(tmp) / "policy.json"
    policy.write_text(json.dumps(dict(
        apiVersion="audit.k8s.io/v1", kind="Policy",
        omitStages=["RequestReceived", "ResponseStarted"],
        rules=[dict(level="Metadata", resources=[{"group":"","resources":["configmaps"]}],
                    namespaces=["default"], verbs=["get","create"], users=["system:admin"])])))
    return [f"--kube-apiserver-arg={k}={v}" for k,v in (
        ("audit-policy-file",policy), ("audit-log-path",Path(tmp)/"audit.jsonl"),
        ("audit-log-mode","blocking-strict"))]


def go_audit_counts(lines, reads, creates):
    counts = {"GET":0, "POST":0}
    for line in lines:
        event = json.loads(line)
        method = {"get":"GET","create":"POST"}[event["verb"]]
        expected = BASE + "/" + NAME if method == "GET" else BASE
        if (event["requestURI"] != expected or event["stage"] != "ResponseComplete"
                or event["level"] != "Metadata" or event["user"]["username"] != "system:admin"
                or event["objectRef"]["resource"] != "configmaps"
                or event["responseStatus"]["code"] != (200 if method=="GET" else 201)
                or not line.endswith(b"\n")):
            raise ValueError("unexpected upstream audit event")
        counts[method] += 1
    if counts != {"GET":reads, "POST":creates}:
        raise ValueError(f"upstream audit counts differ from responses: {counts}")
    return counts


def measure(kind, binary, args):
    audit_both = getattr(args,"audit_both",False)
    port = 26443
    with tempfile.TemporaryDirectory() as tmp, accounting_group() as group:
        if kind == "k":
            proc, log, ctx, _ = bench.start_k3s_k(binary, tmp, port, 27443, 28443, 29443,
                                                 ["--disable-agent"])
        else:
            proc, log, ctx, _ = bench.start_k3s_go(binary, tmp, port, go_audit_options(tmp) if audit_both else ())
        try:
            for pid in bench.proc_tree_pids(proc.pid):
                (group/"cgroup.procs").write_text(str(pid))
            deadline = time.monotonic() + 30
            while True:
                status, _, _ = bench.https_one(port, ctx, "GET", "/api/v1/namespaces/default")
                if status == 200:
                    break
                if status != 404 or time.monotonic() > deadline:
                    raise RuntimeError(f"{kind} default namespace HTTP {status}")
                time.sleep(.1)
            body = json.dumps(dict(apiVersion="v1", kind="ConfigMap",
                                   metadata={"name": NAME, "namespace": "default"}, data=DATA))
            status, reply, _ = bench.https_one(port, ctx, "POST", BASE, body.encode())
            if status != 201:
                raise RuntimeError(f"{kind} create returned {status}: {reply[:256]}")
            bench.https_keepalive_batch(port, ctx, "GET", BASE + "/" + NAME, 200)
            with concurrent.futures.ThreadPoolExecutor(args.clients) as warm:
                start = time.monotonic() + .2
                jobs = [warm.submit(client, port, ctx, start, i, args, args.warmup, "warm")
                        for i in range(args.clients)]
                for job in jobs:
                    job.result()
            audit = Path(tmp) / "audit.jsonl"
            if kind == "k" or audit_both:
                offset = audit.stat().st_size
            samples = []
            with concurrent.futures.ThreadPoolExecutor(args.clients) as pool:
                start = time.monotonic() + .2
                jobs = [pool.submit(client, port, ctx, start, i, args, args.seconds, "sample")
                        for i in range(args.clients)]
                cpu0 = counters(group)
                while not all(job.done() for job in jobs):
                    samples.append(pss(group, proc.pid))
                    concurrent.futures.wait(jobs, timeout=.25)
                cpu = (counters(group) - cpu0) / 1e6
                duration = time.monotonic() - start
                lat = [v for job in jobs for v in job.result()[0]]
                writes = [v for job in jobs for v in job.result()[1]]
            if len(lat) != args.rate * args.seconds or cpu <= 0 or duration <= 0:
                raise RuntimeError("invalid accounting")
            if len(writes) != (len(lat) // args.write_every if args.write_every else 0):
                raise RuntimeError("incomplete write sample")
            qps = len(lat)/duration
            mean = sum(samples)/len(samples)
            row = dict(sha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                        n=len(lat), writes=len(writes), write_p99_ms=bench.pct(writes,99),
                        qps=qps, seconds=duration, cpu_s=cpu,
                        requests_per_cpu_s=len(lat)/cpu, pss_mib=mean, peak_pss_mib=max(samples),
                        qps_per_mib=qps/mean, p99_ms=bench.pct(lat,99),
                        p999_ms=bench.pct(lat,99.9), max_ms=max(lat))
            if kind == "k" or audit_both:
                count_events = audit_counts if kind == "k" else go_audit_counts
                with audit.open("rb") as stream:
                    stream.seek(offset)
                    row["audit_counts"] = count_events(stream, len(lat)-len(writes), len(writes))
            if args.trace_latency:
                row["sample_start_mono_ns"] = round(start * 1e9)
                row["dispatch_and_total_ms"] = timeline(
                    (point for job in jobs for point in job.result()[2]), len(lat))
            return row
        finally:
            bench.stop_proc(proc)
            log.close()
            if (group/"cgroup.procs").read_text().strip():
                raise RuntimeError("server processes survived shutdown")


def compare(rows, rate, limit):
    metrics = ("requests_per_cpu_s", "qps_per_mib")
    met = True
    for row in (rows["k"], rows["go"]):
        if any(not math.isfinite(row[key]) or row[key] <= 0 for key in (*metrics, "p99_ms", "qps")):
            raise ValueError("invalid measurement")
        if row.get("writes", 0) and (not math.isfinite(row["write_p99_ms"]) or row["write_p99_ms"] <= 0):
            raise ValueError("invalid write measurement")
        if max(row["p99_ms"], row.get("write_p99_ms", 0)) > limit or row["qps"] < rate * .99:
            met = False
    if not met:
        return {"slo_met": False, "both_5x": False}
    ratios = {key: rows["k"][key]/rows["go"][key] for key in metrics}
    return dict(slo_met=True, ratios=ratios, both_5x=min(ratios.values()) >= 5)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("k")
    parser.add_argument("go")
    parser.add_argument("--efficiency", action="store_true", required=True)
    parser.add_argument("--rate", type=int, default=1000)
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--warmup", type=int, default=30)
    parser.add_argument("--clients", type=int, default=8)
    parser.add_argument("--p99-ms", type=float, default=3.5)
    parser.add_argument("--write-every", type=int, default=0, help="replace every Nth GET with a unique create")
    parser.add_argument("--audit-both", action="store_true",
                        help="additional comparison with Go blocking metadata audit on test ConfigMaps")
    parser.add_argument("--go-first", action="store_true")
    parser.add_argument("--trace-latency", action="store_true",
                        help="diagnostic only, include dispatch lag and total ms by scheduled sequence")
    args = parser.parse_args()
    if min(args.rate, args.warmup, args.seconds, args.clients, args.p99_ms) <= 0 or not math.isfinite(args.p99_ms):
        parser.error("positive finite parameters required")
    if args.write_every < 0 or args.write_every > args.seconds * args.rate:
        parser.error("invalid write interval")
    rows = {kind: measure(kind, getattr(args, kind), args)
            for kind in (("go","k") if args.go_first else ("k","go"))}
    result = compare(rows, args.rate, args.p99_ms)
    print(json.dumps(dict(arch=platform.machine(), kernel=platform.release(),
                          cpus=os.cpu_count(), audit_both=args.audit_both, write_every=args.write_every, rate=args.rate, clients=args.clients,
                          seconds=args.seconds, warmup=args.warmup, p99_limit_ms=args.p99_ms, rows=rows, **result)))
    raise SystemExit(0 if result["both_5x"] else 1)
