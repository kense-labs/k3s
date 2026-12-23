"""Compare two K builds with a live managed krun process in a private Linux netns."""
import concurrent.futures
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace

import bench_efficiency as load
import bench_vs_go_k3s as bench


def switches(pid):
    result = {}
    for task in Path(f"/proc/{pid}/task").iterdir():
        try:
            fields = dict(line.split(":",1) for line in (task/"status").read_text().splitlines())
            result[task.name] = int(fields["voluntary_ctxt_switches"])
        except FileNotFoundError:
            continue
    return result


def run(binary):
    port = 26443
    with tempfile.TemporaryDirectory() as tmp, load.accounting_group() as group:
        proc, log, ctx, _ = bench.start_k3s_k(binary,tmp,port,27443,28443,29443)
        try:
            def check_ready():
                status, reply, _ = bench.https_one(port,ctx,"GET","/api/v1/nodes")
                return status == 200 and any(n["metadata"]["name"] == "bench-k3s-k" and
                    any(c["type"] == "Ready" and c["status"] == "True" for c in n["status"]["conditions"])
                    for n in json.loads(reply)["items"])
            deadline = time.monotonic()+20
            while not check_ready():
                if time.monotonic()>deadline:
                    raise RuntimeError("managed node not Ready")
                time.sleep(.2)
            pids = bench.proc_tree_pids(proc.pid)
            if len(pids)<2 or not (Path(tmp)/"krun/cri.sock").is_socket():
                raise RuntimeError("missing managed CRI")
            for pid in pids:
                (group/"cgroup.procs").write_text(str(pid))
            churn = []

            def members():
                return set(map(int, (group/"cgroup.procs").read_text().split()))

            def sample_pss():
                # A helper can exit between reading cgroup.procs and scanning /proc.
                # Never accept partial PSS or lose a long-lived process.
                for _ in range(4):
                    before = members()
                    if not pids <= before:
                        raise RuntimeError("managed process disappeared")
                    value = None
                    if before == bench.proc_tree_pids(proc.pid):
                        try:
                            total = 0
                            for pid in before:
                                data = Path(f"/proc/{pid}/smaps_rollup").read_text()
                                total += int(next(line.split()[1] for line in data.splitlines()
                                                  if line.startswith("Pss:")))
                            if total <= 0:
                                raise RuntimeError("empty PSS measurement")
                            value = total / 1024
                        except (FileNotFoundError, ProcessLookupError):
                            pass
                    after = members()
                    tree = bench.proc_tree_pids(proc.pid)
                    if not pids <= after or not pids <= tree:
                        raise RuntimeError("managed tree changed")
                    if value is not None and before == after == tree:
                        return value
                    churn.append(dict(before=sorted(before), after=sorted(after),
                                      tree=sorted(tree), complete=value is not None))
                    time.sleep(.005)
                raise RuntimeError(f"unstable process accounting {churn[-4:]}")

            body = dict(apiVersion="v1",kind="ConfigMap",metadata=dict(name=load.NAME,namespace="default"),data=load.DATA)
            if bench.https_one(port,ctx,"POST",load.BASE,json.dumps(body).encode())[0]!=201:
                raise RuntimeError("cannot create fixture")
            time.sleep(3)
            before = switches(proc.pid)
            cpu0 = load.counters(group)
            t0 = time.monotonic()
            idle = []
            for _ in range(15):
                time.sleep(1)
                idle.append(sample_pss())
            seconds = time.monotonic()-t0
            idle_cpu = load.counters(group)-cpu0
            after = switches(proc.pid)
            common = before.keys() & after.keys()
            if len(common)<40:
                raise RuntimeError("managed worker pools missing")
            changes = sum(after[t]-before[t] for t in common)
            args = SimpleNamespace(rate=250,clients=8,write_every=10,trace_latency=False)
            with concurrent.futures.ThreadPoolExecutor(args.clients) as pool:
                def phase(label, duration):
                    start = time.monotonic()+.2
                    jobs = [pool.submit(load.client,port,ctx,start,i,args,duration,label) for i in range(args.clients)]
                    cpu = load.counters(group)
                    samples = []
                    while not all(j.done() for j in jobs):
                        samples.append(sample_pss())
                        concurrent.futures.wait(jobs,timeout=.5)
                    elapsed = time.monotonic()-start
                    used = load.counters(group)-cpu
                    lat = [v for j in jobs for v in j.result()[0]]
                    writes = [v for j in jobs for v in j.result()[1]]
                    if len(lat)!=duration*args.rate or len(writes)!=len(lat)//10 or used<=0:
                        raise RuntimeError("incomplete phase")
                    return dict(n=len(lat),writes=len(writes),cpu_us=used,pss_mib=samples,
                                qps=len(lat)/elapsed,p99_ms=bench.pct(lat,99),write_p99_ms=bench.pct(writes,99))
                phase("warm",10)
                mixed = phase("sample",60)
            if not check_ready() or idle_cpu<=0:
                raise RuntimeError("invalid managed sample")
            row = dict(sha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                       idle_s=seconds,idle_cpu_us=idle_cpu,idle_pss_mib=idle,voluntary_switches=changes,
                       stable_threads=len(common),processes=len(pids),churn=churn,mixed=mixed)
        finally:
            bench.stop_proc(proc)
            log.close()
        if proc.returncode!=0 or (group/"cgroup.procs").read_text().strip():
            raise RuntimeError("unclean managed shutdown")
        return row


if __name__ == "__main__":
    print(json.dumps(run(sys.argv[1])))
