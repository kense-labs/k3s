"""Linux diagnostic: concurrent Pod creates through the API to unique guest replies.

Run inside a dedicated systemd unit with PrivateNetwork=yes and PrivateTmp=yes.
Measures the Pod path, excluding the upstream Sandbox controller and WarmPool.
"""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import threading
import time

from burst_audit import clock_pair, correlate
from cluster_soak import PODS
from managed_runtime import Api, BIN, ENV, RUN, command, count, free_port, prepare_image, process, serving, until


def group_path():
    row, = [x for x in Path("/proc/self/cgroup").read_text().splitlines() if x.startswith("0::/")]
    if not Path(row).name.startswith("k3s-pod-burst-") or os.listdir("/sys/class/net") != ["lo"]:
        raise RuntimeError("need a dedicated k3s-pod-burst-* unit with private network")
    return Path("/sys/fs/cgroup")/row[4:]


def members(group):
    return {int(pid) for path in [group, *(p for p in group.rglob("*") if p.is_dir())]
            for pid in (path/"cgroup.procs").read_text().split()}


def sample(group, server, gateway):
    pids = members(group) - {os.getpid()}
    if not {server, gateway} <= pids:
        raise RuntimeError("control plane or gateway exited")
    totals = {}
    for pid in pids:
        proc = Path("/proc")/str(pid)
        label = {server:"server",gateway:"gateway"}.get(pid, (proc/"comm").read_text().strip())
        row = totals.setdefault(label,dict(pss_kib=0,fds=0,processes=0))
        row["processes"] += 1
        descriptors = list((proc/"fd").iterdir())
        row["fds"] += len(descriptors)
        if pid in (server,gateway):
            kinds = Counter()
            for fd in descriptors:
                try:
                    path = os.readlink(fd)
                except FileNotFoundError:
                    kinds["closed_during_sample"] += 1
                    continue
                name = Path(path).name
                kinds[name if name in ("state.db","state.db-wal","state.db-shm") or
                      path.startswith("anon_inode:") else path.split(":")[0] if
                      path.startswith(("socket:","pipe:")) else "other"] += 1
            row["fd_types"] = dict(kinds)
            row["threads"] = len(list((proc/"task").iterdir()))
        fields = (proc/"smaps_rollup").read_text().splitlines()
        row["pss_kib"] += int(next(line for line in fields if line.startswith("Pss:")).split()[1])
    if members(group) != pids | {os.getpid()}:
        raise RuntimeError("unstable process inventory")
    return totals


def probe(i, name, deadline):
    while time.monotonic()<deadline:
        client = http.client.HTTPConnection("127.0.0.1",30000+i,timeout=1)
        try:
            client.request("GET","/")
            res = client.getresponse()
            if res.status!=200 or res.read()!=(name+"\n").encode():
                raise RuntimeError("wrong guest reply")
            return time.monotonic()
        except (OSError,http.client.RemoteDisconnected):
            time.sleep(.05)
        finally:
            client.close()
    raise TimeoutError(name)


def phase_evidence(root, sock, records, results, start, observed):
    """Observe the failed snapshot without retrying the assertion or changing its result."""
    affected = {p["metadata"]["uid"]: p for p in records if p["status"]["phase"] != "Running"}
    if not affected:
        return
    evidence = {}
    with closing(sqlite3.connect((root / "state.db").as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        for uid, pod in affected.items():
            row = db.execute("SELECT phase,rv,runtime_container_id,updated_at_ms FROM k3s_pods WHERE id=?",
                             (uid,)).fetchone()
            evidence[uid] = dict(api_rv=pod["metadata"]["resourceVersion"], api_phase=pod["status"]["phase"],
                                 db_row=row, sampled_ns=time.monotonic_ns()-start[0])
    inventory = {}
    total = count(sock, details=inventory)
    with (root/"krun/audit.jsonl").open() as audit:
        drift = correlate(audit, inventory, results, start, clock_pair())
    for item in results:
        uid = item["uid"]
        if uid in affected:
            evidence[uid].update(item, cri_ids=[cid for owner, cid in inventory["runtimeIds"] if owner == uid])
    print(json.dumps(dict(observed_ns=observed-start[0], wall_start_ns=start[1], clock_drift_ns=drift,
                          inventory_count=total, affected=evidence)), flush=True)


def exercise(root,n,group,server,port,sock,tag):
    baseline = members(group)-{os.getpid(),server}
    gateway, = baseline
    start = [None]
    clocks = []
    def release():
        clocks.append(clock_pair())
        start[0] = clocks[0][0] / 1e9
    sync = threading.Barrier(n,action=release)
    def submit(i):
        name = f"guest-{i}"
        client = Api(port,root/"tls")
        spec = dict(restartPolicy="Never",containers=[dict(name="main",image=tag,
            command=["/bin/hello","web",name],securityContext=dict(runAsUser=405,runAsGroup=100),
            ports=[dict(containerPort=8080,hostPort=30000+i)])])
        with closing(client.conn):
            sync.wait(timeout=30)
            created = client.create(PODS,name,spec=spec)
            accepted = time.monotonic()
        replied = probe(i,name,start[0]+180)
        return dict(name=name,uid=created["metadata"]["uid"],accepted_s=accepted-start[0],reply_s=replied-start[0])

    api = Api(port,root/"tls")
    with closing(api.conn):
        if api.call(PODS)["items"] or count(sock):
            raise RuntimeError("dirty initial state")
        before = sample(group,server,gateway)
        with ThreadPoolExecutor(n) as pool:
            results = [job.result() for job in as_completed([pool.submit(submit,i) for i in range(n)])]
        ready = max(x["reply_s"] for x in results)
        print(json.dumps(dict(ready_s=ready,accepted_s=max(x["accepted_s"] for x in results))),flush=True)
        records = api.call(PODS)["items"]
        observed = time.monotonic_ns()
        if len(records) != n or any(p["status"]["phase"] != "Running" for p in records):
            print(json.dumps(dict(failed="immediate Running", sha256=hashlib.sha256(BIN.read_bytes()).hexdigest(),
                    observed=len(records), expected=n, before=before,
                    phases=dict(Counter(p["status"]["phase"] for p in records)),
                    pending=[dict(name=p["metadata"]["name"], phase=p["status"]["phase"],
                                  reason=p["status"].get("reason")) for p in records
                             if p["status"]["phase"] != "Running"])), flush=True)
            phase_evidence(root, sock, records, results, clocks[0], observed)
        assert len(records)==n and all(p["status"]["phase"]=="Running" for p in records)
        assert {(r["uid"],r["name"]) for r in results}=={(p["metadata"]["uid"],p["metadata"]["name"]) for p in records}
        inventory = {}
        assert count(sock,details=inventory)==2*n
        assert len(set(inventory["ListPodSandbox"]))==n
        assert sorted(inventory["ListPodSandboxOwners"])==sorted(inventory["ListContainersOwners"])
        assert sorted(inventory["runtimeIds"])==sorted((p["metadata"]["uid"],p["status"]["containerStatuses"][0]["containerID"]) for p in records)
        peak = sample(group,server,gateway)
        with (root/"krun/audit.jsonl").open() as audit:
            drift = correlate(audit,inventory,results,clocks[0],clock_pair())
        workload = sum(row["pss_kib"] for k,row in peak.items() if k not in ("server","gateway"))
        assert workload>0
        cleanup = time.monotonic()
        for r in results:
            api.call(PODS+"/"+r["name"],"DELETE")
        deadline = time.monotonic()+90
        while api.call(PODS)["items"] or count(sock) or members(group)!={server,gateway,os.getpid()}:
            if time.monotonic()>deadline:
                raise RuntimeError("incomplete drain")
            time.sleep(.2)
        after = sample(group,server,gateway)
        return dict(scope="parallel Pod POST to unique HTTP reply", n=n,ready_s=ready,clock_drift_ns=drift,
                    start_monotonic_ns=clocks[0][0], list_monotonic_ns=observed,
                    sha256=hashlib.sha256(BIN.read_bytes()).hexdigest(),pss_mib_per_pod=workload/1024/n,
                    drain_s=time.monotonic()-cleanup, before=before, populated=peak, after=after,
                    samples=sorted(results,key=lambda x:x["reply_s"]))


def main(n, rounds, observer=None):
    if not __debug__:
        raise RuntimeError("enable assertions for the CRI and Running checks")
    group = group_path()
    if members(group)!={os.getpid()}:
        raise RuntimeError("unexpected processes in test unit")
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="burst-") as tmp:
        root = Path(tmp)
        tag = prepare_image(root)
        state = root/"krun"
        subprocess.run([RUN,"cri","load",root/"demo.tar","--tag",tag,"--state-dir",state],env=ENV,check=True,timeout=15)
        args = command(root,"--node-ip","127.0.0.1","--dns-port",str(free_port()),"--ingress-port","0")
        port = int(args[args.index("--https-listen-port")+1])
        with process(args) as child:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"startup",child)
            if observer:
                observer(child.pid, "idle")
            results = []
            for i in range(rounds):
                result = exercise(root,n,group,child.pid,port,str(state/"cri.sock"),tag)
                result["round"] = i + 1
                results.append(result)
                print(json.dumps(result),flush=True)
                if observer:
                    observer(child.pid, f"drained-{i+1}")
            if observer:
                time.sleep(10)
                observer(child.pid, "quiescent")
        if members(group)!={os.getpid()}:
            raise RuntimeError("surviving processes after stop")
        if any(r["after"][k]["fds"]>r["before"][k]["fds"] for r in results for k in ("server","gateway")):
            raise RuntimeError("FD count above initial level after drain")


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count",type=int,choices=range(1,101),default=100,metavar="1..100")
    parser.add_argument("--rounds",type=int,choices=range(1,6),default=1)
    args = parser.parse_args()
    main(args.count,args.rounds)
