"""Churn real local Pod sandboxes and verify every advertised Service backend."""
import argparse
from contextlib import closing, nullcontext
import hashlib
import json
from pathlib import Path
import signal
import sqlite3
from threading import Event
import subprocess
import tempfile
import time

from managed_runtime import (Api, BIN, ENV, RUN, command, count, free_port,
                             prepare_image, process, serving, until)
from api_contracts import wait_for

stop = Event()
NS = "/api/v1/namespaces/default/"
PODS = NS+"pods"
NAME = "soak"
GUEST = {"name":"echo","image":"krun-demo:test","command":["/bin/hello","serve"],
         "securityContext":{"runAsUser":405,"runAsGroup":100},
         "ports":[{"containerPort":8040}]}


def launch(api, serial):
    name = f"echo-{serial:08d}"
    api.call(PODS,"POST",{"metadata":{"name":name,"labels":{"app":NAME}},
                          "spec":{"restartPolicy":"Never","containers":[GUEST]}},(201,))
    return name


def verify(api, sock, names):
    published = []
    def converged():
        api.call("/k3s/reconcile","POST")
        records = api.call(PODS)["items"]
        if len(records) != len(names) or any(p["status"]["phase"]!="Running" for p in records):
            return False
        wanted = {(p["metadata"]["name"],p["metadata"]["uid"],p["status"]["podIP"]) for p in records}
        assert {n for n,_,_ in wanted} == set(names)
        ep = api.call(NS+"endpoints/"+NAME)["subsets"][0]["addresses"]
        published[:] = [(p["metadata"]["uid"],p["status"]["containerStatuses"][0]["containerID"])
                        for p in records]
        return len(ep)==len(wanted) and {(e["pod"],e["uid"],e["ip"]) for e in ep} == wanted
    until(converged,"incomplete Pod or Service inventory")
    inventory = {}
    total = count(sock, details=inventory)
    sandboxes = inventory["ListPodSandbox"]
    containers = inventory["ListContainers"]
    assert total == 2*len(names), (total, len(names), inventory)
    assert len(set(sandboxes)) == len(names) and sorted(sandboxes) == sorted(containers), inventory
    assert sorted(inventory["ListPodSandboxOwners"]) == sorted(inventory["ListContainersOwners"]), inventory
    assert sorted(published) == sorted(inventory["runtimeIds"]), (published,inventory)
    api.conn.request("GET",NS+"services/"+NAME+"/proxy/raw")
    reply = api.conn.getresponse()
    assert reply.status == 200 and reply.read()==b"raw-proxy"


def server_resources(pid):
    """Sample the control plane, cgroup memory, and child krun processes."""
    proc = Path("/proc") / str(pid)
    if not Path("/proc/self/status").exists():
        return {}
    status = dict(line.split(":", 1) for line in (proc/"status").read_text().splitlines())
    out = dict(server_rss_kib=int(status["VmRSS"].split()[0]),
               server_anon_kib=int(status.get("RssAnon", "0").split()[0]),
               server_file_kib=int(status.get("RssFile", "0").split()[0]),
               server_threads=int(status["Threads"]),
               server_fds=sum(1 for _ in (proc/"fd").iterdir()))
    cg = Path("/sys/fs/cgroup/memory.current")
    if cg.exists():
        try:
            out["cgroup_mem_kib"] = int(cg.read_text().strip()) // 1024
        except OSError:
            pass
    krun_rss = 0
    krun_fds = 0
    for child in Path("/proc").iterdir():
        if not child.name.isdigit():
            continue
        try:
            st = dict(line.split(":", 1) for line in (child/"status").read_text().splitlines())
            if int(st.get("PPid", "0").strip()) == pid:
                krun_rss += int(st.get("VmRSS", "0").split()[0])
                krun_fds += sum(1 for _ in (child/"fd").iterdir())
        except OSError:
            pass
    out["krun_rss_kib"] = krun_rss
    out["krun_fds"] = krun_fds
    return out


def run(root, replicas, duration, pause, trace=None):
    tag = prepare_image(root)
    state = root/"krun"
    subprocess.run([RUN,"cri","load",root/"demo.tar","--tag",tag,"--state-dir",state],
                   env=ENV,check=True,timeout=10)
    sock = str(state/"cri.sock")
    args = command(root,"--dns-port",str(free_port()))
    port = int(args[args.index("--https-listen-port")+1])
    start = time.monotonic()
    with process(args) as server:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",server)
        api = Api(port,root/"tls")
        with closing(api.conn):
            api.create(NS+"services",NAME,spec={"selector":{"app":NAME},
                                               "ports":[{"port":80,"targetPort":8040}]})
            names = [launch(api,i) for i in range(replicas)]
            verify(api,sock,names)
            steady = time.monotonic()
            print(json.dumps(dict(replicas=replicas,ready_s=round(steady-start,3),
                                  sha256=hashlib.sha256(BIN.read_bytes()).hexdigest(), **server_resources(server.pid))),flush=True)
            rounds = 0
            peak = 0
            worst = 0
            report = steady+60
            while not stop.is_set() and time.monotonic()-steady < duration:
                tick = time.monotonic()
                path = PODS+"/"+names.pop(0)
                api.call(path,"DELETE")
                deleted = time.monotonic()
                wait_for(api,path,None)
                absent = time.monotonic()
                names.append(launch(api,replicas+rounds))
                launched = time.monotonic()
                verify(api,sock,names)
                rounds += 1
                verified = time.monotonic()
                worst = max(worst, verified-tick)
                if trace is not None:
                    print(json.dumps(dict(cycle=rounds, offset_s=tick-steady,
                                          delete_s=deleted-tick, wait_pod_absent_s=absent-deleted,
                                          launch_s=launched-absent, verify_s=verified-launched,
                                          through_verify_s=verified-tick)), file=trace, flush=True)
                wal = root/"state.db-wal"
                if wal.exists():
                    peak = max(peak,wal.stat().st_size)
                if time.monotonic() >= report:
                    print(json.dumps(dict(cycles=rounds,seconds=int(time.monotonic()-steady),
                                          worst_s=round(worst,3),peak_wal=peak, **server_resources(server.pid))),flush=True)
                    report = time.monotonic()+60
                # Release the HTTP connection before the server idle timeout.
                api.conn.close()
                stop.wait(min(pause,max(0,steady+duration-time.monotonic())))
            # Cleanup and integrity checking must not extend the measured load.
            steady_seconds = time.monotonic() - steady
            for name in names:
                api.call(PODS+"/"+name,"DELETE")
            until(lambda: not api.call(PODS)["items"] and not count(sock),"drain",server)
            api.call(NS+"services/"+NAME,"DELETE")
    with closing(sqlite3.connect(root/"state.db")) as db:
        assert db.execute("PRAGMA integrity_check").fetchall()==[("ok",)]
        assert not db.execute("SELECT 1 FROM k3s_pods").fetchall()
    print(json.dumps(dict(cycles=rounds,seconds=steady_seconds,
                          peak_wal=peak,worst_s=round(worst,3),remaining=0,integrity="ok",interrupted=stop.is_set())),flush=True)


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replicas",type=int,default=16)
    parser.add_argument("--seconds",type=int,default=60)
    parser.add_argument("--pause",type=float,default=.2)
    parser.add_argument("--trace", type=Path, help="new JSONL file for local rotation timings")
    args = parser.parse_args()
    if not 1 <= args.replicas <= 110 or args.seconds < 0 or args.pause < 0:
        parser.error("expected 1..110 replicas and nonnegative durations")
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="k3-soak-") as tmp:
        with (args.trace.open("x") if args.trace else nullcontext()) as trace:
            run(Path(tmp),args.replicas,args.seconds,args.pause,trace)
