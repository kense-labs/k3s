"""Compare full manual reconcile passes on a private node with terminal Pod history."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import statistics
import subprocess
import sys
import tempfile
import time

from managed_runtime import (Api, ENV, RUN, command, count, free_port, prepare_image,
                             process, serving, until, wait_for)


def measure(root, binary):
    state = root/"krun"
    tag = prepare_image(root)
    subprocess.run([RUN,"cri","load",root/"demo.tar","--tag",tag,"--state-dir",state],
                   env=ENV,check=True,timeout=10,stdout=subprocess.DEVNULL)
    args = command(root,"--dns-port",str(free_port()))
    args[0] = binary
    args[args.index("--tick-ms")+1] = "120000"
    port = int(args[args.index("--https-listen-port")+1])
    pods = "/api/v1/namespaces/default/pods"
    sock = str(state/"cri.sock")
    with process(args) as server:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",server)
        api = Api(port,root/"tls")
        with closing(api.conn), closing(sqlite3.connect(root/"state.db")) as db:
            api.create(pods,"live",spec={"containers":[{"name":"main","image":tag,"command":["/bin/hello"]}]})
            live = wait_for(api,pods+"/live","Running")
            # Real active Pod, synthetic terminal rows interleaved on both sides of its UID.
            db.executemany("""INSERT INTO k3s_pods
                (id,namespace,name,image,phase,node_name,node_uid,run_uid,run_gid,non_root,
                 deny_escalation,read_only_root,created_at_ms,updated_at_ms)
                SELECT ?,namespace,?,image,'Succeeded',node_name,node_uid,run_uid,run_gid,non_root,
                 deny_escalation,read_only_root,created_at_ms,updated_at_ms FROM k3s_pods WHERE name='live'""",
                [(f"{'a' if i%2 else 'z'}-{i}",f"history-{i}") for i in range(512)])
            db.commit()
            assert db.execute("SELECT COUNT(*) FROM k3s_pods").fetchone()==(513,)
            times = []
            for i in range(12):
                start = time.perf_counter_ns()
                api.call("/k3s/reconcile","POST")
                if i>=2:
                    times.append(round((time.perf_counter_ns()-start)/1e6,3))
            assert api.call(pods+"/live")["status"]==live["status"] and count(sock)==2
            db.execute("DELETE FROM k3s_pods WHERE phase='Succeeded'")
            db.commit()
            api.call(pods+"/live","DELETE")
            wait_for(api,pods+"/live",None)
            assert count(sock)==0
    print(json.dumps(dict(sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                          terminal=512,active=1,median_ms=statistics.median(times),ms=times)),flush=True)


if __name__=="__main__":
    old,new = map(Path,sys.argv[1:])
    for binary in (old,new,new,old,new,old,old,new):
        with tempfile.TemporaryDirectory(dir="/tmp",prefix="gc-bench-") as tmp:
            measure(Path(tmp),binary.resolve())
