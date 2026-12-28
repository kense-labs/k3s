"""Run a real managed guest with failed status commit and lost hostPort publication."""
from contextlib import closing
import http.client
import json
from pathlib import Path
import re
import socket
import sqlite3
import subprocess
import tempfile

from managed_runtime import Api, ENV, RUN, command, count, free_port, prepare_image, process, serving, until


def exercise(root):
    tag = prepare_image(root)
    state = root / "krun"
    subprocess.run([RUN,"cri","load",root/"demo.tar","--tag",tag,"--state-dir",state],
                   check=True,env=ENV,timeout=15)
    args = command(root,"--node-ip","127.0.0.1","--dns-port",str(free_port()),"--ingress-port","0")
    args[args.index("--tick-ms")+1] = "120000"
    port = int(args[args.index("--https-listen-port")+1])
    pods = "/api/v1/namespaces/default/pods"
    path = pods+"/web"
    with process(args) as proc:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"status API",proc)
        api = Api(port,root/"tls")
        hp = free_port()
        def tick():
            api.call("/k3s/reconcile","POST")
        def reply():
            with closing(http.client.HTTPConnection("127.0.0.1",hp,timeout=1)) as client:
                client.request("GET","/")
                response = client.getresponse()
                assert response.status==200 and response.read()==b"web\n"
        with closing(api.conn), closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
            pod = api.create(pods,"web",spec={"restartPolicy":"Never","containers":[
                {"name":"main","image":tag,"command":["/bin/hello","web","web"],
                 "ports":[{"containerPort":8080,"hostPort":hp}]}]})
            uid = pod["metadata"]["uid"]
            def events():
                return db.execute("SELECT aggregate_version FROM _kboot_outbox WHERE aggregate_id=? "
                                  "AND event_type='workload.pod.running'",(uid,)).fetchall()
            db.execute("CREATE TRIGGER block_running BEFORE INSERT ON _kboot_outbox "
                       "WHEN NEW.event_type='workload.pod.running' BEGIN SELECT RAISE(IGNORE); END")
            try:
                tick()
                assert api.call(path)["status"]["phase"]=="Pending" and not events()
                assert count(str(state/"cri.sock"))==0
                assert b'RemovePodSandbox' in (state/"audit.jsonl").read_bytes()
                with socket.socket() as sock:
                    sock.bind(("127.0.0.1",hp))
            finally:
                db.execute("DROP TRIGGER block_running")
            tick()
            assert api.call(path)["status"]["phase"]=="Running" and events()==[(3,)]
            record, = (state/"sandboxes").glob("*.json")
            key = json.loads(record.read_text())["route"]
            assert re.fullmatch("[0-9a-f]{64}",key)
            directory = Path("/tmp/knix-pod-"+key[:24])
            alias, = [p for p in directory.iterdir() if p.is_symlink() and len(p.name)==40
                      and p.readlink()==Path(key[24:])]
            # The rolled-back attempt may already have logged LISTENING.
            # Only the CID committed for this Pod can signal readiness.
            cid, = db.execute("SELECT runtime_container_id FROM k3s_pods WHERE id=? AND phase='Running'",
                              (uid,)).fetchone()
            assert cid and Path(cid).name == cid
            log = state / "logs" / (cid + ".log")
            until(lambda: log.is_file() and b"LISTENING" in log.read_bytes(),
                  "committed guest listening", proc)
            reply()
            # Simulate loss of the publication after the transaction committed.
            alias.unlink()
            try:
                reply()
            except (ConnectionResetError,BrokenPipeError,http.client.RemoteDisconnected):
                pass
            else:
                raise AssertionError("unpublished route forwarded traffic")
            tick()
            assert alias.is_symlink() and events()==[(3,)]
            reply()
            # An explicit assignment exercises the kubelet guard even when
            # the normal scheduler would reject the conflicting binding.
            node = api.call(path)["spec"]["nodeName"]
            other = pods+"/collision"
            api.create(pods,"collision",spec={"restartPolicy":"Never","nodeName":node,"containers":[
                {"name":"other","image":tag,"command":["/bin/hello","web","collision"],
                 "ports":[{"containerPort":8080,"hostPort":hp}]}]})
            db.execute("CREATE TRIGGER reject_conflict BEFORE UPDATE OF phase ON k3s_pods "
                       "WHEN NEW.name='collision' AND NEW.phase='Failed' BEGIN SELECT RAISE(IGNORE); END")
            try:
                tick()
                assert api.call(other)["status"]["phase"]=="Pending"
                reply()
            finally:
                db.execute("DROP TRIGGER reject_conflict")
            tick()
            assert api.call(other)["status"]["phase"]=="Failed"
            assert api.call(path)["status"]["phase"]=="Running" and events()==[(3,)]
            reply()
            api.call(other,"DELETE")
            tick()
            reply()
            print("PASS explicit node hostPort conflict rollback and incumbent service continuity")
            api.call(path,"DELETE")
            tick()
            assert not alias.is_symlink() and count(str(state/"cri.sock"))==0
            print("PASS hostPort rollback, replay, single Running event and cleanup")


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    with tempfile.TemporaryDirectory(prefix="port-",dir="/tmp") as tmp:
        exercise(Path(tmp))
