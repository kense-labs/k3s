"""mTLS access audit failure, recovery and rename rotation in a private store."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from managed_runtime import Api, command, issue, process, registration, reject, serving, until, worker_call

BASE = "/api/v1/namespaces/default/configmaps"
NODES = "/api/v1/nodes"


def events(path):
    records = []
    with path.open("rb") as stream:
        for line in stream:
            assert line.endswith(b"\n")
            obj = json.loads(line)
            assert obj["kind"] == "Event" and obj["apiVersion"] == "audit.k8s.io/v1"
            if obj["resource"] == "configmaps":
                records.append((obj["verb"],obj["requestURI"],obj["responseStatus"]["code"]))
    return records


def exercise(root):
    path = root/"audit.jsonl"
    old = root/"previous.jsonl"
    args = command(root,"--container-runtime-endpoint",root/"absent.sock")
    reject([*args,"--audit-log",str(root/("a"*256))],b"invalid audit log path")
    port = int(args[args.index("--https-listen-port")+1])
    with process([*args,"--audit-log",path]) as proc:
        tls = root/"tls"
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"mTLS",proc)
        api = Api(port,tls)
        target = BASE+"/original"
        with closing(api.conn), closing(sqlite3.connect(root/"state.db")) as db:
            first = api.create(BASE,"original",data={"value":"private-value"})
            assert ("POST",BASE,200) in events(path)
            token = issue(root)
            path.rename(old)
            before = old.read_bytes()
            path.mkdir()
            try:
                for uri, method, payload in (
                    (target,"GET",None), (BASE,"POST",{"metadata":{"name":"lost"}}),
                    (target,"PATCH",{"data":{"value":"changed"}}), (target,"DELETE",None)):
                    denial = api.call(uri,method,payload,(503,))
                    assert denial["reason"] == "ServiceUnavailable" and "private-value" not in str(denial)
                worker_call(root,port,"invalid",target,status=401)
                worker_call(root,port,token,NODES,"POST",registration(),503)
                assert db.execute("SELECT count(*) FROM k3s_nodes WHERE name='managed-worker'").fetchone()==(0,)
                assert db.execute("SELECT count(*) FROM k3s_configmaps WHERE name='lost'").fetchone()==(0,)
            finally:
                path.rmdir()
            assert api.call(target)["metadata"]["resourceVersion"] == first["metadata"]["resourceVersion"]
            assert api.call(target)["data"] == first["data"]
            api.create(BASE,"lost")
            worker_call(root,port,token,NODES,"POST",registration())
            worker_call(root,port,token,BASE,status=403)
            status_path = "/api/v1/namespaces/default/pods/missing/status"
            worker_call(root,port,token,status_path,"PUT",{"status":{"phase":"Pending"}},403)
            api.call(status_path,"PUT",{"status":{"phase":"Pending"}},(404,))
            def read(_):
                reader = Api(port,tls)
                with closing(reader.conn):
                    for _ in range(10):
                        assert reader.call(target)["data"] == first["data"]
            with ThreadPoolExecutor(8) as pool:
                list(pool.map(read,range(8)))
            assert old.read_bytes()==before
            rows = events(path)
            assert rows.count(("GET",target,200)) == 82
            assert rows.count(("POST",BASE,200)) == 1
            assert rows.count(("GET",BASE,403)) == 1
            for log in (path,old):
                assert b"private-value" not in log.read_bytes() and token.encode() not in log.read_bytes()
    print("PASS mTLS audit failure 503, retained denials, worker rollback, rotation and 80 concurrent reads")


if __name__=="__main__":
    with TemporaryDirectory(dir="/tmp") as tmp:
        exercise(Path(tmp))
