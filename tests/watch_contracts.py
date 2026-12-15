"""Real TLS list/watch handoff, changes, stale cursors and selector isolation."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from managed_runtime import Api, ENV, command, process, serving, until

DEPS = "/apis/apps/v1/namespaces/default/deployments"
PODS = "/api/v1/namespaces/default/pods"
TEMPLATE = {"spec":{"containers":[{"name":"main","image":"demo"}]}}
SPEC = {"replicas":0,"template":TEMPLATE}


def check(root):
    args = command(root,"--container-runtime-endpoint",root/"absent.sock")
    args[args.index("--tick-ms")+1] = "120000"
    port = int(args[args.index("--https-listen-port")+1])
    with process(args) as server:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",server)
        api = Api(port,root/"tls")
        reader = Api(port,root/"tls")

        def watch(path, cursor, options=""):
            sep = "&" if "?" in path else "?"
            reader.conn.request("GET",path+sep+"watch=true&resourceVersion="+cursor+options)
            response = reader.conn.getresponse()
            body = response.read()
            assert response.status == 200,(response.status,body[:100])
            return [json.loads(line) for line in body.splitlines()]

        def cursor(path):
            return api.call(path)["metadata"]["resourceVersion"]

        def change(path, action, kind, name):
            rv = cursor(path)
            pending = pool.submit(watch,path,rv)
            time.sleep(.15)
            assert not pending.done(),pending.result()
            action()
            event, = pending.result(timeout=4)
            obj = event["object"]
            assert event["type"] == kind and obj["metadata"]["name"] == name,event
            assert int(obj["metadata"]["resourceVersion"]) > int(rv)
            return obj

        with closing(api.conn), closing(reader.conn), ThreadPoolExecutor(1) as pool:
            reader.call("/version")
            api.create(DEPS,"anchor",spec=SPEC)
            api.create(DEPS,"zulu",spec=SPEC)
            assert len(api.call(DEPS+"?notwatch=true")["items"]) == 2
            assert not api.call(DEPS+"?fieldSelector=metadata.namespace%3Dother")["items"]
            api.call(DEPS+"?fieldSelector=spec.nodeName%3Ddemo",status=(422,))
            api.call(DEPS+"?watch=true&resourceVersion=invalid",status=(422,))
            api.call(DEPS+"?watch=true&resourceVersion=1&timeoutSeconds=-1",status=(422,))
            old = cursor(DEPS)
            obj = change(DEPS,lambda:api.create(DEPS,"middle",spec=SPEC),"ADDED","middle")
            uid = obj["metadata"]["uid"]
            expired = api.call(DEPS+"?watch=true&resourceVersion="+old,status=(410,))
            assert expired["reason"] == "Expired"
            selected = DEPS+"?fieldSelector=metadata.name%3Dmiddle"
            initial = api.call(selected+"&watch=1")
            assert initial["type"]=="ADDED" and initial["object"]["metadata"]["uid"]==uid
            observed = change(selected,lambda:api.call("/k3s/reconcile","POST"),"MODIFIED","middle")
            assert observed["status"]["observedGeneration"]==1
            def scale():
                api.call(DEPS+"/middle","PATCH",{"spec":{"replicas":2}})
            updated = change(DEPS,scale,"MODIFIED","middle")
            assert updated["spec"]["replicas"]==2
            deleted = change(DEPS,lambda:api.call(DEPS+"/middle","DELETE"),"DELETED","middle")
            assert deleted["metadata"]["uid"] == uid
            other = "/apis/apps/v1/deployments"
            pending = pool.submit(watch,selected,cursor(selected),"&timeoutSeconds=1&allowWatchBookmarks=true")
            start = time.monotonic()
            time.sleep(.15)
            api.create(other.replace("/deployments","/namespaces/kube-system/deployments"),"middle",spec=SPEC)
            bookmark, = pending.result(timeout=4)
            assert .9 < time.monotonic()-start < 3
            assert bookmark["type"] == "BOOKMARK" and bookmark["object"]["kind"]=="Deployment"
            assert bookmark["object"]["metadata"]["resourceVersion"]==cursor(selected)
            change(other,lambda:api.create(DEPS,"beta",spec=SPEC),"ADDED","beta")
            api.create(PODS,"alpha",**TEMPLATE)
            pod = change(PODS,lambda:api.create(PODS,"second",**TEMPLATE),"ADDED","second")
            assert pod["kind"]=="Pod"
            assert not watch(PODS,cursor(PODS),"&timeoutSeconds=1")
            res = subprocess.run([os.getenv("KUBECTL") or "kubectl","--kubeconfig",root/"kubeconfig.yaml",
                "-v=6","wait","--for=condition=Available","--timeout=6s","deployment/anchor"],
                capture_output=True,text=True,env=ENV,timeout=12)
            attempts = res.stderr.count("watch=true")
            assert res.returncode==0 and attempts<=3 and "very short watch" not in res.stderr,attempts
            print("PASS watch lifecycle, scope, timeout, bookmark, stale cursor and kubectl wait",attempts)


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="k3-watch-") as tmp:
        check(Path(tmp))
