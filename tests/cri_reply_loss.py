"""Drop the last HTTP/2 frame of a committed unary CRI call on a private socket."""
from contextlib import closing
import json
from pathlib import Path
import select
import sqlite3
import socket
import socketserver
import subprocess
import tempfile
import threading

from cri_inventory import stage_created, remove_staged
from local_start_recovery import container_state
from managed_runtime import (Api, BIN, ENV, RUN, issue, command, count, damaged_record, free_port, prepare_image,
                             process, serving, until, wait_for)


class Relay(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        with socket.socket(socket.AF_UNIX) as gateway:
            gateway.connect(self.server.endpoint)
            request = bytearray()
            while True:
                ready, _, _ = select.select([client, gateway], [], [], 8)
                if not ready:
                    raise TimeoutError("CRI relay")
                if client in ready:
                    data = client.recv(65536)
                    if not data:
                        return
                    request.extend(data)
                    if getattr(self.server,"deny_pulls",False) and b"/runtime.v1.ImageService/PullImage" in request:
                        self.server.attempts += 1
                        return
                    gateway.sendall(data)
                if gateway in ready:
                    header = gateway.recv(9, socket.MSG_WAITALL)
                    if len(header) != 9:
                        return
                    size = int.from_bytes(header[:3], "big")
                    body = gateway.recv(size, socket.MSG_WAITALL)
                    assert len(body) == size
                    target = self.server.drop
                    if (target and header[3] == 1 and header[4] & 1 and
                            b"/runtime.v1.RuntimeService/" + target[0].encode() in request):
                        self.server.drop.pop(0)
                        if self.server.crash:
                            self.server.crash.kill()
                            self.server.crash = None
                        return
                    client.sendall(header + body)


def scheduled(server, pod):
    # Kubernetes exposes a bound but not yet running Pod as Pending.
    assert pod["status"]["phase"] == "Pending", pod["status"]
    node = pod["spec"]["nodeName"]
    assert node
    with closing(sqlite3.connect((server / "state.db").as_uri() + "?mode=ro", uri=True)) as db:
        row = db.execute("SELECT phase,node_name FROM k3s_pods WHERE id=?",
                         (pod["metadata"]["uid"],)).fetchone()
    return row == ("Scheduled", node)


def exercise(root, relay):
    server = root/"server"
    args = command(server, "--dns-port", str(free_port()), "--container-runtime-endpoint",
                   "unix://"+relay.server_address)
    args[args.index("--tick-ms")+1] = "120000"
    port = int(args[args.index("--https-listen-port")+1])
    pods = "/api/v1/namespaces/default/pods"
    audit = root/"cri/audit.jsonl"
    with process(args) as proc:
        until(lambda: (server/"kubeconfig.yaml").exists() and serving(server,port), "API", proc)
        api = Api(port,server/"tls")
        with closing(api.conn):
            # A disconnected PullImage must not authorize a cached Always
            # volume. A missing Never volume must never initiate a pull.
            relay.deny_pulls = True
            try:
                for policy, ref in (("Always","krun-demo:test"),("Never","missing.invalid/demo:absent")):
                    relay.attempts = 0
                    name = "blocked-volume-"+policy.lower()
                    volume = dict(name="payload",image=dict(reference=ref,pullPolicy=policy))
                    container = dict(name="main",image="krun-demo:test",command=["/bin/hello"],
                                     volumeMounts=[dict(name="payload",mountPath="/payload",readOnly=True)])
                    api.create(pods,name,spec=dict(restartPolicy="Never",containers=[container],volumes=[volume]))
                    api.call("/k3s/reconcile","POST")
                    assert scheduled(server,api.call(pods+"/"+name))
                    assert count(relay.endpoint)==0
                    assert (relay.attempts > 0 if policy=="Always" else relay.attempts==0), (policy,relay.attempts)
                    api.call(pods+"/"+name,"DELETE")
                    wait_for(api,pods+"/"+name,None)
            finally:
                relay.deny_pulls = False
            print("PASS disconnected Always and absent Never image volumes")
            # Without a complete inventory the server cannot identify the
            # committed sandbox. Deletion must reclaim it without launching.
            relay.drop = ["RunPodSandbox", "ListPodSandbox"]
            guest = dict(name="main", image="krun-demo:test", command=["/bin/hello"])
            path = pods+"/unconfirmed"
            api.create(pods,"unconfirmed",spec=dict(restartPolicy="Never",containers=[guest]))
            api.call("/k3s/reconcile","POST")
            assert not relay.drop and scheduled(server, api.call(path))
            assert count(relay.endpoint) == 1
            api.call(path,"DELETE")
            wait_for(api,path,None)
            assert count(relay.endpoint) == 0
            assert not any(json.loads(line)["event"] == "CreateContainer"
                           for line in audit.read_bytes().splitlines())
            assert not list(server.glob(".k3s-sandbox-*"))
            api.create(pods,"blocked",spec=dict(restartPolicy="Never",containers=[guest]))
            lock = server/".k3s-start.db"
            with closing(sqlite3.connect(lock)) as owner:
                owner.execute("BEGIN IMMEDIATE")
                api.call("/k3s/reconcile","POST")
                assert count(relay.endpoint)==0 and scheduled(server, api.call(pods+"/blocked"))
            original = lock.rename(server/"saved-lock")
            lock.mkdir()
            try:
                api.call("/k3s/reconcile","POST")
                assert count(relay.endpoint)==0 and scheduled(server, api.call(pods+"/blocked"))
            finally:
                lock.rmdir()
                original.rename(lock)
            wait_for(api,pods+"/blocked","Running")
            with closing(sqlite3.connect(lock)) as owner:
                owner.execute("BEGIN IMMEDIATE")
                api.call(pods+"/blocked","DELETE")
                api.call("/k3s/reconcile","POST")
                assert count(relay.endpoint)==2
            wait_for(api,pods+"/blocked",None)
            assert count(relay.endpoint)==0
            print("  [OK] lost sandbox and inventory replies defer execution until cleanup")

            for method in ("RunPodSandbox", "CreateContainer", "StartContainer", "ContainerStatus"):
                name = method.lower()
                path = pods+"/"+name
                offset = audit.stat().st_size if audit.exists() else 0
                def ids(event):
                    rows = (json.loads(line) for line in audit.read_bytes()[offset:].splitlines())
                    return [r["resource_id"] for r in rows if r["event"] == event]

                relay.drop = [method]
                guest = dict(name="main", image="krun-demo:test", command=["/bin/hello"])
                if method == "ContainerStatus":
                    guest["args"] = ["exec"]
                api.create(pods,name,spec=dict(restartPolicy="Never",containers=[guest]))
                api.call("/k3s/reconcile","POST")
                assert not relay.drop, method
                if method != "RunPodSandbox":
                    assert scheduled(server, api.call(path))
                    assert count(relay.endpoint) == (0 if method == "CreateContainer" else 2)
                if method == "ContainerStatus":
                    cid, = ids("StartContainer")
                    until(lambda: container_state(relay.endpoint,cid) == (2,7), "guest exit", proc)
                pod = wait_for(api,path,"Failed" if method == "ContainerStatus" else "Running")
                status = pod["status"]["containerStatuses"][0]
                if method == "ContainerStatus":
                    assert status["state"]["terminated"]["exitCode"] == 7
                attempts = 2 if method == "CreateContainer" else 1
                assert len(ids("RunPodSandbox")) == len(ids("CreateContainer")) == attempts
                assert ids("StartContainer") == [ids("CreateContainer")[-1]]
                assert status["containerID"] == "krun://"+ids("StartContainer")[0]
                assert count(relay.endpoint) == 2
                api.call(path,"DELETE")
                wait_for(api,path,None)
                assert count(relay.endpoint) == 0
                print("  [OK]",method,"lost reply, one execution, no leaked sandbox")


def restart_after_loss(root, relay):
    """Keep a private external runtime alive while the API process disappears."""
    server = root/"restart"
    args = command(server,"--container-runtime-endpoint","unix://"+relay.server_address)
    args[args.index("--tick-ms")+1] = "120000"
    port = int(args[args.index("--https-listen-port")+1])
    pods = "/api/v1/namespaces/default/pods"
    audit = root/"cri/audit.jsonl"

    def client(proc):
        until(lambda: (server/"kubeconfig.yaml").exists() and serving(server,port),"restart",proc)
        return Api(port,server/"tls")

    for name, losses in (("sandbox",["RunPodSandbox","ListPodSandbox"]),
                         ("kill-sandbox",["RunPodSandbox"]),
                         ("kill-created",["CreateContainer"]),
                         ("concurrent",["RunPodSandbox","ListPodSandbox"]),
                         ("start",["StartContainer","ContainerStatus"])):
        path = pods+"/"+name
        offset = audit.stat().st_size if audit.exists() else 0
        guest = dict(name="main",image="krun-demo:test",command=["/bin/hello"],args=["serve"],
                     securityContext={"runAsUser":405,"runAsGroup":100},
                     ports=[{"containerPort":8040,"hostPort":free_port()}])
        with process(args) as proc:
            api = client(proc)
            with closing(api.conn):
                relay.drop = losses.copy()
                pod = api.call(pods,"POST",{"metadata":{"name":name,"labels":{"app":"echo"}},
                                            "spec":{"restartPolicy":"Never","containers":[guest]}},(201,))
                if name.startswith("kill-"):
                    relay.crash = proc
                    try:
                        api.call("/k3s/reconcile","POST")
                    except (ConnectionError, OSError):
                        pass
                    assert relay.crash is None and not relay.drop
                    assert count(relay.endpoint)==(1 if name=="kill-sandbox" else 2)
                else:
                    api.call("/k3s/reconcile","POST")
                    assert not relay.drop and scheduled(server, api.call(path))
                    assert count(relay.endpoint)==(2 if name=="start" else 1)
                    proc.kill()
                proc.wait(timeout=5)
        with process(args) as proc:
            api = client(proc)
            with closing(api.conn):
                if name=="sandbox":
                    receipt, = server.glob(".k3s-sandbox-*")
                    original = receipt.read_bytes()
                    for bad in (b"", b"x"*36, bytes([original[0]^1])+original[1:]):
                        receipt.write_bytes(bad)
                        api.call("/k3s/reconcile","POST")
                        assert count(relay.endpoint)==1 and scheduled(server, api.call(path))
                    receipt.write_bytes(original)
                    for method,remaining in (("ListPodSandbox",1),("RemovePodSandbox",0)):
                        relay.drop = [method]
                        api.call("/k3s/reconcile","POST")
                        assert not relay.drop and receipt.exists() and count(relay.endpoint)==remaining,method
                if name=="concurrent":
                    receipt, = server.glob(".k3s-sandbox-*")
                    attempt = receipt.read_bytes()[:36].decode()
                    pending = api.call(path)
                    node = api.call("/api/v1/nodes/"+pending["spec"]["nodeName"])["metadata"]["uid"]
                    duplicate,_ = stage_created(relay.endpoint,pending,node,sandbox_attempt=attempt)
                    other,_ = stage_created(relay.endpoint,pending,node,sandbox_attempt="another-attempt")
                    api.call("/k3s/reconcile","POST")
                    assert receipt.exists() and count(relay.endpoint)==3
                    assert scheduled(server, api.call(path))
                    remove_staged(relay.endpoint,duplicate)
                live = wait_for(api,path,"Running")
                if name=="concurrent":
                    assert count(relay.endpoint)==3
                    remove_staged(relay.endpoint,other)
                if name!="kill-created":
                    until(lambda: not list(server.glob(".k3s-sandbox-*")), "sandbox receipt cleanup")
                if name=="sandbox":
                    services = "/api/v1/namespaces/default/services"
                    api.create(services,"echo",spec={"selector":{"app":"echo"},"ports":[{"port":80,"targetPort":8040}]})
                    api.call("/k3s/reconcile","POST")
                    proxy = services+"/echo/proxy/raw"
                    def reachable():
                        api.conn.request("GET",proxy)
                        response = api.conn.getresponse()
                        payload = response.read()
                        return (response.status,payload)==(200,b"raw-proxy")
                    for directory,status in (("containers_meta",403),("sandboxes",500)):
                        until(reachable,"proxy",proc)
                        meta, = (root/"cri"/directory).glob("*.json")
                        with damaged_record(meta,b"k3s.io/node-uid",b"k3s.io/invalid"):
                            api.call(path+"/log",status=(status,))
                            api.call(proxy,status=(500,))
                    until(reachable,"proxy restored",proc)
                    api.call(services+"/echo","DELETE")
                    wait_for(api,services+"/echo",None)
                assert live["metadata"]["uid"]==pod["metadata"]["uid"]
                records = [json.loads(line) for line in audit.read_bytes()[offset:].splitlines()]
                started = [r["resource_id"] for r in records if r["event"]=="StartContainer"]
                assert len(started)==1 and live["status"]["containerStatuses"][0]["containerID"]=="krun://"+started[0]
                total = count(relay.endpoint)
                api.call(path,"DELETE")
                wait_for(api,path,None)
                assert count(relay.endpoint)==0
                assert total==2,(name,total)
                assert not list(server.glob(".k3s-sandbox-*"))
        print("  [OK]",name,"restart after lost",losses,"one start and no extra sandbox")


def restart_worker(root, relay):
    """The API and external CRI survive a worker crash at both create boundaries."""
    server = root/"control"
    worker = root/"worker"
    args = command(server,"--container-runtime-endpoint","unix://"+str(root/"offline.sock"))
    port = int(args[args.index("--https-listen-port")+1])
    pods = "/api/v1/namespaces/default/pods"
    audit = root/"cri/audit.jsonl"
    with process(args) as control:
        until(lambda: (server/"kubeconfig.yaml").exists() and serving(server,port),"control",control)
        agent = [BIN,"agent","--server",f"https://127.0.0.1:{port}","--data-dir",worker,
                 "--node","managed-worker","--token",issue(server),"--tick-ms","200",
                 "--ca-cert",server/"tls/server-ca.crt","--container-runtime-endpoint","unix://"+relay.server_address]
        api = Api(port,server/"tls")
        with closing(api.conn):
            api.call("/api/v1/nodes/k3s-node-1","PATCH",{"spec":{"unschedulable":True}})
            for method in ("RunPodSandbox","CreateContainer"):
                offset = audit.stat().st_size if audit.exists() else 0
                name = method.lower()
                path = pods+"/"+name
                with process(agent) as node:
                    relay.crash = node
                    relay.drop = [method]
                    guest = dict(name="main",image="krun-demo:test",command=["/bin/hello"])
                    api.create(pods,name,spec=dict(restartPolicy="Never",containers=[guest]))
                    assert node.wait(timeout=12)==-9 and relay.crash is None and not relay.drop
                    pending = api.call(path)
                    assert scheduled(server, pending)
                    assert pending["spec"]["nodeName"]=="managed-worker"
                    assert count(relay.endpoint)==(1 if method=="RunPodSandbox" else 2)
                    receipt, = worker.glob(".k3s-sandbox-*")
                with process(agent):
                    live = wait_for(api,path,"Running")
                    assert live["metadata"]["uid"]==pending["metadata"]["uid"]
                    assert count(relay.endpoint)==2
                    rows = [json.loads(line) for line in audit.read_bytes()[offset:].splitlines()]
                    cid, = [r["resource_id"] for r in rows if r["event"]=="StartContainer"]
                    assert live["status"]["containerStatuses"][0]["containerID"]=="krun://"+cid
                    api.call(path,"DELETE")
                    wait_for(api,path,None)
                    assert count(relay.endpoint)==0 and not receipt.exists()
                print("  [OK] agent killed before",method,"reply, one start, zero residual objects")

            with process(agent) as node:
                configs = "/api/v1/namespaces/default/configmaps"
                api.create(configs,"dynamic",data={"value":"before"})
                volumes = [dict(name="image",image=dict(reference="krun-demo:test",pullPolicy="Always")),
                           dict(name="dynamic",configMap=dict(name="dynamic"))]
                mounts = [dict(name=v["name"],mountPath="/"+v["name"],readOnly=True) for v in volumes]
                guest = dict(name="main",image="krun-demo:test",command=["/bin/hello"],volumeMounts=mounts)
                path = pods+"/refresh"
                api.create(pods,"refresh",spec=dict(nodeName="managed-worker",volumes=volumes,containers=[guest]))
                live = wait_for(api,path,"Running")
                folder, = worker.rglob(".k3s-agent-vol-"+live["metadata"]["uid"])
                value = folder/"m_1/value"
                assert value.read_text()=="before"
                relay.attempts = 0
                relay.deny_pulls = True
                try:
                    api.call(configs+"/dynamic","PATCH",{"data":{"value":"after"}})
                    until(lambda: value.read_text()=="after","refresh alongside image",node)
                    assert relay.attempts==0
                    assert api.call(path)["status"]["phase"]=="Running"
                finally:
                    relay.deny_pulls = False
                api.call(path,"DELETE")
                wait_for(api,path,None)
                assert count(relay.endpoint)==0
                print("PASS live ConfigMap refresh beside immutable image without another pull")


def main(root):
    state = root/"cri"
    tag = prepare_image(root)
    subprocess.run([RUN,"cri","load",root/"demo.tar","--tag",tag,"--state-dir",state],
                   env=ENV,check=True,timeout=10)
    sock = state/"cri.sock"
    with process([RUN,"cri","serve","--socket",sock,"--state-dir",state]) as gateway:
        until(sock.is_socket,"gateway",gateway)
        with socketserver.UnixStreamServer(str(root/"relay.sock"),Relay) as relay:
            relay.endpoint = str(sock)
            relay.crash = None
            relay.drop = []
            thread = threading.Thread(target=relay.serve_forever)
            thread.start()
            try:
                exercise(root,relay)
                restart_after_loss(root,relay)
                restart_worker(root,relay)
            finally:
                relay.shutdown()
                thread.join()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="cri-reply-") as tmp:
        main(Path(tmp))
