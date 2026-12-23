"""Exercise two separate Linux guests on an OrbStack private network.

Run from k3s on the host with python3 -B tests/two_vm.py. Each build directory
(build/ga/{arm64,x86_64}) holds k3s/build/k3s, gateway and guest.elf.
"""
from contextlib import closing
import json
import os
import platform
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

from managed_runtime import Api, count, free_port, prepare_image, process, until, wait_for

BASE = Path(os.environ.get("K3S_ORB_BUILD","build/ga")).resolve()
NS = "/api/v1/namespaces/default/"
NODE = "/api/v1/nodes/"
WORKER = "worker-remote"
ARCH = {"x86_64":"x86_64","aarch64":"arm64","arm64":"arm64"}[platform.machine()]


def emit(**fields):
    print(json.dumps(fields), flush=True)


def run_worker(ip, root):
    build = BASE/ARCH
    binary = build/"k3s/build/k3s"
    settings = json.loads(sys.stdin.readline())
    ca = root/"ca.pem"
    ca.write_text(settings["ca"])
    os.environ["K3S_GUEST_ELF"] = str(build/"guest.elf")
    tag = prepare_image(root)
    subprocess.run([build/"gateway","cri","load",root/"demo.tar","--tag",tag,
                    "--state-dir",root/"krun"],check=True,stdout=sys.stderr,timeout=15)
    args = [binary,"agent","--data-dir",root,"--server",settings["url"],
            "--ca-cert",ca,"--node",WORKER,"--node-ip",ip,
            "--token",settings["token"],"--tick-ms","250"]
    with process(args) as child:
        until((root/"krun/cri.sock").is_socket,"worker gateway",child)
        emit(port=free_port())
        try:
            for line in sys.stdin:
                op = line.strip()
                if op == "end":
                    break
                if op == "pause":
                    child.send_signal(signal.SIGSTOP)
                    assert os.WIFSTOPPED(os.waitpid(child.pid,os.WUNTRACED)[1])
                if op == "resume":
                    child.send_signal(signal.SIGCONT)
                if op == "projection":
                    until(lambda: any(b"projection-ok" in log.read_bytes()
                                      for log in (root/"krun/logs").glob("*.log")),
                          "remote guest read mounted keys and rejected writes",child)
                emit(objects=count(str(root/"krun/cri.sock")))
        finally:
            if child.poll() is None:
                child.send_signal(signal.SIGCONT)


def worker_vm(args, params):
    worker = subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
    worker.stdin.write(json.dumps(params)+"\n")
    worker.stdin.flush()
    return worker


def exercise(api, worker, ip):
    def request(op):
        worker.stdin.write(op+"\n")
        worker.stdin.flush()
        return json.loads(worker.stdout.readline())["objects"]

    def ready():
        obj = api.call(NODE+WORKER,status=(200,404))
        if obj.get("code")==404: return None
        return obj.get("status",{}).get("conditions",[{}])[0].get("status")

    port = json.loads(worker.stdout.readline())["port"]
    until(lambda: ready()=="True","worker ready",worker)
    node = api.call(NODE+WORKER)
    uid = node["metadata"]["uid"]
    assert node["status"]["nodeInfo"]["architecture"] in ("x86_64","amd64","arm64","aarch64")
    api.call(NODE+"control","PATCH",{"spec":{"unschedulable":True}})
    api.create(NS+"services","echo",spec={"selector":{"app":"echo"},
                                        "ports":[{"port":80,"targetPort":8040}]})
    guest = {"name":"main","image":"krun-demo:test","command":["/bin/hello","serve"],
             "securityContext":{"runAsUser":405,"runAsGroup":100},
             "ports":[{"containerPort":8040,"hostPort":port}]}
    api.call(NS+"pods","POST",{"metadata":{"name":"echo","labels":{"app":"echo"}},
                                "spec":{"containers":[guest]}},(201,))
    path = NS+"pods/echo"
    pod = wait_for(api,path,"Running")
    assert pod["spec"]["nodeName"] == WORKER
    cid = pod["status"]["containerStatuses"][0]["containerID"]

    def addresses():
        return api.call(NS+"endpoints/echo")["subsets"][0]["addresses"]

    def echo():
        with socket.create_connection((ip,port),timeout=4) as conn:
            conn.sendall(b"vm-echo")
            conn.shutdown(socket.SHUT_WR)
            with conn.makefile("rb") as data:
                assert data.read() == b"vm-echo"

    until(lambda: len(addresses())==1,"remote endpoint")
    echo()
    assert request("pause")==2
    started = time.monotonic()
    while ready()!="False" and time.monotonic()-started<25:
        time.sleep(.25)
    assert ready()=="False"
    until(lambda: not addresses(),"expired endpoint removed")
    api.create(NS+"pods","queued",spec={"containers":[dict(guest,ports=[])]})
    api.call("/k3s/reconcile","POST")
    assert api.call(NS+"pods/queued")["status"]["phase"]=="Pending"
    assert request("resume")==2
    until(lambda: ready()=="True" and len(addresses())==1,"rejoin")
    assert api.call(NODE+WORKER)["metadata"]["uid"]==uid
    assert api.call(path)["status"]["containerStatuses"][0]["containerID"]==cid
    echo()
    wait_for(api,NS+"pods/queued","Running")
    for target in (path,NS+"pods/queued"):
        api.call(target,"DELETE")
        wait_for(api,target,None)
    assert request("count")==0
    api.create(NS+"configmaps","worker-config",data={"config":"projection-test\n","host":"k3s-node-1"})
    volume = {"name":"selected","configMap":{"name":"worker-config","items":[
        {"key":"config","path":"Corefile"},{"key":"host","path":"NodeHosts"}]}}
    reader = dict(guest,ports=[],command=["/bin/hello","projection"],
                  volumeMounts=[{"name":"selected","mountPath":"/etc/coredns","readOnly":True}])
    api.create(NS+"pods","reader",spec={"containers":[reader],"volumes":[volume]})
    assert wait_for(api,NS+"pods/reader","Running")["spec"]["nodeName"]==WORKER
    assert request("projection")==2
    api.call(NS+"pods/reader","DELETE")
    wait_for(api,NS+"pods/reader",None)
    assert request("count")==0
    print("PASS remote non-root ConfigMap key mapping and read-only mount",file=sys.stderr,flush=True)
    print("PASS cross-VM TLS registration, remote hostPort echo, lease expiry, endpoint withdrawal, "
          "pending admission, same UID/CID recovery, zero CRI objects",flush=True)


def main():
    control,worker_ip = sys.argv[2:4]
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="k3-dual-") as tmp:
        root = Path(tmp)
        binary = BASE/ARCH/"k3s/build/k3s"
        port = free_port()
        args = [binary,"server","--node","control","--data-dir",root,"--bind-address",control,
                "--node-ip",control,"--tls-san","IP:"+control,"--tick-ms","250","--https-listen-port",str(port)]
        # A dedicated control plane does not need a schedulable local runtime.
        if ARCH == "x86_64":
            args.extend(["--container-runtime-endpoint",str(root/"absent.sock")])
        with process(args) as server:
            until((root/"kubeconfig.yaml").exists,"bootstrap",server)
            api = Api(port,root/"tls",host=control)
            with closing(api.conn):
                token = subprocess.check_output([binary,"token","create","--node",WORKER,"--ttl","5m","--data-dir",root],
                                                text=True,timeout=8).strip()
                # The host relays only the public CA and a short-lived worker credential.
                emit(url=f"https://{control}:{port}",ca=(root/"tls/server-ca.crt").read_text(),token=token)
                class Bridge:
                    stdin = sys.stdout
                    stdout = sys.stdin
                    poll = server.poll
                exercise(api,Bridge(),worker_ip)
                if ARCH != "x86_64":
                    assert count(str(root/"krun/cri.sock"))==0


def read_message(child):
    if not select.select([child.stdout],[],[],60)[0]:
        raise TimeoutError("VM did not reply within 60 seconds")
    line = child.stdout.readline()
    if not line:
        raise RuntimeError("VM process stopped")
    return line


def host():
    vms = [os.environ.get("K3S_SERVER_VM","krun-x86"),os.environ.get("K3S_WORKER_VM","krun-arm64")]
    ips = [subprocess.check_output(["orb","-m",vm,"hostname","-I"],text=True).split()[0] for vm in vms]
    assert ips[0]!=ips[1]
    control = ["orb","-m",vms[0],"python3","-B","tests/two_vm.py","control",*ips,str(BASE)]
    worker = ["orb","-m",vms[1],"python3","-B","tests/two_vm.py","worker",ips[1],str(BASE)]
    bridge(control, worker)


def bridge(control_args, worker_args):
    with subprocess.Popen(control_args, stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) as control:
        settings = json.loads(read_message(control))
        with worker_vm(worker_args,settings) as worker:
            try:
                while True:
                    line = read_message(worker)
                    control.stdin.write(line)
                    control.stdin.flush()
                    op = read_message(control).strip()
                    if op.startswith("PASS "):
                        print(op)
                        break
                    if op not in ("pause","resume","count","projection"):
                        raise RuntimeError("controller stopped")
                    worker.stdin.write(op+"\n")
                    worker.stdin.flush()
            finally:
                worker.stdin.close()
            assert worker.wait(15)==0
        assert control.wait(15)==0


if __name__=="__main__":
    if len(sys.argv)==1:
        host()
    elif sys.argv[1]=="control":
        BASE = Path(sys.argv[4])
        main()
    else:
        BASE = Path(sys.argv[3])
        with tempfile.TemporaryDirectory(dir="/tmp",prefix="k3-worker-") as tmp:
            run_worker(sys.argv[2],Path(tmp))
