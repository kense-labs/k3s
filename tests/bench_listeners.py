"""Compare the old one-shot nc loop with the persistent guest on the same proxy."""
from collections import Counter
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import tempfile
import time

from managed_runtime import Api, command, process, serving, until, wait_for
from proxy_contracts import node_ports

BASE = "/api/v1/namespaces/default/"
LOOP = r"""while true; do printf 'HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n' | nc -l -p 8080; done"""


def trial(api, listeners, replicas):
    name = f"{listeners}-{replicas}"
    node, = node_ports(1)
    api.create(BASE+"services",name,spec={"type":"NodePort","selector":{"app":name},
        "ports":[{"port":80,"targetPort":8080,"nodePort":node}]})
    container = {"name":"web","ports":[{"containerPort":8080}]}
    if listeners=="persistent":
        container.update(image="krun-demo:test",command=["/bin/hello"],args=["web","ok"])
    else:
        container.update(image="alpine:3.10",command=["/bin/sh","-c"],args=[LOOP])
    pods = []
    for i in range(replicas):
        pod = name+str(i)
        api.call(BASE+"pods","POST",{"metadata":{"name":pod,"labels":{"app":name}},
                 "spec":{"restartPolicy":"Never","containers":[container]}},(201,))
        pods.append(BASE+"pods/"+pod)
    for path in pods:
        wait_for(api,path,"Running")
    api.call("/k3s/reconcile","POST")
    time.sleep(.6)  # Same initial settling period for both backends.
    counts = Counter()
    for _ in range(64):
        with closing(http.client.HTTPConnection("127.0.0.1",node,timeout=4)) as direct:
            for route,conn,path in (("api",api.conn,BASE+"services/"+name+"/proxy"),
                                    ("node",direct,"/")):
                conn.request("GET",path)
                reply = conn.getresponse()
                data = reply.read()
                if reply.status==200:
                    assert data==b"ok\n",data
                counts[f"{route}_{reply.status}"] += 1
    for path in pods:
        api.call(path,"DELETE")
        wait_for(api,path,None)
    api.call(BASE+"services/"+name,"DELETE")
    print(json.dumps(dict(backend=listeners,replicas=replicas,**counts)),flush=True)
    if listeners=="persistent":
        assert counts=={"api_200":64,"node_200":64},counts


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="listeners-") as tmp:
        root = Path(tmp)
        args = command(root,"--container-runtime-endpoint",os.environ["K3S_TEST_CRI"])
        port = int(args[args.index("--https-listen-port")+1])
        with process(args) as server:
            until(lambda:(root/"kubeconfig.yaml").exists() and serving(root,port),"API",server)
            api = Api(port,root/"tls")
            with closing(api.conn):
                for size in (1,2):
                    for variant in ("oneshot","persistent"):
                        trial(api,variant,size)
