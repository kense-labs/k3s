"""A real Linux echo guest behind the service and ingress listeners."""
from contextlib import closing, ExitStack
import http.client
import json
import os
from pathlib import Path
import random
import signal
import socket
import sqlite3
import tempfile
import time

from api_contracts import Api, wait_for
from managed_runtime import command, free_port, process, serving, until


def connect(port):
    deadline = time.monotonic()+4
    while True:
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=6)
        except ConnectionRefusedError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(.1)


def node_ports(count=2):
    # Separate test clusters can share the same host port range.
    ports = []
    for port in random.sample(range(30000,32768),count+32):
        with socket.socket() as candidate:
            try:
                candidate.bind(("127.0.0.1",port))
            except OSError:
                continue
            ports.append(port)
        if len(ports)==count:
            return ports
    raise AssertionError("no free NodePort pair")


HTTP_GET = b"GET / HTTP/1.0\r\n\r\n"


def binary_error(port):
    # L4 listeners must never send an HTTP response to a binary protocol.
    with connect(port) as conn:
        conn.sendall(b"\x00\x01\x02\x03abcd")
        assert conn.recv(1) == b""


def response(port, parts, status, finish=False):
    with connect(port) as conn:
        for part in parts:
            conn.sendall(part)
        if finish:
            conn.shutdown(socket.SHUT_WR)
        with http.client.HTTPResponse(conn) as reply:
            reply.begin()
            data = reply.read()
            assert reply.status == status, (port, status, reply.status, data[:80])
            assert int(reply.getheader("Content-Length")) == len(data)
            return data


def websocket(port, target, token=None, tls=None):
    headers = (b"Host: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
               b"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n"
               b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n")
    if token:
        headers += b"Authorization: Bearer "+token+b"\r\n"
        for bad in (b"%", b"%GG", b"%00", b""):
            request = b"GET "+target+b"?command="+bad+b" HTTP/1.1\r\n"+headers+b"\r\n"
            response(port,[request],422)
        response(port,[b"GET /api/v1/namespaces/invalid/exec HTTP/1.1\r\n"+headers+b"\r\n"],404)
    args = b"?command=/bin/hello&command=stream&command=a+%2B+b&stdout=true&stderr=true"
    with connect(port) as raw:
        with (tls.wrap_socket(raw,server_hostname="127.0.0.1") if tls else raw) as conn:
            conn.sendall(b"GET "+target+args+b" HTTP/1.1\r\n"+headers+b"\r\n")
            with conn.makefile("rb") as stream:
                assert stream.readline().startswith(b"HTTP/1.1 101 ")
                while (line := stream.readline()) != b"\r\n":
                    assert line
                channels = {1:bytearray(),2:bytearray(),3:bytearray()}
                while True:
                    opcode, length = stream.read(2)
                    if opcode == 0x88:
                        assert length == 2 and stream.read(2) == b"\x03\xe8"
                        break
                    assert opcode == 0x82 and length <= 126
                    if length == 126:
                        length = int.from_bytes(stream.read(2),"big")
                        assert length >= 126
                    assert 1 <= length <= 16385
                    message = stream.read(length)
                    assert len(message) == length
                    channels[message[0]].extend(message[1:])
    pattern = bytes(range(256))*513
    assert channels[1] == pattern[:131073], (len(channels[1]),channels[2][:120],channels[3])
    assert channels[2] == pattern[1:65538], len(channels[2])
    status = json.loads(channels[3])
    assert status["reason"] == "NonZeroExitCode" and status["details"]["causes"][0]["message"]=="7"


def security_contracts(api):
    spaces = "/api/v1/namespaces"
    ns = spaces+"/identity"
    pods = ns+"/pods"
    api.call(spaces,"POST",{"metadata":{"name":"identity","labels":{
        "pod-security.kubernetes.io/enforce":"restricted"}}},(201,))
    sc = {"runAsUser":405,"runAsGroup":100,"runAsNonRoot":True,"allowPrivilegeEscalation":False}
    def spec(ctx):
        return {"containers":[{"image":"krun-demo:test","securityContext":ctx}]}
    def reject(value, code):
        api.call(pods,"POST",{"metadata":{"name":"invalid"},"spec":value},(code,))
    for bad in ("root", {"runAsUser":-1}, {"runAsUser":2147483648}, {"runAsGroup":"10"},
                {"runAsNonRoot":1}, {"readOnlyRootFilesystem":"true"}):
        reject(spec(bad),422)
    reject(dict(spec(sc),hostNetwork=True),403)
    for key in ("hostPID","hostIPC"):
        reject(dict(spec(sc),**{key:True}),422)
    for bad in (dict(sc,runAsUser=0), dict(sc,runAsNonRoot=False), dict(sc,privileged=True),
                dict(sc,allowPrivilegeEscalation=True),
                {"runAsUser":405,"runAsNonRoot":True}, {"runAsNonRoot":True,"allowPrivilegeEscalation":False}):
        reject(spec(bad),403)
    for runtime in ("containerd","other"):
        reject(dict(spec(sc),runtimeClassName=runtime),403)
    for runtime in ("",42):
        reject(dict(spec(sc),runtimeClassName=runtime),422)
    reject(dict(spec(sc),ephemeralContainers={}),422)
    reject(dict(spec(sc),initContainers={}),422)
    for extra in ({"name":""},{"name":"Bad.Name"},{"name":"x"*64},{"name":1},
                  {"resources":[]},{"resources":{"requests":{"memory":"bad"}}}):
        value = spec(sc)
        value["containers"][0].update(extra)
        reject(value,422)
    assert not api.call(pods)["items"]
    owners = set()
    for kind in ("deployments","daemonsets","jobs","cronjobs"):
        group = "apps" if kind in ("deployments","daemonsets") else "batch"
        path = f"/apis/{group}/v1/namespaces/identity/{kind}"
        template = {"template":{"spec":spec({})}}
        value = {"schedule":"0-59 0-23 * * *","jobTemplate":{"spec":template}} if kind=="cronjobs" else template
        api.call(path,"POST",{"metadata":{"name":"bad"},"spec":value},(403,))
        template["template"]["spec"] = dict(spec(sc),runtimeClassName="")
        api.call(path,"POST",{"metadata":{"name":"bad-runtime"},"spec":value},(422,))
        template["template"]["spec"] = dict(spec(sc),runtimeClassName="krun")
        api.create(path,kind,spec=value)
        stored = next(v for v in api.call(path)["items"] if v["metadata"]["name"] == kind)
        entry = stored["spec"]
        if kind=="cronjobs":
            entry = entry["jobTemplate"]["spec"]
            api.create(path,"never",spec=dict(value,schedule="0 0 31 2 *"))
        else:
            owners.add(stored["metadata"]["uid"])
        assert entry["template"]["spec"]["containers"][0]["securityContext"] == sc
    for _ in range(3):
        api.call("/k3s/reconcile","POST")
    jobs = api.call("/apis/batch/v1/namespaces/identity/jobs")["items"]
    assert not any(job["metadata"]["name"].startswith("never-") for job in jobs)
    scheduled = next(job for job in jobs if job["metadata"]["name"].startswith("cronjobs-"))
    owners.add(scheduled["metadata"]["uid"])
    children = api.call(pods)["items"]
    assert owners <= {child["metadata"]["ownerReferences"][0]["uid"] for child in children}
    assert all(child["spec"]["containers"][0]["securityContext"]==sc for child in children)
    api.call(ns,"DELETE")
    wait_for(api,ns,None)
    print("  [OK] restricted identity admission and four controller templates through child Pods")


def reservations(api,path):
    ports = sorted(node_ports(21))
    def spec(node,port=80,kind="NodePort"):
        return {"type":kind,"ports":[{"port":port,"nodePort":node}]}
    def reject(value,status=409,where=path):
        api.call(where,"POST",{"metadata":{"name":"bad"},"spec":value},(status,))
    for invalid in (spec(0,80,"invalid"),spec(29999),spec(32768),spec("30000"),spec(ports[0],80,"ClusterIP"),
                    {"ports":[]},{"ports":{}},{"ports":[{"port":80},{"port":81}]},
                    {"ports":[{"port":80,"targetPort":False}]},{"ports":[{}]}):
        reject(invalid,422)
    first = api.create(path,"s0",spec=spec(ports[0]))
    reject(spec(ports[0]),where="/api/v1/namespaces/default/services")
    reject(spec(ports[1],ports[0],"LoadBalancer"))
    for i in range(1,18):
        api.create(path,"s"+str(i),spec=spec(ports[i]))
    api.create(path,"s18",spec=spec(ports[18],ports[19],"LoadBalancer"))
    reject(spec(ports[19]))
    reject(spec(ports[20],ports[19],"LoadBalancer"))
    api.create(path,"s19",spec=spec(ports[20],ports[20],"LoadBalancer"))
    binary_error(ports[0])
    for port in ports:
        assert response(port,[HTTP_GET],503) == b"k3s proxy: no endpoints\n"
    api.call(path+"/s0","DELETE")
    time.sleep(.4)
    assert response(ports[1],[HTTP_GET],503) == b"k3s proxy: no endpoints\n"
    new = api.create(path,"s0",spec=spec(ports[0]))
    assert new["metadata"]["uid"] != first["metadata"]["uid"]
    assert new["spec"]["clusterIP"] == first["spec"]["clusterIP"]
    for i in range(20):
        api.call(path+"/s"+str(i),"DELETE")
    def released():
        with socket.socket() as client:
            return client.connect_ex(("127.0.0.1",ports[-1])) != 0
    until(released,"release last Service socket")


def queued_connection(api,ns,port,database,server):
    # Established streams are multiplexed and no longer occupy dial workers.
    # Queue the fifth connection on the old listener while the private test
    # server is paused. Publish the new UID before that socket can be accepted.
    path = ns+"/services"
    old = api.call(path+"/echo")["metadata"]["uid"]
    with ExitStack() as stack:
        held = [stack.enter_context(connect(port)) for _ in range(4)]
        for client in held:
            client.sendall(b"hold")
        # Observe a listener refresh so the old listener is still active
        # when the accept loop resumes (250 ms refresh interval).
        barrier = node_ports()[0]
        api.create(path,"barrier",spec={"type":"NodePort","ports":[{"port":80,"nodePort":barrier}]})
        with connect(barrier):
            pass
        with closing(sqlite3.connect(database,timeout=.1)) as db:
            db.execute("BEGIN IMMEDIATE")
            changed = db.execute("UPDATE k3s_services SET id='svc_queued_replacement' WHERE id=? AND node_port=?",
                                 (old, port))
            assert changed.rowcount == 1
            server.send_signal(signal.SIGSTOP)
            try:
                os.waitpid(server.pid, os.WUNTRACED)
                stale = stack.enter_context(connect(port))
                stale.sendall(HTTP_GET)
                stale.shutdown(socket.SHUT_WR)
                db.commit()
            finally:
                server.send_signal(signal.SIGCONT)
        assert api.call(path+"/echo")["metadata"]["uid"] == "svc_queued_replacement"
        api.call(path+"/barrier","DELETE")
        api.call(path+"/echo","DELETE")
        new = api.create(path,"echo",spec={"type":"NodePort","selector":{"app":"relay"},
                         "ports":[{"port":80,"targetPort":8040,"nodePort":port}]})
        assert new["metadata"]["uid"] != old
        api.call("/k3s/reconcile","POST")
        for client in held:
            client.shutdown(socket.SHUT_WR)
        with http.client.HTTPResponse(stale) as reply:
            reply.begin()
            assert reply.status == 503 and reply.read() == b"k3s proxy: no endpoints\n"
        for client in held:
            with client.makefile("rb") as stream:
                assert stream.read() == b"hold"
    time.sleep(.35)
    with connect(port) as fresh:
        fresh.sendall(b"fresh")
        fresh.shutdown(socket.SHUT_WR)
        with fresh.makefile("rb") as stream:
            assert stream.read() == b"fresh"
    print("  [OK] queued NodePort connection denied across Service UID reuse")


def replace_listener_owner(api, path, port, database):
    # Publish both lifetimes back-to-back in the private fixture. Two separate
    # API requests can let a listener poll see an empty port between them.
    old = api.call(path)["metadata"]["uid"]
    with closing(sqlite3.connect(database)) as db, db:
        changed = db.execute("UPDATE k3s_services SET id='svc_replacement' WHERE id=? AND node_port=?",
                             (old, port))
        assert changed.rowcount == 1
    assert api.call(path)["metadata"]["uid"] == "svc_replacement"

    def rebound():
        with connect(port) as conn, http.client.HTTPResponse(conn) as reply:
            try:
                conn.sendall(HTTP_GET)
                reply.begin()
            except ConnectionResetError:
                # The old accept queue is discarded when its socket closes.
                return False
            data = reply.read()
            # The old UID cannot resolve an endpoint. Only the new owner can
            # reach the actual guest and discover that the target port is closed.
            if reply.status == 503:
                assert data == b"k3s proxy: no endpoints\n"
                return False
            assert reply.status == 502 and data == b"k3s proxy: backend error\n"
            return True

    until(rebound, "same port rebound to replacement Service UID")
    print("  [OK] NodePort rebound after atomic Service UID replacement")


def check(api, ingress, plain, token, database, server):
    spaces = "/api/v1/namespaces"
    ns = spaces+"/proxy-test"
    api.create(spaces,"proxy-test")
    reservations(api,ns+"/services")
    echo, closed = node_ports()
    for name,port,node in (("echo",8040,echo),("closed",8041,closed)):
        svc = api.create(ns+"/services",name,spec={"type":"NodePort","selector":{"app":"relay"},
                                                   "ports":[{"port":80,"targetPort":port,"nodePort":node}]})
        assert svc["spec"]["ports"][0]["nodePort"] == node
        path = {"path":"/","backend":{"service":{"name":name,"port":{"number":80}}}}
        rules = [{"host":name+".local","http":{"paths":[path]}}]
        api.create("/apis/networking.k8s.io/v1/namespaces/proxy-test/ingresses",name,spec={"rules":rules})
    api.call("/k3s/reconcile","POST")
    assert response(echo,[HTTP_GET],503) == b"k3s proxy: no endpoints\n"
    assert response(ingress,[b"GET / HTTP/1.1\r\nHost: absent.local\r\n\r\n"],404) == b"k3s ingress: no route/pod\n"
    api.call(ns+"/services/echo/proxy",status=(404,))
    expected = {"runAsUser":405,"runAsGroup":100,"runAsNonRoot":True,
                "allowPrivilegeEscalation":False,"readOnlyRootFilesystem":True}
    pod = {"metadata":{"name":"relay","labels":{"app":"relay"}},
           "spec":{"securityContext":{"runAsUser":400,"runAsGroup":100,"runAsNonRoot":True},
                   "containers":[{"securityContext":{"runAsUser":405,"allowPrivilegeEscalation":False,
                                                     "readOnlyRootFilesystem":True},"name":"echo-server","image":"krun-demo:test","command":["/bin/hello"],
                                  "args":["serve"],"ports":[{"containerPort":8040}]}]}}
    created = api.call(ns+"/pods","POST",pod,(201,))
    assert created["spec"]["containers"][0]["securityContext"] == expected
    assert api.call(ns+"/pods/relay")["spec"]["containers"][0]["securityContext"] == expected
    wait_for(api,ns+"/pods/relay","Running")
    for obj in (created, api.call(ns+"/pods/relay")):
        assert obj["spec"]["containers"][0]["name"] == "echo-server"
        assert obj["status"]["containerStatuses"][0]["name"] == "echo-server"
    # CRI Running can precede the guest's listen(2). Observe the guest
    # directly so even the first data-plane request must succeed.
    def listening():
        api.conn.request("GET",ns+"/pods/relay/log")
        reply = api.conn.getresponse()
        data = reply.read()
        return reply.status == 200 and data.strip() == b"LISTENING"
    until(listening,"guest listener ready")
    api.call("/k3s/reconcile","POST")
    mixed = [{"name":"dns","protocol":"UDP","port":53,"targetPort":8040},
             {"name":"dns-tcp","protocol":"TCP","port":53,"targetPort":8041},
             {"name":"metrics","protocol":"TCP","port":9153,"targetPort":8040}]
    api.create(ns+"/services","mixed",spec={"selector":{"app":"relay"},"ports":mixed})
    until(lambda: (api.call("/k3s/reconcile","POST") or True) and
          bool((api.call(ns+"/endpoints/mixed",status=(200,404)).get("subsets") or [{}])[0].get("addresses")),
          "mixed service endpoints")
    for key in ("metrics","9153"):
        api.conn.request("GET",ns+f"/services/mixed:{key}/proxy/raw")
        reply = api.conn.getresponse()
        body = reply.read()
        assert reply.status == 200 and body == b"raw-proxy", (key, reply.status, body[:160])
    api.call(ns+"/services/mixed:dns/proxy",status=(404,))
    api.call(ns+"/services/mixed:53/proxy",status=(500,))
    api.call(ns+"/services/mixed","DELETE")
    print("  [OK] named and numeric TCP proxy selection, no UDP-to-TCP fallback")
    binary_error(closed)
    assert response(closed,[HTTP_GET],502) == b"k3s proxy: backend error\n"
    assert response(ingress,[b"GET / HTTP/1.1\r\nHost: closed.local\r\n\r\n"],502) == b"k3s ingress: upstream error\n"
    api.call(ns+"/services/closed/proxy",status=(500,))
    api.conn.request("GET",ns+"/services/echo/proxy/raw")
    raw_reply = api.conn.getresponse()
    raw = raw_reply.read()
    assert (raw_reply.status,raw)==(200,b"raw-proxy"),(raw_reply.status,raw[:120])

    target = (ns+"/pods/relay/exec").encode()
    websocket(plain,target,token=token)
    websocket(api.conn.port,target,tls=api.context)
    print("  [OK] WebSocket exec, binary stdout and stderr across frames, exit 7 over loopback and mTLS")
    payload = bytes(range(256))*512
    with connect(echo) as conn:
        conn.sendall(payload[:100])
        time.sleep(.05)
        conn.sendall(payload[100:])
        conn.shutdown(socket.SHUT_WR)
        with conn.makefile("rb") as stream:
            assert stream.read() == payload

    # Use a persistent guest listener and a fresh TCP connection for every
    # request. Do not retry connection failures or HTTP 502 responses.
    for i in range(128):
        api.conn.request("GET",ns+"/services/echo/proxy/raw")
        response_from_service = api.conn.getresponse()
        assert response_from_service.status==200 and response_from_service.read()==b"raw-proxy",i
        request = f"POST /{i} HTTP/1.1\r\nHost: echo.local\r\nContent-Length: 3\r\n\r\n{i:03}".encode()
        with socket.create_connection(("127.0.0.1",echo),timeout=4) as conn:
            conn.sendall(request)
            with http.client.HTTPResponse(conn) as reply:
                reply.begin()
                data = reply.read()
                assert reply.status==200 and data==request, (i,reply.status,data[:80])
    print("  [OK] 128 Service proxy and NodePort pairs without retries")

    head = b"POST /test?q=1 HTTP/1.1\r\nHost: echo.local:80\r\n"
    response(ingress,[b"BROKEN\r\nHost: echo.local\r\n\r\n"],400)
    with connect(ingress) as split:
        split.sendall(b"POST /test?q=1 HTTP/1.1\r\nHo")
        time.sleep(.05)
        split.sendall(b"st: echo.local:80\r\nContent-Length: 1\r\n\r\nx")
        with http.client.HTTPResponse(split) as reply:
            reply.begin()
            assert reply.status == 200 and reply.read().endswith(b"\r\n\r\nx")
    for field in (b"Content-Length: -1", b"Content-Length: 16777217", b"Content-Length: 1\r\nContent-Length: 1",
                  b"Transfer-Encoding: chunked\r\nContent-Length: 1", b"Host: another.local",
                  b"Content-Length : 5", b"BadHeader", b"Transfer-Encoding: gzip"):
        response(ingress,[head+field+b"\r\n\r\n"],400)
    response(ingress,[head+b"Content-Length: 3\r\n\r\nab"],400,finish=True)
    forwarded = (head + b"X-Forwarded-Proto: http\r\nX-Forwarded-For: 127.0.0.1\r\n"
                 b"X-Real-IP: 127.0.0.1\r\nX-Forwarded-Host: echo.local\r\n")
    for parts in ([head+b"Content-Length: 131072\r\n\r\n",payload],
                  [head+b"Transfer-Encoding: chunked\r\n\r\n10000\r\n",payload[:65536],
                   b"\r\n10000\r\n",payload[65536:],b"\r\n0\r\n\r\n"]):
        raw = response(ingress,parts,200)
        assert raw == forwarded+b"Content-Length: 131072\r\nConnection: close\r\n\r\n"+payload, raw[:240]
    result = response(ingress,[head+b"Content-Length: 2\r\n\r\nokGET / HTTP/1.1\r\n\r\n"],200)
    assert result == forwarded+b"Content-Length: 2\r\nConnection: close\r\n\r\nok"
    replace_listener_owner(api,ns+"/services/closed",closed,database)
    queued_connection(api,ns,echo,database,server)
    api.call(ns+"/pods/relay","DELETE")
    wait_for(api,ns+"/pods/relay",None)
    jobs = "/apis/batch/v1/namespaces/proxy-test/jobs"
    template = {"spec":{"containers":[{"name":"exit","image":"krun-demo:test",
                                        "command":["/bin/hello"],"args":["identity"],"securityContext":expected}]}}
    api.create(jobs,"fail",spec={"backoffLimit":0,"template":template})
    def failed():
        api.call("/k3s/reconcile","POST")
        status = api.call(jobs+"/fail")["status"]
        conds = status.get("conditions") or []
        return any(c.get("type")=="Failed" and c.get("status")=="True" for c in conds) and status.get("failed")==1
    until(failed,"failed Job")
    assert failed()
    child, = api.call(ns+"/pods")["items"]
    assert child["spec"]["containers"][0]["securityContext"] == expected
    assert child["status"]["containerStatuses"][0]["state"]["terminated"]["exitCode"] == 7
    print("  [OK] guest exit 7 reaches terminal Job with no replacement at backoffLimit 0")
    api.call(ns,"DELETE")
    wait_for(api,ns,None)
    print("  [OK] Ingress framing, 128 KiB fixed/chunked bodies, NodePort half-close and failed endpoints")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="relay-",dir="/tmp") as tmp:
        root = Path(tmp)
        ingress = free_port()
        plain = free_port()
        args = command(root,"--port",str(plain),"--container-runtime-endpoint",os.environ["K3S_TEST_CRI"],"--ingress-port",str(ingress))
        port = int(args[args.index("--https-listen-port")+1])
        with process(args) as server:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"proxy API",server)
            api = Api(port,root/"tls")
            with closing(api.conn):
                security_contracts(api)
                check(api,ingress,plain,(root/"server/token").read_bytes().strip(),root/"state.db",server)
