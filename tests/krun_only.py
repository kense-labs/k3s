"""Exercise startup and replacement of a private krun Unix endpoint."""
from contextlib import closing
import os
from pathlib import Path
import select
import socket
import socketserver
import tempfile
import threading

from managed_runtime import Api, BIN, command, process, reject, serving, until


class Proxy(socketserver.BaseRequestHandler):
    def handle(self):
        mode = self.server.mode
        captured = bytearray()
        self.server.requests.append((mode,captured))
        with socket.socket(socket.AF_UNIX) as krun:
            krun.connect(self.server.endpoint)
            while True:
                ready = select.select([self.request,krun],[],[],5)[0]
                if not ready:
                    return
                if self.request in ready:
                    data = self.request.recv(65536)
                    if not data:
                        return
                    captured.extend(data)
                    krun.sendall(data)
                if krun in ready:
                    header = krun.recv(9,socket.MSG_WAITALL)
                    if len(header)!=9:
                        return
                    body = krun.recv(int.from_bytes(header[:3],"big"),socket.MSG_WAITALL)
                    if header[3]==0 and int.from_bytes(header[5:9],"big")==1 and b"krun" in body:
                        if mode=="foreign":
                            body = body.replace(b"krun",b"test",1)
                        elif mode=="api":
                            body = body.replace(b"\x22\x02v1",b"\x22\x02v2")
                        elif mode in ("duplicate","version","truncated"):
                            suffix = {"duplicate":b"\x12\x04test","version":b"\x1a\x01x","truncated":b"\x1a"}
                            body = body[5:]+suffix[mode]
                            body = b"\x00"+len(body).to_bytes(4,"big")+body
                            header = len(body).to_bytes(3,"big")+header[3:]
                    self.request.sendall(header+body)


def check(root,proxy):
    endpoint = ["--container-runtime-endpoint",proxy.server_address]
    args = command(root/"server",*endpoint)
    args[args.index("--tick-ms")+1] = "120000"
    port = int(args[args.index("--https-listen-port")+1])
    agent = [BIN, "agent", "--data-dir", root/"worker", "--server", "https://127.0.0.1:1",
             "--token", "test", "--ca-cert", root/"unused", *endpoint]
    # Without a control plane the agent must fail before opening the runtime.
    before = len(proxy.requests)
    reject(agent, b"control plane did not assign podCIDR")
    assert len(proxy.requests) == before
    # Supply the missing prerequisite to exercise the CRI rejection itself.
    for mode in ("foreign","duplicate","api","version","truncated"):
        proxy.mode = mode
        for cmd in (args, [*agent, "--pod-cidr", "10.88.2.0/24"]):
            before = len(proxy.requests)
            reject(cmd,b"krun CRI v1 required")
            assert any(m == mode and b"/runtime.v1.RuntimeService/Version" in data
                       for m, data in proxy.requests[before:]), mode
    proxy.mode = "valid"
    with process(args) as server:
        until(lambda: (root/"server/kubeconfig.yaml").exists() and serving(root/"server",port),"API",server)
        api = Api(port,root/"server/tls")
        with closing(api.conn):
            assert api.call("/k3s/ddd")["krun_alive"]
            before = len(proxy.requests)
            proxy.mode = "foreign"
            assert not api.call("/k3s/ddd")["krun_alive"]
            api.call("/k3s/reconcile","POST")
            assert any(mode=="foreign" for mode,data in proxy.requests[before:])
            proxy.mode = "valid"
            assert api.call("/k3s/ddd")["krun_alive"]
    version = b"/runtime.v1.RuntimeService/Version"
    status = b"/runtime.v1.RuntimeService/Status"
    for mode,data in proxy.requests:
        assert version in data,mode
        if mode!="valid":
            assert data.count(b"/runtime.v1.")==1,mode
    assert any(mode=="valid" and status in data and data.index(version)<data.index(status)
               for mode,data in proxy.requests)
    print("PASS krun-only server, agent, duplicate identity, live endpoint change and recovery")


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="krun-only-") as directory:
        root = Path(directory)
        with socketserver.ThreadingUnixStreamServer(str(root/"proxy.sock"),Proxy) as proxy:
            proxy.endpoint = os.environ["K3S_TEST_CRI"].removeprefix("unix://")
            proxy.requests = []
            thread = threading.Thread(target=proxy.serve_forever,daemon=True)
            thread.start()
            try:
                check(root,proxy)
            finally:
                proxy.shutdown()
                thread.join()
