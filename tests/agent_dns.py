"""Two managed agents must retain independent TCP and UDP resolver endpoints."""
from contextlib import ExitStack, closing
from pathlib import Path
import socket
import struct
import tempfile

from api_contracts import Api
from dns_parallel import read_exact
from orb_preflight import agent_port
from managed_runtime import BIN, command, doctor, issue, process, until
from run_cri_e2e import dns_port


def query(host, port, stream):
    labels = ("kubernetes","default","svc","cluster","local")
    question = b"".join(bytes([len(s)])+s.encode() for s in labels)+b"\0\0\1\0\1"
    payload = struct.pack("!6H",312,256,1,0,0,0)+question
    with socket.socket(type=socket.SOCK_STREAM if stream else socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.connect((host,port))
        if stream:
            sock.sendall(struct.pack("!H",len(payload))+payload)
            answer = read_exact(sock,int.from_bytes(read_exact(sock,2),"big"))
        else:
            sock.sendall(payload)
            answer = sock.recv(4096)
    assert answer[:2] == payload[:2] and answer[3] & 15 == 0
    assert answer[6:8] == b"\0\1" and answer[12:12+len(question)] == question
    return answer[-4:]


def api_port(process):
    children = {pid for task in (process/"task").iterdir()
                for pid in (task/"children").read_text().split()}
    prefix = b"KRUN_API_PROXY=10.43.0.1:"
    ports = [int(entry[len(prefix):]) for child in children
             for entry in (process.parent/child/"environ").read_bytes().split(b"\0")
             if entry.startswith(prefix)]
    assert len(ports) == 1 and 0 < ports[0] <= 65535
    return ports[0]


def check(root):
    host, upstream = "127.0.0.2", dns_port()
    args = command(root,"--bind-address",host,"--node-ip",host,"--tls-san","IP:"+host,
                   "--disable-agent","--dns-port",str(upstream),"--ingress-port","0")
    https = args[args.index("--https-listen-port")+1]
    with ExitStack() as stack:
        server = stack.enter_context(process(args))
        until(lambda: (root/"kubeconfig.yaml").is_file(),"server configuration",server)
        # The kubeconfig is written before the DNS listener binds. Wait
        # only for initial connection refusal, never retry a wrong answer.
        expected = socket.inet_aton("10.43.0.1")

        def dns_ready():
            try:
                answer = query(host,upstream,False)
            except ConnectionRefusedError:
                return False
            assert answer == expected
            return True

        until(dns_ready,"server UDP DNS",server)
        ports = set()
        proxies = set()
        for name in ("east","west"):
            state = root/name
            agent = stack.enter_context(process([BIN,"agent","--data-dir",state,
                "--server",f"https://{host}:{https}","--server-dns-port",str(upstream),
                "--node",name,"--node-ip","127.0.0.1","--token",issue(root,name),
                "--ca-cert",root/"tls/server-ca.crt"]))
            until(lambda: doctor(state),"managed agent",agent)
            port = agent_port(Path("/proc")/str(agent.pid))
            assert 0 < port <= 65535 and port not in ports
            ports.add(port)
            proxy = api_port(Path("/proc")/str(agent.pid))
            assert proxy not in proxies and proxy != port
            proxies.add(proxy)
            for _ in range(3):
                api = Api(proxy,root/"tls")
                with closing(api.conn):
                    assert api.call("/api/v1/namespaces/default")["metadata"]["name"] == "default"
        for port in ports:
            for stream in (False,True):
                assert query("127.0.0.1",port,stream) == expected
        assert ports.isdisjoint(proxies)
    for proxy in proxies:
        with socket.socket() as sock:
            sock.settimeout(2)
            assert sock.connect_ex(("127.0.0.1",proxy)) != 0, "API listener survived agent"
    print("PASS independent agent API proxies, mTLS requests and listener shutdown")
    print("PASS two independent agents resolve the API Service over UDP and TCP")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="dns-agent-") as directory:
        check(Path(directory))
