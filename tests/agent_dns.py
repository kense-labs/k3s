"""Two managed agents must retain independent TCP and UDP resolver endpoints."""
from contextlib import ExitStack
from pathlib import Path
import socket
import struct
import tempfile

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


def check(root):
    host, upstream = "127.0.0.2", dns_port()
    args = command(root,"--bind-address",host,"--node-ip",host,"--tls-san","IP:"+host,
                   "--disable-agent","--dns-port",str(upstream),"--ingress-port","0")
    https = args[args.index("--https-listen-port")+1]
    with ExitStack() as stack:
        server = stack.enter_context(process(args))
        until(lambda: (root/"kubeconfig.yaml").is_file(),"server configuration",server)
        expected = query(host,upstream,False)
        assert expected == socket.inet_aton("10.43.0.1")
        ports = set()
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
        for port in ports:
            for stream in (False,True):
                assert query("127.0.0.1",port,stream) == expected
    print("PASS two independent agents resolve the API Service over UDP and TCP")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="dns-agent-") as directory:
        check(Path(directory))
