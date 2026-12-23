"""Run on both OrbStack guests before collecting two-node Conformance evidence."""
import argparse
from pathlib import Path
import re
import socket
import struct
import subprocess

from check_conformance import digest, require


def receive(stream, size):
    data = bytearray()
    while len(data) < size:
        part = stream.recv(size - len(data))
        require(part, "truncated TCP DNS answer")
        data.extend(part)
    return bytes(data)


def probe(kind, port):
    # The dedicated cluster uses the default Service CIDR. Query the local
    # listener on the agent as well as the authoritative server.
    question = b"\x0akubernetes\x07default\x03svc\x07cluster\x05local\0\0\1\0\1"
    query = struct.pack("!6H", 123, 256, 1, 0, 0, 0) + question
    with socket.socket(socket.AF_INET, kind) as client:
        client.settimeout(4)
        client.connect(("127.0.0.1", port))
        if kind == socket.SOCK_STREAM:
            client.sendall(struct.pack("!H", len(query)) + query)
            reply = receive(client, int.from_bytes(receive(client, 2), "big"))
        else:
            client.sendall(query)
            reply = client.recv(4096)
    require(len(reply) == len(query) + 16, "unexpected DNS response size")
    ident, flags, qd, an, ns, ar = struct.unpack("!6H", reply[:12])
    require((ident, qd, an, ns, ar) == (123, 1, 1, 0, 0) and flags & 0x820f == 0x8000 and
            reply[12:len(query)] == question and reply[-16:-10] == b"\xc0\x0c\0\1\0\1" and
            reply[-6:] == b"\0\4" + socket.inet_aton("10.43.0.1"), "wrong kubernetes Service answer")


def agent_port(process):
    # Match the managed gateway to this specific agent. A different
    # cluster on the same host may still answer on the old fixed port.
    children = {pid for task in (process/"task").iterdir()
                for pid in (task/"children").read_text().split()}
    ports = []
    for child in children:
        env = (process.parent/child/"environ").read_bytes().split(b"\0")
        for setting in env:
            match = re.fullmatch(rb"KRUN_DNS_PROXY=10\.43\.0\.10:([0-9]+)",setting)
            if match:
                ports.append(int(match.group(1)))
    require(len(ports) == 1 and 0 < ports[0] <= 65535, "expected one managed agent DNS proxy")
    return ports[0]


def check(run, binary, role, server_dns_port):
    require(re.fullmatch("[a-z0-9-]+", run), "invalid run")
    pid = subprocess.check_output(["systemctl", "--user", "show", f"k3s-{run}.service",
                                   "-p", "MainPID", "--value"], text=True).strip()
    process = Path("/proc") / pid
    candidate = Path("/tmp") / run / "k3s"
    require((process / "exe").samefile(candidate) and digest(binary) == digest(candidate),
            "wrong running executable")
    require((process / "cmdline").read_bytes().split(b"\0")[1:2] == [role.encode()], "wrong node role")
    port = server_dns_port if role == "server" else agent_port(process)
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        probe(kind, port)
    print(f"PASS {role} {digest(candidate)} UDP+TCP kubernetes.default.svc.cluster.local 10.43.0.1")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--role", choices=("server", "agent"), required=True)
    parser.add_argument("--server-dns-port", type=int, default=10053)
    check(**vars(parser.parse_args()))
