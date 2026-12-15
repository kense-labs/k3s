"""Check per-request DNS response identity over concurrent TCP and UDP sockets."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import socket
import struct
import tempfile
from threading import Barrier

from managed_runtime import Api, command, process, serving, until
from run_cri_e2e import dns_port


def read_exact(stream, size):
    data = bytearray()
    while len(data) < size:
        fragment = stream.recv(size-len(data))
        assert fragment, "DNS stream ended before declared length"
        data.extend(fragment)
    return bytes(data)


def check(root):
    dns = dns_port()
    args = command(root,"--dns-port",str(dns),"--container-runtime-endpoint","unix://"+str(root/"unused.sock"))
    port = int(args[args.index("--https-listen-port")+1])
    with process(args) as server:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",server)
        api = Api(port,root/"tls")
        services = "/api/v1/namespaces/default/services"
        with closing(api.conn):
            answers = {}
            for i in range(8):
                name = f"lookup-{i}"
                svc = api.create(services,name,spec={"ports":[{"port":80}]})
                answers[name] = socket.inet_aton(svc["spec"]["clusterIP"])
            assert len(set(answers.values()))==8
            barrier = Barrier(16,timeout=8)

            def exchange(i):
                name = "absent" if i%5==0 else f"lookup-{(i//2+i//16)%8}"
                labels = (name,"default","svc","cluster","local")
                question = b"".join(bytes([len(s)])+s.encode() for s in labels)+b"\0\0\1\0\1"
                query = struct.pack("!6H",i,256,1,0,0,0)+question
                barrier.wait()
                with socket.socket(socket.AF_INET,socket.SOCK_STREAM if i%2 else socket.SOCK_DGRAM) as s:
                    s.settimeout(4)
                    s.connect(("127.0.0.1",dns))
                    if i%2:
                        s.sendall(struct.pack("!H",len(query))+query)
                        reply = read_exact(s,int.from_bytes(read_exact(s,2),"big"))
                    else:
                        s.send(query)
                        reply = s.recv(4096)
                rid,flags,qd,an,_,_ = struct.unpack("!6H",reply[:12])
                assert rid==i and qd==1 and flags & 0x8000 and reply[12:len(query)]==question, (i,reply)
                if name in answers:
                    assert flags & 15==0 and an==1 and reply[-4:]==answers[name], (i,reply)
                else:
                    assert flags & 15==3 and an==0, (i,reply)

            with ThreadPoolExecutor(16) as pool:
                for start in range(0,128,16):
                    list(pool.map(exchange,range(start,start+16)))
            for name in answers:
                api.call(services+"/"+name,"DELETE")
            print("PASS 128 concurrent DNS queries in 8 batches, TCP/UDP IDs, questions, addresses and NXDOMAIN")


if __name__=="__main__":
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="dns-par-") as tmp:
        check(Path(tmp))
