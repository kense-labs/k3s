"""Deliver a current leader heartbeat while a real K server awaits an election RPC."""
import http.server
import json
from pathlib import Path
import secrets
import ssl
import tempfile
import threading
import time

from enterprise_multinode_contracts import api_json, wait_ready
from managed_runtime import command, process


def exercise(root, delayed):
    token = secrets.token_hex(24)
    args = command(root, "--disable-agent", "--node-ip", "127.0.0.1",
                   "--node", "local", "--token", token, "--dns-port", "0", "--ingress-port", "0")
    port = int(args[args.index("--https-listen-port")+1])
    ca = root/"tls/server-ca.crt"
    with process(args+["--cluster-init"]):
        wait_ready(port, token, ca)

    meta_file = root/"raft-meta.json"
    meta = json.loads(meta_file.read_text())
    contacted = threading.Event()
    release = threading.Event()
    sent = threading.Event()
    voted = threading.Event()
    class Peer(http.server.BaseHTTPRequestHandler):
        def log_message(self,*args):
            pass

        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            phase = self.path.rsplit("/",1)[-1]
            if phase not in ("prevote","vote"):
                self.send_error(404)
                return
            if phase == "vote":
                voted.set()
            if phase == delayed:
                contacted.set()
                if not release.wait(4):
                    return
            response = (dict(term=meta["term"],preVoteGranted=True) if phase=="prevote"
                        else dict(term=request["term"],voteGranted=True))
            data = json.dumps(response).encode()
            self.send_response(200)
            self.send_header("Content-Type","application/json")
            self.send_header("Content-Length",str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            if phase == delayed:
                sent.set()

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(root/"tls/serving.crt", root/"tls/serving.key")
    context.num_tickets = 0
    with http.server.ThreadingHTTPServer(("127.0.0.1",0),Peer) as peer:
        peer.socket = context.wrap_socket(peer.socket,server_side=True)
        url = f"https://127.0.0.1:{peer.server_port}"
        meta.update(role="follower", leaderName="", leaderUrl="", votedFor="",
                    peersCsv=f'local=https://127.0.0.1:{port},peer={url}',
                    lastHbMs=int(time.time()*1000))
        meta_file.write_text(json.dumps(meta))
        thread = threading.Thread(target=peer.serve_forever)
        thread.start()
        try:
            with process(args):
                wait_ready(port, token, ca)
                assert contacted.wait(10), delayed
                term = meta["term"] + int(delayed=="vote")
                result = api_json(port,"POST","/_k3s/raft/append",token,
                                  dict(leaderName="peer", leaderUrl=url, term=term,
                                       commitIndex=meta["commitIndex"]),ca_path=ca)[1]
                assert result["ok"] and result["term"]==term
                release.set()
                assert sent.wait(1)
                time.sleep(.5)
                state = api_json(port,"GET","/_k3s/raft/status",token,ca_path=ca)[1]
                observed = state["role"],state["term"],state["leaderName"],voted.is_set()
                assert observed==("follower",term,"peer",delayed=="vote"), (delayed,observed)
                print("PASS heartbeat supersedes delayed",delayed)
        finally:
            release.set()
            peer.shutdown()
            thread.join()


if __name__ == "__main__":
    for phase in ("prevote","vote"):
        with tempfile.TemporaryDirectory(dir="/tmp",prefix="raft-race-") as tmp:
            exercise(Path(tmp),phase)
