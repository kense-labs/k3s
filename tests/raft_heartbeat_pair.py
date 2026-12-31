"""A three-member leader must overlap both heartbeat RPCs and inspect the later term."""
from contextlib import ExitStack, closing
import http.server
import json
from pathlib import Path
import secrets
import sqlite3
import ssl
import tempfile
import threading

from enterprise_multinode_contracts import wait_ready
from managed_runtime import command, process, until


def check(root, phase):
    token = secrets.token_hex(24)
    args = command(root, "--disable-agent", "--node-ip", "127.0.0.1",
                   "--node", "local", "--token", token, "--dns-port", "0", "--ingress-port", "0")
    port = int(args[args.index("--https-listen-port")+1])
    with process(args+["--cluster-init"]):
        wait_ready(port, token, root/"tls/server-ca.crt")
    meta = root/"raft-meta.json"
    barrier = threading.Barrier(2, timeout=3)
    ack = threading.Event()
    higher = threading.Event()
    terms = {}
    indexes = {}

    class Peer(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            term = req["term"]
            current = req["commitIndex"]
            name = self.server.label
            heartbeat = self.path == "/_k3s/raft/append" and not (
                "deltaGzB64" in req or "snapGzB64" in req) and current == req.get("stagedIndex")
            target = heartbeat and (("prevIndex" in req) == (phase == "heartbeat"))
            if target and not higher.is_set():
                indexes[name] = current
                terms[name] = term
                try:
                    barrier.wait()
                except threading.BrokenBarrierError:
                    self.send_error(503)
                    return
                if name == "second":
                    assert ack.wait(2)
                    term += 1
                    higher.set()
            data = json.dumps(dict(ok=term == req["term"], term=term, applied=current,
                                   staged=req.get("stagedIndex", current))).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            if target and name == "first":
                ack.set()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(root/"tls/serving.crt", root/"tls/serving.key")
    ctx.num_tickets = 0
    with ExitStack() as stack:
        with closing(sqlite3.connect(root/"state.db")) as db:
            for name in ("first", "second"):
                peer = stack.enter_context(http.server.ThreadingHTTPServer(("127.0.0.1", 0), Peer))
                peer.label = name
                peer.socket = ctx.wrap_socket(peer.socket, server_side=True)
                url = f"https://127.0.0.1:{peer.server_port}"
                db.execute("INSERT INTO k3s_cluster_members VALUES (?,?,?,?,?)", (name, url, url, 0, 1))
                thread = threading.Thread(target=peer.serve_forever)
                thread.start()
                stack.callback(thread.join)
                stack.callback(peer.shutdown)
            db.commit()
        with process(args) as proc:
            assert higher.wait(8), f"both peers must receive {phase} before either replies"
            assert terms["first"] == terms["second"]
            def stepped_down():
                state = json.loads(meta.read_text())
                return state["term"] == terms["second"]+1 and state["role"] == "follower"
            until(stepped_down, f"late higher term ignored in {phase}", proc)
            assert indexes["first"] == indexes["second"]
            state = json.loads(meta.read_text())
            assert state["commitIndex"] == state["lastApplied"] == indexes["first"]
            assert state["leaseUntilMs"] == 0
    print("PASS concurrent", phase, "and step-down on second peer higher term")


if __name__ == "__main__":
    for phase in ("heartbeat", "commit"):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="raft-pair-") as tmp:
            check(Path(tmp), phase)
