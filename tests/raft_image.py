"""Force a delta rejection while the live database advances during an append."""
import base64
from contextlib import closing
import gzip
import http.server
import json
from pathlib import Path
import secrets
import sqlite3
import ssl
import struct
import tempfile
import threading
import zlib

from enterprise_multinode_contracts import api_json, wait_ready
from managed_runtime import command, process


def exercise(root):
    token = secrets.token_hex(24)
    args = command(root, "--disable-agent", "--node-ip", "127.0.0.1",
                   "--node", "local", "--token", token, "--dns-port", "0", "--ingress-port", "0")
    port = int(args[args.index("--https-listen-port") + 1])
    ca = root/"tls/server-ca.crt"
    with process(args + ["--cluster-init"]):
        wait_ready(port, token, ca)
    rejected = {}
    retries = {}
    done = threading.Event()

    class Peer(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if self.path != "/_k3s/raft/append":
                self.send_error(404)
                return
            req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            index = req["commitIndex"]
            ok = True
            if req.get("deltaGzB64") and not rejected:
                delta = gzip.decompress(base64.b64decode(req["deltaGzB64"]))
                image = (root/".raft-base.db").read_bytes()
                assert zlib.crc32(image) == struct.unpack_from("<I", delta, 4)[0]
                with closing(sqlite3.connect(root/"state.db")) as db:
                    db.execute("CREATE TABLE later_write(id INTEGER PRIMARY KEY)")
                    db.commit()
                rejected[index] = image
                ok = False
            elif req.get("snapGzB64") and index in rejected:
                retries[index] = gzip.decompress(base64.b64decode(req["snapGzB64"]))
                done.set()
            data = json.dumps(dict(term=req["term"], ok=ok, applied=index if ok else index-1)).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(root/"tls/serving.crt", root/"tls/serving.key")
    ctx.num_tickets = 0
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Peer) as peer:
        peer.socket = ctx.wrap_socket(peer.socket, server_side=True)
        url = f"https://127.0.0.1:{peer.server_port}"
        with closing(sqlite3.connect(root/"state.db")) as db:
            db.execute("INSERT INTO k3s_cluster_members VALUES (?,?,?,?,?)",
                       ("peer", url, url, 0, 1))
            db.commit()
        thread = threading.Thread(target=peer.serve_forever)
        thread.start()
        try:
            with process(args):
                wait_ready(port, token, ca)
                for i in range(3):
                    api_json(port, "POST", "/api/v1/namespaces/default/configmaps", token,
                             {"metadata": {"name": f"image-{i}"}, "data": {"x": "1"}}, ca_path=ca)
                    if done.is_set():
                        break
                assert done.wait(5), "missing same-index full snapshot"
                assert retries == rejected, "catch-up snapshot differs from the rejected delta target"
                with closing(sqlite3.connect(root/"state.db")) as db:
                    assert db.execute("SELECT count(*) FROM later_write").fetchone() == (0,)
        finally:
            peer.shutdown()
            thread.join()
    print("PASS rejected delta and full catch-up carry identical bytes despite a later commit")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="raft-image-") as tmp:
        exercise(Path(tmp))
