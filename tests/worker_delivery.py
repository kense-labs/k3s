"""Drop selected worker writes on either side of a real API commit."""
from contextlib import closing, contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import ssl
import threading


@contextmanager
def delivery_proxy(agent, root, port):
    writes = {name: [] for name in ("drop-before", "drop-after", "truncated")}
    observed = set()
    scheduled = []
    assigned_updates = []
    upstream = ssl.create_default_context(cafile=root/"tls/server-ca.crt")

    class Relay(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def forward(self):
            self.close_connection = True
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            fault = None
            assigned_id = None
            if self.command == "PUT" and self.path.endswith("/status"):
                name = self.path.split("/")[-2]
                if name == "assigned" and json.loads(body)["phase"] == "Running":
                    assigned_id = json.loads(body)["containerID"]
                    # A definitive missing Pod must roll back a fresh sandbox.
                    if not assigned_updates:
                        assigned_updates.append((404, assigned_id))
                        self.send_response(404)
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        return
                if name in writes and json.loads(body)["phase"] == "Running":
                    writes[name].append(json.loads(body)["containerID"])
                    if len(writes[name]) == 1:
                        fault = name
            if fault == "drop-before":
                return
            if fault == "truncated":
                self.wfile.write(b"HTTP/1.1 409 Conflict\r\nContent-Length: 10\r\n\r\n{")
                return
            with closing(http.client.HTTPSConnection("127.0.0.1", port, context=upstream, timeout=5)) as conn:
                conn.request(self.command, self.path, body,
                             {"Authorization": self.headers["Authorization"], "Content-Type": "application/json"})
                response = conn.getresponse()
                data = response.read()
                if assigned_id:
                    assigned_updates.append((response.status, assigned_id))
                if fault == "drop-after":
                    assert response.status == 200
                    return
                if self.path == "/api/v1/pods" and response.status == 200:
                    items = json.loads(data)["items"]
                    scheduled.extend(p["metadata"]["name"] for p in items
                                     if p["status"]["phase"] in ("Scheduled", "Pending") and p.get("spec", {}).get("nodeName"))
                    observed.update(p["metadata"]["name"] for p in items
                                    if p["status"]["phase"] == "Running")
                self.send_response(response.status)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

        do_GET = do_POST = do_PUT = forward

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(root/"tls/serving.crt", root/"tls/serving.key")
    context.num_tickets = 0
    with ThreadingHTTPServer(("127.0.0.1", 0), Relay) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        routed = agent.copy()
        routed[routed.index("--server")+1] = f"https://127.0.0.1:{server.server_port}"
        try:
            yield routed, writes, observed, scheduled, assigned_updates
        finally:
            server.shutdown()
            thread.join()
