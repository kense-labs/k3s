"""Verify real TLS 1.3 mTLS session ticket resumption and fail-closed restart fallback."""
from pathlib import Path
import http.client
import json
import socket
import ssl
import tempfile

from managed_runtime import command, process, serving, until


def request(port, ctx, session):
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw:
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with ctx.wrap_socket(raw, server_hostname="127.0.0.1", session=session) as tls:
            tls.sendall(b"GET /api/v1/namespaces HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Accept: application/json\r\nConnection: close\r\n\r\n")
            with http.client.HTTPResponse(tls) as resp:
                resp.begin()
                body = json.loads(resp.read())
                assert resp.status == 200 and body.get("kind") == "NamespaceList", (resp.status, body)
            return tls.session_reused, tls.session


def main():
    with tempfile.TemporaryDirectory(prefix="tls-resume-", dir="/tmp") as tmp:
        root = Path(tmp)
        args = command(root)
        args[args.index("--tick-ms") + 1] = "120000"
        port = int(args[args.index("--https-listen-port") + 1])

        with process(args) as server:
            until(lambda: (root / "kubeconfig.yaml").exists() and serving(root, port), "TLS resumption server 1", server)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_verify_locations(cafile=str(root / "tls/server-ca.crt"))
            ctx.load_cert_chain(certfile=str(root / "tls/client-admin.crt"), keyfile=str(root / "tls/client-admin.key"))

            reused, session = request(port, ctx, None)
            assert not reused, "initial handshake must be full mTLS"
            assert session is not None and session.has_ticket, "server did not issue NewSessionTicket"
            for i in range(10):
                reused, session = request(port, ctx, session)
                assert reused, f"connection {i + 1} did not resume"
                assert session is not None and session.has_ticket
            stale_session = session

        # Restart server on same data-dir: ephemeral ticket key rotates, so old ticket must not resume.
        with process(args) as server2:
            until(lambda: serving(root, port), "TLS resumption server 2", server2)
            reused, fresh_session = request(port, ctx, stale_session)
            assert not reused, "ticket from prior process must fail closed and fall back to full mTLS"
            assert fresh_session is not None and fresh_session.has_ticket
            reused, _ = request(port, ctx, fresh_session)
            assert reused, "fresh ticket from restarted server must resume"

        print("PASS TLS 1.3 mTLS session resumption (10/10 resumed, restart key rotation fallback verified)")


if __name__ == "__main__":
    main()
