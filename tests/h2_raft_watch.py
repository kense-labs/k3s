"""Read and write through a follower on the same HTTP/2 connection as a watch."""
import contextlib
import json
from pathlib import Path
import secrets
import socket
import tempfile

from enterprise_multinode_contracts import api_json, wait_ready, wait_until
from managed_runtime import command, process
from waveK_upstream_tls_pg import (H2_PREFACE, h2_frame, h2_read_frame, hpack_encode_req,
                                   hpack_extract_status, make_ssl_ctx)

CONFIGMAPS = "/api/v1/namespaces/default/configmaps"


def response(stream, sid):
    while True:
        kind, flags, current, payload = h2_read_frame(stream)
        if current == 1 and (kind == 3 or (kind in (0, 1) and flags & 1)):
            raise AssertionError("watch ended before its sibling requests")
        if kind == 1 and current == sid:
            return hpack_extract_status(payload)


def check_connection(port, ctx, token, name):
    auth = [("authorization", "Bearer " + token)]
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw, \
            ctx.wrap_socket(raw, server_hostname="127.0.0.1") as stream:
        assert stream.selected_alpn_protocol() == "h2"
        stream.sendall(H2_PREFACE + h2_frame(4, 0, 0))
        assert h2_read_frame(stream)[0] == 4
        stream.sendall(h2_frame(4, 1, 0))
        watch = CONFIGMAPS + "?watch=true&resourceVersion=0&timeoutSeconds=30"
        stream.sendall(h2_frame(1, 5, 1, hpack_encode_req("GET", watch, auth)))
        assert response(stream, 1) == 200
        stream.sendall(h2_frame(1, 5, 3, hpack_encode_req("GET", CONFIGMAPS, auth)))
        status = response(stream, 3)
        assert status == 200, (name, "GET", status)
        body = json.dumps(dict(apiVersion="v1", kind="ConfigMap", metadata=dict(name=name),
                               data=dict(origin=name))).encode()
        headers = auth + [("content-type", "application/json"), ("content-length", str(len(body)))]
        block = hpack_encode_req("POST", CONFIGMAPS, headers)
        stream.sendall(h2_frame(1, 4, 5, block) + h2_frame(0, 1, 5, body))
        status = response(stream, 5)
        assert status == 201, (name, "POST", status)

        # Resetting a sibling must not release stream 1's watch slot. Cancelling
        # the watch itself must free it before the very next HEADERS in the batch.
        cancel = (8).to_bytes(4, "big")  # CANCEL
        watch_headers = hpack_encode_req("GET", watch, auth)
        stream.sendall(h2_frame(1, 4, 7, hpack_encode_req("GET", CONFIGMAPS, auth)) +
                       h2_frame(3, 0, 7, cancel) + h2_frame(1, 5, 9, watch_headers))
        status = response(stream, 9)
        assert status == 429, (name, "overlapping watch", status)
        stream.sendall(h2_frame(3, 0, 1, cancel) + h2_frame(1, 5, 11, watch_headers))
        status = response(stream, 11)
        assert status == 200, (name, "watch after cancel", status)
        stream.sendall(h2_frame(3, 0, 11, cancel))


def main():
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
        root = Path(tmp)
        ca = root / "node-0/tls/server-ca.crt"
        token = secrets.token_hex(24)
        ports = []
        for i in range(3):
            data = root / f"node-{i}"
            data.mkdir()
            join = ["--server", f"https://127.0.0.1:{ports[0]}", "--ca-cert", str(ca)] if i else ["--cluster-init"]
            args = command(data, "--disable-agent", "--node-ip", "127.0.0.1", "--node", f"member-{i}",
                           "--token", token, "--dns-port", "0", "--ingress-port", "0", *join)
            ports.append(int(args[args.index("--https-listen-port") + 1]))
            stack.enter_context(process(args))
            wait_ready(ports[-1], token, ca)
        for port in ports:
            wait_until(lambda: len(api_json(port, "GET", "/db/info", token, ca_path=ca)[1]["members"]) == 3,
                       f"membership on {port}")
        ctx = make_ssl_ctx(ca)
        ctx.set_alpn_protocols(["h2"])
        for i, port in enumerate(ports):
            name = f"watch-write-{i}"
            check_connection(port, ctx, token, name)
            _, obj = api_json(ports[(i + 1) % 3], "GET", CONFIGMAPS + "/" + name, token, ca_path=ca)
            assert obj["data"] == {"origin": name}, name
        print("PASS HTTP/2 GET and POST alongside a watch and stream cancellation on all three Raft members")


if __name__ == "__main__":
    main()
