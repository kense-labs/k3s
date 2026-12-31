"""Exercise a real manual pass under an artificially held Raft admission gate."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import secrets
import socket
import sqlite3
import tempfile
import time

from enterprise_multinode_contracts import api_json, wait_ready
from managed_runtime import command, process
from h2_raft_watch import CONFIGMAPS, response
from waveK_upstream_tls_pg import (H2_PREFACE, h2_frame, h2_read_frame, hpack_encode_req,
                                   hpack_extract_status, make_ssl_ctx)


def validate(result, elapsed):
    timing = result["raft_timing_ns"]
    assert timing.keys() == {"admission", "write_slot", "dispatch", "post_dispatch"}
    assert all(type(v) is int and v >= 0 for v in timing.values()), timing
    assert 0 < sum(timing.values()) <= elapsed, timing
    assert "controller_ops" in result and "endpoints_synced" in result
    return timing


def check_h2(port, token, ca, watch):
    ctx = make_ssl_ctx(ca)
    ctx.set_alpn_protocols(["h2"])
    auth = [("authorization", "Bearer " + token)]
    with socket.create_connection(("127.0.0.1", port), timeout=10) as raw, \
            ctx.wrap_socket(raw, server_hostname="127.0.0.1") as stream:
        assert stream.selected_alpn_protocol() == "h2"
        stream.sendall(H2_PREFACE + h2_frame(4, 0, 0))
        assert h2_read_frame(stream)[0] == 4
        stream.sendall(h2_frame(4, 1, 0))
        if watch:
            path = CONFIGMAPS + "?watch=true&resourceVersion=0&timeoutSeconds=30"
            stream.sendall(h2_frame(1, 5, 1, hpack_encode_req("GET", path, auth)))
            assert response(stream, 1) == 200
        sid = 3 if watch else 1
        block = hpack_encode_req("POST", "/k3s/reconcile", auth + [("content-length", "2")])
        started = time.monotonic_ns()
        stream.sendall(h2_frame(1, 4, sid, block) + h2_frame(0, 1, sid, b"{}"))
        body = bytearray()
        status = None
        while True:
            kind, flags, current, payload = h2_read_frame(stream)
            if current != sid:
                if watch and current == 1:
                    assert kind != 3 and not (kind in (0, 1) and flags & 1)
                continue
            assert kind != 3
            if kind == 1:
                status = hpack_extract_status(payload)
            if kind == 0:
                body.extend(payload)
            if kind in (0, 1) and flags & 1:
                break
        assert status == 200, status
        timing = validate(json.loads(body), time.monotonic_ns() - started)
        print("PASS HTTP/2 reconcile, watch", watch, timing)


def check(root):
    token = secrets.token_hex(24)
    args = command(root, "--disable-agent", "--node-ip", "127.0.0.1",
                   "--node", "local", "--token", token, "--dns-port", "0",
                   "--ingress-port", "0", "--cluster-init")
    port = int(args[args.index("--https-listen-port") + 1])
    ca = root / "tls/server-ca.crt"

    def reconcile():
        return api_json(port, "POST", "/k3s/reconcile", token, {},
                        expected=(200,), ca_path=ca)[1]

    with process(args):
        wait_ready(port, token, ca)
        assert "controller_ops" in reconcile()
        with ThreadPoolExecutor(1) as pool, closing(sqlite3.connect(root / ".raft-repl.lock")) as gate:
            gate.execute("BEGIN IMMEDIATE")
            started = time.monotonic_ns()
            task = pool.submit(reconcile)
            time.sleep(.6)
            assert not task.done()
            gate.rollback()
            result = task.result()
            elapsed = time.monotonic_ns() - started
        timing = validate(result, elapsed)
        assert timing["admission"] >= 250_000_000, timing
        print("PASS delayed Raft admission", timing, "elapsed_ns", elapsed)
        for watch in (False, True):
            check_h2(port, token, ca, watch)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="reconcile-time-") as tmp:
        check(Path(tmp))
