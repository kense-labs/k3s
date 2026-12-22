"""Exercise both TLS listeners after idle periods and concurrent handoffs."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import tempfile
import time

from bench_vs_go_k3s import https_one, start_k3s_k, stop_proc


def ports():
    with ExitStack() as stack:
        listeners = [stack.enter_context(socket.socket()) for _ in range(5)]
        for listener in listeners:
            listener.bind(("127.0.0.1", 0))
        return [s.getsockname()[1] for s in listeners]


def main():
    binary = os.environ.get("K3S_BIN", str(Path(__file__).resolve().parents[1] / "build/k3s"))
    # Closing an idle grow channel must unblock the manager before join.
    with tempfile.TemporaryDirectory() as data:
        api, http, dns, ingress, supervisor = ports()
        proc, log, _, _ = start_k3s_k(binary, data, api, http, dns, ingress, [
            "--supervisor-port", str(supervisor),
            "--container-runtime-endpoint", os.path.join(data, "absent.sock")])
        try:
            time.sleep(0.25)
            if proc.poll() is not None:
                raise RuntimeError("idle TLS server exited early")
            proc.terminate()
            if proc.wait(timeout=5) != 0:
                raise RuntimeError("idle TLS server failed graceful shutdown")
        finally:
            if proc.poll() is None:
                stop_proc(proc)
            log.close()

    with tempfile.TemporaryDirectory() as data:
        api, http, dns, ingress, supervisor = ports()
        proc, log, ctx, _ = start_k3s_k(binary, data, api, http, dns, ingress, [
            "--supervisor-port", str(supervisor),
            "--container-runtime-endpoint", os.path.join(data, "absent.sock")])
        try:
            def read(port):
                status, _, _ = https_one(port, ctx, "GET", "/api/v1/namespaces")
                if status != 200:
                    raise RuntimeError(f"GET on {port} returned {status}")

            # Hold more connections than two eight-task workers can service.
            # Both listeners must still answer while those connections are idle.
            def hold(port):
                raw = socket.create_connection(("127.0.0.1", port), timeout=5)
                try:
                    return ctx.wrap_socket(raw, server_hostname="127.0.0.1")
                except BaseException:
                    raw.close()
                    raise

            with ThreadPoolExecutor(max_workers=32) as workers:
                with ExitStack() as held:
                    for conn in workers.map(hold, [api, supervisor] * 16):
                        held.enter_context(conn)
                    read(api)
                    read(supervisor)
                for first in (supervisor, api):
                    time.sleep(0.25)
                    read(first)
                    list(workers.map(read, [api, supervisor] * 32))
            print("PASS both TLS listeners after idle and 128 concurrent mTLS requests in two bursts")
        finally:
            stop_proc(proc)
            log.close()
            if proc.returncode != 0:
                raise RuntimeError(f"TLS server failed graceful shutdown: {proc.returncode}")


if __name__ == "__main__":
    main()
