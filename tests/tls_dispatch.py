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

            with ThreadPoolExecutor(max_workers=32) as workers:
                for first in (supervisor, api):
                    time.sleep(0.25)
                    read(first)
                    list(workers.map(read, [api, supervisor] * 32))
            print("PASS both TLS listeners after idle and 128 concurrent mTLS requests in two bursts")
        finally:
            stop_proc(proc)
            log.close()


if __name__ == "__main__":
    main()
