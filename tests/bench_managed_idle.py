"""Linux managed process measurements before and after opening all 128 mTLS lanes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time

from bench_pod_burst import group_path, members, sample
from managed_runtime import Api, command, free_port, process, serving, until

CAPACITY = 128


def measure(binary, group):
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="tls-idle-") as tmp:
        root = Path(tmp)
        args = command(root, "--node-ip", "127.0.0.1", "--dns-port", str(free_port()), "--ingress-port", "0")
        args[0] = str(binary)
        port = int(args[args.index("--https-listen-port") + 1])
        with process(args) as child:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root, port), "startup", child)
            gateway, = members(group) - {child.pid, os.getpid()}

            def snapshot():
                data = sample(group, child.pid, gateway)
                for label, pid in (("server", child.pid), ("gateway", gateway)):
                    lines = Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines()
                    data[label]["rss_kib"] = int(next(s for s in lines if s.startswith("Rss:")).split()[1])
                return data

            time.sleep(2)
            idle = snapshot()
            with ExitStack() as active, ThreadPoolExecutor(32) as workers:
                clients = [Api(port, root/"tls") for _ in range(CAPACITY)]
                for client in clients:
                    active.enter_context(closing(client.conn))
                list(workers.map(lambda client: client.conn.connect(), clients))
                opened = snapshot()
                if opened["server"]["fds"] < idle["server"]["fds"] + CAPACITY:
                    raise RuntimeError("fewer simultaneous connections than requested")

                def read(client):
                    conn = client.conn.sock
                    obj = client.call("/api/v1/namespaces/default")
                    if client.conn.sock is not conn or obj["metadata"]["name"] != "default":
                        raise RuntimeError("lost stream or wrong namespace")

                list(workers.map(read, clients))
            time.sleep(2)
            drained = snapshot()
        if members(group) != {os.getpid()}:
            raise RuntimeError("surviving processes")
    return dict(sha256=digest, idle=idle, opened=opened, drained=drained)


def main(paths):
    group = group_path()
    if not __debug__ or members(group) != {os.getpid()} or len(paths) != 3:
        raise RuntimeError("requires assertions, a dedicated unit and three candidate paths")
    if len({hashlib.sha256(p.read_bytes()).digest() for p in paths}) != 3:
        raise RuntimeError("three distinct candidates required")
    for index in range(3):
        for path in paths[index:]+paths[:index]:
            print(json.dumps(dict(trial=index+1, **measure(path, group))), flush=True)


if __name__ == "__main__":
    main([Path(p).resolve(strict=True) for p in sys.argv[1:]])
