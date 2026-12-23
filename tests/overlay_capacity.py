"""Live Linux overlay regression. Use a dedicated PrivateNetwork systemd unit."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, ExitStack
from http.client import HTTPResponse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time

from bench_pod_burst import group_path, members, sample
from cluster_soak import NS, PODS
from managed_runtime import Api, BIN, ENV, RUN, command, count, free_port, prepare_image, process, serving, until


def route(path, vip):
    if path.exists():
        for line in path.read_text().splitlines():
            fields = line.split()
            if fields[:3] == [vip, "80", "127.0.0.1"] and fields[4:] == ["src"]:
                return int(fields[3])
    return None


def exercise(root, tag, child, port):
    group = group_path()
    baseline = members(group)
    assert len(baseline) == 3 and {child.pid, os.getpid()} <= baseline
    gateway, = baseline - {child.pid, os.getpid()}

    def snapshot(stage):
        data = sample(group, child.pid, gateway)
        for label, pid in (("server", child.pid), ("gateway", gateway)):
            fields = Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines()
            data[label]["rss_kib"] = int(next(line for line in fields if line.startswith("Rss:")).split()[1])
        print(json.dumps(dict(stage=stage, sha256=hashlib.sha256(BIN.read_bytes()).hexdigest(),
                              **data)), flush=True)
        return data

    time.sleep(2)
    initial = snapshot("idle")
    api = Api(port, root / "tls")
    services = NS + "services"
    routes = root / "krun/overlay-routes.txt"
    destinations = []
    with closing(api.conn):
        for name in ("blue", "green"):
            labels = {"app": name}
            api.create(PODS, name, metadata=dict(name=name, labels=labels),
                       spec=dict(restartPolicy="Never", containers=[dict(
                           name="main", image=tag, command=["/bin/hello", "web", name],
                           securityContext=dict(runAsUser=405, runAsGroup=100),
                           ports=[dict(containerPort=8080)])]))
            service = api.create(services, name, spec=dict(selector=labels, ports=[
                dict(name="http", port=80, targetPort=8080)]))
            vip = service["spec"]["clusterIP"]
            until(lambda: api.call(NS+"endpoints/"+name, status=(200, 404)).get("subsets", [])
                  and route(routes, vip), "live "+name+" endpoint and src route", child)
            destinations.append((name, route(routes, vip)))

        def fd_count():
            return len(os.listdir(f"/proc/{child.pid}/fd"))

        before = fd_count()
        barrier = threading.Barrier(32, timeout=15)

        def finish(client, index):
            name, _ = destinations[index % 2]
            client.sendall((f"10.42.0.{index+1}\nGET / HTTP/1.1\r\n"
                            "Host: test\r\nConnection: close\r\n\r\n").encode())
            with HTTPResponse(client) as response:
                response.begin()
                body = response.read()
                assert response.status == 200 and body == (name+"\n").encode(), (index, body)

        def request(index):
            _, listener = destinations[index % 2]
            with socket.create_connection(("127.0.0.1", listener), timeout=15) as client:
                barrier.wait()
                client.sendall(b"SRC ")
                finish(client, index)

        # Hold 31 incomplete source headers. Client 32 must complete before
        # the 5 s source timeout and all held sockets must still work.
        with ExitStack() as stack:
            held = []
            start = time.monotonic()
            for i in range(31):
                client = stack.enter_context(socket.create_connection(
                    ("127.0.0.1", destinations[i % 2][1]), timeout=15))
                client.sendall(b"SRC ")
                held.append(client)
            until(lambda: fd_count() >= before + len(held), "31 accepted streams", child)
            with socket.create_connection(("127.0.0.1", destinations[1][1]), timeout=3) as last:
                last.sendall(b"SRC ")
                finish(last, 31)
            elapsed = time.monotonic() - start
            assert elapsed < 5, elapsed
            with ThreadPoolExecutor(31) as workers:
                list(workers.map(finish, held, range(31)))
        until(lambda: fd_count() <= before, "held streams drained", child)
        print("PASS client 32 before releasing 31 slow headers, seconds", elapsed)
        with ThreadPoolExecutor(32) as workers:
            for _ in range(2):
                list(workers.map(request, range(32)))
                until(lambda: fd_count() <= before, "overlay descriptors drained", child)
        print("PASS 64 Service replies across 2 backends, 32 clients, server FDs", before, fd_count())
        for name, _ in destinations:
            api.call(services+"/"+name, "DELETE")
            api.call(PODS+"/"+name, "DELETE")
        until(lambda: not api.call(PODS)["items"] and not count(str(root/"krun/cri.sock")),
              "empty CRI", child)
        until(lambda: members(group) == baseline, "guest processes drained", child)
    time.sleep(2)
    drained = snapshot("drained")
    for label in ("server", "gateway"):
        assert drained[label]["fds"] <= initial[label]["fds"], (label, initial, drained)


def main():
    group = group_path()
    if not __debug__ or members(group) != {os.getpid()}:
        raise RuntimeError("requires assertions and a dedicated unit")
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="overlay-") as tmp:
        root = Path(tmp)
        tag = prepare_image(root)
        subprocess.run([RUN, "cri", "load", root/"demo.tar", "--tag", tag, "--state-dir", root/"krun"],
                       env=ENV, check=True, timeout=15)
        args = command(root, "--node-ip", "127.0.0.1", "--dns-port", str(free_port()), "--ingress-port", "0")
        port = int(args[args.index("--https-listen-port")+1])
        with process(args) as child:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root, port), "startup", child)
            exercise(root, tag, child, port)
        survivors = members(group) - {os.getpid()}
        assert not survivors, ("surviving processes after stop", survivors)
        print("PASS CRI empty and no surviving process")


if __name__ == "__main__":
    main()
