"""Diagnose client serialization, connection setup and steady-state tails separately on Linux."""
import argparse
from collections import Counter
import concurrent.futures
import hashlib
import http.client
import json
import multiprocessing
import os
from pathlib import Path
import tempfile
import threading
import time

import bench_vs_go_k3s as bench

PORT = 26443
PATH = "/api/v1/namespaces"


def get(conn):
    conn.request("GET", PATH, headers={"Accept": "application/json"})
    response = conn.getresponse()
    body = response.read()
    end = time.monotonic_ns()
    data = json.loads(body)
    if (response.status != 200 or data.get("kind") != "NamespaceList"
            or "default" not in {entry["metadata"]["name"] for entry in data["items"]}):
        raise RuntimeError("unexpected namespace list")
    return end


def worker(seconds):
    conn = http.client.HTTPSConnection("127.0.0.1", PORT, context=ctx, timeout=15)
    samples = []
    try:
        barrier.wait(timeout=30)
        start = time.monotonic_ns()
        conn.connect()
        connected = time.monotonic_ns()
        first = get(conn)
        for _ in range(10):
            get(conn)
        barrier.wait(timeout=30)
        begin = time.monotonic_ns()
        deadline = begin + seconds * 10**9
        while time.monotonic_ns() < deadline:
            t0 = time.monotonic_ns()
            reconnect = conn.sock is None
            end = get(conn)
            samples.append((end, end - t0, reconnect))
        return (connected-start, first-connected, begin, samples)
    finally:
        conn.close()


def stats(values):
    return {key: bench.pct(values, p)/1e6 for key, p in
            (("p50_ms", 50), ("p99_ms", 99), ("p999_ms", 99.9), ("max_ms", 100))}


def setup_process(sync, pem):
    global barrier, ctx
    barrier = sync
    ctx = bench.make_ssl_ctx(*pem)


def run(mode, lanes, seconds, pem):
    global barrier
    if mode == "process":
        mp = multiprocessing.get_context("spawn")
        barrier = mp.Barrier(lanes)
        pool = concurrent.futures.ProcessPoolExecutor(lanes, mp_context=mp, initializer=setup_process,
                                                       initargs=(barrier, pem))
    else:
        barrier = threading.Barrier(lanes)
        pool = concurrent.futures.ThreadPoolExecutor(lanes)
    with pool:
        rows = list(pool.map(worker, [seconds] * lanes))
    begin = min(r[2] for r in rows)
    samples = [entry for row in rows for entry in row[3]]
    end = max(s[0] for s in samples)
    buckets = {}
    for finish, elapsed, _ in samples:
        buckets.setdefault((finish - begin)//10**9, []).append(elapsed)
    return dict(mode=mode, lanes=lanes, seconds=seconds, n=len(samples), errors=0,
                qps=len(samples)*1e9/(end-begin), reconnects=sum(s[2] for s in samples),
                connect=stats([r[0] for r in rows]), first_get=stats([r[1] for r in rows]),
                steady=stats([s[1] for s in samples]),
                per_second=[dict(second=i, n=len(v), **stats(v),
                                 histogram_us=sorted(Counter(x//1000 for x in v).items()))
                            for i, v in sorted(buckets.items())])


def measure(binary, kind, seconds):
    global ctx
    with tempfile.TemporaryDirectory() as folder:
        if kind == "k":
            pem = [os.path.join(folder, "tls", name) for name in ("server-ca.crt", "client-admin.crt", "client-admin.key")]
            proc, log, ctx, _ = bench.start_k3s_k(binary, folder, PORT, 27443, 28443, 29443, ["--disable-agent"])
        else:
            pem = [os.path.join(folder, "bench-pems", name) for name in ("ca.crt", "cli.crt", "cli.key")]
            proc, log, ctx, _ = bench.start_k3s_go(binary, folder, PORT)
        try:
            deadline = time.monotonic() + 30
            while bench.https_one(PORT, ctx, "GET", PATH + "/default")[0] != 200:
                if time.monotonic() > deadline:
                    raise RuntimeError("default namespace not ready")
                time.sleep(.1)
            return dict(sha256=hashlib.sha256(Path(binary).read_bytes()).hexdigest(),
                        runs=[run(mode, lanes, seconds, pem) for lanes in (1, 8, 32)
                              for mode in ("thread", "process")])
        finally:
            bench.stop_proc(proc)
            log.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("k")
    parser.add_argument("go")
    parser.add_argument("--read-tail", required=True, action="store_true")
    parser.add_argument("--seconds", type=int, default=10)
    args = parser.parse_args()
    if args.seconds < 1:
        parser.error("positive duration required")
    print(json.dumps(dict(cpus=os.cpu_count(), arch=os.uname().machine,
                          **{kind: measure(getattr(args, kind), kind, args.seconds) for kind in ("k", "go")})))
