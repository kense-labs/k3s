"""Linux control-plane idle memory after a real mTLS read. Run on an isolated host."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time

from bench_vs_go_k3s import start_k3s_k, stop_proc
from tls_dispatch import ports


def sample(binary):
    with tempfile.TemporaryDirectory() as data:
        api, http, dns, ingress, supervisor = ports()
        proc, log, _, _ = start_k3s_k(str(binary.resolve()), data, api, http, dns, ingress, [
            "--supervisor-port", str(supervisor),
            "--container-runtime-endpoint", os.path.join(data, "absent.sock")])
        try:
            root = Path("/proc") / str(proc.pid)
            time.sleep(2)
            metrics = {}
            for line in (root / "smaps_rollup").read_text().splitlines():
                key, _, value = line.partition(":")
                if key in ("Rss", "Pss", "Anonymous", "AnonHugePages"):
                    metrics[key] = int(value.split()[0])
            if proc.poll() is not None or len(metrics) != 4:
                raise RuntimeError("missing memory counters or server exited")
            return dict(kib=metrics, threads=len(list((root / "task").iterdir())))
        finally:
            stop_proc(proc)
            log.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--disable-thp", action="store_true",
                        help="disable THP only in this probe and its descendants")
    args = parser.parse_args()
    if args.disable_thp:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(41, 1, 0, 0, 0) != 0:  # PR_SET_THP_DISABLE
            raise OSError(ctypes.get_errno(), "PR_SET_THP_DISABLE")
    print(json.dumps(dict(sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                          disable_thp=args.disable_thp, **sample(args.binary))))
