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


def main_switches(root):
    status = dict(line.split(":", 1) for line in (root/"status").read_text().splitlines())
    return int(status["voluntary_ctxt_switches"])


def sample(binary, switch_window):
    with tempfile.TemporaryDirectory() as data:
        api, http, dns, ingress, supervisor = ports()
        proc, log, _, _ = start_k3s_k(str(binary.resolve()), data, api, http, dns, ingress, [
            "--supervisor-port", str(supervisor),
            "--container-runtime-endpoint", os.path.join(data, "absent.sock")])
        try:
            root = Path("/proc") / str(proc.pid)
            time.sleep(2)
            activity = {}
            if switch_window:
                before = main_switches(root)
                start = time.monotonic()
                time.sleep(switch_window)
                activity = dict(main_voluntary_switches=main_switches(root)-before,
                                seconds=time.monotonic()-start)
            metrics = {}
            for line in (root / "smaps_rollup").read_text().splitlines():
                key, _, value = line.partition(":")
                if key in ("Rss", "Pss", "Anonymous", "AnonHugePages"):
                    metrics[key] = int(value.split()[0])
            if proc.poll() is not None or len(metrics) != 4:
                raise RuntimeError("missing memory counters or server exited")
            fields = dict(line.split(":", 1) for line in (root/"status").read_text().splitlines())
            return dict(kib=metrics, threads=len(list((root / "task").iterdir())),
                        thp_policy=os.environ.get("K3S_THP_POLICY", "default"),
                        server_thp_enabled=int(fields["THP_enabled"]), **activity)
        finally:
            stop_proc(proc)
            log.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--disable-thp", action="store_true",
                        help="disable THP only in this probe and its descendants")
    parser.add_argument("--switch-window", type=int, default=0,
                        help="additional idle seconds to sample main-thread voluntary context switches")
    parser.add_argument("--max-rss-kib", type=int, help="fail if the measured server exceeds this RSS")
    args = parser.parse_args()
    if args.switch_window < 0:
        parser.error("--switch-window must be nonnegative")
    if args.disable_thp:
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.prctl(41, 1, 0, 0, 0) != 0:  # PR_SET_THP_DISABLE
            raise OSError(ctypes.get_errno(), "PR_SET_THP_DISABLE")
    result = dict(sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                  disable_thp=args.disable_thp, **sample(args.binary, args.switch_window))
    print(json.dumps(result))
    if args.max_rss_kib is not None and result["kib"]["Rss"] > args.max_rss_kib:
        raise SystemExit("server RSS exceeds requested limit")
