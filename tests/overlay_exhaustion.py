"""Fail closed on partial managed overlay startup in an isolated Linux unit."""
import os
from pathlib import Path
import resource
import subprocess
import tempfile

from bench_pod_burst import group_path, members
from managed_runtime import command, ENV, free_port


def main():
    group = group_path()
    if not __debug__ or members(group) != {os.getpid()}:
        raise RuntimeError("requires assertions and a dedicated unit")
    for limit in (28, 32, 48, 56):
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="overlay-limit-") as tmp:
            root = Path(tmp)
            args = command(root, "--node-ip", "127.0.0.1", "--dns-port", str(free_port()), "--ingress-port", "0")
            with tempfile.TemporaryFile() as capture:
                def restrict():
                    resource.setrlimit(resource.RLIMIT_NOFILE, (limit, limit))

                result = subprocess.run(args, env=ENV, stdout=capture, stderr=capture,
                                        preexec_fn=restrict, timeout=15)
                capture.seek(0)
                log = capture.read()
                stage = b"overlay pool" if limit <= 32 else b"TLS worker pool"
                assert result.returncode == 1 and stage + b" startup failed" in log, (limit, result.returncode, log[-350:])
                assert members(group) == {os.getpid()}, "survivor after partial initialization"
                print("PASS descriptor limit", limit, stage.decode(), "startup refused and children reaped")


if __name__ == "__main__":
    main()
