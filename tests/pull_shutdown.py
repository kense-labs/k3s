"""A stalled private registry must not hold the managed server open on exit."""
from pathlib import Path
import os
import socket
import tempfile
import time

from managed_runtime import command, process, serving, until


def check(root):
    with socket.socket() as registry:
        registry.bind(("127.0.0.1", 0))
        registry.listen()
        registry.settimeout(15)
        args = command(root, "--node-ip", "127.0.0.1", "--dns-port", "0", "--ingress-port", "0")
        port = int(args[args.index("--https-listen-port")+1])
        peer = None
        try:
            with process(args, private_group=True) as server:
                until(lambda: (root/"kubeconfig.yaml").exists() and serving(root, port), "API", server)
                images = root / "agent/images"
                images.mkdir(parents=True, exist_ok=True)
                (images/"pending.txt").write_text(f"127.0.0.1:{registry.getsockname()[1]}/pending:test\n")
                peer, _ = registry.accept()
                peer.settimeout(5)
                assert peer.recv(1024), "registry received no request"
                # Keep the peer open and deliberately withhold the response.
                start = time.monotonic()
                server.terminate()
                code = server.wait(timeout=8)
                assert code == 0, code
                try:
                    os.killpg(server.pid, 0)
                except ProcessLookupError:
                    pass
                else:
                    raise AssertionError("managed pull process group survived server exit")
            print(f"PASS managed shutdown during pending pull in {time.monotonic()-start:.3f}s")
        finally:
            if peer is not None:
                peer.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="pull-stop-") as tmp:
        check(Path(tmp))
