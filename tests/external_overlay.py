"""Restart a K3s worker without restarting its external KRun gateway."""
from contextlib import closing
from pathlib import Path
import socket
import stat
import subprocess
import tempfile

from managed_runtime import Api, BIN, ENV, RUN, command, issue, process, until


def check(root):
    state = root / "runtime"
    state.mkdir()
    cri = state / "cri.sock"
    manifest = state / "overlay-routes.txt"
    args = command(root, "--bind-address", "127.0.0.1", "--node-ip", "127.0.0.1",
                   "--disable-agent", "--dns-port", "0", "--ingress-port", "0")
    port = args[args.index("--https-listen-port") + 1]
    with process(args) as server, process([RUN, "cri", "serve", "--state-dir", state,
                                          "--socket", cri]) as gateway:
        until(lambda: (root / "kubeconfig.yaml").exists(), "control plane", server)
        until(cri.is_socket, "external CRI", gateway)
        if probe := ENV.get("KSTACK_CRI_PROBE"):
            subprocess.run([probe, cri, "--sandbox-only"], env=ENV, check=True, timeout=20)
        agent = [BIN, "agent", "--data-dir", root / "worker", "--node", "worker",
                 "--node-ip", "127.0.0.1", "--server", f"https://127.0.0.1:{port}",
                 "--ca-cert", root / "tls/server-ca.crt", "--token", issue(root, "worker"),
                 "--container-runtime-endpoint", cri, "--tick-ms", "200"]
        previous = None
        network_file = state / "network_id"
        # A directory blocks atomic replacement. A failed publish creates
        # and removes a temporary sibling, changing the state directory mtime.
        manifest.mkdir()
        initial = state.stat().st_mtime_ns
        for attempt in range(2):
            with process(agent) as worker:
                if attempt == 0:
                    until(lambda: state.stat().st_mtime_ns != initial, "manifest write attempt", worker)
                    manifest.rmdir()

                def mounted():
                    if not manifest.exists() or not network_file.exists():
                        return False
                    network = network_file.read_text().strip()
                    route = Path("/tmp/knix-pod-" + network) / "0a2b0001/t443"
                    try:
                        info = route.stat()
                    except FileNotFoundError:
                        return False
                    return stat.S_ISSOCK(info.st_mode) and (info.st_ino, info.st_ctime_ns) != previous

                until(mounted, "new API bridge", worker)
                route = Path("/tmp/knix-pod-" + network_file.read_text().strip()) / "0a2b0001/t443"
                info = route.stat()
                previous = info.st_ino, info.st_ctime_ns
                api = Api(443, root / "tls")
                with closing(api.conn), socket.socket(socket.AF_UNIX) as client:
                    client.settimeout(5)
                    client.connect(str(route))
                    api.conn.sock = api.context.wrap_socket(client, server_hostname="127.0.0.1")
                    assert api.call("/api/v1/namespaces/default")["metadata"]["name"] == "default"
    print("PASS external KRun API bridge across K3s worker restart")


if __name__ == "__main__":
    ENV.pop("KRUN_API_PROXY", None)
    with tempfile.TemporaryDirectory(dir="/tmp") as work:
        check(Path(work))
