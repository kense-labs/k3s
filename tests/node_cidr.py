"""A subnet conflict must not persist a second node, even across server restart."""
from pathlib import Path
import secrets
import tempfile

from enterprise_multinode_contracts import api_json, wait_ready
from managed_runtime import command, process


def exercise(root):
    token = secrets.token_hex(24)
    args = command(root, "--bind-address", "127.0.0.1", "--disable-agent", "--node-ip", "127.0.0.1", "--node", "local",
                   "--token", token, "--dns-port", "0", "--ingress-port", "0")
    port = int(args[args.index("--https-listen-port") + 1])
    ca = root / "tls/server-ca.crt"

    def register(name, ip, cidr, expected=(200, 201)):
        body = dict(metadata=dict(name=name), ip=ip, runtimeVersion="krun://1",
                    ready=True, leaseMs=300000, podCIDR=cidr)
        return api_json(port, "POST", "/api/v1/nodes", token, body, expected, ca_path=ca)[1]

    with process(args):
        wait_ready(port, token, ca)
        first = register("worker-a", "192.0.2.1", "10.88.1.0/24")
        assert first["spec"]["podCIDR"] == "10.88.1.0/24"
        register("worker-b", "192.0.2.2", "10.88.1.0/24", (409,))
        for invalid in ("10.88.1.256/24", "10.88.1.0/33", "10.88.1.0/-1", "10.88.1.0/"):
            register("worker-b", "192.0.2.2", invalid, (400, 422))
        for overlap in ("10.88.1.128/25", "10.88.0.0/23", "10.88.1.255/32", "0.0.0.0/0"):
            register("worker-b", "192.0.2.2", overlap, (409,))
        register("worker-c", "192.0.2.3", "10.88.2.0/23")
        register("worker-d", "192.0.2.4", "10.88.4.128/25")
    with process(args):
        wait_ready(port, token, ca)
        api_json(port, "GET", "/api/v1/nodes/worker-b", token, expected=(404,), ca_path=ca)
        renewed = register("worker-a", "192.0.2.1", "10.88.1.0/24")
        assert renewed["metadata"]["uid"] == first["metadata"]["uid"]
        second = register("worker-b", "192.0.2.2", "")
        assert second["spec"]["podCIDR"] == "10.88.5.0/24"


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        exercise(Path(tmp))
    print("PASS node CIDR conflict, persistence and re-registration")
