"""Verify Linux THP policy on a real server and its independently spawned gateway."""
import os
from pathlib import Path
import tempfile

from managed_runtime import ENV, child_of, command, process, serving, until


def thp_enabled(pid):
    fields = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines())
    return int(fields["THP_enabled"])


def check(policy):
    if policy is None:
        ENV.pop("K3S_THP_POLICY", None)
    else:
        ENV["K3S_THP_POLICY"] = policy
    parent = thp_enabled(os.getpid())
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        root = Path(tmp)
        args = command(root)
        port = int(args[args.index("--https-listen-port")+1])
        with process(args) as server:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port), "mTLS", server)
            gateway = child_of(server)
            expected = parent if policy == "inherit" else 0
            assert thp_enabled(server.pid) == expected, (policy, expected, thp_enabled(server.pid))
            assert thp_enabled(gateway) == parent
            assert thp_enabled(os.getpid()) == parent
            print(f"PASS THP policy={policy or 'default'} server={expected} gateway={parent} parent={parent}")


if __name__ == "__main__":
    check(None)
    check("inherit")
