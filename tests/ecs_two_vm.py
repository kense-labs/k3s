"""Run the unchanged two_vm exercise over two independent SSH connections."""
import argparse
import ipaddress
import re
import subprocess

from two_vm import bridge

SSH = ["ssh", "-oBatchMode=yes", "-oConnectTimeout=8", "-oStrictHostKeyChecking=yes"]


def command(relay, node, line):
    return [*SSH, relay, " ".join([*SSH, node, '"' + line + '"'])]


def endpoint(args, node):
    # Only the manager needs SSH keys. Hash-check the executable on both hosts.
    line = (f"cd {args.folder} && sha256sum x86_64/k3s/build/k3s && "
            "ip -o -4 addr show dev eth0 scope global")
    result = subprocess.check_output(command(args.relay, node, line), text=True, timeout=25)
    binary, interface = result.strip().splitlines()
    address = ipaddress.IPv4Interface(interface.split()[3]).ip
    if binary.split()[0] != args.sha256 or not address.is_private or address.is_loopback:
        raise ValueError("unexpected host or binary")
    return str(address)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("relay", "folder", "sha256", "server", "worker"):
        parser.add_argument(field)
    args = parser.parse_args()
    if (not all(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9.-]*", n)
                for n in (args.relay, args.server, args.worker))
            or not re.fullmatch("/work/k3s-ga-[a-z0-9-]+", args.folder)
            or not re.fullmatch("[0-9a-f]{64}", args.sha256)):
        parser.error("invalid relay, aliases, directory or digest")
    a, b = [endpoint(args, node) for node in (args.server, args.worker)]
    if a == b:
        parser.error("server and worker must be distinct")
    base = f"cd {args.folder} && umask 077 && timeout 180 python3 -Bu tests/two_vm.py"
    bridge(command(args.relay, args.server, f"{base} control {a} {b} {args.folder}"),
           command(args.relay, args.worker, f"{base} worker {b} {args.folder}"))


if __name__ == "__main__":
    main()
