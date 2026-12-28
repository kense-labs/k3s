"""Check a single systemd worker invocation across live traffic and cleanup."""
import argparse
import re
import subprocess


def validate(messages, node):
    joins = [line for line in messages if line.startswith("k3s agent joined ")]
    if len(joins) != 1 or f" node={node} " not in joins[0]:
        raise ValueError("missing, repeated or mismatched worker join")
    failures = [line for line in messages if any(marker in line for marker in (
        "node lease lost", "self-fenced", "expired=true", "node credential rejected"))]
    if failures:
        raise ValueError(f"worker lost continuity: {failures}")
    return sum("heartbeat status=" in line for line in messages)


def output(*command):
    return subprocess.check_output(command, text=True).strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("unit")
    parser.add_argument("node")
    parser.add_argument("invocation", help="InvocationID recorded before traffic")
    args = parser.parse_args()
    if not re.fullmatch("[0-9a-f]{32}", args.invocation):
        parser.error("invalid InvocationID")

    def check_identity():
        if output("systemctl", "is-active", args.unit) != "active" or output(
                "systemctl", "show", args.unit, "-p", "InvocationID", "--value") != args.invocation:
            raise ValueError("worker stopped or restarted")

    check_identity()
    lines = output("journalctl", "--no-pager", "-o", "cat", "-u", args.unit,
                   "_SYSTEMD_INVOCATION_ID=" + args.invocation).splitlines()
    warnings = validate(lines, args.node)
    check_identity()
    print(f"PASS worker continuity {args.invocation} heartbeat_diagnostics={warnings}")


if __name__ == "__main__":
    main()
