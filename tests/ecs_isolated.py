"""Run a Linux ECS test in a disposable systemd unit, rejecting leaked descendants."""
import argparse
import os
from pathlib import Path
import secrets
import subprocess
import sys


def run_test(unit, command):
    # The wrapper must be the only process left before systemd's teardown.
    record, = [s for s in Path("/proc/self/cgroup").read_text().splitlines() if s.startswith("0::/")]
    if Path(record).name != unit or ".." in Path(record).parts:
        raise RuntimeError("test is outside its assigned unit")
    root = Path("/sys/fs/cgroup") / record[4:]
    code = subprocess.run(command).returncode
    pending = [root]
    pids = set()
    while pending:
        current = pending.pop()
        pids.update(map(int, (current/"cgroup.procs").read_text().split()))
        pending.extend(child for child in current.iterdir() if child.is_dir())
    if pids != {os.getpid()}:
        print("FAIL surviving processes before shutdown",sorted(pids-{os.getpid()}),file=sys.stderr)
        return code or 1
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unit")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if not args.command:
        parser.error("missing command")
    if args.unit:
        return run_test(args.unit,args.command)
    unit = "k3s-ecs-test-"+secrets.token_hex(8)+".service"
    # Do not forward SSH, cloud, API server or registry credentials.
    allow = ("K3S_BIN","K3S_GUEST_ELF","K3S_ALPINE_TAR","KUBECTL","KRUN_BIN","KRUN_KNIX_BIN","PATH")
    return subprocess.run(["systemd-run","--quiet","--wait","--pipe","--collect","--unit="+unit,
        "--working-directory="+os.getcwd(),"--property=UMask=0077","--property=KillMode=control-group",
        "--property=TimeoutStopSec=10","--property=RuntimeMaxSec=1800",
        "--property=CapabilityBoundingSet=~CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH",
        *["--setenv="+key for key in allow if key in os.environ],
        sys.executable,"-B",str(Path(__file__).resolve()),"--unit",unit,*args.command]).returncode


if __name__ == "__main__":
    sys.exit(main())
