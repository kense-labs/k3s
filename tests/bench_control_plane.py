"""Compare two K builds on Linux with both runtime sockets deliberately absent."""
import argparse
import hashlib
import json
from pathlib import Path
import platform
from tempfile import TemporaryDirectory

from bench_vs_go_k3s import run_suite


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reference", type=Path)
    parser.add_argument("current", type=Path)
    parser.add_argument("--reference-flag", required=True, help="runtime endpoint option without leading dashes")
    parser.add_argument("--rounds", type=int, default=4)
    args = parser.parse_args()
    if args.rounds < 2 or args.rounds % 2:
        parser.error("use an even number of rounds for balanced ordering")
    with TemporaryDirectory(dir="/tmp") as root:
        absent = str(Path(root) / "absent.sock")
        versions = [("reference", args.reference, "--" + args.reference_flag),
                    ("current", args.current, "--container-runtime-endpoint")]
        for i in range(args.rounds):
            for name, binary, flag in versions:
                digest = hashlib.sha256(binary.read_bytes()).hexdigest()
                result = run_suite(name, str(binary.resolve()), "k", 26443, 3, [flag, absent])
                print(json.dumps(dict(result, round=i+1, sha256=digest,
                                      arch=platform.machine(), kernel=platform.release(),
                                      runtime="disconnected")), flush=True)
            versions.reverse()


if __name__ == "__main__":
    main()
