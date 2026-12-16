#!/usr/bin/env bash
# Run the installer suite in disposable distribution containers, with no host policy changes.
set -euo pipefail
umask 077
root=$(dirname "$(dirname "$(realpath "$0")")")
suite=$(realpath "${1:?selinux.test}")
out=$(realpath -m "${2:?new output directory}")
case "$(uname -s):$(uname -m):$(docker version --format '{{.Server.Arch}}')" in
  Linux:aarch64:arm64) arch=arm64 ;;
  Linux:x86_64:amd64) arch=amd64 ;;
  *) echo 'A native matching Linux Docker daemon is required' >&2; exit 1 ;;
esac
python3 - "$arch" "$suite" <<'CHECK'
import sys
with open(sys.argv[2], "rb") as stream:
    header = stream.read(20)
if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != {"amd64":62,"arm64":183}[sys.argv[1]]:
    raise SystemExit("Expected a native Linux test binary")
CHECK
mkdir "$out"
work=$(mktemp -d "$out/work.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/tests/docker/selinux" "$work/tmp"
cp "$root/install.sh" "$work/install.sh"
sha256sum "$suite" "$work/install.sh" >"$out/inputs.sha256"
export TMPDIR="$work/tmp"
cd "$work/tests/docker/selinux"
"$suite" -test.v -ci -ginkgo.json-report="$out/report.json"
python3 -B "$root/tests/go_parity.py" --suite-report docker/selinux "$out/report.json"
