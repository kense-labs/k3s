#!/usr/bin/env bash
# Run the pinned, unmodified Docker network suite. Docker hosts the node only.
set -euo pipefail
umask 077
test "$(uname -s)" = Linux
tests=$(dirname "$(realpath "$0")")
suite=$(realpath "${1:?network.test}")
candidate=$(realpath "${2:?Linux K3s binary}")
out=$(realpath -m "${3:?new output directory}")
kubectl=$(realpath "${KUBECTL:-$(command -v kubectl)}")
case "$(uname -m):$(docker version --format '{{.Server.Arch}}')" in
  aarch64:arm64) machine=183 ;;
  x86_64:amd64) machine=62 ;;
  *) echo 'A native matching Docker daemon is required' >&2; exit 1 ;;
esac
# Reject accidental emulation of either side of the test.
python3 - "$machine" "$suite" "$candidate" "$kubectl" <<'CHECK_ELF'
import sys
for binary in sys.argv[2:]:
    with open(binary, "rb") as stream:
        header = stream.read(20)
    if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != int(sys.argv[1]):
        raise SystemExit(f"Expected native Linux ELF: {binary}")
CHECK_ELF
# The upstream test uses this fixed name and removes it unconditionally.
# Run exclusively on the daemon, never take over an existing container.
exec 9>>"${TMPDIR:-/tmp}/k3s-network-test-$(id -u).lock"
flock -n 9
existing=$(docker ps -aq --filter 'name=^/k3s-network-test$')
if [[ -n "$existing" ]]; then echo 'k3s-network-test is already in use' >&2; exit 1; fi
mkdir "$out"
work=$(mktemp -d "$out/work.XXXXXXXX")
image="k3s-krun-network:$(basename "$work" | tr '[:upper:]' '[:lower:]')"
cleanup() {
    if [[ -n "${image_id:-}" ]]; then
        if [[ "$(docker inspect -f '{{.Image}}' k3s-network-test 2>/dev/null || true)" = "$image_id" ]]; then
            docker rm -f k3s-network-test >/dev/null
        fi
        docker image rm "$image" >/dev/null
    fi
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir -p "$work"/{root/tmp,root/bin,root/usr/sbin,dist/artifacts,tests/docker/network,tmp}
export TMPDIR="$work/tmp"
cp "$candidate" "$work/dist/artifacts/k3s"
cmp "$candidate" "$work/dist/artifacts/k3s"
sha256sum "$suite" "$candidate" "$kubectl" > "$out/inputs.sha256"
# No installed K3s or other CRI in the fixture. Include native runtime libraries.
for pair in "/bin/sh:bin/sh" "$(command -v ip):usr/sbin/ip" "$kubectl:bin/kubectl" "$candidate:"; do
    src=${pair%:*}
    dest=${pair#*:}
    if [[ -n "$dest" ]]; then cp -L "$src" "$work/root/$dest"; fi
    while read -r lib; do
        mkdir -p "$work/root$(dirname "$lib")"
        cp -L "$lib" "$work/root$lib"
    done < <(ldd "$src" 2>/dev/null | awk '$2=="=>" && $3~/^\// {print $3} $1~/^\// {print $1}')
done
# K loads SQLite lazily, so it does not appear in ldd output.
sqlite=$(ldconfig -p | awk '$1=="libsqlite3.so.0" && !found {print $NF;found=1}')
mkdir -p "$work/root$(dirname "$sqlite")"
cp -L "$sqlite" "$work/root$sqlite"
chmod 1777 "$work/root/tmp"
tar -C "$work/root" -cf - . | docker import --change 'ENV PATH=/usr/sbin:/bin' - "$image"
image_id=$(docker image inspect -f '{{.Id}}' "$image")
cd "$work/tests/docker/network"
"$suite" -test.v -k3sImage="$image" -ginkgo.json-report="$out/report.json"
python3 -B "$tests/go_parity.py" --suite-report docker/network "$out/report.json"
