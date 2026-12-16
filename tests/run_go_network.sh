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
source "$tests/go_docker_fixture.sh"
check_native_inputs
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
stage_node_tools
tar -C "$work/root" -cf - . | docker import --change 'ENV PATH=/usr/sbin:/bin' - "$image"
image_id=$(docker image inspect -f '{{.Id}}' "$image")
cd "$work/tests/docker/network"
"$suite" -test.v -k3sImage="$image" -ginkgo.json-report="$out/report.json"
python3 -B "$tests/go_parity.py" --suite-report docker/network "$out/report.json"
