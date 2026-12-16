#!/usr/bin/env bash
# Run the pinned, unmodified Docker basics suite. Docker hosts the node only.
set -euo pipefail
umask 077
test "$(uname -s)" = Linux
tests=$(dirname "$(realpath "$0")")
suite=$(realpath "${1:?basics.test}")
candidate=$(realpath "${2:?Linux K3s binary}")
out=$(realpath -m "${3:?new output directory}")
kubectl=$(realpath "${KUBECTL:-$(command -v kubectl)}")
source "$tests/go_docker_fixture.sh"
check_native_inputs
resource=$(realpath "${4:?upstream tests/docker/resources/volume-test.yaml}")
echo "c82695f1b1601db090a7425034deb2f7787a844d0a3c599b3c15aa3d89123d9d  $resource" | sha256sum -c -
mkdir "$out"
work=$(mktemp -d "$out/work.XXXXXXXX")
image="k3s-krun-basics:$(basename "$work" | tr '[:upper:]' '[:lower:]')"
cleanup() {
    local rc=$? id
    set +e
    if [[ -n ${monitor:-} ]] && jobs -pr | grep -qx "$monitor"; then
        kill "$monitor" 2>/dev/null || true
        wait "$monitor" || true
    fi
    if [[ -n "${image_id:-}" ]]; then
        for id in $(docker ps -aq --filter "ancestor=$image_id" --filter "label=k3s.basics=$volume"); do
            if [[ $(docker inspect -f '{{.Image}}' "$id") == "$image_id" ]]; then docker rm -f "$id" >/dev/null; fi
        done
        docker image rm "$image" >/dev/null
    fi
    if [[ -n ${bridge:-} ]]; then docker network rm "$bridge" >/dev/null; fi
    if [[ -n ${volume:-} ]]; then docker volume rm "$volume" >/dev/null; fi
    rm -rf -- "$work"
    return "$rc"
}
trap cleanup EXIT
mkdir -p "$work"/{root/tmp,root/bin,root/usr/sbin,tests/docker/resources,tests/docker/basics,tmp}
export TMPDIR="$work/tmp"
cp "$resource" "$work/tests/docker/resources/volume-test.yaml"
cp "$tests/basics_node.sh" "$work/root/bin/node-entry"
sha256sum "$suite" "$candidate" "$kubectl" "$resource" "$tests/basics_node.sh" > "$out/inputs.sha256"
stage_node_tools "/bin/cp:bin/cp" "/bin/mv:bin/mv" "/bin/sleep:bin/sleep" "/usr/bin/seq:bin/seq"
cp "$candidate" "$work/root/bin/k3s"
tar -C "$work/root" -cf - . | docker import --change 'ENV PATH=/usr/sbin:/bin' --change 'ENTRYPOINT ["/bin/node-entry"]' - "$image"
image_id=$(docker image inspect -f '{{.Id}}' "$image")
cd "$work/tests/docker/basics"
export KUBECONFIG="$work/no-external-config"
unset SERVER_DOCKER_ARGS SERVER_0_DOCKER_ARGS K3S_IMAGE_SERVER K3S_IMAGE_AGENT SERVER_0_ARGS REGISTRY_CLUSTER_ARGS
bridge=$(docker network create --opt com.docker.network.bridge.host_binding_ipv4=127.0.0.1 "local-$(basename "$work")")
unset K3S_URL ARGS AGENT_0_ARGS AGENT_0_DOCKER_ARGS
volume=$(docker volume create)
export SERVER_DOCKER_ARGS="--network $bridge --label k3s.basics=$volume --mount type=volume,src=$volume,dst=/join"
export AGENT_DOCKER_ARGS="--network $bridge --label k3s.basics=$volume --mount type=volume,src=$volume,dst=/join,readonly"
export KUBECTL="$kubectl"
python3 -Bu "$tests/basics_monitor.py" "$TMPDIR" "$out/nodes.evidence" &
monitor=$!
status=0
"$suite" -ci -test.v -k3sImage="$image" -ginkgo.json-report="$out/report.json" || status=$?
if [[ "$status" != 0 ]]; then exit "$status"; fi
wait "$monitor"
monitor=
test -s "$out/nodes.evidence"
python3 -B "$tests/go_parity.py" --suite-report docker/basics "$out/report.json"
