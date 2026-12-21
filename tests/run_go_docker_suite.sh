#!/usr/bin/env bash
# Generic runner for unmodified upstream Go K3s tests/docker/* suites against pure-K k3s.
# Docker hosts the simulated Linux nodes only; inside every node, pure-K k3s + krun + knix run natively.
set -euo pipefail
umask 077

test "$(uname -s)" = Linux
tests=$(dirname "$(realpath "$0")")
repo=$(dirname "$tests")
suite_name="${1:?suite name e.g. docker/bootstraptoken}"
suite_bin=$(realpath "${2:?compiled upstream .test binary}")
candidate=$(realpath "${3:?Linux pure-K k3s binary}")
out=$(realpath -m "${4:?new output directory}")
shift 4
extra_test_args=("$@")

kubectl=$(realpath "${KUBECTL:-$(command -v kubectl)}")
source "$tests/go_docker_fixture.sh"
suite="$suite_bin"
check_native_inputs

manifests_src=$(realpath "${K3S_UPSTREAM_MANIFESTS:-$repo/build/go-assert-ref/manifests}")
addon_images="${K3S_ADDON_IMAGE_STORE:-$repo/build/addon-store-arm64/images}"
upstream_ref=$(realpath "${K3S_UPSTREAM_REF:-$repo/build/go-assert-ref}")

mkdir -p "$out"
work=$(mktemp -d "$out/work.XXXXXXXX")
slug=$(basename "$work" | tr '[:upper:]' '[:lower:]')
suite_leaf=$(basename "$suite_name")
image="k3s-krun-${suite_leaf}:${slug}"
bridge=""
volume=""
image_id=""

cleanup() {
    local rc=$? id
    set +e
    if [[ -n "$image_id" ]]; then
        for id in $(docker ps -aq --filter "ancestor=$image_id"); do
            docker rm -f "$id" >/dev/null 2>&1 || true
        done
        docker image rm "$image" >/dev/null 2>&1 || true
    fi
    if [[ -n "$bridge" ]]; then docker network rm "$bridge" >/dev/null 2>&1 || true; fi
    if [[ -n "$volume" ]]; then docker volume rm "$volume" >/dev/null 2>&1 || true; fi
    rm -rf -- "$work"
    return "$rc"
}
trap cleanup EXIT

mkdir -p "$work"/{root/tmp,root/bin,root/usr/sbin,root/opt/k3s-manifests,root/etc/rancher/k3s,dist/artifacts,tests/docker/resources,"tests/docker/$suite_leaf",contrib/util,scripts/airgap,tmp}
export TMPDIR="$work/tmp"
cp "$candidate" "$work/dist/artifacts/k3s"
chmod 0755 "$work/dist/artifacts/k3s"

# Stage upstream test resources, suite-local fixtures & helper scripts if present
if [[ -d "$upstream_ref/tests/docker/resources" ]]; then
    cp -R "$upstream_ref/tests/docker/resources/." "$work/tests/docker/resources/"
fi
if [[ -d "$upstream_ref/tests/docker/$suite_leaf" ]]; then
    for f in "$upstream_ref/tests/docker/$suite_leaf"/*; do
        [[ -f "$f" ]] || continue
        case "$f" in
            *.go) continue ;;
            *) cp "$f" "$work/tests/docker/$suite_leaf/" ;;
        esac
    done
fi
if [[ -d "$upstream_ref/contrib/util" ]]; then
    cp -R "$upstream_ref/contrib/util/." "$work/contrib/util/"
fi
if [[ -d "$upstream_ref/scripts/airgap" ]]; then
    cp -R "$upstream_ref/scripts/airgap/." "$work/scripts/airgap/"
fi

# Render official upstream system manifests into /opt/k3s-manifests inside the node image
render_manifest() {
    local src="$1" dst="$2"
    sed -e 's|%{SYSTEM_DEFAULT_REGISTRY}%||g;s|%{SYSTEM_DEFAULT_REGISTRY_RAW}%||g' \
        -e 's|%{CLUSTER_DOMAIN}%|cluster.local|g;s|%{CLUSTER_DNS}%|10.43.0.10|g' \
        -e 's|%{CLUSTER_DNS_LIST}%|[10.43.0.10]|g;s|%{CLUSTER_DNS_IPFAMILYPOLICY}%|SingleStack|g' \
        -e 's|%{PREFERRED_ADDRESS_TYPES}%|InternalIP,ExternalIP,Hostname|g' \
        -e 's|%{DEFAULT_LOCAL_STORAGE_PATH}%|/var/lib/rancher/k3s/storage|g' \
        -e 's|%{KUBERNETES_API}%|10.43.0.1:443|g' \
        "$src" > "$dst"
}
render_manifest "$manifests_src/coredns.yaml" "$work/root/opt/k3s-manifests/coredns.yaml"
render_manifest "$manifests_src/traefik.yaml" "$work/root/opt/k3s-manifests/traefik.yaml"
render_manifest "$manifests_src/local-storage.yaml" "$work/root/opt/k3s-manifests/local-storage.yaml"
for mf in "$manifests_src"/metrics-server/*.yaml; do
    render_manifest "$mf" "$work/root/opt/k3s-manifests/metrics-server-$(basename "$mf")"
done

# Stage preloaded addon OCI images if present
if [[ -f "$addon_images/tags.json" ]]; then
    cp -R "$addon_images" "$work/root/opt/k3s-images"
fi
if [[ -f /etc/ssl/certs/ca-certificates.crt ]]; then
    mkdir -p "$work/root/etc/ssl/certs"
    cp /etc/ssl/certs/ca-certificates.crt "$work/root/etc/ssl/certs/ca-certificates.crt"
fi

# Stage minimal Linux userland tools + pure-K k3s binary + multicall symlinks + node-entry
cp "$tests/go_docker_node.sh" "$work/root/bin/node-entry"
chmod 0755 "$work/root/bin/node-entry"
stage_node_tools "/bin/cp:bin/cp" "/bin/mv:bin/mv" "/bin/rm:bin/rm" "/bin/sleep:bin/sleep" "/usr/bin/seq:bin/seq" "/bin/mkdir:bin/mkdir" "/bin/ls:bin/ls" "/bin/cat:bin/cat" "/usr/bin/basename:bin/basename" "$(command -v curl):bin/curl"
mkdir -p "$work/root/usr/local/bin"
cp "$kubectl" "$work/root/usr/local/bin/kubectl-real"
chmod 0755 "$work/root/usr/local/bin/kubectl-real"
cp "$candidate" "$work/root/bin/k3s"
chmod 0755 "$work/root/bin/k3s"
ln -sf k3s "$work/root/bin/crictl"
ln -sf k3s "$work/root/bin/ctr"
ln -sf k3s "$work/root/bin/kubectl"

sha256sum "$suite_bin" "$candidate" "$kubectl" "$tests/go_docker_node.sh" > "$out/inputs.sha256"

tar -C "$work/root" -cf - . | docker import \
    --change 'ENV PATH=/usr/sbin:/bin' \
    --change 'ENTRYPOINT ["/bin/node-entry"]' \
    - "$image" >/dev/null
image_id=$(docker image inspect -f '{{.Id}}' "$image")

bridge=$(docker network create --opt com.docker.network.bridge.host_binding_ipv4=127.0.0.1 "local-${slug}")
volume=$(docker volume create)

export KUBECONFIG="$work/no-external-config"
export KUBECTL="$kubectl"
srv_args="--network $bridge --label k3s.suite=$volume --mount type=volume,src=$volume,dst=/join ${EXTRA_SERVER_DOCKER_ARGS:-}"
agt_args="--network $bridge --label k3s.suite=$volume --mount type=volume,src=$volume,dst=/join,readonly ${EXTRA_AGENT_DOCKER_ARGS:-}"
for idx in 0 1 2 3 4; do
    export "SERVER_${idx}_DOCKER_ARGS=$srv_args"
    export "AGENT_${idx}_DOCKER_ARGS=$agt_args"
done

cd "$work/tests/docker/$suite_leaf"
# On OrbStack macOS, Docker's default custom-network pool is 192.168.x.0/24 instead of Linux Docker's 172.18.0.0/16.
# Align k3s-test-dualstack network creation with Linux Docker's default 172.18.0.0/16 pool so dualstack_test.go matches.
if [[ "$suite_leaf" == "dualstack" ]]; then
    real_docker=$(command -v docker)
    mkdir -p "$work/host-bin"
    cat >"$work/host-bin/docker" <<EOF
#!/bin/sh
if [ "\$1" = "network" ] && [ "\$2" = "create" ] && printf '%s ' "\$@" | grep -q 'k3s-test-dualstack'; then
    shift 2
    exec "$real_docker" network create --subnet=172.18.0.0/16 "\$@"
fi
exec "$real_docker" "\$@"
EOF
    chmod 0755 "$work/host-bin/docker"
    export PATH="$work/host-bin:$PATH"
fi
status=0
img_flag=()
if "$suite_bin" -h 2>&1 | grep -q -- "-k3sImage"; then
    img_flag=(-k3sImage="$image")
fi
"$suite_bin" -ci -test.v "${img_flag[@]}" -ginkgo.json-report="$out/report.json" "${extra_test_args[@]}" || status=$?
if [[ "$status" != 0 ]]; then exit "$status"; fi
python3 -B "$tests/go_parity.py" --suite-report "$suite_name" "$out/report.json"
