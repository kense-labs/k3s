#!/usr/bin/env bash
# Generic runner for unmodified upstream Go K3s tests/e2e/* suites against pure-K k3s.
# Uses real systemd Linux containers (ghcr.io/rancher/systemd-node:v0.0.9) via a test-only
# `vagrant` CLI shim on PATH; inside every node, pure-K k3s + krun + knix run natively under systemd.
set -euo pipefail
umask 077

test "$(uname -s)" = Linux
tests=$(dirname "$(realpath "$0")")
repo=$(dirname "$tests")
suite_name="${1:?suite name e.g. e2e/validatecluster}"
suite_bin=$(realpath "${2:?compiled upstream e2e .test binary}")
candidate=$(realpath "${3:?Linux pure-K k3s binary}")
out=$(realpath -m "${4:?new output directory}")
shift 4
extra_test_args=("$@")

kubectl=$(realpath "${KUBECTL:-$(command -v kubectl)}")
upstream_ref=$(realpath "${K3S_UPSTREAM_REF:-$repo/build/go-assert-ref}")
manifests_src=$(realpath "${K3S_UPSTREAM_MANIFESTS:-$repo/build/go-assert-ref/manifests}")
addon_images="${K3S_ADDON_IMAGE_STORE:-$repo/build/addon-store-arm64/images}"

mkdir -p "$out"
work=$(mktemp -d "$out/work.XXXXXXXX")
slug=$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')
suite_leaf=$(basename "$suite_name")

net_name="e2e-${suite_leaf}-${slug}"
net_pub="e2e-pub-${suite_leaf}-${slug}"
prefix="k3se2e-${slug}"

cleanup() {
    local rc=$? id
    set +e
    for id in $(docker ps -aq --filter "label=k3s.e2e=${prefix}"); do
        docker rm -f "$id" >/dev/null 2>&1 || true
    done
    docker network rm "$net_name" >/dev/null 2>&1 || true
    docker network rm "$net_pub" >/dev/null 2>&1 || true
    rm -rf -- "$work"
    return "$rc"
}
trap cleanup EXIT

mkdir -p "$work"/{dist/artifacts,tests/e2e/"$suite_leaf",contrib/util,manifests,host-bin,state,tmp}
export TMPDIR="$work/tmp"
cp "$candidate" "$work/dist/artifacts/k3s"
chmod 0755 "$work/dist/artifacts/k3s"

# Stage upstream e2e resource directories and helper scripts
for rd in amd64_resource_files cis_amd64_resource_files scripts; do
    if [[ -d "$upstream_ref/tests/e2e/$rd" ]]; then
        cp -R "$upstream_ref/tests/e2e/$rd" "$work/tests/e2e/$rd"
    fi
done
if [[ -d "$upstream_ref/tests/e2e/$suite_leaf" ]]; then
    for f in "$upstream_ref/tests/e2e/$suite_leaf"/*; do
        [[ -f "$f" ]] || continue
        case "$f" in
            *.go) continue ;;
            *) cp "$f" "$work/tests/e2e/$suite_leaf/" ;;
        esac
    done
fi
if [[ -d "$upstream_ref/contrib/util" ]]; then
    cp -R "$upstream_ref/contrib/util/." "$work/contrib/util/"
fi

# Render official upstream system manifests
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
render_manifest "$manifests_src/coredns.yaml" "$work/manifests/coredns.yaml"
render_manifest "$manifests_src/traefik.yaml" "$work/manifests/traefik.yaml"
render_manifest "$manifests_src/local-storage.yaml" "$work/manifests/local-storage.yaml"
for mf in "$manifests_src"/metrics-server/*.yaml; do
    render_manifest "$mf" "$work/manifests/metrics-server-$(basename "$mf")"
done

# Pick subnet matching the suite's Vagrantfile
net_prefix="10.10.10"
ipv6_prefix=""
pub_prefix=""
case "$suite_leaf" in
    splitserver) net_prefix="10.10.12" ;;
    secretsencryption|secretsencryption_old) net_prefix="10.10.13" ;;
    dualstack) net_prefix="10.10.10"; ipv6_prefix="fd11:decf:c0ff:ee" ;;
    externalip) net_prefix="10.10.10"; pub_prefix="10.100.100" ;;
esac

if [[ -n "$ipv6_prefix" ]]; then
    docker network create --driver bridge --subnet="${net_prefix}.0/24" --ipv6 --subnet="${ipv6_prefix}::/64" "$net_name" >/dev/null
else
    docker network create --driver bridge --subnet="${net_prefix}.0/24" "$net_name" >/dev/null
fi
if [[ -n "$pub_prefix" ]]; then
    docker network create --driver bridge --subnet="${pub_prefix}.0/24" "$net_pub" >/dev/null
fi

sha256sum "$suite_bin" "$candidate" "$kubectl" > "$out/inputs.sha256"

# Test-only `vagrant` CLI shim backed by real systemd-node containers
cat > "$work/host-bin/vagrant" <<'SHIM'
#!/usr/bin/env bash
set -euo pipefail

PREFIX="${K3S_E2E_PREFIX:?}"
NET_NAME="${K3S_E2E_NET:?}"
NET_PUB="${K3S_E2E_NET_PUB:-}"
NET_PFX="${K3S_E2E_NET_PFX:?}"
IPV6_PFX="${K3S_E2E_IPV6_PFX:-}"
PUB_PFX="${K3S_E2E_PUB_PFX:-}"
SUITE="${K3S_E2E_SUITE:?}"
WORK="${K3S_E2E_WORK:?}"
ADDON_IMG="${K3S_E2E_ADDON_IMG:-}"

node_idx() {
    local target="$1" roles="${E2E_NODE_ROLES:-}" i=0 r
    if [[ -n "$roles" ]]; then
        for r in $roles; do
            if [[ "$r" == "$target" ]]; then echo "$i"; return 0; fi
            i=$((i + 1))
        done
    fi
    # Fallback: parse trailing number
    local n="${target##*-}"
    if [[ "$target" == agent* ]]; then echo $((3 + n)); else echo "$n"; fi
}

cname() { echo "${PREFIX}_${1}"; }

provision_node() {
    local node="$1"
    local c; c=$(cname "$node")
    local idx; idx=$(node_idx "$node")
    local ip4="${NET_PFX}.$((100 + idx))"
    local ip6=""
    [[ -n "$IPV6_PFX" ]] && ip6="${IPV6_PFX}::$((10 + idx))"
    local pub4=""
    [[ -n "$PUB_PFX" ]] && pub4="${PUB_PFX}.$((100 + idx))"
    local s0_ip="${NET_PFX}.100"
    local is_agent=0
    [[ "$node" == *agent* ]] && is_agent=1
    local skip_start=0
    [[ "$SUITE" == "startup" || "$SUITE" == "splitserver" ]] && skip_start=1

    # Install multicall symlinks, manifests, preloaded images, registries.yaml, k3s-killall.sh
    docker exec "$c" bash -c '
        mkdir -p /etc/rancher/k3s /opt/k3s-manifests /var/lib/rancher/k3s/server/manifests /usr/local/bin
        chmod 0755 /usr/local/bin/k3s 2>/dev/null || true
        ln -sf /usr/local/bin/k3s /usr/bin/k3s
        ln -sf /usr/local/bin/k3s /usr/local/bin/kubectl
        ln -sf /usr/local/bin/k3s /usr/local/bin/crictl
        ln -sf /usr/local/bin/k3s /usr/local/bin/ctr
        ln -sf /usr/local/bin/k3s /usr/bin/kubectl
        ln -sf /usr/local/bin/k3s /usr/bin/crictl
        ln -sf /usr/local/bin/k3s /usr/bin/ctr
        cat > /etc/rancher/k3s/registries.yaml <<REG
mirrors:
  docker.io:
    endpoint:
      - "https://mirror.gcr.io"
  "rancher":
    endpoint:
      - "https://ghcr.io/k3s-io"
REG
        cat > /usr/local/bin/k3s-killall.sh <<KILL
#!/bin/sh
systemctl stop k3s 2>/dev/null || true
systemctl stop k3s-agent 2>/dev/null || true
pkill -9 -f "/usr/local/bin/k3s" 2>/dev/null || true
pkill -9 -f "krun" 2>/dev/null || true
exit 0
KILL
        chmod 0755 /usr/local/bin/k3s-killall.sh
        ln -sf /usr/local/bin/k3s-killall.sh /usr/bin/k3s-killall.sh
    '
    docker cp "$WORK/manifests/." "${c}:/opt/k3s-manifests/"
    if [[ -n "$ADDON_IMG" && -f "$ADDON_IMG/tags.json" ]]; then
        docker exec "$c" mkdir -p /opt/k3s-images
        docker cp "$ADDON_IMG/." "${c}:/opt/k3s-images/"
    fi

    # Build config.yaml + systemd unit matching the upstream Vagrantfile
    local cfg=""
    local exec_args=""
    local unit="k3s"
    if [[ "$is_agent" == 1 ]]; then
        unit="k3s-agent"
        exec_args="agent"
        local srv_url="https://${s0_ip}:6443"
        [[ "$SUITE" == "externalip" ]] && srv_url="https://${PUB_PFX}.100:6443"
        [[ "$SUITE" == "splitserver" ]] && srv_url="https://${NET_PFX}.101:6443"
        cfg="server: \"${srv_url}\"
token: vagrant
flannel-iface: eth1"
        if [[ "$SUITE" == "dualstack" ]]; then
            cfg="${cfg}
node-ip: ${ip4},${ip6}
node-external-ip: ${ip4},${ip6}"
        elif [[ "$SUITE" == "externalip" ]]; then
            cfg="${cfg}
node-ip: ${ip4}
node-external-ip: ${pub4}"
        elif [[ "$SUITE" == "startup" ]]; then
            cfg="server: \"https://${s0_ip}:6443\"
debug: true
token: vagrant
node-external-ip: ${ip4}
flannel-iface: eth1"
        else
            cfg="${cfg}
node-ip: ${ip4}
node-external-ip: ${ip4}"
        fi
    else
        exec_args="server"
        local is_first=0
        [[ "$idx" == 0 || "$node" == "server-0" || "$node" == "server-etcd-0" ]] && is_first=1
        if [[ "$SUITE" == "startup" ]]; then
            cfg="debug: true
token: vagrant
node-external-ip: ${s0_ip}
flannel-iface: eth1"
        elif [[ "$SUITE" == "rotateca" ]]; then
            if [[ "$is_first" == 1 ]]; then
                docker exec -i "$c" sh -c 'cat > /tmp/generate-custom-ca-certs.sh && chmod 0755 /tmp/generate-custom-ca-certs.sh' < "$WORK/contrib/util/generate-custom-ca-certs.sh"
                docker exec -e PRODUCT=vagrant-e2e-test -e DATA_DIR=/var/lib/rancher/k3s "$c" bash /tmp/generate-custom-ca-certs.sh
                cfg="cluster-init: true
token: vagrant
node-ip: ${ip4}
node-external-ip: ${s0_ip}
flannel-iface: eth1"
            else
                cfg="server: https://${s0_ip}:6443
token: vagrant
node-ip: ${ip4}
node-external-ip: ${ip4}
flannel-iface: eth1"
            fi
        elif [[ "$SUITE" == "secretsencryption" || "$SUITE" == "secretsencryption_old" ]]; then
            if [[ "$is_first" == 1 ]]; then
                cfg="cluster-init: true
token: vagrant
node-ip: ${ip4}
node-external-ip: ${s0_ip}
flannel-iface: eth1
secrets-encryption: true"
            else
                cfg="server: https://${s0_ip}:6443
token: vagrant
node-ip: ${ip4}
node-external-ip: ${ip4}
flannel-iface: eth1
secrets-encryption: true"
            fi
        elif [[ "$SUITE" == "dualstack" ]]; then
            if [[ "$is_first" == 1 ]]; then
                cfg="cluster-init: true
token: vagrant
node-ip: ${ip4},${ip6}
node-external-ip: ${ip4},${ip6}
cluster-cidr: 10.42.0.0/16,2001:cafe:42::/56
service-cidr: 10.43.0.0/16,2001:cafe:43::/112
bind-address: ${s0_ip}
flannel-iface: eth1"
            else
                cfg="server: https://${s0_ip}:6443
token: vagrant
node-ip: ${ip4},${ip6}
node-external-ip: ${ip4},${ip6}
cluster-cidr: 10.42.0.0/16,2001:cafe:42::/56
service-cidr: 10.43.0.0/16,2001:cafe:43::/112
flannel-iface: eth1"
            fi
        elif [[ "$SUITE" == "splitserver" ]]; then
            if [[ "$node" == *etcd* && "$is_first" == 1 ]]; then
                cfg="cluster-init: true
token: vagrant
node-ip: ${ip4}
node-external-ip: ${s0_ip}
flannel-iface: eth1
disable-apiserver: true
disable-controller-manager: true
disable-scheduler: true
node-taint:
  - node-role.kubernetes.io/etcd:NoExecute"
            elif [[ "$node" == *etcd* ]]; then
                cfg="server: https://${s0_ip}:6443
token: vagrant
node-ip: ${ip4}
node-external-ip: ${ip4}
flannel-iface: eth1
disable-apiserver: true
disable-controller-manager: true
disable-scheduler: true
node-taint:
  - node-role.kubernetes.io/etcd:NoExecute"
            elif [[ "$node" == *cp* ]]; then
                cfg="server: https://${s0_ip}:6443
token: vagrant
node-ip: ${ip4}
node-external-ip: ${ip4}
flannel-iface: eth1
disable-etcd: true
node-taint:
  - node-role.kubernetes.io/control-plane:NoSchedule"
            else
                cfg="server: https://${s0_ip}:6443
token: vagrant
node-ip: ${ip4}
node-external-ip: ${ip4}
flannel-iface: eth1"
            fi
        elif [[ "$SUITE" == "externalip" ]]; then
            cfg="token: vagrant
node-ip: ${ip4}
node-external-ip: ${pub4}
flannel-backend: wireguard-native
flannel-external-ip: true"
        else
            # Default (validatecluster, etc.)
            if [[ "$is_first" == 1 ]]; then
                cfg="cluster-init: true
token: vagrant
node-ip: ${ip4}
node-external-ip: ${s0_ip}
flannel-iface: eth1"
            else
                cfg="server: https://${s0_ip}:6443
token: vagrant
node-ip: ${ip4}
node-external-ip: ${ip4}
flannel-iface: eth1"
            fi
        fi
    fi

    docker exec -i "$c" bash -c "cat > /etc/rancher/k3s/config.yaml && chmod 0644 /etc/rancher/k3s/config.yaml" <<< "$cfg"
    docker exec -i "$c" bash -c "cat > /etc/systemd/system/${unit}.service && systemctl daemon-reload" <<UNIT
[Unit]
Description=Lightweight Kubernetes (pure-K k3s)
After=network-online.target
Wants=network-online.target

[Service]
Type=notify
Environment="K3S_KUBECONFIG_MODE=0644"
Environment="K3S_TOKEN=vagrant"
ExecStart=/usr/local/bin/k3s ${exec_args}
KillMode=process
Restart=on-failure
RestartSec=2s

[Install]
WantedBy=multi-user.target
UNIT

    if [[ "$skip_start" == 0 ]]; then
        docker exec "$c" systemctl enable --now "${unit}.service"
        if [[ "$is_agent" == 0 ]]; then
            for _ in $(seq 1 60); do
                if docker exec "$c" test -s /etc/rancher/k3s/k3s.yaml; then break; fi
                sleep 1
            done
        fi
    fi
}

cmd="${1:-}"
shift || true

case "$cmd" in
    up)
        no_prov=0
        nodes=()
        for a in "$@"; do
            case "$a" in
                --no-tty) ;;
                --no-provision) no_prov=1 ;;
                -*) ;;
                *) nodes+=("$a") ;;
            esac
        done
        for node in "${nodes[@]}"; do
            c=$(cname "$node")
            idx=$(node_idx "$node")
            ip4="${NET_PFX}.$((100 + idx))"
            if ! docker inspect "$c" >/dev/null 2>&1; then
                docker run -d --name "$c" --hostname "$node" --privileged \
                    --label "k3s.e2e=${PREFIX}" \
                    --memory 2048m \
                    ghcr.io/rancher/systemd-node:v0.0.9 \
                    /usr/lib/systemd/systemd --unit=noop.target --show-status=true >/dev/null
                if [[ -n "$IPV6_PFX" ]]; then
                    docker network connect --ip "$ip4" --ip6 "${IPV6_PFX}::$((10 + idx))" "$NET_NAME" "$c"
                else
                    docker network connect --ip "$ip4" "$NET_NAME" "$c"
                fi
                if [[ -n "$NET_PUB" && -n "$PUB_PFX" ]]; then
                    docker network connect --ip "${PUB_PFX}.$((100 + idx))" "$NET_PUB" "$c"
                fi
                # Wait for systemd readiness and ensure sudo works cleanly
                for _ in $(seq 1 30); do
                    if docker exec "$c" systemctl is-system-running 2>/dev/null | grep -qE 'running|degraded|starting'; then break; fi
                    sleep 0.5
                done
                docker exec "$c" bash -c 'command -v sudo >/dev/null || { printf "#!/bin/sh\nexec \"\$@\"\n" > /usr/local/bin/sudo && chmod 0755 /usr/local/bin/sudo; }'
            fi
            if [[ "$no_prov" == 0 ]]; then
                docker cp "$WORK/dist/artifacts/k3s" "${c}:/usr/local/bin/k3s"
                provision_node "$node"
            fi
        done
        ;;
    provision)
        for node in "$@"; do
            [[ "$node" == -* ]] && continue
            provision_node "$node"
        done
        ;;
    scp)
        src="$1"
        dst="$2"
        if [[ "$src" == *:* ]]; then
            node="${src%%:*}"
            rpath="${src#*:}"
            docker exec "$(cname "$node")" cat "$rpath" > "$dst"
        else
            node="${dst%%:*}"
            rpath="${dst#*:}"
            if [[ "$rpath" == */ ]]; then
                rpath="${rpath}$(basename "$src")"
            fi
            docker exec -i "$(cname "$node")" sh -c "cat > \"\$1\" && chmod 0755 \"\$1\"" _ "$rpath" < "$src"
        fi
        ;;
    ssh)
        node=""
        rcmd=""
        while [[ $# -gt 0 ]]; do
            case "$1" in
                --no-tty) shift ;;
                -c) rcmd="$2"; shift 2 ;;
                -*) shift ;;
                *) node="$1"; shift ;;
            esac
        done
        docker exec "$(cname "$node")" bash -c "$rcmd"
        ;;
    destroy)
        for id in $(docker ps -aq --filter "label=k3s.e2e=${PREFIX}"); do
            docker rm -f "$id" >/dev/null 2>&1 || true
        done
        ;;
    status)
        docker ps -a --filter "label=k3s.e2e=${PREFIX}"
        ;;
    *)
        echo "unsupported vagrant subcommand: $cmd $*" >&2
        exit 1
        ;;
esac
SHIM
chmod 0755 "$work/host-bin/vagrant"

export PATH="$work/host-bin:$PATH"
export K3S_E2E_PREFIX="$prefix"
export K3S_E2E_NET="$net_name"
export K3S_E2E_NET_PUB="$net_pub"
export K3S_E2E_NET_PFX="$net_prefix"
export K3S_E2E_IPV6_PFX="$ipv6_prefix"
export K3S_E2E_PUB_PFX="$pub_prefix"
export K3S_E2E_SUITE="$suite_leaf"
export K3S_E2E_WORK="$work"
export K3S_E2E_ADDON_IMG="$addon_images"
export KUBECTL="$kubectl"

cd "$work/tests/e2e/$suite_leaf"
status=0
"$suite_bin" -local -ci -test.v -ginkgo.json-report="$out/report.json" "${extra_test_args[@]}" || status=$?
if [[ "$status" != 0 ]]; then exit "$status"; fi
python3 -B "$tests/go_parity.py" --suite-report "$suite_name" "$out/report.json"
