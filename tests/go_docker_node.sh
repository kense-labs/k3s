#!/bin/sh
# Multi-server / multi-agent pure-K K3s node entrypoint for unmodified upstream Go tests/docker/* suites.
set -eu
umask 077

DATA_DIR="${K3S_DATA_DIR:-/var/lib/rancher/k3s}"
mkdir -p "$DATA_DIR/server/manifests" "$DATA_DIR/server/tls" "$DATA_DIR/krun" /etc/rancher/k3s

read -r name </proc/sys/kernel/hostname
address() {
    set -- $(ip -o -4 addr show dev eth0 scope global 2>/dev/null || true)
    if [ "${4:-}" != "" ]; then
        printf '%s' "${4%/*}"
    else
        printf '127.0.0.1'
    fi
}
ip=$(address)
mode=${1:-server}
shift || true

# Seed preloaded OCI images if bundled in the node image and not yet copied.
if [ -f /opt/k3s-images/tags.json ] && [ ! -f "$DATA_DIR/krun/images/tags.json" ]; then
    cp -R /opt/k3s-images "$DATA_DIR/krun/images"
fi

# Seed default system manifests into $DATA_DIR/server/manifests on primary server (honors --disable).
seed_manifests() {
    if [ -d /opt/k3s-manifests ]; then
        for f in /opt/k3s-manifests/*.yaml; do
            [ -f "$f" ] || continue
            base=$(basename "$f")
            if [ ! -f "$DATA_DIR/server/manifests/$base" ]; then
                cp "$f" "$DATA_DIR/server/manifests/$base"
            fi
        done
    fi
}

# Normalize upstream Go K3s flags that pure-K k3s does not need or spells differently.
# Pass through all supported flags untouched so upstream tests exercise real behavior.
tok="${K3S_TOKEN:-}"
url="${K3S_URL:-}"
cluster_init=0
has_server_flag=0
has_token_flag=0
extra=""
for arg in "$@"; do
    case "$arg" in
        --cluster-init) cluster_init=1 ;;
        --server|--server=*) has_server_flag=1 ;;
        --token|--token=*) has_token_flag=1 ;;
    esac
done

case "$mode" in
    server)
        seed_manifests
        # If custom CA certs were mounted into /var/lib/rancher/k3s/server/tls (docker/cacerts),
        # expose them in $DATA_DIR/tls where pure-K k3s loads custom CA certs.
        if [ -f "$DATA_DIR/server/tls/server-ca.crt" ] && [ ! -f "$DATA_DIR/tls/server-ca.crt" ]; then
            mkdir -p "$DATA_DIR/tls"
            cp -R "$DATA_DIR/server/tls/." "$DATA_DIR/tls/"
        fi
        # Publish public CA cert to shared /join volume once ready so agents/secondary servers verify TLS.
        # On primary server (no --server flag), clear any stale /join/ca.crt from an earlier Context in the same suite!
        if [ "$has_server_flag" -eq 0 ] && [ -d /join ]; then
            rm -f /join/ca.crt /join/ca.crt.tmp 2>/dev/null || true
            (
                for _ in $(seq 1 90); do
                    if [ -s "$DATA_DIR/tls/server-ca.crt" ] && [ -s /etc/rancher/k3s/k3s.yaml ]; then
                        cp "$DATA_DIR/tls/server-ca.crt" /join/ca.crt.tmp 2>/dev/null && mv -f /join/ca.crt.tmp /join/ca.crt 2>/dev/null || true
                        if [ ! -s "$DATA_DIR/server/tls/server-ca.crt" ]; then
                            cp "$DATA_DIR/tls/server-ca.crt" "$DATA_DIR/server/tls/server-ca.crt" 2>/dev/null || true
                        fi
                        if [ ! -s "$DATA_DIR/server/tls/ca.crt" ]; then
                            cp "$DATA_DIR/tls/server-ca.crt" "$DATA_DIR/server/tls/ca.crt" 2>/dev/null || true
                        fi
                        exit 0
                    fi
                    sleep 1
                done
            ) &
        fi
        if [ "$has_server_flag" -eq 1 ] && [ -d /join ]; then
            for _ in $(seq 1 90); do
                if [ -s /join/ca.crt ]; then
                    mkdir -p "$DATA_DIR/tls"
                    cp /join/ca.crt "$DATA_DIR/tls/server-ca.crt" 2>/dev/null || true
                    break
                fi
                sleep 1
            done
        fi
        set -- server \
            --data-dir "$DATA_DIR" \
            --node "$name" \
            --node-ip "$ip" \
            --tls-san "IP:$ip" \
            --bind-address 0.0.0.0 \
            --https-listen-port 6443 \
            --ingress-port 80 \
            --write-kubeconfig /etc/rancher/k3s/k3s.yaml \
            --write-kubeconfig-mode 0644 \
            "$@"
        if [ -n "$tok" ] && [ "$has_token_flag" -eq 0 ]; then
            set -- "$@" --token "$tok"
        fi
        exec k3s "$@"
        ;;
    agent)
        # Wait for public CA cert from primary server.
        ca_path=""
        if [ -d /join ]; then
            for _ in $(seq 1 90); do
                if [ -s /join/ca.crt ]; then
                    ca_path="/join/ca.crt"
                    break
                fi
                sleep 1
            done
        fi
        if [ -z "$ca_path" ]; then
            echo "Timed out waiting for cluster CA cert at /join/ca.crt" >&2
            exit 1
        fi
        set -- agent \
            --data-dir "$DATA_DIR" \
            --node "$name" \
            --node-ip "$ip" \
            --ca-cert "$ca_path" \
            "$@"
        if [ -n "$url" ] && [ "$has_server_flag" -eq 0 ]; then
            set -- "$@" --server "$url"
        fi
        if [ -n "$tok" ] && [ "$has_token_flag" -eq 0 ]; then
            set -- "$@" --token "$tok"
        fi
        exec k3s "$@"
        ;;
    *)
        exec k3s "$mode" "$@"
        ;;
esac
