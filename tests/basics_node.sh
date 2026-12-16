#!/bin/sh
# Single-server, single-agent K fixture for upstream docker/basics.
set -eu
umask 077
read -r name </proc/sys/kernel/hostname
address() {
    set -- $(ip -o -4 addr show dev eth0 scope global)
    printf '%s' "${4%/*}"
}
ip=$(address)
mode=$1
shift
unset K3S_TOKEN
case "$mode:$name" in
    server:server-0-*)
        # Publish only the public CA and a short-lived worker credential.
        # The worker can only read this per-suite volume.
        (
            for i in $(seq 1 60); do
                if k3s kubectl get --raw /readyz >/dev/null 2>&1; then
                    cp /k3s-data/tls/server-ca.crt /join/ca.crt
                    k3s token create --node "agent-0-${name#server-0-}" \
                        --data-dir /k3s-data --role system:nodes --ttl 5m >/join/pending
                    mv /join/pending /join/token
                    exit 0
                fi
                sleep 1
            done
            exit 1
        ) &
        exec k3s server --node "$name" --node-ip "$ip" --tls-san "IP:$ip" \
            --bind-address 0.0.0.0 --write-kubeconfig /etc/rancher/k3s/k3s.yaml "$@"
        ;;
    agent:agent-0-*)
        for i in $(seq 1 60); do
            if [ -s /join/token ]; then
                read -r token </join/token
                exec k3s agent --node "$name" --node-ip "$ip" --server "$K3S_URL" \
                    --ca-cert /join/ca.crt --token "$token" "$@"
            fi
            sleep 1
        done
        echo 'Timed out waiting for worker credentials' >&2
        exit 1
        ;;
    *) exit 2 ;;
esac
