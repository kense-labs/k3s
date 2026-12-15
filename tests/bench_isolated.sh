#!/usr/bin/env bash
# Compare the API servers on Linux with a private network, PID tree and runtime paths.
set -euo pipefail
if [[ $# != 2 ]]; then
    echo "usage: $0 <k3s-k> <k3s-go>" >&2
    exit 2
fi
server=$(realpath "$1")
upstream=$(realpath "$2")
cd "$(dirname "$0")"
exec unshare -Urnm --pid --fork --mount-proc sh -eu -c '
    ip link set lo up
    ip link add bench0 type dummy
    ip addr add 192.0.2.1/24 dev bench0
    ip link set bench0 up
    ip route add default dev bench0
    mount -t tmpfs tmpfs /run
    mkdir /run/etc /run/home
    cp /etc/hosts /etc/passwd /etc/group /etc/resolv.conf /etc/nsswitch.conf /run/etc
    mount --bind /run/etc /etc
    mount -t tmpfs tmpfs /var/lib
    export HOME=/run/home
    exec python3 -B bench_vs_go_k3s.py "$1" "$2"
' bench "$server" "$upstream"
