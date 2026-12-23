#!/usr/bin/env bash
# Compare the API servers on Linux with a private network, PID tree and runtime paths.
set -euo pipefail
if [[ $# -lt 2 || ( $# -gt 2 && $3 != --efficiency && $3 != --read-tail ) ]]; then
    echo "usage: $0 <k3s-k> <k3s-go> [--efficiency options... | --read-tail options...]" >&2
    exit 2
fi
server=$(realpath "$1")
upstream=$(realpath "$2")
shift 2
cd "$(dirname "$0")"
exec unshare -Urnm --pid --fork --mount-proc sh -eu -c '
    ip link set lo up
    ip link add bench0 type dummy
    ip addr add 192.0.2.1/24 dev bench0
    ip link set bench0 up
    ip route add default dev bench0
    # Preserve resolv.conf before hiding /run/systemd/resolve inside this namespace.
    mount -t tmpfs tmpfs /var/lib
    cp /etc/resolv.conf /var/lib/bench-resolv.conf
    mount -t tmpfs tmpfs /run
    mkdir /run/etc /run/home
    cp /etc/hosts /etc/passwd /etc/group /etc/nsswitch.conf /run/etc
    mv /var/lib/bench-resolv.conf /run/etc/resolv.conf
    mount --bind /run/etc /etc
    export HOME=/run/home
    if [ "$#" -gt 2 ]; then
        if [ "$3" = --read-tail ]; then exec python3 -B bench_read_tail.py "$@"; fi
        exec python3 -B bench_efficiency.py "$@"
    fi
    exec python3 -B bench_vs_go_k3s.py "$1" "$2"
' bench "$server" "$upstream" "$@"
