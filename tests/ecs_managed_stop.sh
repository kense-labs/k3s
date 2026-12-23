#!/usr/bin/env bash
# Run on a Linux systemd host with a release binary containing managed krun.
set -euo pipefail
umask 077
binary=$(realpath "${K3S_BIN:?set K3S_BIN to the release binary}")
test -x "$binary"
sha256sum "$binary"
work=$(mktemp -d /tmp/k3s-managed-stop-XXXXXXXX)
unit=
cleanup() {
    if [[ -n $unit ]]; then
        systemctl stop "$unit" 2>/dev/null || true
        test "$(systemctl show "$unit" -p MainPID --value)" = 0 || return 1
    fi
    if findmnt -rn -o TARGET | awk -v root="$work/" 'index($0,root)==1 {found=1} END {exit !found}'; then
        echo "unexpected live mount in $work" >&2
        return 1
    fi
    rm -rf --one-file-system -- "$work"
}
trap cleanup EXIT
for test_case in graceful runtime_failure recovery; do
    unit="$(basename "$work")-$test_case.service"
    systemd-run --quiet --wait --unit="$unit" --property=RuntimeMaxSec=90 \
        --property=PrivateNetwork=yes --property=UMask=0077 --property=KillMode=mixed \
        --property=TimeoutStopSec=20 --working-directory="$work" \
        "$binary" server --data-dir "$work/data" --bind-address 127.0.0.1 --node-ip 127.0.0.1 \
        --https-listen-port 26449 --node stop-test --dns-port 29279 --ingress-port 0 &
    monitor=$!
    ready=0
    for _ in {1..100}; do
        kill -0 "$monitor"
        pid=$(systemctl show "$unit" -p MainPID --value)
        if [[ $pid -gt 1 && -S $work/data/krun/cri.sock && -s $work/data/tls/server-ca.crt ]] &&
           nsenter -t "$pid" -n curl --noproxy '*' -fsS --max-time 2 --cacert "$work/data/tls/server-ca.crt" \
               https://127.0.0.1:26449/readyz 2>/dev/null | grep -q ok; then
            ready=1
            break
        fi
        sleep .1
    done
    test "$ready" = 1
    test "$(readlink /proc/$pid/exe)" = "$binary"
    test "$(readlink /proc/$pid/ns/net)" != "$(readlink /proc/self/ns/net)"
    child=$(pgrep -P "$pid" -x krun)
    [[ $child =~ ^[1-9][0-9]*$ ]]
    if [[ $test_case = runtime_failure ]]; then
        kill -KILL "$child"
        status=0
        wait "$monitor" || status=$?
        test "$status" = 1
        test "$(systemctl show "$unit" -p ExecMainStatus --value)" = 1
        test "$(systemctl show "$unit" -p Result --value)" = exit-code
        systemctl reset-failed "$unit"
    else
        systemctl stop "$unit"
        wait "$monitor"
    fi
    test ! -d "/proc/$pid"
    test ! -d "/proc/$child"
    echo "PASS $test_case, no surviving server or gateway"
    unit=
done
