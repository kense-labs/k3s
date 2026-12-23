#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/RaftRound.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp RaftRound.tla original
check() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup RaftRound.tla >log 2>&1
}
for size in 2 3; do
    sed "s/Clients = .*/Clients = $size/" RaftRound.cfg >new
    mv new RaftRound.cfg
    check || { cat log; exit 1; }
    echo "RaftRound clients=$size"
    grep 'No error has been found' log
    grep 'distinct states found' log
done
for fault in late missed changed heartbeat; do
    expected='Invariant Covered is violated'
    case "$fault" in
        late) sed 's/i <= cutoff/TRUE/' original ;;
        missed) sed "/served' =/s/ack/TRUE/" original ;;
        changed) sed "/served' =/s/stable/TRUE/" original ;;
        heartbeat) sed "/served' =/s/image/TRUE/" original;expected='Invariant Payload is violated' ;;
    esac >RaftRound.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    grep -q "$expected" log || { cat log; exit 1; }
    echo "CAUGHT RaftRound $fault"
done
