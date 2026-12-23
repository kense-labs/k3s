#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/RaftTurn.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp RaftTurn.tla original
check() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup RaftTurn.tla >log 2>&1
}
for size in 3 8; do
    sed "s/Clients = .*/Clients = $size/" RaftTurn.cfg >new
    mv new RaftTurn.cfg
    check || { cat log; exit 1; }
    echo "RaftTurn clients=$size"
    grep 'No error has been found' log
    grep 'distinct states found' log
done
for fault in release_owner overtake skip; do
    case "$fault" in
        release_owner) sed 's/THEN -t ELSE/THEN t ELSE/' original; expected=Exclusive ;;
        overtake) sed 's/cursor = t - 1/cursor >= 0/' original; expected=Ordered ;;
        skip) sed "s/cursor' = -cursor/cursor' = -cursor + 1/" original; expected=Frontier ;;
    esac >RaftTurn.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    grep -q "Invariant $expected is violated" log || { cat log; exit 1; }
    echo "CAUGHT RaftTurn $fault"
done
