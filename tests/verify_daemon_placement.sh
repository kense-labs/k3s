#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/DaemonPlacement.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp DaemonPlacement.tla original
check() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup DaemonPlacement.tla >log 2>&1
}
for size in 2 3; do
    sed "s/Nodes = .*/Nodes = $size/" DaemonPlacement.cfg >next
    mv next DaemonPlacement.cfg
    check || { cat log; exit 1; }
    echo "DaemonPlacement nodes=$size"
    grep 'No error has been found' log
    grep 'distinct states found' log
done
for fault in deleted stale occupied missed rollback; do
    case "$fault" in
        deleted) rule='/^Place/s/live/TRUE/'; expected='Invariant NoOrphans' ;;
        stale) rule='/^Place/s/version = cached/TRUE/'; expected='Action property NoStale' ;;
        occupied) rule='/^Place/s/active\[i\] = 0/TRUE/'; expected='Invariant Unique' ;;
        missed) rule="/^Delete/,/^Abort/s/active' = .*/active' = active/"; expected='Invariant NoOrphans' ;;
        rollback) rule="/^Abort/,/^Done/s/UNCHANGED <<live,version,cached,active>>/UNCHANGED <<live,version,cached>> \\/\\\\ active' = [i \\\\in 1..Nodes |-> 0]/"; expected='Action property Rollback' ;;
    esac
    sed "$rule" original >DaemonPlacement.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    grep -q "$expected is violated" log || { cat log; exit 1; }
    echo "CAUGHT DaemonPlacement $fault"
done
