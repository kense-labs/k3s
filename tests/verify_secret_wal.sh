#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/SecretWalCleanup.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp SecretWalCleanup.tla original
check() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup SecretWalCleanup.tla >log 2>&1
}
for size in 2 3; do
    sed "s/Readers = .*/Readers = $size/" SecretWalCleanup.cfg >next
    mv next SecretWalCleanup.cfg
    check || { cat log; exit 1; }
    echo "SecretWalCleanup readers=$size"
    grep 'No error has been found' log
    grep 'distinct states found' log
done
for fault in early pinned stale untruncated uncommitted stalled; do
    case "$fault" in
        early) rule='/^Report/s/stage = "flushed"/stage = "pending"/'; expected='Invariant NoEarlyAck' ;;
        pinned) rule='/^Flush/s/pins = 0/TRUE/'; expected='Invariant SnapshotSafe' ;;
        stale) rule="/^Flush/,/^Report/s/mainPlain' = FALSE/mainPlain' = mainPlain/"; expected='Invariant NoEarlyAck' ;;
        untruncated) rule="/^Flush/,/^Report/s/walPlain' = FALSE/walPlain' = walPlain/"; expected='Invariant NoEarlyAck' ;;
        uncommitted) rule="/^Commit/s/encrypted' = TRUE/encrypted' = FALSE/"; expected='Invariant Atomic' ;;
        stalled) rule="/^Report/s/\"done\"/\"flushed\"/; /^Report/s/ack' = TRUE/ack' = FALSE/"; expected='Temporal properties were violated' ;;
    esac
    sed "$rule" original >SecretWalCleanup.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    if test "$fault" = stalled; then
        grep -Eq 'Temporal (property Settles was|properties were) violated' log || { cat log; exit 1; }
    else
        grep -q "$expected is violated" log || { cat log; exit 1; }
    fi
    echo "CAUGHT SecretWalCleanup $fault"
done
