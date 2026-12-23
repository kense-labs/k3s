#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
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

cp "$root"/specs/tla/SecretCheckpointRetry.{tla,cfg} .
cp SecretCheckpointRetry.tla retry_original
# A blocking sqlite_step or delayed wakeup can spend the time budget
# before another attempt. Exercise every effective retry count, including 0.
for limit in {0..19}; do
    sed "s/Limit = 20/Limit = $limit/" "$root/specs/tla/SecretCheckpointRetry.cfg" >effective.cfg
    grep -qx "CONSTANT Limit = $limit" effective.cfg
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup -config effective.cfg SecretCheckpointRetry.tla >log 2>&1 || { cat log; exit 1; }
    grep -q 'No error has been found' log
    echo "PASS SecretCheckpointRetry limit=$limit"
done
for fault in base overrun premature dirty stalled; do
    case "$fault" in
        base) rule='' ;;
        overrun) rule='/^Retry/s/retries < Limit/retries <= Limit/'; expected='Invariant Bounded is violated' ;;
        premature) rule='/^Reject/s/retries = Limit/TRUE/'; expected='Invariant Exhausted is violated' ;;
        dirty) rule='/^Flush/s/~held/TRUE/'; expected='Invariant Clean is violated' ;;
        stalled) rule='s/retries + 1/retries/'; expected='Temporal (property Terminates was|properties were) violated' ;;
    esac
    sed "$rule" retry_original >SecretCheckpointRetry.tla
    if java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup SecretCheckpointRetry.tla >log 2>&1; then
        test "$fault" = base || { echo "uncaught mutation $fault"; exit 1; }
        echo "SecretCheckpointRetry limit=20"
        grep 'No error has been found' log
        grep 'distinct states found' log
    else
        test "$fault" != base && grep -Eq "$expected" log || { cat log; exit 1; }
        echo "CAUGHT SecretCheckpointRetry $fault"
    fi
done
