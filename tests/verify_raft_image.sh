#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/RaftImage.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp RaftImage.tla original
check() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup RaftImage.tla >log 2>&1
}
for size in 2 3; do
    sed "s/Changes = .*/Changes = $size/" RaftImage.cfg >new
    mv new RaftImage.cfg
    check || { cat log; exit 1; }
    echo "RaftImage changes=$size"
    grep 'No error has been found' log
    grep 'distinct states found, 0 states left on queue' log
done
for fault in live_retry first_changed stale_ack overwrite_rejected premature_ack; do
    expected=OneImage
    case "$fault" in
        live_retry) sed "s/second' = target/second' = live/" original ;;
        overwrite_rejected) expected=StageIntact; sed "s/first' = first/first' = incoming/" original ;;
        premature_ack) expected=PublicationSafe; sed "s/second' = second/second' = first/" original ;;
        first_changed) sed "s/first' = target/first' = live/" original ;;
        stale_ack) sed "s/second' = first/second' = 0/" original ;;
    esac >RaftImage.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    grep -q "Invariant $expected is violated" log || { cat log; exit 1; }
    echo "CAUGHT RaftImage $fault"
done
