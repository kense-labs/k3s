#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/SnapshotWatch.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp SnapshotWatch.tla original
check() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup SnapshotWatch.tla >log 2>&1
}
for size in 2 3; do
    sed "s/Writers = .*/Writers = $size/" SnapshotWatch.cfg >new
    mv new SnapshotWatch.cfg
    check || { cat log; exit 1; }
    echo "SnapshotWatch writers=$size"
    grep 'No error has been found' log
    grep 'distinct states found' log
done
for fault in uncounted publish_active stale ignore_deadline; do
    case "$fault" in
        uncounted) sed 's/busy + 1/busy/' original; expected='Invariant Counted is violated' ;;
        publish_active) sed 's/busy > 0/FALSE/' original; expected='Invariant Consistent is violated' ;;
        stale) sed 's/sampled # rv/FALSE/' original; expected='Invariant Consistent is violated' ;;
        ignore_deadline) sed 's/busy > 0 .* THEN/busy > 0 THEN/' original ;;
    esac >SnapshotWatch.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    if [[ "$fault" == ignore_deadline ]]; then
        # TLC 1.8 names the violated property. Older TLC reports only
        # the category, so require Completes to be the sole property.
        [[ "$(awk '$1 == "PROPERTY" {print $2}' SnapshotWatch.cfg)" == Completes ]]
        if grep -q '^TLC2 Version 2.19 ' log; then
            expected='Temporal properties were violated'
        else
            expected='Temporal property Completes was violated'
        fi
        grep -Fxq 'Error: The following behavior constitutes a counter-example:' log || { cat log; exit 1; }
    fi
    grep -Fxq "Error: $expected." log || { cat log; exit 1; }
    echo "CAUGHT SnapshotWatch $fault"
done
