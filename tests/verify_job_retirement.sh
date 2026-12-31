#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/JobRetirement.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp JobRetirement.tla original
check() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup JobRetirement.tla >log 2>&1
}
for size in 2 3; do
    sed "s/Slots = .*/Slots = $size/" JobRetirement.cfg >new
    mv new JobRetirement.cfg
    check || { cat log; exit 1; }
    echo "JobRetirement slots=$size"
    grep 'No error has been found' log
    grep 'distinct states found, 0 states left on queue' log
done
for fault in stale_create stale_delete retain_tracker release_user partial_rollback; do
    case "$fault" in
        stale_create) expected=NoLiveOrphan; sed 's/view = owner/TRUE/' original ;;
        stale_delete) expected=CorrectOwner; sed 's/owner = view/TRUE/' original ;;
        retain_tracker) expected=Tracking; sed "/tracker' = tracker .*Owned/s/ = tracker .*/ = tracker/" original ;;
        release_user) expected=UserHolds; sed "/^    .*holds' = holds$/s/holds$/{} /" original ;;
        partial_rollback) expected=Tracking; sed "/partial .*tracker' = tracker$/s/$/ \\\\ partial/" original ;;
    esac >JobRetirement.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    grep -q "Invariant $expected is violated" log || { cat log; exit 1; }
    echo "CAUGHT JobRetirement $fault"
done
