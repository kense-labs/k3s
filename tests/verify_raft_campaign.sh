#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/RaftCampaign.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp RaftCampaign.tla original
check() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup RaftCampaign.tla >log 2>&1
}
for size in 2 3; do
    sed "s/Changes = .*/Changes = $size/" RaftCampaign.cfg >new
    mv new RaftCampaign.cfg
    check || { cat log; exit 1; }
    echo "RaftCampaign changes=$size"
    grep 'No error has been found' log
    grep 'distinct states found' log
done
for fault in prevote vote unlocked lost_write; do
    expected='Invariant CurrentBallot is violated'
    case "$fault" in
        prevote) sed 's|valid == observed = stamp|valid == IF phase = "preVote" THEN TRUE ELSE observed = stamp|' original ;;
        vote) sed 's|valid == observed = stamp|valid == IF phase = "vote" THEN TRUE ELSE observed = stamp|' original ;;
        unlocked) sed '/stamp < Changes/s/~locked/TRUE/' original ;;
        lost_write) sed "s/granted' = ok/granted' = TRUE/" original; expected='Invariant DurableGrant is violated' ;;
    esac >RaftCampaign.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    grep -q "$expected" log || { cat log; exit 1; }
    echo "CAUGHT RaftCampaign $fault"
done
