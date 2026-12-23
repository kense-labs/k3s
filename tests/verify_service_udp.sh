#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/ServiceUdpWithdrawal.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp ServiceUdpWithdrawal.tla original
check() {
    java -Xmx256m "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup ServiceUdpWithdrawal.tla >log 2>&1
}
check || { cat log; exit 1; }
grep 'No error has been found' log
grep 'distinct states found' log
for fault in stale late_reply early stranded unfair; do
    case "$fault" in
        stale) rule='/^Admit/s/~closing/TRUE/'; expected='Invariant NoStaleAdmission is violated' ;;
        late_reply) rule='/^AcceptReply/s/~closing/TRUE/'; expected='Invariant NoStaleAdmission is violated' ;;
        early) rule='/^Remove/s/phase = "joined"/closing/'; expected='Invariant JoinedBeforeRemoval is violated' ;;
        stranded) rule='/^Wake/s/{"poll", "upstream"}/{"poll"}/'; expected='Deadlock reached' ;;
        unfair) rule='/^Spec/s/WF_vars(Remove)/TRUE/'; expected='Temporal (property Withdrawal was|properties were) violated' ;;
    esac
    sed "$rule" original >ServiceUdpWithdrawal.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    grep -Eq "$expected" log || { cat log; exit 1; }
    echo "CAUGHT ServiceUdpWithdrawal $fault"
done
