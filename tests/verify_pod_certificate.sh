#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/PodCertificateScope.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp PodCertificateScope.tla original
check() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup PodCertificateScope.tla >log 2>&1
}
for size in 2 3; do
    sed "s/Ids = .*/Ids = $size/" PodCertificateScope.cfg >next
    mv next PodCertificateScope.cfg
    check || { cat log; exit 1; }
    echo "PodCertificateScope ids=$size"
    grep 'No error has been found' log
    grep 'distinct states found' log
done
for fault in assignment mounted validProof poll_assignment poll_mounted account node signer key issued refuse create; do
    expected=Bound
    case "$fault" in
        assignment|mounted|validProof) rule="/pending' = IF/s/$fault/TRUE/"; expected=Requested ;;
        poll_assignment|poll_mounted) rule="/result' = IF assignment/s/${fault#poll_}/TRUE/" ;;
        account|node|signer|key) rule="/result' = IF assignment/,/THEN \"delivered\"/s/pending\\[[1-4]\\] = $fault/TRUE/" ;;
        issued) rule='/pending\[3\]/s/signedKey = key$/TRUE/' ;;
        refuse) rule='s/THEN "delivered"/THEN "blocked"/'; expected=Available ;;
        create) rule="/pending' = IF/s/IF assignment/IF FALSE/"; expected=IssueAvailable ;;
    esac
    sed "$rule" original >PodCertificateScope.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    grep -q "Invariant $expected is violated" log || { cat log; exit 1; }
    echo "CAUGHT PodCertificateScope $fault"
done
