#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/PodIdentity.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp PodIdentity.tla original
check() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup PodIdentity.tla >log 2>&1
}
for size in 2 3; do
    sed "s/Ids = .*/Ids = $size/" PodIdentity.cfg >new
    mv new PodIdentity.cfg
    check || { cat log; exit 1; }
    echo "PodIdentity ids=$size"
    grep 'No error has been found' log
    grep 'distinct states found' log
done
for fault in pod worker account lease optout deletion; do
    case "$fault" in
        pod) rule='s/token\[1\] = pod/TRUE/'; expected=Binding ;;
        worker) rule='s/token\[2\] = worker/TRUE/'; expected=Binding ;;
        account) rule='s/token\[3\] = account/TRUE/'; expected=Binding ;;
        lease) rule='s/ready/TRUE/'; expected=Policy ;;
        optout) rule='s/mount/TRUE/'; expected=Policy ;;
        deletion) rule='s/~deleting/TRUE/'; expected=Policy ;;
    esac
    sed "/^Review ==/,/deleting)\$/ $rule" original >PodIdentity.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    grep -q "Invariant $expected is violated" log || { cat log; exit 1; }
    echo "CAUGHT PodIdentity $fault"
done
