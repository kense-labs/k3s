#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cp specs/tla/ProjectionScope.{tla,cfg} "$work/"
cd "$work"
mkdir modules
cp ProjectionScope.tla original
check() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 1 -cleanup ProjectionScope.tla >log 2>&1
}
for size in 2 3; do
    sed "s/Slots = .*/Slots = $size/" ProjectionScope.cfg >new
    mv new ProjectionScope.cfg
    check || { cat log; exit 1; }
    echo "ProjectionScope slots=$size"
    grep 'No error has been found' log
    grep 'distinct states found' log
done
for fault in assignment mount path fallback key refuse; do
    case "$fault" in
        assignment) rule='s/IF assignment/IF TRUE/'; expected=Scoped ;;
        mount) rule='s/mounted/TRUE/'; expected=Scoped ;;
        path) rule='s/request = slot/TRUE/'; expected=Scoped ;;
        fallback) rule='s/ELSE "denied"/ELSE "api"/'; expected=NoFallback ;;
        key) rule='s/IF signing/IF TRUE/'; expected=Signer ;;
        refuse) rule='s/ELSE "api"/ELSE "denied"/'; expected=Available ;;
    esac
    sed "/output' = IF/,/ELSE \"api\"\$/ $rule" original >ProjectionScope.tla
    if check; then echo "uncaught mutation $fault"; exit 1; fi
    grep -q "Invariant $expected is violated" log || { cat log; exit 1; }
    echo "CAUGHT ProjectionScope $fault"
done
