#!/usr/bin/env bash
# Supplemental Linux and macOS coverage from the real KStack consumer. Keep it separate
# from Linux server/agent coverage because Clang and GCC map lines differently.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
platform="$root/../kstack/platform"
runtime="$root/build/runtime"
python=${PYTHON:-python3}
mkdir -p "$root/build"
work=$(mktemp -d "$root/build/managed-cov.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
target="$work/kstack/platform"
mkdir -p "$target/build/krun-current"
for name in krun kmq kfs; do ln -s "$root/../$name" "$work/$name"; done
cp -R "$platform/tests" "$target/tests"
cp "$platform/build/"{pilot,capacity,cri-probe,model,relay} "$target/build/"
cp "${KRUN_BIN:-$runtime/krun}" "$target/build/krun-current/krun"

cd "$platform/managed"
"${K:-k}" audit --locked
"${K:-k}" -o "$work/worker.c" --debug --standalone main.k
cd "$work"
case "$(uname -s)" in
Linux)
    cat >flush.c <<'C'
extern void __gcov_dump(void);
extern _Noreturn void __real__Exit(int);
_Noreturn void __wrap__Exit(int code) { __gcov_dump(); __real__Exit(code); }
C
    gcc -c flush.c -o flush.o
    gcc --coverage -fprofile-update=atomic -O0 -pthread -c worker.c -o worker.o
    gcc --coverage -pthread worker.o flush.o -Wl,--wrap=_Exit -lm -ldl -o "$target/build/managed"
    ;;
Darwin)
    cat >flush.c <<'C'
#include <stdlib.h>
extern void __gcov_dump(void);
_Noreturn void coverage_exit(int code) { __gcov_dump(); _Exit(code); }
C
    clang --coverage -O0 -pthread -D_Exit=coverage_exit -c worker.c -o worker.o
    clang --coverage -pthread worker.o flush.c -lm -ldl -o "$target/build/managed"
    ;;
*) echo "Managed coverage requires Linux or macOS" >&2; exit 1 ;;
esac
(
    cd "$target/tests"
    KRUN_KNIX_BIN="${KRUN_KNIX_BIN:-$runtime/knix}" "$python" -B -m unittest -v managed_e2e managed_identity_e2e
)
if [[ $(uname -s) == Linux ]]; then
    gcov --json-format worker.gcno >/dev/null
else
    xcrun llvm-cov gcov -i worker.c >/dev/null
fi
"$python" -B "$root/tests/managed_counts.py"
