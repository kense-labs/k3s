set -euo pipefail
base=$PWD;cd managed55
export PYTHONPATH=$base/release53/k3s/tests
export KRUN_BIN=$base/release53/k3s/build/runtime/krun KRUN_KNIX_BIN=$base/release53/k3s/build/runtime/knix
for run in "$@";do
 v=${run#*-}
 b=$base/release$v/k3s/build/k3s
 test -x "$b"
 test ! -e "$run.json"
 sha256sum "$b"
 unshare -nm --fork bash -ec 'ip link set lo up;ip link add bench0 type dummy;ip addr add 192.0.2.1/24 dev bench0;ip link set bench0 up;ip route add default dev bench0;python3 -Bu bench_managed_workers.py "$1"' _ "$b" >"$run.tmp" 2>"$run.err"
 mv "$run.tmp" "$run.json"
done
