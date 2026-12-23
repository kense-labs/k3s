set -euo pipefail
export PYTHONPATH=$PWD/../../release41/k3s/tests
bpftrace -q -B line probe.bt >events.txt 2>probe.err &
probe=$!
trap 'kill -INT "$probe" 2>/dev/null || true; wait "$probe" || true' EXIT
for i in {1..40};do grep -q ready events.txt && break;kill -0 "$probe";sleep .25;done
grep -q ready events.txt
unshare -nm --fork bash -ec 'ip link set lo up;ip link add bench0 type dummy;ip addr add 192.0.2.1/24 dev bench0;ip link set bench0 up;ip route add default dev bench0;python3 -B run.py' >report.tmp
mv report.tmp report.json
