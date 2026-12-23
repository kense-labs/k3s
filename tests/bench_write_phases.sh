#!/usr/bin/env bash
# Diagnostic only. Attach to a unique inode and collect timestamps, never payloads.
set -euo pipefail
umask 077
test "$#" = 2 || { echo 'usage: bench_write_phases.sh K3S fresh-directory' >&2; exit 2; }
root=$(cd "$(dirname "$0")" && pwd)
mkdir "$2"
out=$(realpath "$2")
bin="$out/k3s"
[[ "$bin" =~ ^/[a-zA-Z0-9_./-]+$ ]]
cp "$1" "$bin"
cmp "$1" "$bin"
sha256sum "$bin" >"$out/binary.sha256"
cat >"$out/timing.bt" <<BPF
BEGIN { printf("ready\\n"); }
uprobe:$bin:apiserver_service_cmd_write_configmap_* {
  @start[tid] = nsecs;
}
uretprobe:$bin:apiserver_service_cmd_write_configmap_* /@start[tid]/ {
  printf("%d command %llu %llu\\n",tid,@start[tid],nsecs);
  delete(@start[tid]);
}
BPF
for pair in begin:kboot_orm_db_begin_g* revision:schema_next_rv_g* publish:apiserver_service_commit_uow_g* commit:kboot_orm_db_commit_g*; do
    phase=${pair%:*}
    symbol=${pair#*:}
    cat >>"$out/timing.bt" <<BPF
uprobe:$bin:$symbol /@start[tid]/ {
  @$phase[tid] = nsecs;
}
uretprobe:$bin:$symbol /@$phase[tid]/ {
  printf("%d $phase %llu %llu\\n",tid,@$phase[tid],nsecs);
  delete(@$phase[tid]);
}
BPF
done
bpftrace -q -B line "$out/timing.bt" >"$out/events" 2>"$out/probe.log" &
tracer=$!
stop_probe() {
    if kill -0 "$tracer" 2>/dev/null;then kill -INT "$tracer";fi
    wait "$tracer"
}
trap stop_probe EXIT
for i in {1..150};do
    if grep -qx ready "$out/events";then break;fi
    kill -0 "$tracer"
    sleep .1
done
grep -qx ready "$out/events"
unshare --net bash -ec '
    ip link set lo up
    ip link add bench0 type dummy
    ip addr add 192.0.2.1/24 dev bench0
    ip link set bench0 up
    ip route add default dev bench0
    exec python3 -B "$1/write_phases.py" measure "$2"
' bash "$root" "$bin" >"$out/trace.json"
kill -0 "$tracer"
trap - EXIT
stop_probe
test ! -s "$out/probe.log"
python3 -B "$root/write_phases.py" report "$out" >"$out/phases.json"
