#!/usr/bin/env bash
# Diagnostic only. Trace the benchmark process tree, never the entire machine.
set -euo pipefail
[[ $# == 3 ]] || { echo "usage: $0 <k3s-k> <k3s-go> <new-directory>" >&2; exit 2; }
umask 077
root=$(cd "$(dirname "$0")" && pwd)
mkdir "$3"
out=$(realpath "$3")
events=syscalls:sys_enter_fsync,syscalls:sys_exit_fsync,syscalls:sys_enter_fdatasync,syscalls:sys_exit_fdatasync
rc=0
LC_ALL=C perf record --clockid mono -e "$events" -o "$out/sync.data" -- \
    bash "$root/bench_isolated.sh" "$1" "$2" --efficiency --trace-latency \
    --rate 250 --clients 8 --warmup 30 --seconds 60 --write-every 10 \
    >"$out/trace.json" 2>"$out/record.log" || rc=$?
# A completed measurement returns 1 when the service or efficiency target fails.
python3 -B - "$out/trace.json" "$rc" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    passed = json.load(f)["both_5x"]
if type(passed) is not bool or int(sys.argv[2]) != int(not passed):
    raise ValueError("benchmark exit disagrees with report")
PY
LC_ALL=C perf script --ns -i "$out/sync.data" -F trace:tid,time,event,trace \
    >"$out/events.txt" 2>"$out/decode.log"
if grep -Eiq 'lost [1-9]|PERF_RECORD_LOST|[1-9][0-9]* (events|samples|chunks) lost' "$out/"*.log; then
    echo "incomplete perf trace" >&2
    exit 1
fi
python3 -B - "$out" <<'PYCOUNT'
from pathlib import Path
import re
import sys
folder = Path(sys.argv[1])
samples = re.findall(r"\(([0-9]+) samples\)", (folder/"record.log").read_text())
with (folder/"events.txt").open() as events:
    if samples != [str(sum(1 for _ in events))]:
        raise ValueError("perf sample count disagrees with decoded events")
PYCOUNT
python3 -B "$root/inspect_sync.py" "$out/trace.json" "$out/events.txt" >"$out/overlap.json"
