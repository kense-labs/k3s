#!/usr/bin/env bash
# A missed target is evidence. Finish all ten pairs, then fail the gate.
set -euo pipefail
if [[ $# -ne 3 && ( $# -ne 4 || ${4:-} != --audit-both ) ]]; then
    echo "usage: $0 <k3s-k> <k3s-go> <new-result-directory> [--audit-both]" >&2
    exit 2
fi
root=$(cd "$(dirname "$0")" && pwd)
k=$(realpath "$1")
go=$(realpath "$2")
mkdir -m 700 "$3"
out=$(realpath "$3")
shift 3
umask 077
sha256sum "$k" "$go" >"$out/executables.sha256"
bash "$root/bench_isolated.sh" "$k" "$go" >"$out/candidate-isolated.json" 2>"$out/isolated.err"
for i in 1 2 3 4 5; do
    for kind in read mixed; do
        opts=(--efficiency --rate 250 --clients 8 --warmup 30 --seconds 60)
        if (( i % 2 )); then opts+=(--go-first); fi
        if [[ "$kind" == mixed ]]; then opts+=(--write-every 10); fi
        file="$out/candidate-$kind-$i"
        rc=0
        bash "$root/bench_isolated.sh" "$k" "$go" "${opts[@]}" "$@" >"$file.tmp" 2>"$file.err" || rc=$?
        python3 -B - "$file.tmp" "$rc" <<'PY'
import json, sys
from pathlib import Path
record = json.loads(Path(sys.argv[1]).read_text())
if record["both_5x"] is not True and record["both_5x"] is not False:
    raise ValueError("missing benchmark verdict")
if int(sys.argv[2]) != int(not record["both_5x"]):
    raise ValueError("benchmark exit disagrees with report")
PY
        mv "$file.tmp" "$file.json"
        echo "$kind $i exit $rc"
    done
done
sha256sum --check "$out/executables.sha256"
python3 -B "$root/check_efficiency.py" "$out" "$@"
