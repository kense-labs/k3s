set -euo pipefail
d=tls-diagnostics61
for v in 57 61; do
  for i in {1..240};do
    if grep -qE '^[0-9a-f]{64}  build/k3s$' release$v/offline$v.log; then break; fi
    sleep 5
  done
  (cd release$v/k3s;tail -2 ../offline$v.log|sha256sum -c -)
done
go=release13/diag/go-amd64
echo "ad6b0a993104a25431e33689048daa021c446e0dbe084da22ab3efe4cea65107  $go"|sha256sum -c -
for p in main.k k3s.k src tests scripts;do diff -qr release57/k3s/$p release61/k3s/$p;done
sha256sum release{57,61}/k3s/build/k3s "$go" >"$d/executables.sha256"
i=0
for v in 57 61 61 57 57 61 61 57 57 61;do
  i=$((i+1));out=$d/$i-$v
  test ! -e "$out.json"
  sha256sum -c "$d/executables.sha256"
  bash release61/k3s/tests/bench_isolated.sh release$v/k3s/build/k3s "$go" >"$out.tmp" 2>"$out.err"
  python3 -m json.tool "$out.tmp" >/dev/null
  mv "$out.tmp" "$out.json"
done
