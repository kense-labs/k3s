set -euo pipefail
for v in 53 54;do
  for i in {1..240};do if grep -qE '^[0-9a-f]{64}  build/k3s$' release$v/offline$v.log;then break;fi;sleep 4;done
  (cd release$v/k3s;tail -2 ../offline$v.log|sha256sum -c -)
done
bash managed55/run.sh 1-53 2-54 3-54 4-53
