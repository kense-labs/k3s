#!/usr/bin/env bash
set -euo pipefail
BASE=/work/k3s-ga3-cluster-20270101
LOG=$BASE/conformance/e2e.log
KC=$BASE/server1/kubeconfig.yaml
KCTL=/work/k3s-ga-f29934d/kubectl

active=$(systemctl is-active k3s-ga3-conformance.service 2>/dev/null || true)
soak72=$(systemctl is-active k3s-ga-soak-72h-20270101.service 2>/dev/null || true)
passed=$(grep -o '•' "$LOG" 2>/dev/null | wc -l || echo 0)
failed=$(grep -c '\[FAILED\]' "$LOG" 2>/dev/null || true)
bytes=$(wc -c < "$LOG" 2>/dev/null || echo 0)
echo "conformance_svc=$active soak72_svc=$soak72 passed=$passed/462 failed=$failed log_bytes=$bytes"
if [ "$failed" -gt 0 ]; then
  echo "=== FAILED SPECS ==="
  grep -B1 -A3 '\[FAILED\]' "$LOG" | tail -n 30
fi
if [ -f "$BASE/conformance/junit_01.xml" ]; then
  echo "=== JUNIT SUMMARY ==="
  head -n 3 "$BASE/conformance/junit_01.xml"
fi
echo "=== ACTIVE NAMESPACES ==="
$KCTL --kubeconfig="$KC" get ns --no-headers 2>/dev/null | grep -Ev '^(default|kube-)' | head -n 10 || true
echo "=== NODE1 RAFT ==="
cat "$BASE/server1/raft-meta.json" 2>/dev/null || true
echo ""
