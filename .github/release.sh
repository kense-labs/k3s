#!/usr/bin/env bash
set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

case "$PLATFORM" in
  macos-arm64) target=macos-arm64-core; digest=cef1123889e8514e2f8387aa0c909dba66010c2aac66fce9ab0e69fe2fb77610 ;;
  linux-x64) target=linux-x64; digest=2d93ec2cc17c3bf90510a8f1ac0303ed7117f48df97fc981243c8ec098cbf82b ;;
  linux-arm64) target=linux-arm64-core; digest=b5341ed8e76692287cc2903f589a0a2e2f5d4d82c6dd8d4871153ec68e86495a ;;
  *) echo "Unsupported PLATFORM=$PLATFORM" >&2; exit 1 ;;
esac

compiler=klang-v0.9.6-$target
if [[ -n "${K3S_COMPILER_ARCHIVE:-}" ]]; then
  cp "$K3S_COMPILER_ARCHIVE" "$work/k.tar.gz"
else
  curl -fsSL --retry 3 "https://github.com/kense-labs/klang/releases/download/v0.9.6/$compiler.tar.gz" -o "$work/k.tar.gz"
fi
echo "$digest  $work/k.tar.gz" | shasum -a 256 -c -
tar xzf "$work/k.tar.gz" -C "$work"

mkdir -p build dist
K="$work/$compiler/k"
python=${PYTHON:-python3}
bash scripts/prepare_runtime_sources.sh
"$python" -B tests/runtime_pins.py
"$python" -B tests/architecture.py
"$python" -B ../krun/tests/architecture.py
"$python" -B ../knix/tests/architecture.py
"$python" -B scripts/runtime.py --compiler "$K" --target "$PLATFORM"
"$K" fetch main.k
"$K" build --locked --offline -O2 main.k -o build/k3s

# Run all non-container pure-K test suites against the exact release compiler
for t in tests/test_domain.k tests/test_application.k tests/test_enterprise.k tests/test_pod_cidr_capacity.k tests/test_restore_source.k; do
  echo "=== Running $t ==="
  "$K" test --build --locked --offline "$t"
done

# Smoke-test standalone k3s binary
./build/k3s version
"$python" -B ../krun/tests/cri_pull_lifetime.py --krun "$PWD/build/runtime/krun"
export KRUN_BIN="$PWD/build/runtime/krun" KRUN_KNIX_BIN="$PWD/build/runtime/knix" K3S_BIN="$PWD/build/k3s"
"$python" -B tests/run_cri_e2e.py "$python" -B tests/krun_only.py
"$python" -B tests/node_cidr.py
"$python" -B tests/raft_stage.py
"$python" -B tests/cli_contracts.py
"$python" -B tests/audit_delivery.py
"$python" -B tests/network_policy_store.py
if [[ "$PLATFORM" == linux-* ]]; then
  "$python" -B ../krun/tests/service_source_peer.py "$KRUN_BIN"
  "$python" -B tests/probe_clusterip.py
fi
if [[ "$PLATFORM" == macos-arm64 ]]; then
  zig cc -target aarch64-linux-musl -static -fPIE -pie -O2 tests/volume_guest.c -o "$work/volume.elf"
  K3S_GUEST_ELF="$work/volume.elf" "$python" -B tests/darwin_elf.py
  K3S_GUEST_ELF="$work/volume.elf" "$python" -B tests/run_cri_e2e.py "$python" -B tests/volume_reclaim.py --static
fi
KRUN_BIN="$PWD/build/runtime/krun" KRUN_KNIX_BIN="$PWD/build/runtime/knix" K3S_BIN="$PWD/build/k3s" "$python" -B tests/managed_runtime.py
KRUN_BIN="$PWD/build/runtime/krun" KRUN_KNIX_BIN="$PWD/build/runtime/knix" K3S_BIN="$PWD/build/k3s" "$python" -B tests/write_transactions.py
KRUN_BIN="$PWD/build/runtime/krun" KRUN_KNIX_BIN="$PWD/build/runtime/knix" K3S_BIN="$PWD/build/k3s" "$python" -B tests/run_cri_e2e.py "$python" -B tests/proxy_contracts.py

tag="v$(sed -n 's/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' k.kcl | head -1)"
bundle="k3s-${tag}-${PLATFORM}"
mkdir -p "$work/$bundle"
mkdir -p "$work/$bundle/benchmarks" "$work/$bundle/tests"
cp tests/formal_runs.txt tests/e2e_runs.txt "$work/$bundle/tests/"
cp benchmarks/managed-linux-arm64.json benchmarks/managed-macos-arm64.json "$work/$bundle/benchmarks/"
cp benchmarks/knix-staging-linux-arm64.json benchmarks/stream-buffers-linux-arm64.json benchmarks/knix-macos-arm64.jsonl benchmarks/pods-linux-arm64.jsonl benchmarks/coverage-linux-arm64.json benchmarks/conformance-v1.37.10-linux-arm64.json benchmarks/control-plane-linux-arm64.jsonl benchmarks/upstream-linux-arm64.json "$work/$bundle/benchmarks/"
if [[ -d benchmarks/ecs-f29934d/07c86d3 ]]; then
  mkdir -p "$work/$bundle/benchmarks/linux-x64-ga"
  cp benchmarks/ecs-f29934d/07c86d3/README.md benchmarks/ecs-f29934d/07c86d3/coverage-linux-x86_64-summary.json "$work/$bundle/benchmarks/linux-x64-ga/"
fi
"$python" -B scripts/generate_sbom.py --binary build/k3s --platform "$PLATFORM" --compiler "$compiler" --out-dir "$work/$bundle"
"$python" -B scripts/generate_sbom.py --verify --binary build/k3s --out-dir "$work/$bundle"
if [[ "$PLATFORM" == linux-* ]]; then
  bash tests/install_linux.sh build/k3s
  cp install.sh "$work/$bundle/"
fi
cp build/k3s ARCHITECTURE.md README.md README.zh-CN.md CRI-AUDIT.zh-CN.md LICENSE "$work/$bundle/"
cp -R docs "$work/$bundle/"
cp ../krun/LICENSE "$work/$bundle/krun-LICENSE"
cp ../kcli/LICENSE "$work/$bundle/kcli-LICENSE"
for notice in LICENSE LICENSE-APACHE NOTICE; do
  if [ -f "$work/$compiler/$notice" ]; then
    cp "$work/$compiler/$notice" "$work/$bundle/K-$notice"
  fi
done
COPYFILE_DISABLE=1 tar czf "dist/$bundle.tar.gz" -C "$work" "$bundle"
echo "Built release archive: dist/$bundle.tar.gz"
