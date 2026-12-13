#!/usr/bin/env bash
set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

case "$PLATFORM" in
  macos-arm64) target=macos-arm64-core; digest=47abdbf65219fc5cdc23292f3de55f39d75601bce702fbfa889bf7d168e5b6e1 ;;
  linux-x64) target=linux-x64; digest=2240ab8656f4f47071ea20b92b47c6f55124d18a22d8dbaaafc5f7d1d8dc97ab ;;
  linux-arm64) target=linux-arm64-cloud; digest=91d36bef5b5ec45f979dfa13d8ec55d57d0d9c30b185dd346a6ee3216598e683 ;;
  *) echo "Unsupported PLATFORM=$PLATFORM" >&2; exit 1 ;;
esac

KACT_VERSION="${KACT_VERSION:-v0.3.0}"
compiler=klang-v0.4.1-$target
curl -fsSL --retry 3 "https://github.com/kense-labs/klang/releases/download/v0.4.1/$compiler.tar.gz" -o "$work/k.tar.gz"
echo "$digest  $work/k.tar.gz" | shasum -a 256 -c -
tar xzf "$work/k.tar.gz" -C "$work"

mkdir -p "$work/stdlib" build dist
cp -R "$work/$compiler/stdlib"/* "$work/stdlib/"
for pkg in kboot-ddd kboot-config kboot-validation kboot-auth kboot-http kboot-orm kboot-realtime; do
  mod="${pkg//-/_}"
  cp "vendor/$pkg/${mod}.k" "$work/stdlib/"
  if [ -f "vendor/$pkg/${mod}.build" ]; then
    cp "vendor/$pkg/${mod}.build" "$work/stdlib/"
  fi
done
cp vendor/cordis/cordis_cli.k "$work/stdlib/"
cp -R vendor/cordis/cli "$work/stdlib/"
cp vendor/k-crypto-tls/crypto_tls.k "$work/stdlib/"
cp -R vendor/k-crypto-tls/internal "$work/stdlib/"

export K_STDLIB="$work/stdlib" K="$work/$compiler/k"
"$K" build -O2 main.k -o build/k3s

# Run all non-container pure-K test suites against the exact release compiler
for t in tests/test_domain.k tests/test_application.k tests/test_enterprise.k; do
  echo "=== Running $t ==="
  "$K" test "$t"
done

# Bundle the matching independent kact companion binary (SHA-256 verified)
PLATFORM="$PLATFORM" KACT_VERSION="$KACT_VERSION" OUT_DIR="$PWD/build" bash scripts/bundle_kact.sh

# Smoke-test both standalone binaries and k3s -> kact passthrough
./build/k3s version
./build/kact --version
./build/k3s kact --version

tag="v$(sed -n 's/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' k.kcl | head -1)"
bundle="k3s-${tag}-${PLATFORM}"
mkdir -p "$work/$bundle"
cp build/k3s build/kact README.md README.zh-CN.md LICENSE "$work/$bundle/"
for notice in LICENSE LICENSE-APACHE NOTICE; do
  if [ -f "$work/$compiler/$notice" ]; then
    cp "$work/$compiler/$notice" "$work/$bundle/K-$notice"
  fi
done
tar czf "dist/$bundle.tar.gz" -C "$work" "$bundle"
echo "Built release archive: dist/$bundle.tar.gz"
