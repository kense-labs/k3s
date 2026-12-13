#!/usr/bin/env bash
# Download and SHA-256 verify the independent `kact` companion binary beside `build/k3s`.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KACT_VERSION="${KACT_VERSION:-v0.3.2}"
OUT_DIR="${OUT_DIR:-$ROOT/build}"

mkdir -p "$OUT_DIR"

if [ -n "${KACT_LOCAL_BIN:-}" ]; then
    [ -x "$KACT_LOCAL_BIN" ] || { echo "FAIL: KACT_LOCAL_BIN=$KACT_LOCAL_BIN is not executable" >&2; exit 1; }
    install -m 755 "$KACT_LOCAL_BIN" "$OUT_DIR/kact"
    "$OUT_DIR/kact" --version
    exit 0
fi

if [ -z "${PLATFORM:-}" ]; then
    os="$(uname -s)"
    arch="$(uname -m)"
    case "$os/$arch" in
        Darwin/arm64) PLATFORM="macos-arm64" ;;
        Linux/x86_64|Linux/amd64) PLATFORM="linux-x64" ;;
        Linux/aarch64|Linux/arm64) PLATFORM="linux-arm64" ;;
        *) echo "Unsupported platform: $os/$arch (set PLATFORM or KACT_LOCAL_BIN)" >&2; exit 1 ;;
    esac
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

bundle="kact-${KACT_VERSION}-${PLATFORM}"
base_url="https://github.com/kense-labs/kact/releases/download/${KACT_VERSION}"

echo "Fetching ${bundle}.tar.gz + SHA256SUMS from ${base_url} ..."
curl -fsSL --retry 3 "${base_url}/SHA256SUMS" -o "$work/SHA256SUMS"
curl -fsSL --retry 3 "${base_url}/${bundle}.tar.gz" -o "$work/${bundle}.tar.gz"

(
    cd "$work"
    if command -v shasum >/dev/null 2>&1; then
        grep -E "  ${bundle}\.tar\.gz$" SHA256SUMS | shasum -a 256 -c -
    else
        grep -E "  ${bundle}\.tar\.gz$" SHA256SUMS | sha256sum -c -
    fi
)

tar -xzf "$work/${bundle}.tar.gz" -C "$work"
install -m 755 "$work/${bundle}/kact" "$OUT_DIR/kact"
echo "Bundled kact into $OUT_DIR/kact ($("$OUT_DIR/kact" --version))"
