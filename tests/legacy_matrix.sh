#!/usr/bin/env bash
# Run from the root of the repository. Requires git, OrbStack and Linux ARM64 K.
set -euo pipefail
: "${K:?Set K to the Linux compiler's absolute path on the shared filesystem}"
: "${K3S_BIN:?Set K3S_BIN to the Linux ARM64 candidate's absolute path}"
mkdir -p build/ga
matrix=$(mktemp -d "$PWD/build/ga/history.XXXXXXXX")
trap 'rm -rf "$matrix"' EXIT
for tag in v1.37.4 v1.37.5 v1.37.6 v1.37.7; do
    mkdir "$matrix/$tag"
    git archive "refs/tags/$tag" | tar -xf - -C "$matrix/$tag"
    (
        cd "$matrix/$tag"
        mkdir -p build
        orb -m krun-arm64 "$K" build main.k -O2 -o build/k3s
    )
    orb -m krun-arm64 env K3S_BIN="$K3S_BIN" python3 -Bu tests/legacy_roundtrip.py "$matrix/$tag/build/k3s"
done
