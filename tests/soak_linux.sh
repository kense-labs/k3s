#!/usr/bin/env bash
# Run from the repository root on the Linux ARM64 guest.
set -eu
name=${K3S_SOAK_NAME:-soak-72h}
[[ "$name" =~ ^[a-z0-9-]+$ ]] || exit 2
run="$PWD/build/ga/$name"
unit=k3s-local-soak
if [ "$name" != soak-72h ]; then unit="$unit-$name"; fi
src="${K3S_ORB_BUILD:-$PWD/build/ga}/arm64"
mkdir "$run"
cp "$src"/{gateway,knix,knix-bootstrap} "$run/"
cp "${K3S_GUEST_ELF:-$src/guest.elf}" "$run/guest.elf"
cp "${K3S_BIN:-$src/k3s/build/k3s}" "$run/k3s"
systemd-run --user --unit="$unit" --working-directory="$PWD" \
    --property=KillMode=mixed --property=TimeoutStopSec=90 \
    --setenv=SOAK_LOG="$run/log" --setenv=K3S_BIN="$run/k3s" --setenv=KRUN_BIN="$run/gateway" \
    --setenv=KRUN_KNIX_BIN="$run/knix" --setenv=K3S_GUEST_ELF="$run/guest.elf" \
    bash -c 'exec python3 -Bu tests/cluster_soak.py --seconds 259200 --pause 15 >"$SOAK_LOG" 2>&1'
