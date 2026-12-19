#!/usr/bin/env bash
# Run on macOS from the repository root, with the K v0.6 compiler and zig.
set -eu
w="${K3S_ORB_BUILD:-build/ga}"
mkdir -p "$w"
w=$(cd "$w" && pwd)
k=$(command -v "${K:-k}")
for arch in arm64 x86_64; do
    if [ -e "$w/$arch" ]; then
        echo "Choose a fresh K3S_ORB_BUILD directory to avoid stale inputs" >&2
        exit 1
    fi
done
(
    cd ../krun
    "$k" -o "$w/krun.c" --standalone -O2 cmd/krun.k
    for arch in arm64 x86_64; do
        "$k" run src/infrastructure/abi_gen.k -- linux "$arch" > "$w/posix-$arch.c"
    done
)
(
    cd ../knix
    "$k" -o "$w/knix.c" --standalone knix_linux.k
    "$k" -o "$w/boot.c" --standalone --stack-reserve 64K knix_bootstrap.k
    "$k" run scripts/linux_abi.k > "$w/linux.S"
)
for arch in arm64 x86_64; do
    case "$arch" in
        arm64) vm="${K3S_ARM64_VM:-krun-arm64}"; target=aarch64; runtime=linux-arm64 ;;
        x86_64) vm="${K3S_X86_VM:-krun-x86}"; target=x86_64; runtime=linux-x64 ;;
    esac
    dir="$w/$arch"
    mkdir -p "$dir/k3s/build" "$dir/krun/sdks"
    cp -R ../krun/sdks/k "$dir/krun/sdks/"
    ln -s "$PWD/../krun/tests" "$dir/krun/tests"
    ln -s "$PWD/../kboot" "$dir/kboot"
    ln -s "$PWD/../klang" "$dir/klang"
    ln -s "$PWD/../k-crypto-tls" "$dir/k-crypto-tls"
    cp -R src scripts tests main.k k3s.k k.kcl k.lock "$dir/k3s"
    zig cc -target "$target-linux-musl" -static -fPIE -pie -O2 tests/guest.c -o "$dir/guest.elf"
    (
        cd "$dir"
        orb -m "$vm" gcc -O2 -pthread ../krun.c "../posix-$arch.c" -lm -o gateway
        orb -m "$vm" gcc -O2 -fPIE -pie -pthread -DKNIX_BUILD_BOOTSTRAP ../boot.c ../linux.S -lm -o knix-bootstrap
        orb -m "$vm" gcc -O2 -fPIE -pie -pthread -DKNIX_LINUX_NATIVE_BUILD ../knix.c ../linux.S -lm -o knix
        cd k3s
        python3 -B scripts/runtime.py --prebuilt ../gateway ../knix --target "$runtime"
        "$k" lock
        "$k" -o build/server.c --standalone --debug main.k
        orb -m "$vm" gcc -O2 -pthread build/server.c -lm -ldl -o build/k3s
    )
done
