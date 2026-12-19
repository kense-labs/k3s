#!/usr/bin/env bash
# macOS host. Packages come from the same x86_64 Ubuntu guest as the runtime.
# Pass the extracted Linux kernel and static BusyBox executable as arguments.
set -euo pipefail
kernel=${1:?expected vmlinuz path}
busybox=${2:?expected busybox-static executable}
src="${K3S_ORB_BUILD:-build/ga}/x86_64"
work=$(mktemp -d "$PWD/build/ga/boot.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
dir=$work/root
mkdir -p "$dir"/{bin,lib64,lib/x86_64-linux-gnu,dev,proc,sys,tmp,etc,run,state}
cp "$busybox" "$dir/bin/busybox"
cp tests/qemu_guest.sh "$dir/init"
chmod +x "$dir/init"
cp "$src"/{knix,knix-bootstrap} "$dir/bin/"
cp "$src/gateway" "$dir/bin/krun"
cp "$src/k3s/build/k3s" "$dir/bin/"
K3S_GUEST_ELF="$src/guest.elf" PYTHONPATH=tests python3 -B - "$dir" <<'PY'
from pathlib import Path
import sys
from run_cri_e2e import prepare_image
prepare_image(Path(sys.argv[1]))
PY
(
    cd "$dir"
    orb -m "${K3S_X86_VM:-krun-x86}" bash -e <<'LINUX'
cp -L /usr/bin/curl bin/
cp -L /lib64/ld-linux-x86-64.so.2 lib64/
ldd /usr/bin/curl | awk '/=> \// {print $3}' | xargs -r cp -L -t lib/x86_64-linux-gnu/
cp -L /lib/x86_64-linux-gnu/{libsqlite3.so.0,libm.so.6,libdl.so.2,libpthread.so.0} lib/x86_64-linux-gnu/
LINUX
    find . -print | cpio -o -H newc | gzip -1 >../guest.gz
)
python3 -B - "$kernel" "$work/guest.gz" <<'PY'
import subprocess
import sys
result = subprocess.run(["qemu-system-x86_64","-accel","tcg","-cpu","max","-smp","2","-m","1024",
    "-nographic","-no-reboot","-nic","none","-kernel",sys.argv[1],"-initrd",sys.argv[2],
    "-append","console=ttyS0 quiet panic=1 rdinit=/init"],stdin=subprocess.DEVNULL,
    stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=200)
sys.stdout.buffer.write(result.stdout)
result.check_returncode()
if b"PASS x86_64 TLS" not in result.stdout or b"guest exit 0" not in result.stdout:
    raise SystemExit("x86_64 guest did not finish the Pod lifecycle")
PY
