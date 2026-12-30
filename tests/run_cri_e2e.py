"""Exercise k3s reconciliation against real krun and a static Linux guest."""
import fcntl
import importlib.util
import os
from pathlib import Path
import platform
import random
import socket
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
KRUN = ROOT.parent / "krun"
sys.path.insert(0, str(KRUN / "tests"))

# Both k3s and krun have a module named ``cri_inventory``.  Loading the krun
# test directory first used to make this import resolve to krun/tests/
# cri_inventory.py, which does not provide the k3s inventory helpers.  That
# made any invocation that imported this module after the path mutation
# resolve the wrong implementation.  Load the local module by filename and
# publish it under its legacy name so all k3s tests share the same module
# regardless of their import order.
_inventory_spec = importlib.util.spec_from_file_location(
    "cri_inventory", ROOT / "tests/cri_inventory.py"
)
if _inventory_spec is None or _inventory_spec.loader is None:
    raise ImportError("cannot load k3s tests/cri_inventory.py")
_inventory = importlib.util.module_from_spec(_inventory_spec)
sys.modules["cri_inventory"] = _inventory
_inventory_spec.loader.exec_module(_inventory)
from cri_inventory import count, cleanup_test_sandboxes
from cri_gateway_e2e import build_minimal_oci_tar, start_cri_daemon


def dns_port():
    # The listener needs both protocols. Avoid the ephemeral range because
    # the suite opens many outgoing connections before the DNS server starts.
    for port in random.sample(range(19000,24000),64):
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            try:
                tcp.bind(("0.0.0.0",port))
                udp.bind(("0.0.0.0",port))
            except OSError:
                continue
            return port
    raise RuntimeError("no available UDP/TCP port for DNS")


def prepare_image(root):
    src = ROOT / "tests/guest.c"
    if os.getenv("K3S_GUEST_ELF"):
        shutil.copyfile(os.environ["K3S_GUEST_ELF"], root / "demo.elf")
    else:
        arch = {"arm64":"aarch64", "aarch64":"aarch64", "x86_64":"x86_64", "amd64":"x86_64"}[platform.machine().lower()]
        subprocess.run(["zig", "cc", "-target", arch + "-linux-musl", "-static", "-fPIE",
                        "-pie", "-O2", src, "-o", root / "demo.elf"], check=True)
    tag = "krun-demo:test"
    build_minimal_oci_tar(root / "demo.tar", tag)
    return tag


def main():
    krun = os.environ.get("KRUN_BIN", str(KRUN / "build/krun"))
    os.environ.setdefault("KRUN_KNIX_BIN", str(ROOT.parent / "knix/build/knix"))
    with tempfile.TemporaryDirectory(prefix="k3s-", dir="/tmp") as tmp:
        root = Path(tmp)
        tag = prepare_image(root)
        sock = str(root / "cri.sock")
        state = root / "state"
        images = os.environ.get("K3S_TEST_IMAGE_STORE")
        if images:
            shutil.copytree(images, state / "images", symlinks=True)
        subprocess.run([krun, "cri", "load", root / "demo.tar", "--tag", tag,
                        "--state-dir", state], check=True, timeout=10)
        alpine = os.environ.get("K3S_ALPINE_TAR")
        if alpine:
            subprocess.run([krun,"cri","load",alpine,"--tag","alpine:3.10",
                            "--state-dir",state],check=True,timeout=30)
        if sys.argv[1:]:
            port = str(dns_port())
            os.environ["K3S_TEST_DNS_PORT"] = port
            os.environ["KRUN_DNS_PROXY"] = "10.43.0.2:" + port
        srv, _ = start_cri_daemon(krun, sock, str(state))
        try:
            test = os.getenv("K3S_TEST_BIN")
            command = [test] if test else [os.environ.get("K", "k"), "test", "--build", "--locked", "tests/test_krun_live.k"]
            subprocess.run(sys.argv[1:] or command,
                           env=dict(os.environ, K3S_TEST_CRI="unix://" + sock),
                           cwd=ROOT, check=True, timeout=1800 if sys.argv[1:] else 90)
            if count(sock):
                raise RuntimeError("leaked CRI containers or sandboxes")
        except BaseException:
            if srv.poll() is None:
                cleanup_test_sandboxes(sock)
            raise
        finally:
            srv.terminate()
            try:
                srv.wait(3)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait()


if __name__ == "__main__":
    # Instrumented and release builds may live in different checkouts but
    # share one host network. Each suite owns a distinct set of fixed ports.
    suites = {"run_live_krun_e2e.sh", "run_k3s_go_parity_e2e.sh"}
    suite = next((Path(a).name for a in sys.argv[1:] if Path(a).name in suites), None)
    if suite:
        path = f"/tmp/k3s-{os.getuid()}-{suite}.lock"
        with os.fdopen(os.open(path,os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,0o600),"r+b") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            main()
    else:
        main()
