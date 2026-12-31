"""Compile or stage a target-native CRI gateway and knix for K embed_file."""
import argparse
import hashlib
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT/"build"

# A krun-vm binary has the same executable header as krun. Check the
# gateway's CLI and wire paths without executing a cross-target input.
# This catches packaging errors. It does not authenticate a prebuilt file.
GATEWAY_MARKERS = (b"cri serve", b"cri load", b"/runtime.v1.RuntimeService/Version",
                   b"/runtime.v1.RuntimeService/RunPodSandbox", b"/runtime.v1.ImageService/PullImage")


def stage_sources(work, projects):
    # Keep compiler output separate from any active sibling build.
    inputs = {
        "krun": ("Makefile","k.kcl","k.lock","abi_gen.k","krun.k","krun.build","cmd","src","sdks/k"),
        "knix": ("Makefile","k.kcl","k.lock","knix_linux.k","knix_bootstrap.k","knix_darwin.k","src","scripts","tests/abi","tests/fixtures"),
    }
    for project in projects:
        for name in inputs[project]:
            source = ROOT.parent/project/name
            dst = work/project/name
            dst.parent.mkdir(parents=True,exist_ok=True)
            if source.is_dir():
                shutil.copytree(source,dst)
            else:
                shutil.copyfile(source,dst)


def compile_runtime(k, work):
    stage_sources(work, ("krun", "knix"))
    subprocess.run(["make","K="+k,"build/krun"],cwd=work/"krun",check=True)
    subprocess.run(["make","K="+k,"build"],cwd=work/"knix",check=True)
    return work/"krun/build/krun",work/"knix/build/knix"


def stage(gateway, knix, target):
    files = {"krun":gateway.read_bytes(),"knix":knix.read_bytes(),"knix-bootstrap":b""}
    if target.startswith("linux-"):
        files["knix-bootstrap"] = knix.with_name("knix-bootstrap").read_bytes()
    digest = hashlib.sha256()
    for name, image in files.items():
        if target.startswith("linux-"):
            machine = 183 if target.endswith("arm64") else 62
            if image[:6]!=b"\x7fELF\x02\x01" or int.from_bytes(image[18:20],"little")!=machine:
                raise ValueError(f"{name} does not match {target}")
        elif name!="knix-bootstrap":
            cpu = 0x100000c if target.endswith("arm64") else 0x1000007
            if image[:4]!=b"\xcf\xfa\xed\xfe" or int.from_bytes(image[4:8],"little")!=cpu:
                raise ValueError(f"{name} does not match {target}")
        digest.update(hashlib.sha256(image).digest())
    if not all(marker in files["krun"] for marker in GATEWAY_MARKERS):
        raise ValueError("expected the krun CRI gateway, not krun-vm or another executable")
    out = BUILD/"runtime"
    out.mkdir(exist_ok=True)
    for name, image in files.items():
        path = out/name
        # Publish a new inode: overwriting a previously executed Mach-O in
        # place can leave macOS using stale code-signature pages (SIGKILL).
        with tempfile.TemporaryDirectory(dir=out) as tmp:
            staged = Path(tmp)/name
            staged.write_bytes(image)
            staged.chmod(0o755 if image else 0o644)
            staged.replace(path)
    # Select the OS binding for the target, including cross-builds.
    system = target.split("-",1)[0]
    shutil.copyfile(ROOT/"scripts"/f"memory_{system}.k", out/"memory_abi.k")
    (out/"id").write_text(digest.hexdigest())
    print("runtime",target,digest.hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiler",default="k")
    parser.add_argument("--prebuilt",nargs=2,type=Path,metavar=("KRUN","KNIX"))
    parser.add_argument("--target",choices=("linux-arm64","linux-x64","macos-arm64","macos-x64"))
    args = parser.parse_args()
    host = {"Linux":"linux","Darwin":"macos"}[platform.system()]+"-"+{
        "arm64":"arm64","aarch64":"arm64","x86_64":"x64"}[platform.machine()]
    BUILD.mkdir(exist_ok=True)
    compiler = shutil.which(args.compiler)
    if not args.prebuilt and not compiler:
        parser.error(f"K compiler unavailable: {args.compiler}")
    with tempfile.TemporaryDirectory() as work:
        binaries = args.prebuilt or compile_runtime(str(Path(compiler).resolve()),Path(work))
        stage(*binaries,args.target or host)


if __name__ == "__main__":
    main()
