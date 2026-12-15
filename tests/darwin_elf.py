"""macOS ARM64 knix regression for mixed ELF pages, PT_INTERP and Linux x18."""
import os
from pathlib import Path
import subprocess
import tempfile

KNIX = Path(os.getenv("KRUN_KNIX_BIN", "build/runtime/knix")).resolve()

# Both images put a read-only table immediately after the code in one RX
# PT_LOAD. The guest must read the original data even on a mixed page.
LINK = """
ENTRY(_start)
PHDRS {
  image PT_LOAD FILEHDR PHDRS FLAGS(5);
  INTERPRETER
}
SECTIONS {
  . = SIZEOF_HEADERS;
  INTERP_SECTION
  .text : { *(.text) } :image
  .rodata : { *(.rodata) } :image
}
"""
# Minimal loader: find AT_ENTRY after argv, envp and their terminators.
LOADER = """
.text
.global _start
_start:
    ldr x9, [sp]
    add x9, sp, x9, lsl #3
    add x9, x9, #16
1:  ldr x10, [x9], #8
    cbnz x10, 1b
2:  ldp x10, x11, [x9], #16
    cbz x10, fail
    cmp x10, #9
    b.ne 2b
    mov x17, #73
    br x11
fail:
    mov x0, #91
    mov x8, #93
    svc #0
"""
PROGRAM = """
.section .interp,"a"
.asciz "/lib/ld-fixture.so"
.text
.global _start
_start:
    cmp x17, #73
    b.ne fail
    mov x18, #17
    mov x15, #128
1:  mov x8, #172
    svc #0
    add x18, x18, #1
    subs x15, x15, #1
    b.ne 1b
    cmp x18, #145
    b.ne fail
    cbz x18, fail
    adrp x18, payload
    add x18, x18, :lo12:payload
    ldr w0, [x18]
    mov w1, #0xb4e2
    movk w1, #0xd5ff, lsl #16
    cmp w0, w1
    b.ne fail
    mov x0, #0
    b done
fail:
    mov x0, #92
done:
    mov x8, #93
    svc #0
"""
TABLE = """
.section .rodata,"a"
.balign 4
payload:
    .word 0xd5ffb4e2
"""


def build(path, source, interp=False):
    linker = LINK.replace("INTERPRETER", "loader PT_INTERP FLAGS(4);" if interp else "")
    linker = linker.replace("INTERP_SECTION", ".interp : { *(.interp) } :image :loader" if interp else "")
    script = path.with_suffix(".ld")
    script.write_text(linker)
    asm = path.with_suffix(".S")
    asm.write_text(source + TABLE)
    subprocess.run(["zig", "cc", "-target", "aarch64-linux-musl", "-nostdlib", "-static",
                    "-no-pie", "-Wl,-T," + str(script), str(asm), "-o", path], check=True)


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    lib = root / "lib"
    lib.mkdir()
    app = root / "guest"
    loader = lib / "ld-fixture.so"
    build(app, PROGRAM, True)
    build(loader, LOADER)
    cmd = [KNIX, "run", "--ro-dir", "/lib", lib, "--", app]
    subprocess.run(cmd, check=True, timeout=10)
    # An unavailable optional CPU instruction must fault if actually used.
    build(app, PROGRAM.replace("cmp x17, #73", ".word 0xd53b2522"), True)
    unavailable = subprocess.run(cmd, capture_output=True, timeout=10)
    assert unavailable.returncode == 132, unavailable
    build(app, PROGRAM, True)
    loader.unlink()
    missing = subprocess.run(cmd, capture_output=True, timeout=10)
    assert missing.returncode == 126 and b"missing ELF interpreter" in missing.stderr, missing
    print("PASS mixed ELF pages, interpreter entry, x17, virtual x18, unsupported extension and missing loader")

# A static fixture can exercise directory enumeration independently of CRI.
if os.getenv("K3S_GUEST_ELF"):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        upper, data = root / "upper", root / "data"
        upper.mkdir()
        data.mkdir()
        for name in ("data", "first-long-entry", "other-long-entry", "last"):
            (upper / name).touch()
        args = [KNIX, "run", "--rw-dir", "/", upper, "--ro-dir", "/data", data,
                "--ro-dir", "/bin", data, "--", os.environ["K3S_GUEST_ELF"], "small", "/"]
        names = subprocess.check_output(args, timeout=10, text=True).splitlines()
        assert sorted(names) == ["bin", "data", "first-long-entry", "last", "other-long-entry"], names
        print("PASS short getdents64 buffers and duplicate mount names")

# A host directory with the Linux ARM64 loader and libc is optional.
# Exercise more dlopen/dlclose cycles than the mapping table has slots.
if os.getenv("K3S_GLIBC_LIB"):
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        lib = Path(os.environ["K3S_GLIBC_LIB"]).resolve()
        src = root / "probe.c"
        src.write_text("""
#include <dlfcn.h>
#include <stdio.h>
int main(void) {
    for (int i = 0; i < 25; i++) {
        void *handle = dlopen("/data/sample.so", RTLD_NOW);
        if (!handle) { puts(dlerror()); return 2; }
        int (*version)(void) = dlsym(handle, "version");
        if (!version || version() != 42 || dlclose(handle)) return 3;
    }
    puts("shared-live");
    return 0;
}
""")
        shared = root / "sample.c"
        shared.write_text("int version(void) { return 42; }\n")
        cc = ["zig", "cc", "-target", "aarch64-linux-gnu.2.34", "-O2"]
        subprocess.run([*cc, "-fPIC", "-shared", shared, "-o", root / "sample.so"], check=True)
        subprocess.run([*cc, src, "-ldl", "-o", root / "probe"], check=True)
        result = subprocess.run([KNIX, "run", "--ro-dir", "/lib", lib, "--ro-dir", "/data", root,
                                 "--", root / "probe"], capture_output=True, timeout=15)
        assert result.returncode == 0 and result.stdout == b"shared-live\n", result
        print("PASS glibc shared object load, call and unload x25")
