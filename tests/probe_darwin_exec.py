"""Run after make build on Darwin ARM64. All static ELF guests must exit 37."""
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
KNIX = ROOT / 'build/runtime/knix'
GUEST = '''
static volatile int value = 37;
static volatile int *volatile ptr = &value;
void _start(void) {
#ifdef DIRECT
    register long status asm("x0") = value;
#elif defined(COMPARE)
    // Distinguish an incorrect static address from a fault during the load.
    register long status asm("x0") = (ptr == &value) ? 37 : 38;
#else
    register long status asm("x0") = *ptr;
#endif
    register long nr asm("x8") = 93;
    asm volatile("svc 0" :: "r"(status), "r"(nr) : "memory");
}
'''


def run():
    with tempfile.TemporaryDirectory(dir=ROOT / 'build') as tmp:
        source = Path(tmp) / 'guest.c'
        source.write_text(GUEST)
        failures = []
        for mode in ('DIRECT', 'COMPARE', 'POINTER'):
            exe = Path(tmp) / mode
            subprocess.run(['zig', 'cc', '-target', 'aarch64-linux-musl', '-nostdlib',
                            '-static', '-fno-pie', '-O2', '-D' + mode, source, '-o', exe],
                           check=True, timeout=90)
            with exe.open('rb') as f:
                header = f.read(20)
            if header[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<HH', header, 16) != (2, 183):
                raise ValueError('expected little-endian AArch64 ET_EXEC')
            result = subprocess.run([KNIX, 'run', '--net', 'offline', '--timeout', '5000',
                                     '--', exe], timeout=10)
            print(mode, 'exit', result.returncode, flush=True)
            if result.returncode != 37:
                failures.append(f'{mode}: expected 37, got {result.returncode}')
        if failures:
            raise SystemExit('; '.join(failures))


if __name__ == '__main__':
    run()
