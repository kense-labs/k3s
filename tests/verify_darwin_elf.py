"""Z3 checks of Darwin AArch64 relocation arithmetic, independent of host CPU."""
from pathlib import Path
import subprocess

# Run from a k3s-only checkout or from the prepared sibling workspace.
root = Path(__file__).resolve().parents[1]
patch = (root / ".github/runtime/knix-darwin.patch").read_text()
text = patch.split("diff --git a/src/application/darwin_text.k ", 1)[1]
source = "".join(line[1:] for line in text.splitlines() if line.startswith("+"))
source = "".join(source.split())


def require(fragment):
    if "".join(fragment.split()) not in source:
        raise ValueError("Review changed relocation code " + fragment)


def prove(defs, bad):
    script = f"""(set-logic QF_BV)
{defs}
(check-sat)
(assert {bad})
(check-sat)
"""
    result = subprocess.run(["z3", "-in"], input=script, capture_output=True, text=True, timeout=15)
    if result.returncode or result.stdout.split() != ["sat", "unsat"]:
        raise AssertionError(result.stdout + result.stderr)


def bv(n):
    return f"(_ bv{n % (1 << 32)} 32)"


require("let value = delta - shift/4;")
require("if value < -bound || value >= bound { return false; }")
require("if (mask & 1) == 0 { bits = bits << 5; }")
require("(w & ~mask) | (bits & mask)")
for width, offset in [(26, 0), (19, 5), (14, 5)]:
    left, right = 32 - width - offset, 32 - width
    mask = ((1 << width) - 1) << offset
    bound = 1 << (width - 1)
    require(f"delta = (((w << {left}) as! i32) >> {right}); mask = 0x{mask:08x}; bound = {bound};")
    # Positions and displacements use 4-byte instruction units. The 32-bit
    # displacement covers every accepted branch. Compare addresses modulo 2^32.
    prove(f"""
(declare-const w (_ BitVec 32))
(declare-const shift (_ BitVec 32))
(define-fun decode ((x (_ BitVec 32))) (_ BitVec 32)
 ((_ sign_extend {right}) ((_ extract {width+offset-1} {offset}) x)))
(define-fun delta () (_ BitVec 32) (bvashr (bvshl w {bv(left)}) {bv(right)}))
(define-fun v () (_ BitVec 32) (bvsub delta shift))
(assert (and (bvsge v {bv(-bound)}) (bvslt v {bv(bound)})))
(define-fun other () (_ BitVec 32) (bvnot {bv(mask)}))
(define-fun new () (_ BitVec 32) (bvor (bvand w other) (bvand (bvshl v {bv(offset)}) {bv(mask)})))
""", "(or (distinct (bvadd shift (decode new)) (decode w)) (distinct (bvand new other) (bvand w other)))")

require("(w & 0x9f00001f) | ((bits & 3)<<29) | (((bits>>2)&0x7ffff)<<5)")
prove("""
(declare-const w (_ BitVec 32))
(declare-const v (_ BitVec 32))
(assert (and (bvsge v #xfff00000) (bvslt v #x00100000)))
(define-fun new () (_ BitVec 32) (bvor (bvand w #x9f00001f)
 (bvshl (bvand v #x00000003) #x0000001d)
 (bvshl (bvand (bvlshr v #x00000002) #x0007ffff) #x00000005)))
""", """(or (distinct ((_ sign_extend 11) (concat ((_ extract 23 5) new) ((_ extract 30 29) new))) v)
(distinct (bvand new #x9f00001f) (bvand w #x9f00001f)))""")

require("var op = w ^ ((a ^ 18)*fields);")
# The replacement must affect exactly the selected 5-bit register fields.
for flags in range(1, 16):
    fields = sum(1 << n for i, n in enumerate([0, 5, 16, 10]) if flags & (1 << i))
    prove(f"""
(declare-const w (_ BitVec 32))
(declare-const a (_ BitVec 32))
(assert (bvult a {bv(18)}))
(assert (= (bvand w {bv(fields * 31)}) {bv(fields * 18)}))
(define-fun new () (_ BitVec 32) (bvxor w (bvmul (bvxor a {bv(18)}) {bv(fields)})))
""", f"""(or (distinct (bvand new {bv(fields * 31)}) (bvmul a {bv(fields)}))
(distinct (bvand w {bv(~(fields * 31))}) (bvand new {bv(~(fields * 31))})))""")

print("PASS Z3 branch displacement, ADR/ADRP encoding and 15 register field combinations")
