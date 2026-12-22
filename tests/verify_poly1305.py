"""Check radix-26 Poly1305 arithmetic against the exact locked kense-labs/k-crypto-tls source. No claims about the compiler or TLS state machine."""
import os
from pathlib import Path
import re
import subprocess

B = 1 << 26
P = B**5 - 5


def resolve_locked_crypto_tls() -> Path:
    k3s_root = Path(__file__).resolve().parents[1]
    k_home = Path(os.environ.get("K_HOME", str(Path.home() / ".klang")))
    for line in (k3s_root / "k.lock").read_text().splitlines():
        parts = line.split("\t")
        if len(parts) >= 5 and parts[0] == "git" and parts[1] == "crypto_tls":
            repo = parts[2].replace("https://", "")
            cand = k_home / "pkg" / repo / parts[4][:12] / "crypto_tls.k"
            if cand.is_file():
                return cand
    sibling = k3s_root.parent / "k-crypto-tls" / "crypto_tls.k"
    if sibling.is_file():
        return sibling
    raise FileNotFoundError("locked crypto_tls source not found in K_HOME or sibling ../k-crypto-tls")


source = resolve_locked_crypto_tls().read_text()
kernel = source[source.index("inline fn poly_block("):source.index("fn seal_message(")]
compact = "".join(kernel.split())


def require(code):
    if "".join(code.split()) not in compact:
        raise ValueError("review proof against changed kernel: " + code)


def check(logic, statements, bad, expected="unsat"):
    script = "\n".join([f"(set-logic {logic})", *statements, f"(assert {bad})", "(check-sat)"])
    result = subprocess.run(["z3", "-in"], input=script, text=True, capture_output=True, timeout=30)
    if result.returncode or result.stdout.strip() != expected:
        raise RuntimeError(result.stdout + result.stderr)


# 1. Verify 128-bit block unpacking into 5 radix-2^26 limbs with 2^128 bit in h4
require("h0 += t0 & 0x3ffffff;")
require("h1 += ((t0 >> 26) | (t1 << 6)) & 0x3ffffff;")
require("h2 += ((t1 >> 20) | (t2 << 12)) & 0x3ffffff;")
require("h3 += ((t2 >> 14) | (t3 << 18)) & 0x3ffffff;")
require("h4 += (t3 >> 8) | (1 << 24);")
require("let s1 = rl1 * 5; let s2 = rl2 * 5; let s3 = rl3 * 5; let s4 = rl4 * 5;")

# 2. Prove exact polynomial convolution identity mod P = 2^130 - 5 and weight bound
coeff = [[0] * 5 for _ in range(5)]
for k in range(5):
    m = re.search(rf"(?:let|var) d{k} = ([^;]+);", kernel)
    if not m:
        raise ValueError(f"missing d{k} convolution line")
    weight = 0
    for product in m.group(1).split("+"):
        hm = re.fullmatch(r"h([0-4]) \* ([rs])([0-4])", product.strip())
        if not hm:
            raise ValueError(f"unexpected term in d{k}: {product}")
        h_idx, kind, r_idx = int(hm.group(1)), hm.group(2), int(hm.group(3))
        factor = 5 if kind == "s" else 1
        coeff[h_idx][r_idx] += factor * B**k
        weight += factor
    if weight > 21:
        raise ValueError("product bound exceeded")
for i in range(5):
    for j in range(5):
        if (coeff[i][j] - B**(i + j)) % P:
            raise ValueError("incorrect convolution")


# 3. Prove carry propagation bounds & mod-P equivalence in poly_block + mac finalization (with 2 negative counterexamples)
def carries(final_fold: int, full_final: bool):
    statements = []
    def bounded(name, limit):
        statements.extend([f"(declare-const {name} Int)", f"(assert (and (<= 0 {name}) (< {name} {limit})))"])
        return name
    def value(xs):
        return "(+ " + " ".join(f"(* {x} {B**i})" for i, x in enumerate(xs)) + ")"
    # Post-convolution limb bounds (< 42 * B^2 < 2^58, well within u64)
    v = [bounded(f"d{i}", 42 * B * B) for i in range(5)]
    before = value(v)
    bad, wraps = [], []
    # Single pass inside poly_block: d0->d1->d2->d3->d4->(5*c)->h0->h1
    order = [(0, 1, 1), (1, 2, 1), (2, 3, 1), (3, 4, 1), (4, 0, final_fold), (0, 1, 1)]
    if full_final:
        # Final carry propagation in mac(): h1->h2->h3->h4->(5*c)->h0->h1
        order += [(1, 2, 1), (2, 3, 1), (3, 4, 1), (4, 0, final_fold), (0, 1, 1)]
    for t, (i, j, fold) in enumerate(order):
        q, r = f"q{t}", bounded(f"r{t}", B)
        statements.extend([f"(declare-const {q} Int)", f"(assert (= {v[i]} (+ {r} (* {B} {q}))))"])
        v[i] = r
        v[j] = f"(+ {v[j]} (* {fold} {q}))"
        bad.extend([f"(< {v[j]} 0)", f"(>= {v[j]} {2**58})"])
        if j == 0:
            wraps.append(q)
    bad.extend(f"(>= {x} {B})" for x in v)
    bad.append(f"(distinct {before} (+ {value(v)} (* {P} (+ {' '.join(wraps)}))))")
    check("QF_LIA", statements, "(or " + " ".join(bad) + ")", "unsat" if (final_fold == 5 and full_final) else "sat")


require("var c = d0 >> 26; h0 = d0 & 0x3ffffff;")
require("d1 += c; c = d1 >> 26; h1 = d1 & 0x3ffffff;")
require("d2 += c; c = d2 >> 26; h2 = d2 & 0x3ffffff;")
require("d3 += c; c = d3 >> 26; h3 = d3 & 0x3ffffff;")
require("d4 += c; c = d4 >> 26; h4 = d4 & 0x3ffffff;")
require("h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;")
require("h1 += c;")
carries(5, True)   # valid: full carry propagation leaves all limbs < 2^26 mod P
carries(5, False)  # counterexample 1: skipping final carry pass leaves h1 >= 2^26
carries(4, True)   # counterexample 2: wrong fold factor (4 instead of 5) breaks mod P


# 4. Prove conditional subtraction of P = 2^130 - 5, 128-bit packing & pad addition (with 1 negative counterexample)
def extract(x, hi, lo):
    return f"((_ extract {hi} {lo}) {x})"


def extend(x, n):
    return f"((_ zero_extend {n}) {x})"


def shift(x, n, op="bvlshr"):
    return f"({op} {x} (_ bv{n} 64))"


def concat(words):
    result = words[-1]
    for w in reversed(words[:-1]):
        result = f"(concat {result} {w})"
    return result


def packing(sub_offset: int):
    statements = ["(declare-const h (_ BitVec 130))", "(declare-const pad (_ BitVec 128))"]
    def define(name, expr):
        statements.append(f"(define-fun {name} () (_ BitVec 64) {expr})")
        return name
    w = [extend(extract("pad", 32 * i + 31, 32 * i), 32) for i in range(4)]
    chunks = [extract(w[0], 25, 0)]
    for i in range(1, 4):
        chunks.append(extract(f"(bvor {shift(w[i - 1], 32 - 6 * i)} {shift(w[i], 6 * i, 'bvshl')})", 25, 0))
    chunks.append(extract(shift(w[3], 8), 25, 0))
    unpack = f"(distinct {concat(chunks)} {extend('pad', 2)})"

    limbs = [extend(extract("h", 26 * i + 25, 26 * i), 38) for i in range(5)]
    # Exact model of g0..g4 conditional subtract in mac()
    g0_raw = define("g0_raw", f"(bvadd {limbs[0]} (_ bv{sub_offset} 64))")
    g0 = define("g0", f"(bvand {g0_raw} (_ bv{B - 1} 64))")
    cg0 = define("cg0", shift(g0_raw, 26))
    g1_raw = define("g1_raw", f"(bvadd {limbs[1]} {cg0})")
    g1 = define("g1", f"(bvand {g1_raw} (_ bv{B - 1} 64))")
    cg1 = define("cg1", shift(g1_raw, 26))
    g2_raw = define("g2_raw", f"(bvadd {limbs[2]} {cg1})")
    g2 = define("g2", f"(bvand {g2_raw} (_ bv{B - 1} 64))")
    cg2 = define("cg2", shift(g2_raw, 26))
    g3_raw = define("g3_raw", f"(bvadd {limbs[3]} {cg2})")
    g3 = define("g3", f"(bvand {g3_raw} (_ bv{B - 1} 64))")
    cg3 = define("cg3", shift(g3_raw, 26))
    g4 = define("g4", f"(bvadd {limbs[4]} {cg3})")
    sel = f"(bvuge {g4} (_ bv{B} 64))"
    gs = [g0, g1, g2, g3, f"(bvand {g4} (_ bv{B - 1} 64))"]
    hl = [define(f"hl{i}", f"(ite {sel} {gs[i]} {limbs[i]})") for i in range(5)]

    # Exact model of f0..f3 packing & pad addition in mac()
    out = []
    carry = "(_ bv0 64)"
    for i in range(4):
        pair = f"(bvor {shift(hl[i], 6 * i)} {shift(hl[i + 1], 26 - 6 * i, 'bvshl')})"
        word = extend(extract(pair, 31, 0), 32)
        total = define(f"f{i}", f"(bvadd (bvadd {word} {w[i]}) {carry})")
        out.append(extract(total, 31, 0))
        carry = shift(total, 32)

    mod = f"(ite (bvuge h (_ bv{P} 130)) (bvsub h (_ bv{P} 130)) h)"
    check("QF_BV", statements, f"(or {unpack} (distinct {concat(out)} (bvadd pad {extract(mod, 127, 0)})))",
          "sat" if sub_offset != 5 else "unsat")


require("var g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;")
require("if g4 >= (1 << 26) { h0 = g0; h1 = g1; h2 = g2; h3 = g3; h4 = g4 & 0x3ffffff; }")
require("let f0 = ((h0 | (h1 << 26)) & 0xffffffff) + (load32(one[..], 16) as u64);")
require("let f1 = (((h1 >> 6) | (h2 << 20)) & 0xffffffff) + (load32(one[..], 20) as u64) + (f0 >> 32);")
require("let f2 = (((h2 >> 12) | (h3 << 14)) & 0xffffffff) + (load32(one[..], 24) as u64) + (f1 >> 32);")
require("let f3 = (((h3 >> 18) | (h4 << 8)) & 0xffffffff) + (load32(one[..], 28) as u64) + (f2 >> 32);")
packing(5)
packing(4)  # counterexample 3: wrong offset 4 fails conditional subtract mod 2^130 - 5
print("PASS Poly1305 convolution, carry bounds, modular reduction, packing and pad addition, 3 counterexamples")
