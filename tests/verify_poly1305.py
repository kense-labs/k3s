"""Check radix-26 Poly1305 arithmetic. No claims about the compiler or TLS state machine."""
from pathlib import Path
import re
import subprocess

B = 1 << 26
P = B**5 - 5
source = (Path(__file__).resolve().parents[1]/"vendor/k-crypto-tls/crypto_tls.k").read_text()
kernel = source[source.index("fn poly_words"):source.index("fn aead_diagnostic")]
compact = "".join(kernel.split())


def require(code):
    if "".join(code.split()) not in compact:
        raise ValueError("review proof against changed kernel: "+code)


def check(logic, statements, bad, expected="unsat"):
    script = "\n".join([f"(set-logic {logic})", *statements, f"(assert {bad})", "(check-sat)"])
    result = subprocess.run(["z3","-in"],input=script,text=True,capture_output=True,timeout=30)
    if result.returncode or result.stdout.strip() != expected:
        raise RuntimeError(result.stdout+result.stderr)


# Equality of coefficients proves the polynomial identity for every input.
# m[4] has only 24 bits before adding the bit at position 128.
require("return [a & POLY_MASK, ((a >> 26) | (b << 6)) & POLY_MASK,"
        "((b >> 20) | (c << 12)) & POLY_MASK, ((c >> 14) | (d << 18)) & POLY_MASK,d >> 8];")
if "let POLY_MASK: i64 = 67108863;" not in source:
    raise ValueError("radix changed")
coeff = [[0]*5 for _ in range(5)]
for k,letter in enumerate("abcde"):
    require(f"let r{k} = r[{k}];")
    if k:
        require(f"let f{k} = 5*r{k};")
    require(f"let {letter} = h[{k}] + m[{k}]"+(" + 16777216" if k==4 else "")+";")
    require(f"h[{k}] = v{k};")
    expr = re.search(rf"var v{k} = ([^;]+);",kernel)[1]
    weight = 0
    for product in expr.split("+"):
        left,kind,right = re.fullmatch(r"([a-e])\*([rf])([0-4])",product.strip()).groups()
        factor = 5 if kind=="f" else 1
        coeff["abcde".index(left)][int(right)] += factor*B**k
        weight += factor
    if weight > 21:
        raise ValueError("product bound exceeded")
for i in range(5):
    for j in range(5):
        if (coeff[i][j]-B**(i+j)) % P:
            raise ValueError("incorrect convolution")


def carries(passes,fold):
    # Encode division with fresh quotient and bounded remainder.
    statements = []
    def bounded(name,limit):
        statements.extend([f"(declare-const {name} Int)",f"(assert (and (<= 0 {name}) (< {name} {limit})))"])
        return name
    def value(xs):
        return "(+ "+" ".join(f"(* {x} {B**i})" for i,x in enumerate(xs))+")"
    v = [bounded(f"x{i}",42*B*B) for i in range(5)]
    before = value(v)
    bad, wraps = [], []
    for t in range(passes*5):
        i,j = t%5,(t+1)%5
        q,r = f"q{t}",bounded(f"r{t}",B)
        statements.extend([f"(declare-const {q} Int)",f"(assert (= {v[i]} (+ {r} (* {B} {q}))))"])
        v[i] = r
        v[j] = f"(+ {v[j]} (* {fold if j==0 else 1} {q}))"
        bad.extend([f"(< {v[j]} 0)",f"(>= {v[j]} {2**58})"])
        if j==0:
            wraps.append(q)
    bad.extend(f"(>= {x} {B})" for x in v)
    bad.append(f"(distinct {before} (+ {value(v)} (* {P} (+ {' '.join(wraps)}))))")
    check("QF_LIA",statements,"(or "+" ".join(bad)+")","unsat" if (passes,fold)==(3,5) else "sat")


require("for pass in 3 {"+ "".join(f"v{i+1} += v{i} >> 26; v{i} &= POLY_MASK;" for i in range(4))
        +"v0 += 5 * (v4 >> 26); v4 &= POLY_MASK; }")
carries(3,5)
carries(1,5)
carries(3,4)


def extract(x,hi,lo):
    return f"((_ extract {hi} {lo}) {x})"


def extend(x,n):
    return f"((_ zero_extend {n}) {x})"


def shift(x,n,op="bvlshr"):
    return f"({op} {x} (_ bv{n} 64))"


def concat(words):
    result = words[-1]
    for w in reversed(words[:-1]):
        result = f"(concat {result} {w})"
    return result


def packing(correction):
    statements = ["(declare-const h (_ BitVec 130))","(declare-const pad (_ BitVec 128))"]
    def define(name,expr):
        statements.append(f"(define-fun {name} () (_ BitVec 64) {expr})")
        return name
    # Check unpacking a 128-bit block from four little-endian words.
    w = [extend(extract("pad",32*i+31,32*i),32) for i in range(4)]
    chunks = [extract(w[0],25,0)]
    for i in range(1,4):
        chunks.append(extract(f"(bvor {shift(w[i-1],32-6*i)} {shift(w[i],6*i,'bvshl')})",25,0))
    chunks.append(extract(shift(w[3],8),25,0))
    unpack = f"(distinct {concat(chunks)} {extend('pad',2)})"
    limbs = [extend(extract("h",26*i+25,26*i),38) for i in range(5)]
    carry = "(_ bv5 64)"
    for i,x in enumerate(limbs):
        carry = define(f"c{i}",shift(f"(bvadd {x} {carry})",26))
    carry = f"(bvmul {carry} (_ bv{correction} 64))"
    out = []
    for i in range(4):
        pair = f"(bvor {shift(limbs[i],6*i)} {shift(limbs[i+1],26-6*i,'bvshl')})"
        word = extend(extract(pair,31,0),32)
        total = define(f"s{i}",f"(bvadd (bvadd {word} {w[i]}) {carry})")
        out.append(extract(total,31,0))
        carry = shift(total,32)
    mod = f"(ite (bvuge h (_ bv{P} 130)) (bvsub h (_ bv{P} 130)) h)"
    check("QF_BV",statements,f"(or {unpack} (distinct {concat(out)} (bvadd pad {extract(mod,127,0)})))",
          "sat" if correction!=5 else "unsat")


require("""var carry: i64 = 5;
    for i in 5 { carry = (h[i]+carry) >> 26; }
    carry *= 5;
    var out: u8[16] = [0; 16];
    for i in 4 {
        let word = ((h[i] >> (6*i)) | (h[i+1] << (26-6*i))) & 4294967295;
        let sum = word + load32(one,16+4*i) + carry;
        for j in 4 { out[4*i+j] = (sum >> (8*j)) as! u8; }
        carry = sum >> 32;
    }""")
packing(5)
packing(4)
print("PASS Poly1305 convolution, carry bounds, modular reduction, packing and pad addition, 3 counterexamples")
