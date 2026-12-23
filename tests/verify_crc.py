"""Check the reflected IEEE CRC byte transition against eight bit steps."""
from verify_api import ROOT, check, require

source = (ROOT.parent/"infrastructure/snapshot_io.k").read_text()
require(source, """
    var table: u32[256] = [0; 256];
    for i in 256 {
        var v: u32 = i as u32;
        for _ in 8 {
            let mask: u32 = if (v & 1) != 0 { 0xedb88320 } else { 0 };
            v = (v >> 1) ^ mask;
        }
        table[i] = v;
    }
    var c: u32 = 0xffffffff;
    for b in data {
        c = (c >> 8) ^ table[ieee_crc::table_index(c,b)];
    }
    return c ^ 0xffffffff;
""")


def formula(shift=8, polynomial="edb88320"):
    script = f"""
(set-logic QF_BV)
(declare-const state (_ BitVec 32))
(declare-const octet (_ BitVec 8))
(define-fun x () (_ BitVec 32) (bvxor state ((_ zero_extend 24) octet)))
(define-fun ref0 () (_ BitVec 32) x)
(define-fun tab0 () (_ BitVec 32) (bvand x #x000000ff))
"""
    for name, poly in (("ref", "edb88320"), ("tab", polynomial)):
        for i in range(8):
            prev = f"{name}{i}"
            script += f"""
(define-fun {name}{i+1} () (_ BitVec 32)
 (bvxor (bvlshr {prev} #x00000001)
        (ite (= ((_ extract 0 0) {prev}) #b1) #x{poly} #x00000000)))
"""
    return script + f"(assert (distinct ref8 (bvxor (bvlshr state (_ bv{shift} 32)) tab8)))"


check(formula())
check(formula(shift=7), "sat")
check(formula(polynomial="edb88321"), "sat")
print("PASS IEEE CRC-32 byte transition for all states and bytes, 2 counterexamples")
