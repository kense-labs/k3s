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
""")
require(source, """
    var pos: i64 = 0;
    if data.len >= 16384 {
        var slices: u32[1792] = [0; 1792];
        for i in 256 {
            var v = table[i];
            for n in 7 {
                v = (v >> 8) ^ table[v & 255];
                slices[n * 256 + i] = v;
            }
        }
        let end = data.len - data.len % 8;
        while pos < end {
            c = slices[1536 + ((c ^ data[pos]) & 255)] ^
                slices[1280 + (((c >> 8) ^ data[pos+1]) & 255)] ^
                slices[1024 + (((c >> 16) ^ data[pos+2]) & 255)] ^
                slices[768 + ((c >> 24) ^ data[pos+3])] ^
                slices[512 + (data[pos+4] as i64)] ^ slices[256 + (data[pos+5] as i64)] ^
                slices[data[pos+6]] ^ table[data[pos+7]];
            pos += 8;
        }
    }
    for b in data[pos..] {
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

# The reflected recurrence is linear in the incoming state and eight
# bytes. Check each of the 96 basis inputs against the serial recurrence.
def advance(value):
    for _ in range(8):
        value = (value >> 1) ^ (0xedb88320 if value & 1 else 0)
    return value


tables = [[advance(i) for i in range(256)]]
for _ in range(7):
    tables.append([advance(v) for v in tables[-1]])
for bit in range(96):
    state = (1 << bit) & 0xffffffff
    data = (1 << bit) >> 32
    serial = state
    bulk = 0
    for i in range(8):
        serial = advance(serial ^ ((data >> (8*i)) & 255))
        bulk ^= tables[7-i][((data ^ state) >> (8*i)) & 255]
    if bulk != serial:
        raise AssertionError(bit)
print("PASS CRC slicing-by-8 transition on all 96 basis inputs")
