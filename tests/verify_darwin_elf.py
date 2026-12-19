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

# The backward scan accepts SP-based stores and matched load/spill pairs.
# Check the mask against the instruction fields, independently of spill count.
oci = (root / '.github/runtime/knix-oci-image.patch').read_text()
source = ''.join(oci.split('+fn go_switch(', 1)[1].split('+}', 1)[0].split())
require('while branch_at >= lo+8 && (read_le32(code,branch_at) & 0x3fc003e0) == 0x390003e0')
require('branch_at -= 4;')
prove('''
(declare-const w (_ BitVec 32))
(define-fun spill () Bool (= (bvand w #x3fc003e0) #x390003e0))
''', '''(distinct spill (and (= ((_ extract 29 22) w) #b11100100)
                              (= ((_ extract 9 5) w) #b11111)))''')
# Induction step: one scan iteration preserves room for the preceding CMP,
# alignment relative to lo, and strictly decreases the scan position.
prove('''
(declare-const lo (_ BitVec 64))
(declare-const pos (_ BitVec 64))
(assert (bvule lo #x000000007fffffff))
(assert (bvuge pos (bvadd lo (_ bv8 64))))
(define-fun prev () (_ BitVec 64) (bvsub pos (_ bv4 64)))
''', '''(or (bvult (bvsub prev (_ bv4 64)) lo) (bvuge prev pos)
           (distinct ((_ extract 1 0) prev) ((_ extract 1 0) pos)))''')
# A paired LDR Wtmp / STR Xtmp must not overwrite the switch index.
require('branch_at >= lo+12 && (prev & 0xffc00000) == 0xb9400000')
require('tmp != idx && tmp != 31 && (spill & 0xffc003ff) == 0xf90003e0+tmp')
prove('''
(declare-const load (_ BitVec 32))
(declare-const store (_ BitVec 32))
(declare-const idx (_ BitVec 5))
(define-fun tmp () (_ BitVec 5) ((_ extract 4 0) load))
(define-fun pair () Bool (and (= (bvand load #xffc00000) #xb9400000)
  (distinct tmp idx) (distinct tmp #b11111)
  (= (bvand store #xffc003ff) (bvadd #xf90003e0 ((_ zero_extend 27) tmp)))))
''', '''(distinct pair (and (= ((_ extract 31 22) load) #b1011100101)
  (= ((_ extract 31 22) store) #b1111100100) (= ((_ extract 9 5) store) #b11111)
  (= ((_ extract 4 0) store) tmp) (distinct tmp idx) (distinct tmp #b11111)))''')
prove('''
(declare-const lo (_ BitVec 64))
(declare-const pos (_ BitVec 64))
(assert (bvule lo #x000000007fffffff))
(assert (bvuge pos (bvadd lo (_ bv12 64))))
(define-fun prev () (_ BitVec 64) (bvsub pos (_ bv8 64)))
''', '''(or (bvult (bvsub prev (_ bv4 64)) lo) (bvuge prev pos)
           (distinct ((_ extract 1 0) prev) ((_ extract 1 0) pos)))''')
print('PASS Z3 switch load/spill pair mask, index preservation and scan bounds')
require('n = (((cmp >> 10) & 4095) as i64)+1;')
require('slot-ro > ((data.len-n*8) as u64)')
# For a fall-through unsigned CMP/B.HI, the full indexed word fits in .rodata.
prove('''
(declare-const imm (_ BitVec 12))
(declare-const idx (_ BitVec 64))
(declare-const off (_ BitVec 64))
(declare-const size (_ BitVec 64))
(define-fun maxidx () (_ BitVec 64) ((_ zero_extend 52) imm))
(define-fun bytes () (_ BitVec 64) (bvshl (bvadd maxidx (_ bv1 64)) (_ bv3 64)))
(assert (bvule idx maxidx))
(assert (bvule bytes size))
(assert (bvule off (bvsub size bytes)))
(define-fun last () (_ BitVec 64) (bvadd (bvadd off (bvshl idx (_ bv3 64))) (_ bv7 64)))
''', '(or (bvult last off) (bvuge last size))')
print('PASS Z3 Go switch spill mask, backward scan and jump-table index bounds')

# The interface method record consists of two 32-bit relative offsets.
source = ''.join(oci.split('+fn go_types(', 1)[1].split('+}', 1)[0].split())
require('boundary > 32*1024*1024')
require('inter-base > boundary-88')
require('n > (boundary-(inter-base)-80)/8')
prove('''
(declare-const off (_ BitVec 64))
(declare-const end (_ BitVec 64))
(declare-const n (_ BitVec 64))
(declare-const i (_ BitVec 64))
(assert (bvule end (_ bv33554432 64)))
(assert (bvuge end (_ bv88 64)))
(assert (bvule off (bvsub end (_ bv88 64))))
(assert (bvule n (bvlshr (bvsub (bvsub end off) (_ bv80 64)) (_ bv3 64))))
(assert (bvult i n))
(define-fun last () (_ BitVec 64) (bvadd off (_ bv87 64) (bvshl i (_ bv3 64))))
''', '(or (bvult last off) (bvuge last end))')
print('PASS Z3 Go interface inline method array bounds')

# Check traversal order and the actual parent slots used by the sort dictionary.
source = ''.join(oci.split('+fn go_ordered(', 1)[1].split('+}', 1)[0].split())
require('addr-ro > ((data.len-8*words[i]) as u64)')
require('offsets[parent[i]]+8*edge[i]')
require('for j in 14')
require('for i in 15')

def layout(name):
    fields = source.split(f'let{name}:i64[15]=[', 1)[1].split('];', 1)[0]
    values = list(map(int, fields.split(',')))
    if len(values) != 15:
        raise ValueError(name)
    return values

words, parent, edge = map(layout, ('words', 'parent', 'edge'))
for i, width in enumerate(words):
    if not 1 <= width <= 11 or (i and not (0 <= parent[i] < i and 0 <= edge[i] < words[parent[i]])):
        raise ValueError(f'invalid ordered dictionary edge {i}')
# Every complete 8-byte slot lies inside the section for each dictionary width.
for width in set(words):
    prove(f'''
(declare-const size (_ BitVec 64))
(declare-const off (_ BitVec 64))
(declare-const j (_ BitVec 64))
(assert (bvuge size (_ bv88 64)))
(assert (bvule off (bvsub size (_ bv{8*width} 64))))
(assert (bvult j (_ bv{width} 64)))
(define-fun last () (_ BitVec 64) (bvadd off (bvshl j (_ bv3 64)) (_ bv7 64)))
''', '(or (bvult last off) (bvuge last size))')
print('PASS Go ordered dictionary parent slots and Z3 word bounds')

# Check the fixed Go 1.27 graph in discovery order, including TypeFor's *T
# and canonMap's recursive edge. Prove slot bounds for all rows together.
unique = oci.split('+fn go_unique(', 1)[1].split('+}', 1)[0]
source = ''.join(unique.split())
require('data.len < 400')
require('addr-ro > ((data.len-8*words) as u64)')
require('let slot = addr+(8*j as u64)')
require('dict[id] != 0 && dict[id] != target')
require('desc[id] != 0 && desc[id] != target')
require('var dict: u64[21]')
require('var desc: u64[18]')
require('let kinds: u8[18]')
rows = unique.split('let rows = "', 1)[1].split('"', 1)[0].split(' ')
if len(rows) != 21 or rows[:2] != ['BCDEabcddc', 'c'] or rows[3][9] != 'D':
    raise ValueError('unexpected unique.Make graph')
known = {'A'}
for index, row in enumerate(rows):
    if chr(65 + index) not in known or not 1 <= len(row) <= 50:
        raise ValueError(f'unreachable or oversized unique dictionary {index}')
    for tag in row:
        if 'A' <= tag <= 'U':
            known.add(tag)
        elif not 'a' <= tag <= 'r':
            raise ValueError(f'invalid unique type index {tag}')
prove('''
(declare-const size (_ BitVec 64))
(declare-const off (_ BitVec 64))
(declare-const words (_ BitVec 64))
(declare-const j (_ BitVec 64))
(assert (bvuge size (_ bv400 64)))
(assert (bvule words (_ bv50 64)))
(assert (bvule off (bvsub size (bvshl words (_ bv3 64)))))
(assert (bvult j words))
(define-fun last () (_ BitVec 64) (bvadd off (bvshl j (_ bv3 64)) (_ bv7 64)))
''', '(or (bvult last off) (bvuge last size))')
print('PASS unique.Make dictionary reachability, tag indices and Z3 slot bounds')

source = ''.join(oci.split('+fn go_types(', 1)[1].split('+}', 1)[0].split())
require('while arg <= code.len-12')
require('if offset >= 62 { break; }')
require('expected = offset+2; arg += 12;')
require('(expected >= 0 && offset != expected)')
# A nonnegative STP displacement advances by two 8-byte words without
# crossing the signed imm7 boundary; the triple reads exactly 12 bytes.
prove('''
(declare-const size (_ BitVec 64))
(declare-const arg (_ BitVec 64))
(declare-const off (_ BitVec 7))
(assert (bvuge size (_ bv20 64)))
(assert (bvule arg (bvsub size (_ bv12 64))))
(assert (bvult off (_ bv62 7)))
(define-fun next () (_ BitVec 64) (bvadd arg (_ bv12 64)))
(define-fun disp () (_ BitVec 7) (bvadd off (_ bv2 7)))
''', '''(or (bvule next arg) (bvugt next size) (bvsle disp off)
            (bvslt disp (_ bv0 7)))''')
print('PASS Z3 variadic string instruction and STP displacement bounds')

# Load consumes two address pairs; LoadOrStore/Swap consume four. The
# scanner has advanced past BL, so the last ADD must end before at-4.
source = ''.join(oci.split('+fn go_map_strings(', 1)[1].split('+}', 1)[0].split())
require('var key = at-36;')
require('if dest == load { key = at-20; }')
require('if key >= lo && (dest == load || dest == store || dest == swap)')
require('go_arg_addr(code,text,key,2)')
require('go_arg_addr(code,text,key+8,3)')
require('dest == load || (go_arg_addr(code,text,key+16,4) != 0 && go_arg_addr(code,text,key+24,5) != 0)')
require('go_string_headers(image,data,ro,bias,slot,1,budget)')
prove('''
(declare-const lo (_ BitVec 64))
(declare-const at (_ BitVec 64))
(declare-const load Bool)
(declare-const pair (_ BitVec 64))
(assert (bvsge lo (_ bv0 64)))
(assert (bvsge at lo))
(define-fun key () (_ BitVec 64) (bvsub at (ite load (_ bv20 64) (_ bv36 64))))
(assert (bvsge key lo))
(assert (bvult pair (ite load (_ bv2 64) (_ bv4 64))))
(define-fun pos () (_ BitVec 64) (bvadd key (bvshl pair (_ bv3 64))))
''', '''(or (bvult pos lo) (bvuge (bvadd pos (_ bv7 64)) (bvsub at (_ bv4 64))))''')
print('PASS Z3 sync.Map argument pairs within function and before BL')

# A uint16 key uses a two-byte stride, but its string value occupies 16
# bytes. Only the latter array is passed to the header relocator.
require('if call-begin >= 48')
require('go_string_headers(image,data,ro,bias,values,n,budget)')
require('var n = ((cmp >> 10) & 4095) as i64')
source = ''.join(oci.split('+fn go_u16_strings(', 1)[1].split('+}', 1)[0].split())
require('read_le32(code,call-40) != 0x8b010462')
require('read_le32(code,call-28) != 0x8b011063')
require('return go_arg_addr(code,text,call-36,3)')
source = ''.join(oci.split('+fn go_string_headers(', 1)[1].split('+}', 1)[0].split())
require('n*16 > data.len')
require('slot-ro > ((data.len-n*16) as u64)')
prove('''
(declare-const size (_ BitVec 64))
(declare-const start (_ BitVec 64))
(declare-const n (_ BitVec 64))
(declare-const i (_ BitVec 64))
(assert (bvule n (_ bv4095 64)))
(assert (bvult i n))
(define-fun span () (_ BitVec 64) (bvshl n (_ bv4 64)))
(assert (bvule span size))
(assert (bvule start (bvsub size span)))
(define-fun last () (_ BitVec 64) (bvadd start (bvshl i (_ bv4 64)) (_ bv15 64)))
''', '(or (bvult last start) (bvuge last size))')
print('PASS Z3 map[uint16]string indexed value header bounds')
