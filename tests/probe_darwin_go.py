"""Exercise Go 1.27 startup in a stripped, static Linux ARM64 guest after make build."""
import os
from pathlib import Path
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
GUEST = '''package main
var v=37
var p=&v
func main(){println(*p)}'''


RANGE_GUEST = '''package main
import "sync"
var m sync.Map
func main(){m.Range(func(k,v any)bool{return true});println(37)}'''


HASH_GUEST = '''package main
var m=map[any]int{}
func main(){m["key"]=37;println(m["key"])}'''


# Large literals use separate read-only arrays of key and value headers.
TABLE_GUEST = ('package main\nvar m=map[string]string{'
               + ','.join(f'"key{i}":"value{i}"' for i in range(64))
               + '}\nfunc main(){if len(m)==64 && m["key0"]=="value0" && '
                 'm["key37"]=="value37" && m["key63"]=="value63" {println(37)}}')


# Scalar values produce the backward B.LT loop found in the upstream image.
SCALAR_TABLE_GUEST = ('package main\nvar m=map[string]int{'
                      + ','.join(f'"provider{i}":{i+1}' for i in range(83))
                      + '}\nfunc main(){if len(m)==83 && m["provider0"]==1 && '
                        'm["provider82"]==83 {println(m["provider36"])}}')


PAIR_GUEST = '''package main
type pair struct{A,B string}
var m=map[pair]int{}
func main(){k:=pair{"a","b"};m[k]=37;println(m[k])}'''


# A composite-key literal passes &keys[i] to runtime.mapassign, unlike faststr.
PAIR_TABLE_GUEST = ('package main\ntype pair struct{A,B string}\nvar m=map[pair]int{'
                    '{":authority",""}:1,'
                    + ','.join(f'{{"header{i}","value{i}"}}:{i+1}' for i in range(1, 61))
                    + '}\nfunc main(){if len(m)==61 && m[pair{":authority",""}]==1 && '
                      'm[pair{"header60","value60"}]==61 {println(m[pair{"header36","value36"}])}}')


FMT_GUEST = '''package main
import "fmt"
func main(){println(fmt.Sprintf("%s", "37"))}'''


INSERT_GUEST = '''package main
import "slices"
type entry struct{ n int }
func main(){
    a,b,c:=&entry{1},&entry{37},&entry{3}
    s:=make([]*entry,2,3);s[0],s[1]=a,c
    s=slices.Insert(s,1,b)
    if len(s)==3 && s[0]==a && s[2]==c {println(s[1].n)}
}'''


# CoreDNS instantiates Insert with a named slice S distinct from []E.
NAMED_INSERT_GUEST = INSERT_GUEST.replace('func main()', 'type entries []*entry\nfunc main()').replace(
    'make([]*entry', 'make(entries')


# Go 1.27 compiles a dense switch returning strings into indexed headers.
LEVEL_GUEST = '''package main
import "fmt"
//go:noinline
func level(i int8) string {
 switch i {case -1:return "debug";case 0:return "info";case 1:return "warn";case 2:return "error";case 3:return "dpanic";case 4:return "panic";case 5:return "fatal"};return "unknown"
}
func main(){if fmt.Sprintf("%s",level(-1))=="debug" && level(5)=="fatal" && level(6)=="unknown" {println(37)}}'''


# Keep five values live across the calls, forcing stack spills between
# the bounds check and the jump table as in protobuf's unmarshalSeed.
SPILL_GUEST = '''package main
//go:noinline
func step(x int)int{return x+1}
//go:noinline
func choose(x,a,b,c,d,e int) int {
 a+=b;b+=c;c+=d;d+=e;e+=a
 switch x {''' + ''.join(f'case {i}: x=step({i*2});' for i in range(12)) + '''}
 return x+a+b+c+d+e
}
func main(){
 for i:=-1;i<=12;i++ {
  want:=i+32
  if i>=0 && i<12 {want=2*i+33}
  if choose(i,1,2,3,4,5)!=want {panic("bad switch")}
 }
 println(choose(2,1,2,3,4,5))
}'''


# Anonymous interfaces can be reachable through TypeAssert without a static ITab.
ASSERT_GUEST = '''package main
type item struct{ n int }
func (i *item) Reset(){i.n=37}
//go:noinline
func reset(x any) bool {v,ok:=x.(interface{Reset()});if ok {v.Reset()};return ok}
func main(){a:=new(item);if reset(a) && !reset(42){println(a.n)}}'''


# Go 1.27 uses insertion sort for small inputs and pdqsort for larger ones.
SORT_GUEST = '''package main
import "slices"
func main(){
 for _,n:=range []int{7,97}{
  a:=make([]int32,n)
  for i:=range a {a[i]=int32((i*37)%n-48)}
  slices.Sort(a)
  for i,v:=range a {if v!=int32(i-48){panic("sort")}}
 }
 println(37)
}'''


NETIP_GUEST = '''package main
import "net/netip"
func main(){
 a:=netip.IPv6Loopback()
 b:=a.WithZone("en0")
 if !a.Is6() || b.Zone()!="en0" || b==a || b!=a.WithZone("en0") || b.WithZone("")!=a {panic("zone")}
 println(37)
}'''


VARIADIC_GUEST = '''package main
import "fmt"
func main(){
 s:=fmt.Sprintf("%s/%s/%s", "alpha", "bravo", "charlie")
 if s!="alpha/bravo/charlie" {panic("format")}
 println(37)
}'''


SYNC_KEY_GUEST = '''package main
import "sync"
var m sync.Map
func main(){
 v,loaded:=m.LoadOrStore("alpha",37)
 if loaded || v!=37 {panic("insert")}
 m.Store("bravo",38)
 if v,ok:=m.Load("bravo"); !ok || v!=38 {panic("load")}
 println(37)
}'''


# The original table uses generic mapassign; the reverse lookup hashes its values.
REVERSE_TABLE_GUEST = ('package main\nvar names=map[uint16]string{'
                       + ','.join(f'{i}:"status-{i}"' for i in range(31))
                       + '}\nvar codes=map[string]uint16{}\n'
                         'func init(){for k,v:=range names {codes[v]=k}}\n'
                         'func main(){if len(codes)==31 && codes["status-1"]==1 && '
                         'codes["status-30"]==30 {println(37)}}')


# Anchored, unambiguous matches use regexp.doOnePass's opcode switch.
REGEXP_GUEST = '''package main
import "regexp"
func main(){
 r:=regexp.MustCompile(`^([a-z]+):([0-9]+)$`)
 v:=r.FindStringSubmatch("abc:37")
 if len(v)!=3 || v[1]!="abc" || v[2]!="37" || r.MatchString("abc:") {panic("regexp")}
 println(37)
}'''


def run(guest=GUEST):
    with tempfile.TemporaryDirectory(dir=ROOT / 'build') as tmp:
        source = Path(tmp) / 'main.go'
        source.write_text(guest)
        elf = source.with_suffix('.elf')
        subprocess.run(['go', 'build', '-trimpath', '-ldflags=-s -w', '-o', elf, source],
                       env=dict(os.environ, GOOS='linux', GOARCH='arm64', CGO_ENABLED='0'),
                       check=True, timeout=120)
        image = elf.read_bytes()
        if (image[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<HH', image, 16) != (2, 183)
                or b'.debug_info\0' in image or b'.symtab\0' in image):
            raise ValueError('expected stripped ARM64 ET_EXEC')
        result = subprocess.run([ROOT / 'build/runtime/knix', 'run', '--net', 'offline',
                                 '--timeout', '5000', '--', elf], capture_output=True, timeout=12)
        output = (result.stdout + result.stderr).strip()
        print('Stripped Go ARM64 exit', result.returncode, 'output', output[:256])
        if result.returncode != 0 or output != b'37':
            raise SystemExit('expected exit 0 and output 37')


if __name__ == '__main__':
    run()
    run(RANGE_GUEST)
    run(HASH_GUEST)
    run(TABLE_GUEST)
    run(SCALAR_TABLE_GUEST)
    run(PAIR_GUEST)
    run(PAIR_TABLE_GUEST)
    run(FMT_GUEST)
    run(INSERT_GUEST)
    run(NAMED_INSERT_GUEST)
    run(LEVEL_GUEST)
    run(SPILL_GUEST)
    run(ASSERT_GUEST)
    run(SORT_GUEST)
    run(NETIP_GUEST)
    run(VARIADIC_GUEST)
    run(SYNC_KEY_GUEST)
    run(REVERSE_TABLE_GUEST)
    run(REGEXP_GUEST)
