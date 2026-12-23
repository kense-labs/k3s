import std;
import src.interfaces.k8s_proto;

fn main() {
    for i in 505 {
        let mid = i as! i32;
        let start = k8s_proto::message_start(mid);
        let end = k8s_proto::message_end(mid);
        print("range ", start, " ", end);
        for j in end - start {
            let r = k8s_proto::field_row(start + (j as! i32));
            let f = k8s_proto::lookup_field(mid, r.fnum);
            assert(f.name == r.name && f.kind == r.kind && f.sub == r.sub && f.rep == r.rep && f.omit == r.omit);
            let flags = (if r.rep { 1 } else { 0 }) + (if r.omit { 2 } else { 0 });
            print("field ", r.fnum, " ", r.name, " ", r.kind, " ", r.sub, " ", flags);
        }
    }
    let disrupted = k8s_proto::lookup_field(124, 2);
    assert(disrupted.name == "disruptedPods" && disrupted.kind == 19);
}
