"""Z3 checks for storage rounding, watch merge, Pod filtering and node capacity."""
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1] / "src/interfaces"


def check(script, expected="unsat"):
    run = subprocess.run(["z3", "-in"], input=script + "\n(check-sat)\n",
                         capture_output=True, text=True, timeout=15)
    if run.returncode or run.stdout.strip() != expected:
        raise RuntimeError(run.stdout + run.stderr)


def require(source, expression):
    if "".join(expression.split()) not in "".join(source.split()):
        raise ValueError("review proof against changed code: " + expression)


def storage():
    # Assume a positive, parsed i64. Prove both rejection above the byte
    # limit and minimality of the reported MiB count on every accepted input.
    source = (ROOT/"enterprise_router.k").read_text().split("fn storage_mib(",1)[1].split("\n}",1)[0]
    require(source, "if !ok || value <= 0 { return 0; }")
    require(source, "let scale: i64 = if unit.len == 0 { 1 }")
    require(source, "if value > 9223372036854775807 / scale { return 0; }"
                    "return 1 + (value * scale - 1) / 1048576;")
    scales = [(s, 1024**i) for i,s in enumerate(("Ki","Mi","Gi","Ti"),1)]
    scales += [(s, 1000**i) for i,s in enumerate(("k","M","G","T"),1)]
    if re.findall(r'unit == "(\w+)" \{ (\d+) \}', source) != [(s,str(n)) for s,n in scales]:
        raise ValueError("storage units changed")
    for unit, scale in [("",1), *scales]:
        model = f"""
(set-logic QF_LIA)
(declare-const v Int)
(define-fun limit () Int 9223372036854775807)
(assert (and (<= 1 v) (<= v limit)))
(define-fun bytes () Int (* v {scale}))
(define-fun accept () Bool (<= v (div limit {scale})))
(define-fun mib () Int (+ 1 (div (- bytes 1) 1048576)))
(assert (or (distinct accept (<= bytes limit))
            (and accept (or (> mib limit) (< (* mib 1048576) bytes)
                            (>= (* (- mib 1) 1048576) bytes)))))
"""
        check(model)
        if unit == "":
            check(model.replace("(- bytes 1)", "bytes"), "sat")
        if unit == "Gi":
            check(model.replace("(<= v (div limit", "(< v (div limit"), "sat")


def filter_step():
    # Every unprocessed row is still original. At each step, a match must
    # append exactly the current row after the preserved prefix. At i=0 the
    # prefix is empty. At i=n this gives the stable subsequence of all matches.
    source = (ROOT/"k8s_router.k").read_text().split("let watch_path =",1)[1].split("fn ",1)[0]
    require(source, "var kept: i64 = 0; for i in items.len {"
                    "if !matches_pod_fields(items[i],fields[..]) || "
                    "!matches_label_selector(items[i].labels_json[..],lsel[..]) { continue; }")
    require(source, "if kept != i { items[kept] = items[i]; } kept += 1;")
    for formatter in ("format_pod_list","format_pods_table"):
        require(source, formatter+"(items[..kept],")
    model = """
(set-logic QF_AUFLIA)
(declare-const a (Array Int Int))
(declare-const n Int)
(declare-const i Int)
(declare-const k Int)
(declare-const j Int)
(declare-const matched Bool)
(assert (and (<= 0 k) (<= k i) (< i n) (<= n 9223372036854775807) (<= 0 j) (< j n)))
(define-fun next () Int (ite matched (+ k 1) k))
(define-fun b () (Array Int Int) (ite (and matched (distinct k i)) (store a k (select a i)) a))
(assert (or (> next (+ i 1)) (distinct (- next k) (ite matched 1 0))
            (and (or (< j k) (> j i)) (distinct (select b j) (select a j)))
            (and matched (distinct (select b k) (select a i)))))
"""
    check(model)
    check(model.replace("(store a k", "(store a i"), "sat")
    check(model.replace("(+ k 1)", "(+ k 2)"), "sat")


def node_capacity():
    # SQLite serializes writers. Model one binding in each order, including
    # a scheduler snapshot taken before the DaemonSet claimed the last slot.
    src = ROOT.parent
    api = (src/"application/apiserver_service.k").read_text()
    create = api.split("fn cmd_create_pod_ext(",1)[1].split("\n}",1)[0]
    require((src.parent/"vendor/kboot-orm/kboot_orm.k").read_text(),
            'fn db_begin(db: const Db&) -> kboot_ddd::DomainError { return db_exec(db, "BEGIN IMMEDIATE;"); }')
    require(create, "let load, count_err = qry_count_node_pods(db,target_node);"
                    "if kboot_ddd::is_err(count_err) { return count_err; }"
                    "let binding = workload_ctx::pod_schedule(pod,current,load,kboot_ddd::now_ms(),events,corr);"
                    "if kboot_ddd::is_err(binding) { return binding; }")
    if not create.index("db_begin(db)") < create.index("qry_count_node_pods") < create.index("INSERT INTO k3s_pods"):
        raise ValueError("DaemonSet binding must read capacity inside the write transaction")
    require((src/"domain/workload_ctx.k").read_text(),
            "let ns_ok = cluster_ctx::spec_node_schedulable(node, active_pods_on_node, now_ms);"
            "if !ns_ok.satisfied { return kboot_ddd::err_invariant(\"node_unschedulable\", ns_ok.reason[..]); }")
    require((src/"domain/cluster_ctx.k").read_text(),
            'if active_pods >= node.capacity_pods { return kboot_ddd::spec_fail("node pod capacity exhausted"); }')
    count = "SELECT COUNT(*) FROM k3s_pods WHERE node_name = ? AND deletion_timestamp_ms = 0 AND phase != 'Succeeded' AND phase != 'Failed'"
    require(api, count)
    require((src/"application/scheduler_service.k").read_text(),
            "n.capacity_pods > (" + count.replace("?", "?1") + ")")
    model = """
(set-logic QF_LIA)
(declare-const capacity Int)
(declare-const initial Int)
(declare-const first_ok Bool)
(declare-const second_ok Bool)
(assert (and (<= 0 initial) (<= initial capacity)))
(define-fun after () Int (ite (and first_ok (< initial capacity)) (+ initial 1) initial))
(define-fun final () Int (ite (and second_ok (< after capacity)) (+ after 1) after))
(assert (or (> final capacity) (< final initial)
            (and (not first_ok) (distinct after initial))
            (and (not second_ok) (distinct final after))
            (and first_ok second_ok (< initial capacity) (= final initial))))
"""
    check(model)
    check(model.replace("(< after capacity)", "(< initial capacity)"), "sat")
    check(model.replace("(< initial capacity)", "(<= initial capacity)"), "sat")
    check(model.replace("and second_ok", "and true"), "sat")



def watch_merge():
    # For two already sorted unique inventories prove each comparison consumes
    # the correct head(s), stays in bounds, and strictly decreases remaining work.
    router = (ROOT/"k8s_router.k").read_text()
    body = router.split("fn watch_delta(",1)[1].split("fn dispatch(",1)[0]
    require(body,"let order = if i == old.rows.len { 1 } else if j == fresh.rows.len { -1 } "
                 "else { watch_order(old.rows[i],fresh.rows[j]) };")
    require(body,"if order < 0 || (order == 0 && old.rows[i].uid[..] != fresh.rows[j].uid[..]) {"
                 'let a = old.rows[i]; watch_event("DELETED",old.data[a.start..a.end],rv,out); i += 1;')
    require(body,'if order > 0 { watch_event("ADDED",obj,rv,out); } else { let a = old.rows[i];'
                 'if old.data[a.start..a.end] != obj { watch_event("MODIFIED",obj,rv,out); }'
                 'i += 1; } j += 1;')
    model = """
(set-logic QF_LIA)
(declare-const a Int)
(declare-const b Int)
(declare-const x Int)
(declare-const y Int)
(declare-const same Bool)
(declare-const changed Bool)
(assert (and (>= a 0) (>= b 0) (> (+ a b) 0)))
(define-fun cmp () Int (ite (= a 0) 1 (ite (= b 0) (- 1) (- x y))))
(define-fun del () Bool (or (< cmp 0) (and (= cmp 0) (not same))))
(define-fun add () Bool (and (not del) (> cmp 0)))
(define-fun modify () Bool (and (not del) (not add) changed))
(define-fun ra () Int (ite add a (- a 1)))
(define-fun rb () Int (ite del b (- b 1)))
(define-fun pair () Bool (and (> a 0) (> b 0) (= x y) same))
(assert (or (< ra 0) (< rb 0) (>= (+ ra rb) (+ a b))
            (distinct del (and (> a 0) (or (= b 0) (< x y) (and (= x y) (not same)))))
            (distinct add (and (> b 0) (or (= a 0) (< y x))))
            (distinct modify (and pair changed))
            (distinct pair (and (< ra a) (< rb b)))))
"""
    check(model)
    check(model.replace("(and (= cmp 0) (not same))","false"),"sat")
    check(model.replace("(ite del b (- b 1))","(- b 1)"),"sat")
    check(model.replace("(not add) changed","(not add)"),"sat")


def gc_lower_bound():
    """With BINARY ordering, rank is the first ID >= the sandbox Pod UID."""
    source = (ROOT.parent/"application/kubelet_service.k").read_text()
    body = source.split("fn read_gc_ids(",1)[1].split("fn sync_node_at(",1)[0]
    require(body,"SELECT id FROM k3s_pods WHERE node_name=? ORDER BY id COLLATE BINARY")
    require(body,"return rc == kboot_orm::SQLITE_DONE;")
    require(body,"if !read_gc_ids(db,node_name,live) { return 0; }")
    require(body,"var lo: i64 = 0; var hi = live.len; while lo < hi {"
                 "let mid = lo + (hi-lo)/2;"
                 "if compare(live[mid][..],uids[i][..]) < 0 { lo = mid+1; } else { hi = mid; } }")
    require(body,"if (lo == live.len || live[lo][..] != uids[i][..]) && cri_runtime::remove_sandbox")
    model = """
(set-logic QF_LIA)
(declare-const n Int)
(declare-const lo Int)
(declare-const hi Int)
(declare-const rank Int)
(assert (and (<= 0 lo rank hi n 9223372036854775807) (< lo hi)))
(define-fun mid () Int (+ lo (div (- hi lo) 2)))
(define-fun left () Int (ite (< mid rank) (+ mid 1) lo))
(define-fun right () Int (ite (< mid rank) hi mid))
(assert (not (and (<= lo mid) (< mid hi)
                  (<= lo left rank right hi)
                  (< (- right left) (- hi lo)))))
"""
    check(model)
    check(model.replace("(+ mid 1)","mid"),"sat")
    check(model.replace("hi mid)","hi (- mid 1))"),"sat")
    check(model.replace("(< mid rank)","(<= mid rank)"),"sat")


if __name__ == "__main__":
    gc_lower_bound()
    print("PASS orphan collection lower-bound invariant and strict progress, 3 counterexamples")
    watch_merge()
    print("PASS ordered watch merge, UID replacement and progress, 3 counterexamples")
    storage()
    filter_step()
    print("PASS PVC quantity bounds and MiB rounding for 9 scales, stable Pod compaction step, 4 counterexamples")
    node_capacity()
    print("PASS serialized scheduler and DaemonSet capacity checks, 3 counterexamples")
