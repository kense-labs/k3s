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


def dynamic_arena():
    # The grant uses zero to select a default. Check the entire valid range.
    patch = (ROOT.parents[1]/".github/runtime/knix-linux-time.patch").read_text()
    require(patch, "if machine == knix_elf::X86_64 && plan.interpreter_base != 0 &&")
    require(patch, "net_cfg.pod.id.len > 0 && scheduling.mem_limit_mb == 0")
    require(patch, "effective.mem_limit_mb = 128;")
    require(patch, "knix_limit_calls::arena_bytes(effective)")
    require(patch, "machine, effective, credentials")
    model = """
(declare-const pod Bool)
(declare-const dynamic Bool)
(declare-const x86 Bool)
(declare-const mb Int)
(assert (<= 0 mb 256))
(define-fun effective () Int (ite (and x86 dynamic pod (= mb 0)) 128 mb))
(define-fun arena () Int (ite (= effective 0) 64 effective))
(assert (or (not (<= 1 arena 256))
            (and (> mb 0) (distinct arena mb))
            (and (= mb 0) (distinct arena (ite (and pod dynamic x86) 128 64)))))
"""
    check(model)
    check(model.replace("pod (= mb 0)", "pod true"), "sat")
    check(model.replace("x86 dynamic pod", "x86 pod"), "sat")
    check(model.replace("x86 dynamic pod", "dynamic pod"), "sat")


def udp_payload():
    # Inductive step over load_iov output. Start with off=0. Only accepted
    # spans can increase the length. Check the full unsigned 64-bit domain.
    patch = (ROOT.parents[1]/".github/runtime/knix-linux-family.patch").read_text()
    require(patch, "if span.size > ((65507 - off) as u64) { return true, knix_abi::ERR_MSGSIZE; }")
    require(patch, "buf.resize(off + (span.size as i64), 0);")
    model = """
(declare-const off Int)
(declare-const size Int)
(assert (<= 0 off 65507))
(assert (<= 0 size 18446744073709551615))
(define-fun accept () Bool (<= size (- 65507 off)))
(define-fun end () Int (+ off size))
(assert (or (distinct accept (<= (+ off size) 65507))
            (and accept (or (< end off) (> end 65507) (distinct (- end off) size)))))
"""
    check(model)
    check(model.replace("(- 65507 off)", "65507"), "sat")
    check(model.replace("(<= size", "(< size"), "sat")
    check(model.replace("end () Int (+ off size)", "end () Int size"), "sat")


def socket_family():
    # Model the AF_INET/AF_INET6 branch for supported socket types. A zero
    # result denotes fall-through to h_socket, not successful host allocation.
    patch = (ROOT.parents[1]/".github/runtime/knix-linux-family.patch").read_text()
    require(patch, "+ if pod && dom != AF_INET { return true, knix_abi::ERR_AFNOSUPPORT; }")
    model = """
(declare-const pod Bool)
(declare-const offline Bool)
(declare-const ipv6 Bool)
(define-fun probe ((v6 Bool)) Int
  (ite offline (- 97) (ite (and pod v6) (- 97) 0)))
(define-fun supported () Bool (and (not offline) (or (not ipv6) (not pod))))
(define-fun fallback () Bool (and (= (probe true) (- 97)) (= (probe false) 0)))
(assert (or (distinct supported (= (probe ipv6) 0))
            (distinct fallback (and pod (not offline)))))
"""
    check(model)
    check(model.replace("(and pod v6) (- 97)", "(and pod v6) (- 101)"), "sat")
    check(model.replace("(and pod v6)", "v6"), "sat")
    check(model.replace("ite offline", "ite false"), "sat")


def worker_reply():
    # Validated header, one slot per active job. Prove that all accepted
    # prefixes fit their slot and that publication requires a complete frame.
    patch = (ROOT.parents[1]/".github/runtime/krun-replies.patch").read_text()
    require(patch, "let cap: i64 = 12 + 65536 + 4194304;")
    require(patch, "let start = jslot * cap;")
    require(patch, "if !fits || mlen > 65536 || plen > 4194304 || received > expected")
    require(patch, "else if received < expected")
    require(patch, "aj.reply_len[jslot] = 0;")
    model = """
(declare-const slot Int)
(declare-const msg Int)
(declare-const payload Int)
(declare-const received Int)
(define-fun cap () Int (+ 12 65536 4194304))
(define-fun start () Int (* slot cap))
(define-fun expected () Int (+ 12 msg payload))
(assert (and (<= 0 slot) (< slot 16) (<= 0 msg 65536)
             (<= 0 payload 4194304) (<= 12 received cap)))
(define-fun deliver () Bool (and (not (> received expected)) (not (< received expected))))
(assert (and deliver (or (distinct received expected)
                         (> (+ start expected) (* (+ slot 1) cap)))))
"""
    check(model)
    check(model.replace("(< received expected)", "false"), "sat")
    check(model.replace("(* slot cap)", "(* (+ 1 slot) cap)"), "sat")


def exec_poll():
    # The K process API reports readable stdout/stderr in bits 0/1 and exit
    # in bit 2. Model valid polls only. Kill and error handling are separate.
    patch = (ROOT.parents[1]/".github/runtime/krun-exec.patch").read_text()
    require(patch, "+        if st < 0 || (st & 4) != 0 { break; }")
    model = """
(declare-const stdout Bool)
(declare-const stderr Bool)
(declare-const exited Bool)
(define-fun mask () (_ BitVec 3)
    (bvor (ite stdout #b001 #b000) (ite stderr #b010 #b000) (ite exited #b100 #b000)))
(define-fun wait () Bool (distinct (bvand mask #b100) #b000))
(assert (distinct wait exited))
"""
    check(model)
    check(model.replace("(bvand mask #b100)", "mask"), "sat")
    check(model.replace("(bvand mask #b100)", "(bvand mask #b010)"), "sat")


def pod_name():
    # Model the accepted ASCII label as bytes. SQLite text round-trip and
    # JSON encoding are assumed lossless for this alphabet.
    app = (ROOT.parent/"application/apiserver_service.k").read_text()
    router = (ROOT/"k8s_router.k").read_text()
    require(router, 'if !cluster_ctx::dns_label_valid(cname)')
    require(router, 'annotations[..], "", 0, cname)')
    require((ROOT.parent/"domain/cluster_ctx.k").read_text(), "if s.len == 0 || s.len > 63")
    require((ROOT.parent/"infrastructure/schema.k").read_text(),
            "ADD COLUMN container_name TEXT NOT NULL DEFAULT 'main'")
    select = re.search(r'POD_SELECT_COLS: .*? = "SELECT (.*?) FROM k3s_pods', app)[1].split(", ")
    columns, values = re.search(r'INSERT INTO k3s_pods \((.*?)\) VALUES \((.*?)\)', app).groups()
    slot = columns.split(", ").index("container_name")
    bind = values.split(", ")[:slot+1].count("?")
    require(app, f'sqlite_bind_text(stmt,{bind},container_name)')
    require(app, f'col_str(stmt,{select.index("container_name")},cname)')
    require(app, 'container_name: kboot_ddd::clip(cname[..],63)')
    require(app, 'pod.container_name = kboot_ddd::clip(container_name,63)')
    formatter = (ROOT/"k8s_format.k").read_text().split("fn format_pod(",1)[1].split("fn format_pod_list",1)[0]
    if formatter.count("json::format_string(out,p.container_name[..])") != 2:
        raise ValueError("review spec and status name projection")
    model = """
(declare-const requested String)
(declare-const legacy Bool)
(assert (and (> (str.len requested) 0) (<= (str.len requested) 63)))
(define-fun stored () String (ite legacy "main" requested))
(define-fun spec () String (str.substr stored 0 63))
(define-fun status () String (str.substr stored 0 63))
(assert (or (distinct spec stored) (distinct status spec)))
"""
    check(model)
    check(model.replace("0 63", "0 62"), "sat")
    check(model.replace('status () String (str.substr stored 0 63)', 'status () String "main"'), "sat")


def rbac_names():
    domain = (ROOT.parent/"domain/enterprise_ctx.k").read_text()
    service = (ROOT.parent/"application/enterprise_service.k").read_text()
    require(domain, 'if name.len == 0 || name.len > 63 || name == "." || name == ".." { return false; }')
    require(domain, "let alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');")
    require(domain, "if !alnum && c != '-' && c != '_' && c != '.' && c != ':' { return false; }")
    for cmd in ("cmd_create_role", "cmd_create_role_binding"):
        body = service.split("fn "+cmd+"(",1)[1].split("let meta =",1)[0]
        require(body, "if !enterprise_ctx::rbac_name_valid(name)")
        if cmd.endswith("binding"):
            require(body, "if !enterprise_ctx::rbac_name_valid(role_name) || subject_name.len == 0")
    # Arbitrary byte of an accepted identifier. The model represents the two
    # dot-only comparisons by a Boolean and does not model RBAC permissions.
    model = """
(set-logic QF_LIA)
(declare-const n Int)
(declare-const c Int)
(declare-const dotOnly Bool)
(assert (and (>= n 0) (>= c 0) (<= c 255)))
(define-fun allowed () Bool (or (<= 97 c 122) (<= 65 c 90) (<= 48 c 57)
                              (= c 45) (= c 95) (= c 46) (= c 58)))
(define-fun valid () Bool (and (> n 0) (<= n 63) (not dotOnly) allowed))
(assert (or (and valid (or (> n 63) dotOnly (= c 47) (= c 37) (= c 0) (= c 92)))
            (and (= n 14) (not dotOnly) (= c 58) (not valid))))
"""
    check(model)
    for mutant in (model.replace("(<= n 63)", "(<= n 64)"),
                   model.replace("(= c 58)", "(= c 47)", 1),
                   model.replace("(not dotOnly)", "true", 1)):
        check(mutant, "sat")


def node_address():
    source = (ROOT/"cli.k").read_text()
    require(source, 'configured_ip.len == 0 && cordis_cli::count(inv,F_BIND_ADDR) == 0 && file_exists("/proc/net/route") && find_on_path("ip",ip_tool)')
    require(source, 'if dev.len == 0 || dev == "lo" { continue; }')
    require(source, 'if cidr && (preferred.len == 0 || preferred == host) && tls_pki::parse_ipv4(host,octets[..]) { address.append(host); return true; }')
    require(source, 'let end = min(deadline, clock_ns() + 2000000000);')
    # Model a candidate on a selected default route and the child time budget.
    # Booleans abstract iproute2 output. Assume no i64 clock overflow.
    model = """
(set-logic QF_LIA)
(declare-const now Int)
(declare-const deadline Int)
(declare-const explicit Bool)
(declare-const bound Bool)
(declare-const linuxTool Bool)
(declare-const device Bool)
(declare-const validCIDR Bool)
(declare-const preferred Bool)
(declare-const matches Bool)
(assert (< now deadline))
(define-fun end () Int (ite (< deadline (+ now 2000000000)) deadline (+ now 2000000000)))
(define-fun detect () Bool (and (not explicit) (not bound) linuxTool))
(define-fun selectIP () Bool (and detect device validCIDR (or (not preferred) matches)))
(assert (or (> end deadline) (> (- end now) 2000000000) (<= end now)
            (and selectIP (or explicit bound (not linuxTool) (not device)
                              (not validCIDR) (and preferred (not matches))))))
"""
    check(model)
    for mutant in (model.replace("deadline (+ now 2000000000)))", "(+ now 2000000000) deadline))"),
                   model.replace("(not explicit)", "true"),
                   model.replace("(not preferred)", "true")):
        check(mutant, "sat")


if __name__ == "__main__":
    rbac_names()
    print("PASS bounded RBAC names, path separators and colon support, 3 counterexamples")
    node_address()
    print("PASS node address priority, preferred source and child budget, 3 counterexamples")
    dynamic_arena()
    print("PASS explicit guest memory grants and dynamic x86 Pod default, 3 counterexamples")
    udp_payload()
    print("PASS UDP scatter/gather length bound and exact fit, 3 counterexamples")
    socket_family()
    print("PASS IPv4 pod family probe and offline isolation, 3 counterexamples")
    worker_reply()
    print("PASS worker reply length and slot bounds, 2 counterexamples")
    exec_poll()
    print("PASS ExecSync readiness and exit masks, 2 counterexamples")
    pod_name()
    print("PASS Pod name projection and clipping, 2 counterexamples")
    gc_lower_bound()
    print("PASS orphan collection lower-bound invariant and strict progress, 3 counterexamples")
    watch_merge()
    print("PASS ordered watch merge, UID replacement and progress, 3 counterexamples")
    storage()
    filter_step()
    print("PASS PVC quantity bounds and MiB rounding for 9 scales, stable Pod compaction step, 4 counterexamples")
    node_capacity()
    print("PASS serialized scheduler and DaemonSet capacity checks, 3 counterexamples")
