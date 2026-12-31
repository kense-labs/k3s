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
    require(source, "if !paginate_bounds(req.query[..], kept, p_start, p_end, next_cont)")
    for formatter in ("format_pod_list","format_pods_table"):
        require(source, formatter+"(items[p_start..p_end],")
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


def tls_growth():
    """Prove bounded growth for one listener step with up to two accepts."""
    source = (ROOT / "cli.k").read_text()
    listener = source.split("thread_fn accept_https_thread(", 1)[1].split("\n}", 1)[0]
    require(listener, "initial: i64) { let max_w = configured_max_workers(); var pending: i64 = 0; var requested: i64 = initial;")
    require(source, "tls_pool_task(overlay_pool.active, https_fd, sup_fd, tls_ch, grow,")
    require(source, "var target = cluster_ctx::initial_tls_workers(managed);")
    require(source, """if !cluster_ctx::tls_workers_ready(target, count, ready) { fail_tls_pool(); return; }
        if !cluster_ctx::proxy_thread_started(accept_tid) {
            accept_tid = thread_spawn(accept_https_thread, https_fd, sup_fd, ch, grow, done, target);""")
    require(source, """if !received || !initialized { fail_tls_pool(); return; }
        ready += 1;""")
    if source.count("thread_spawn(accept_https_thread,") != 1:
        raise ValueError("review TLS startup ordering")
    domain = (ROOT.parent / "domain/cluster_ctx.k").read_text()
    # The builtin proof covers the selector. Bind it to every coroutine
    # and check unique delivery for any two distinct worker indices.
    worker = source.split("thread_fn tls_os_worker_thread(", 1)[1].split("\n}", 1)[0]
    require(worker, """let first, received = channel::recv_async<i64>(ch).join();
        if !received { return; }
        serve_tls_lanes(ch, done, sctx, wdb, copy(srv_der), copy(srv_key), copy(ca_der), copy(extra_chain_der), copy(prev_ca_der), first);""")
    fanout = source.split("fn serve_tls_lanes(", 1)[1].split("\n}", 1)[0]
    if source.count("serve_tls_lanes(") != 2 or "tls_worker_task_mt(" in worker:
        raise ValueError("review TLS activation boundary")
    require(fanout, """first: i64) {
        task_scope(""")
    require(fanout, """) { sc =>
        sc.join();
    }""")
    lanes = re.findall(r"tls_worker_task_mt\([^()]*cluster_ctx::tls_activation_fd\(first, (\d+)\)\)", fanout)
    if lanes != list("01234567") or fanout.count("tls_worker_task_mt(") != 8:
        raise ValueError("review TLS activation fanout")
    dispatch = source.split("async fn tls_worker_task_mt(", 1)[1].split("\n}", 1)[0]
    require(dispatch, """var fd = initial_fd;
        loop {
            if fd <= 0 {
                if is_cancelled() { break; }
                let next, ok = await channel::recv_async<i64>(ch);
                if !ok { break; }
                fd = next;
            }
            await handle_tls_connection(fd, sctx, db, srv_der, srv_key, ca_der, extra_chain_der, prev_ca_der);
            fd = -1;
            let _ = channel::try_send<i64>(done, 1);
            trim_worker_conn(db, sctx.krun.socket_path.len > 0);
        }""")
    activation = """
(set-logic QF_LIA)
(declare-const first Int)
(declare-const a Int)
(declare-const b Int)
(assert (and (> first 0) (<= 0 a) (< a 8) (<= 0 b) (< b 8) (distinct a b)))
(define-fun chosen ((i Int)) Int (ite (= i 0) first (- 1)))
(assert (or (not (= (chosen 0) first)) (and (> (chosen a) 0) (> (chosen b) 0))))
"""
    check(activation)
    check(activation.replace("(= i 0)", "(<= i 1)"), "sat")
    check(activation.replace("(= i 0)", "(= i 1)"), "sat")
    initial = domain.split("fn initial_tls_workers(managed: bool)", 1)[1].split("{", 1)[1].split("\n}", 1)[0]
    if "".join(initial.split()) != "ifmanaged{return16;}return2;":
        raise ValueError("review TLS initial worker selection")
    network = (ROOT.parent / "infrastructure/net_services.k").read_text()
    require(network, "dialers: i64[8] = [-1; 8],")
    require(network, "for i in 8 { var dbw: u8[>..] = []; dbw.append(db_path);")
    base = """
(set-logic QF_LIA)
(declare-const managed Bool)
(declare-const pending Int)
(define-fun start () Int (ite managed 16 2))
(assert (or (< start 2) (> start 16)
            (and managed (or (> (+ start 8) 34) (and (< start 16) (< start pending))))
            (and (not managed) (not (= start 2)))))
"""
    check(base)
    check(base.replace("managed 16 2", "managed 15 2"), "sat")
    check(base.replace("managed 16 2", "managed 16 3"), "sat")
    require(source, "fn configured_max_workers() -> i64 {")
    require(source, "if ok && v >= 1 { return if v > 64 { 64 } else { v }; }")
    require(listener, """if requested < max_w && requested < pending {
        let target = if pending > max_w { max_w } else { pending };
        if channel::try_send<i64>(grow, target) == 1 { requested = target; }
    }""")
    require(source, "let grow = channel::open<i64>(64);")
    require(source, "var workers: i64[>..] = [];")
    require(source, "while count < target && count < max_w && !is_cancelled() {")
    if listener.count("pending += 1;") != 2:
        raise ValueError("review the listener count")
    # At most one request per increase across any configured max_w in [1, 64].
    # Even if the manager has not yet consumed any requests, an increase always
    # has a free slot in the 64-entry grow channel.
    model = """
(set-logic QF_LIA)
(declare-const max_w Int)
(declare-const requested Int)
(declare-const queued Int)
(declare-const pending Int)
(assert (and (<= 1 max_w) (<= max_w 64)
             (<= 1 requested) (<= requested max_w) (>= pending 0)
             (<= 0 queued) (<= queued (- requested 1))))
(define-fun grow () Bool (and (< requested max_w) (< requested pending)))
(define-fun target () Int (ite (> pending max_w) max_w pending))
(define-fun next () Int (ite grow target requested))
(define-fun after () Int (ite grow (+ queued 1) queued))
(assert (or (> next max_w) (> next 64) (< next requested) (> after 64)
            (> after (- next 1)) (and grow (<= next requested))))
"""
    check(model)
    check(model.replace("max_w pending)", "(+ max_w 1) pending)"), "sat")
    check(model.replace("(< requested pending)", "(<= requested pending)"), "sat")
    check(model.replace("(+ queued 1)", "(+ queued 2)"), "sat")


def pool_capacity(source):
    """Model one serialized allocation for every possible static 256-slot active bitmap."""
    require(source, "let ORM_POOL_CAP: i64 = 256;")
    require(source, "var g_orm_pool: SqliteConnSlot[256] = [SqliteConnSlot { .. }; 256];")
    require(source, """for i in ORM_POOL_CAP {
        if !g_orm_pool[i].active {""")
    require(source, """fn orm_conn_active(db_h: u64) -> bool {
        if db_h == 0 || db_h > (ORM_POOL_CAP as u64) { return false; }
        return g_orm_pool[(db_h - 1) as i64].active;
    }""")
    if source.count("for i in ORM_POOL_CAP {") < 2:
        raise ValueError("review SQLite and PostgreSQL pool allocation")
    # Model the fixed-capacity first-free scan for all 256 slots.
    cap = 256
    active = [f"a{i}" for i in range(cap)]
    scan = "(- 1)"
    for i in reversed(range(cap)):
        scan = f"(ite (not a{i}) {i} {scan})"
    model = "(set-logic QF_LIA)\n" + "".join(f"(declare-const a{i} Bool)\n" for i in range(cap))
    model += f"""
(define-fun slot () Int {scan})
(define-fun full () Bool (and {' '.join(active)}))
(define-fun collision () Bool (or {' '.join(f'(and (= slot {i}) a{i})' for i in range(cap))}))
(assert (or (not (= (< slot 0) full)) collision
            (and (>= slot 0) (>= slot {cap}))))
"""
    check(model)
    check(model.replace("(not a0)", "a0"), "sat")
    check(model.replace("(- 1)", str(cap)), "sat")
    check(model.replace(f"(not a{cap - 1}) {cap - 1}", f"false {cap - 1}"), "sat")


def node_capacity():
    # SQLite serializes writers. Model one binding in each order, including
    # a scheduler snapshot taken before the DaemonSet claimed the last slot.
    src = ROOT.parent
    api = (src/"application/apiserver_service.k").read_text()
    create = api.split("fn cmd_create_pod_ext(",1)[1].split("\n}",1)[0]
    import os
    k_home = Path(os.environ.get("K_HOME", str(Path.home() / ".klang")))
    orm_path = None
    for line in (src.parent / "k.lock").read_text().splitlines():
        parts = line.split("\t")
        if len(parts) >= 5 and parts[0] == "git" and parts[1] == "kboot_orm":
            repo = parts[2].replace("https://", "")
            orm_path = k_home / "pkg" / repo / parts[4][:12] / "kboot_orm.k"
            break
    if orm_path is None or not orm_path.is_file():
        for fallback in (src.parent.parent / "kboot-orm" / "kboot_orm.k",
                         src.parent.parent / "kboot/packages/kboot-orm/kboot_orm.k"):
            if fallback.is_file():
                orm_path = fallback
                break
    if orm_path is None or not orm_path.is_file():
        raise ValueError(f"locked kboot_orm source not found in K_HOME ({orm_path}) or sibling kboot-orm")
    orm_src = orm_path.read_text()
    pool_capacity(orm_src)
    print('PASS connection pool allocation bounds, exhaustion and collision freedom, 3 counterexamples')
    require(orm_src, 'let beg = "BEGIN IMMEDIATE;\\0";')
    require(orm_src, 'fn db_begin(db: const Db&) -> kboot_ddd::DomainError { if sqlite_tx_begin_raw(db.handle) != SQLITE_OK {')
    require(create, "let load, count_err = qry_count_node_pods(db,target_node);"
                    "if kboot_ddd::is_err(count_err) { return count_err; }"
                    "let binding = workload_ctx::pod_schedule(pod,current,load,kboot_ddd::now_ms(),events,corr,daemonset_version != 0);"
                    "if kboot_ddd::is_err(binding) { return binding; }")
    schema_src = (src/"infrastructure/schema.k").read_text()
    require(schema_src, "fn tx_begin(db: const kboot_orm::Db&) -> bool, kboot_ddd::DomainError {"
                        "if db.driver[..] == \"postgres\" || kboot_orm::orm_in_autocommit(db.handle) {"
                        "return true, kboot_orm::db_begin(db);")
    if not create.index("tx_begin(db)") < create.index("qry_count_node_pods") < create.index("INSERT INTO k3s_pods"):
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
    patch = (ROOT.parents[2]/"knix/src/application/run.k").read_text()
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
    patch = (ROOT.parents[2]/"knix/src/application/linux_net.k").read_text()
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
    patch = (ROOT.parents[2]/"knix/src/application/linux_net.k").read_text()
    require(patch, "if pod && dom != AF_INET { return true, knix_abi::ERR_AFNOSUPPORT; }")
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
    patch = (ROOT.parents[2]/"krun/src/adapters/cri_transport.k").read_text()
    require(patch, "let ASYNC_REPLY_CAP: i64 = 16777216;")
    require(patch, "let cap: i64 = if use_exec { ASYNC_REPLY_CAP } else { ASYNC_SMALL_CAP };")
    require(patch, "let start = jslot * cap;")
    require(patch, "if !fits || mlen > 65536 || plen > (cap - 12) || received > expected")
    require(patch, "else if received < expected")
    require(patch, "aj.reply_len[jslot] = 0;")
    model = """
(declare-const slot Int)
(declare-const msg Int)
(declare-const payload Int)
(declare-const received Int)
(define-fun cap () Int 16777216)
(define-fun start () Int (* slot cap))
(define-fun expected () Int (+ 12 msg payload))
(assert (and (<= 0 slot) (< slot 16) (<= 0 msg 65536)
             (<= 0 payload (- cap 12)) (<= 12 received cap)))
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
    patch = (ROOT.parents[2]/"krun/src/infrastructure/posix.k").read_text()
    capture = patch.split("fn run_capture(", 1)[1].split("\n}", 1)[0]
    require(capture, """let done = if is_windows() {
        let _ = c_proc_wait_io(id, wait_ms);
        var native_code: i32 = 0;
        c_proc_poll_exit(id, native_code) != 0
    } else {
        let st = proc_poll(id, wait_ms);
        st < 0 || (st & 4) != 0
    };""")
    require(capture, "if done { break; }")
    if not (capture.index("let done =") < capture.index("proc_read_out(id,") <
            capture.index("proc_read_err(id,") < capture.index("if done { break; }")):
        raise ValueError("ExecSync must drain both streams before exit")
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
    require(router, 'annotations[..], req_node_uid[..], 0, cname)')
    require((ROOT.parent/"domain/cluster_ctx.k").read_text(), "if s.len == 0 || s.len > 63")
    require((ROOT.parent/"infrastructure/schema.k").read_text(),
            'ensure_column(db, "k3s_pods", "container_name", "TEXT NOT NULL DEFAULT \'main\'")')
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
    require(source, 'configured_ip.len == 0 && file_exists("/proc/net/route") && find_on_path("ip",ip_tool)')
    require(source, 'if !detect_node_ip(ip_tool[..],configured_ip) && kcli::resolved_count(inv,F_BIND_ADDR) == 0 {')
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


def raft_quorum_safety():
    raft = (ROOT.parent/"application/raft_cluster.k").read_text()
    require(raft, "if n_voters <= 1 { return 1; }")
    require(raft, "return (n_voters / 2) + 1;")
    require(raft, """
    let quorum_ok = raft_ctx::has_write_quorum(peers.len, acks);
    if !quorum_ok {
    """)
    require(raft, """
        if load_meta(data_dir, final_meta) && final_meta.enabled && final_meta.role[..] == "leader" &&
           final_meta.term == m.term && final_meta.commit_index == prev_index &&
           (final_meta.peers_csv[..] == m.peers_csv[..] || final_meta.peers_csv[..] == disk_peers_csv[..]) &&
           raft_ctx::commit_advance_allowed(quorum_ok, final_meta.commit_index, target_index) {
    """)
    require(raft, """
        let proof = ConfirmedRound { through: through, meta: final_meta, sent_image: send_snap };
        return channel::try_send<ConfirmedRound>(g_round,proof) == 1;
    """)
    require(raft, """
        if !send_snap && raft_ctx::covered_by_round(ticket,prior.through,m.term,prior.meta.term,
             m.commit_index,prior.meta.commit_index,same_group,send_snap,prior.sent_image) {
            return channel::try_send<ConfirmedRound>(g_round,prior) == 1;
        }
    """)
    require(raft, "if !load_meta(data_dir, m) || !m.enabled || m.role[..] != " + '"leader" { return false; }')
    require(raft, "let through = round_ticket(false);")
    if raft.count("channel::try_send<ConfirmedRound>") != 2:
        raise ValueError("unexpected Raft confirmation publisher")
    domain = (ROOT.parent/"domain/raft_ctx.k").read_text()
    require(domain, "if voters <= 0 || acks <= 0 || acks > voters { return false; }"
                    "return voters - acks < acks;")
    # The overflow-safe production predicate must coincide with the original
    # quorum threshold for every legal vote count and reject malformed counts.
    equivalence = """
(set-logic QF_LIA)
(declare-const n Int)
(declare-const a Int)
(define-fun actual () Bool (and (> n 0) (> a 0) (<= a n) (< (- n a) a)))
(define-fun expected () Bool (and (> n 0) (<= a n) (>= a (+ (div n 2) 1))))
(assert (distinct actual expected))
"""
    check(equivalence)
    check(equivalence.replace("(< (- n a) a)", "(<= (- n a) a)"), "sat")
    check(equivalence.replace("(<= a n)", "true", 1), "sat")
    # For any cluster size N >= 1, any two quorums of size >= (N div 2) + 1 strictly overlap (q1 + q2 > N).
    model = """
(set-logic QF_LIA)
(declare-const n Int)
(declare-const q1 Int)
(declare-const q2 Int)
(assert (>= n 1))
(define-fun qsize () Int (ite (<= n 1) 1 (+ (div n 2) 1)))
(assert (and (>= q1 qsize) (<= q1 n) (>= q2 qsize) (<= q2 n)))
(assert (<= (+ q1 q2) n))
"""
    check(model)
    check(model.replace("(+ (div n 2) 1)", "(div n 2)"), "sat")
    check(model.replace("(<= n 1)", "(<= n 2)"), "sat")


def round_coverage():
    model = """
(set-logic QF_LIA)
(declare-const n Int)
(declare-const a Int)
(declare-const ticket Int)
(declare-const cutoff Int)
(declare-const stable Bool)
(declare-const image Bool)
(declare-const write Bool)
(assert (and (> n 0) (>= a 0) (<= a n) (> ticket 0)))
(define-fun publish () Bool (< (- n a) a))
(define-fun accept () Bool (and publish stable (<= ticket cutoff) (or image (not write))))
(assert (and accept (or (<= (* 2 a) n) (not stable) (> ticket cutoff) (and write (not image)))))
"""
    check(model)
    for guard in ("(< (- n a) a)", "stable", "(<= ticket cutoff)", "(or image (not write))"):
        check(model.replace("and publish stable", "and publish true") if guard == "stable"
              else model.replace(guard, "true", 1), "sat")


def pvc_ack_batch():
    source = (ROOT.parent/"application/controller_service.k").read_text()
    body = source.split("fn reclaim_pvcs(", 1)[1].split("\n}", 1)[0]
    require(body, """if stat_kind(path[..],false) == 0 { done.push(uid[..]); }
        else if path.len > 1023 {
            if remove_volume_tree(path[..]) { done.push(uid[..]); }
        } else {
            batch.push(path[..]);""")
    require(body, 'uid.len != 40 || !starts_with(uid[..],"pvc_")')
    require(body, 'let leaf = str(ns[..],"_",name[..],"_",uid[..]);')
    require(body, 'path[..] != str(base,"/",leaf[..])[..] { continue; }')
    require(source, """if path.len >= 40 && remove_volume_tree(path[..]) {
        let _ = channel::try_send(removed,path[path.len-40..]);
    }""")
    require(source, """if p.len >= 40 && remove_volume_tree(p) { done.push(p[p.len-40..]); }""")
    # Every job is enqueued once before workers start. Model an arbitrary
    # prefix of moves between the queue, four workers and the reply buffer.
    queues = """
(set-logic QF_LIA)
(declare-const size Int)
(declare-const waiting Int)
(declare-const active Int)
(declare-const replies Int)
(declare-const failed Int)
(assert (and (<= 4 size 64) (<= 0 waiting) (<= 1 active 4)
             (<= 0 replies) (<= 0 failed)
             (= size (+ waiting active replies failed))))
(assert (> (+ replies 1) size))
"""
    check(queues)
    check(queues.replace("(+ replies 1)", "(+ replies 2)"), "sat")
    require(body, """let own_tx, begin_err = schema::tx_begin(db);
        if kboot_ddd::is_err(begin_err) { return 0; }
        var committed = false;
        defer { if !committed { schema::tx_rollback(db,own_tx); } }""")
    require(body, """for i in done.len {
        if kboot_orm::sqlite_bind_text(ack,1,done[i][..]) != 0 ||
           kboot_orm::sqlite_step(ack) != kboot_orm::SQLITE_DONE { return 0; }
        if kboot_orm::sqlite_changes(db.handle) == 1 { removed += 1; }
        if kboot_orm::sqlite_reset(ack) != 0 { return 0; }
    }
    if kboot_ddd::is_err(schema::tx_commit(db,own_tx)) { return 0; }
    committed = true;
    return removed;""")
    # Given SQLite atomic commit/rollback, consider an arbitrary distinct UID
    # in a stable queue. Only the first 'eligible' entries are absent on disk.
    model = """
(set-logic QF_LIA)
(declare-const total Int)
(declare-const eligible Int)
(declare-const processed Int)
(declare-const uid Int)
(declare-const success Bool)
(assert (and (<= 0 processed eligible total) (<= 0 uid) (< uid total)))
(define-fun committed () Bool (and success (= processed eligible)))
(define-fun removed () Int (ite committed processed 0))
(assert (or (and (>= uid eligible) (< uid removed))
            (and (not committed) (< uid removed))
            (and committed (< uid eligible) (>= uid removed))))
"""
    check(model)
    check(model.replace("ite committed processed 0", "ite committed processed processed"), "sat")
    check(model.replace("ite committed processed 0", "ite committed total 0"), "sat")
    check(model.replace("ite committed processed 0", "ite committed 0 0"), "sat")


def restore_comparison():
    raft = (ROOT.parent/"application/raft_cluster.k").read_text()
    require(raft, """var pos: i64 = 0;
        while pos < raw.len {
            chunk.clear();
            let n = os_reader::read(id,chunk,65536);
            if n <= 0 || n > raw.len-pos || chunk[..] != raw[pos..pos+n] { return false; }
            pos += n;
        }
        chunk.clear();
        return os_reader::read(id,chunk,1) == 0;""")
    apply = raft.split("fn apply_raw_db_image(", 1)[1].split("\n}", 1)[0]
    require(apply, "if kboot_ddd::is_err(rerr) { return false; }")
    require(apply, "defer schema::bump_write_epoch();")
    require(apply, """if !restore_source_matches(tmp[..],raw) || !chmod(tmp[..],384) || !rename_file(tmp[..],bp[..]) {
        if !write_raft_file_0600(bp[..], raw) { return false; }
    }
    var cp: u8[>..] = [];
    committed_snap_path(data_dir, cp);
    return write_raft_file_0600(cp[..], raw);""")
    require(raft, "ok = decode_raft_image(snap_b64, craw) && apply_raw_db_image(db, data_dir, craw[..]);")
    require(raft, "if !write_file_atomic(path, data) { return false; } return chmod(path, 384);")
    # Model the outcomes of the filesystem primitives, not power loss.
    publish = """
(set-logic QF_UF)
(declare-const restored Bool)
(declare-const matches Bool)
(declare-const mode Bool)
(declare-const moved Bool)
(declare-const fallback Bool)
(declare-const committed Bool)
(define-fun reuse () Bool (and matches mode moved))
(define-fun success () Bool (and restored (or reuse fallback) committed))
(assert (and success (or (not restored) (not committed)
  (and (not fallback) (or (not matches) (not mode) (not moved))))))
"""
    check(publish)
    prelude, model = publish.split("(define-fun reuse", 1)
    for guard in ("restored", "committed", "matches", "mode", "moved", "fallback"):
        check(prelude + "(define-fun reuse" + model.replace(guard, "true", 1), "sat")
    # Induction on the verified prefix. A mismatch at arbitrary offset bad
    # cannot be skipped by any successful short read from a stable file.
    step = """
(set-logic QF_LIA)
(declare-const pos Int)
(declare-const size Int)
(declare-const n Int)
(declare-const bad Int)
(assert (and (<= 0 pos bad) (< bad size) (<= size 9223372036854775807)))
(assert (and (> n 0) (<= n 65536) (<= n (- size pos))))
(assert (not (and (<= pos bad) (< bad (+ pos n)))))
(define-fun next () Int (+ pos n))
(assert (or (<= next pos) (> next size) (< bad next)))
"""
    check(step)
    check(step.replace("(< bad (+ pos n))", "(< bad (- (+ pos n) 1))"), "sat")
    check(step.replace("(> n 0)", "(>= n 0)"), "sat")
    # At the loop exit all size bytes were read. A final read must
    # distinguish EOF from both a trailing byte and an I/O error.
    end = """
(set-logic QF_LIA)
(declare-const remaining Int)
(declare-const error Bool)
(assert (>= remaining 0))
(define-fun result () Int (ite error (- 1) (ite (= remaining 0) 0 1)))
(assert (and (= result 0) (or error (> remaining 0))))
"""
    check(end)
    check(end.replace("(= result 0)", "(<= result 0)"), "sat")
    check(end.replace("(= result 0)", "(>= result 0)"), "sat")


def pod_cidr_disjointness():
    svc = (ROOT.parent/"application/apiserver_service.k").read_text()
    require(svc, "fn allocate_node_pod_cidr(")
    allocator = svc.split("fn allocate_node_pod_cidr(", 1)[1].split("\n}", 1)[0]
    require(allocator, """if req_lo <= hi && lo <= req_hi {
        return kboot_ddd::err_conflict("pod_cidr_in_use", requested);
    }""")
    require(allocator, """let first = lo / 256 - pool_slot;
        let last = hi / 256 - pool_slot;
        var slot = if first < 1 { 1 } else { first };
        while slot <= last && slot <= 254 {
            used[slot] = true;
            slot += 1;
        }""")
    # Arithmetic projection of any stored interval onto the /24 bitmap.
    overlap = """
(set-logic QF_LIA)
(declare-const lo Int)
(declare-const hi Int)
(declare-const pool Int)
(declare-const slot Int)
(assert (and (<= 0 lo hi 4294967295) (<= 1 slot 254) (<= 0 pool 16776960)))
(define-fun start () Int (* 256 (+ pool slot)))
(define-fun marked () Bool (<= (- (div lo 256) pool) slot (- (div hi 256) pool)))
(define-fun intersects () Bool (and (<= lo (+ start 255)) (<= start hi)))
(assert (xor marked intersects))
"""
    check(overlap)
    check(overlap.replace("(div hi 256)", "(div lo 256)"), "sat")
    check(overlap.replace("(+ start 255)", "(+ start 254)"), "sat")
    require(allocator, """for slot in 1..255 {
        if !used[slot] {
            format(out, eff_pfx, slot, ".0/24");
            return kboot_ddd::ok_err();
        }
    }
    return kboot_ddd::err_conflict("pod_cidr_exhausted", eff_pfx);""")
    for dest in ("ac", "alloc_cidr"):
        require(svc, f"""let cidr_err = allocate_node_pod_cidr(db, {dest}, pod_cidr_pfx, req_pod_cidr);
                         if kboot_ddd::is_err(cidr_err) {{ return cidr_err; }}""")
    # Unroll the exact slot range. Zero represents failure, never a subnet.
    # The bitmap is arbitrary, covering every possible prior allocation set.
    slots = range(1, 255)
    declarations = [f"(declare-const used{i} Bool)" for i in slots]
    choices = [f"(define-fun pick{i} () Int (ite used{i} pick{i+1} {i}))"
               for i in reversed(slots)]
    selection = "\n".join(["(set-logic QF_LIA)", *declarations,
                           "(define-fun pick255 () Int 0)", *choices])
    bad = ["(< pick1 0)", "(> pick1 254)"]
    for i in slots:
        bad.append(f"(and (= pick1 {i}) used{i})")
        bad.append(f"(and (not used{i}) (or (= pick1 0) (> pick1 {i})))")
    selection += "\n(assert (or " + " ".join(bad) + "))"
    check(selection)
    check(selection.replace("pick255 () Int 0", "pick255 () Int 254"), "sat")
    check(selection.replace("ite used1 pick2 1", "ite used1 1 pick2"), "sat")
    check(selection.replace("ite used254 pick255 254", "ite used254 pick255 0"), "sat")
    # Distinct /24 slots s1 != s2 in [1..254] under any /16 prefix (p0, p1) yield strictly disjoint IPv4 intervals.
    model = """
(set-logic QF_LIA)
(declare-const p0 Int)
(declare-const p1 Int)
(declare-const s1 Int)
(declare-const s2 Int)
(declare-const h1 Int)
(declare-const h2 Int)
(assert (and (<= 0 p0) (<= p0 255) (<= 0 p1) (<= p1 255)))
(assert (and (<= 1 s1) (<= s1 254) (<= 1 s2) (<= s2 254) (distinct s1 s2)))
(assert (and (<= 0 h1) (<= h1 255) (<= 0 h2) (<= h2 255)))
(define-fun ip1 () Int (+ (* 16777216 p0) (* 65536 p1) (* 256 s1) h1))
(define-fun ip2 () Int (+ (* 16777216 p0) (* 65536 p1) (* 256 s2) h2))
(assert (= ip1 ip2))
"""
    check(model)
    check(model.replace("(<= h1 255)", "(<= h1 256)"), "sat")
    check(model.replace("(distinct s1 s2)", "true"), "sat")


def taint_toleration_safety():
    sched = (ROOT.parent/"application/scheduler_service.k").read_text()
    require(sched, 'if eff == "NoSchedule" || eff == "NoExecute" {')
    require(sched, "if !tolerates_taint(tols, tk, tv, eff, unused_ts) { return false; }")
    model = """
(set-logic QF_LIA)
(declare-const hasBlockingTaint Bool)
(declare-const hasToleration Bool)
(define-fun allowed () Bool (or (not hasBlockingTaint) hasToleration))
(assert (and allowed hasBlockingTaint (not hasToleration)))
"""
    check(model)
    check(model.replace("(or (not hasBlockingTaint) hasToleration)", "true"), "sat")
    check(model.replace("(not hasBlockingTaint)", "hasBlockingTaint"), "sat")


def raft_page_delta_bounds():
    raft = (ROOT.parent/"application/raft_cluster.k").read_text()
    require(raft, "if new_len < 4096 || new_len > 268435456 || (new_len % 4096) != 0 || 16 + count * 4100 != plain.len")
    require(raft, "if off < 0 || off + 4096 > new_len { return false; }")
    model = """
(set-logic QF_LIA)
(declare-const newLen Int)
(declare-const count Int)
(declare-const plainLen Int)
(declare-const pageIdx Int)
(assert (and (>= newLen 4096) (<= newLen 268435456) (= (mod newLen 4096) 0)))
(assert (and (>= count 0) (= (+ 16 (* count 4100)) plainLen)))
(define-fun off () Int (* pageIdx 4096))
(define-fun accepted () Bool (and (>= off 0) (<= (+ off 4096) newLen)))
(assert (and accepted (or (< off 0) (> (+ off 4096) newLen) (< plainLen 16))))
"""
    check(model)
    check(model.replace("(<= (+ off 4096) newLen)", "(<= off newLen)"), "sat")
    check(model.replace("(>= count 0)", "(>= count (- 1))"), "sat")


def cidr_except_disjointness():
    ctx = (ROOT.parent/"domain/enterprise_ctx.k").read_text()
    require(ctx, "fn ip_in_cidr(ip: const u8[:], cidr: const u8[:]) -> bool")
    require(ctx, "if eok && ip_in_cidr(peer_ip, ec) { excluded = true; break; }")
    require(ctx, "if !excluded { return true; }")
    model = """
(set-logic QF_LIA)
(declare-const inParent Bool)
(declare-const inExcept Bool)
(define-fun allowed () Bool (and inParent (not inExcept)))
(assert (and allowed inExcept))
"""
    check(model)
    check(model.replace("(and inParent (not inExcept))", "inParent"), "sat")
    check(model.replace("(not inExcept)", "inExcept"), "sat")


def scheduler_resource_binpacking():
    sched = (ROOT.parent/"application/scheduler_service.k").read_text()
    require(sched, "fn pod_fits_resources(used_cpu: i64, req_cpu: i64, cap_cpu: i64,")
    require(sched, "return used_cpu + req_cpu <= cap_cpu && used_mem + req_mem <= cap_mem;")
    model = """
(set-logic QF_LIA)
(declare-const usedCpu Int)
(declare-const reqCpu Int)
(declare-const capCpu Int)
(declare-const usedMem Int)
(declare-const reqMem Int)
(declare-const capMem Int)
(assert (and (>= usedCpu 0) (>= reqCpu 0) (>= capCpu 0)))
(assert (and (>= usedMem 0) (>= reqMem 0) (>= capMem 0)))
(define-fun fits () Bool (and (<= (+ usedCpu reqCpu) capCpu) (<= (+ usedMem reqMem) capMem)))
(assert (and fits (or (> (+ usedCpu reqCpu) capCpu) (> (+ usedMem reqMem) capMem))))
"""
    check(model)
    check(model.replace("(<= (+ usedCpu reqCpu) capCpu)", "true"), "sat")
    check(model.replace("(<= (+ usedMem reqMem) capMem)", "true"), "sat")


def pdb_eviction_safety():
    svc = (ROOT.parent/"application/enterprise_service.k").read_text()
    require(svc, "allowed_out = if healthy_out > desired_out { healthy_out - desired_out } else { 0 };")
    require(svc, "if allow <= 0 { return false; }")
    model = """
(set-logic QF_LIA)
(declare-const healthy Int)
(declare-const desired Int)
(assert (and (>= healthy 0) (>= desired 0)))
(define-fun allowedOut () Int (ite (> healthy desired) (- healthy desired) 0))
(define-fun canEvict () Bool (> allowedOut 0))
(assert (and canEvict (< (- healthy 1) desired)))
"""
    check(model)
    check(model.replace("(ite (> healthy desired) (- healthy desired) 0)", "(ite (>= healthy desired) 1 0)"), "sat")
    check(model.replace("(> allowedOut 0)", "(>= allowedOut 0)"), "sat")


def scheduler_preemption_safety():
    """Prove M28 priority preemption never evicts equal/higher priority or PDB-protected pods, and only succeeds when freed capacity fits."""
    sched = (ROOT.parent / "application/scheduler_service.k").read_text()
    require(sched, "let vpri = pod_priority_value(vp.extra[..], pcs);")
    require(sched, "if vpri >= pod_pri { continue; }")
    require(sched, "if pdb_rem[pi] <= 0 { pdb_ok = false; break; }")
    require(sched, "if !pdb_ok { continue; }")
    require(sched, "if victims.len > 0 && free_load < nodes[ni].capacity_pods &&")
    require(sched, "pod_fits_resources(free_cpu, req_cpu, cap_cpu, free_mem, req_mem, cap_mem) &&")
    model = """
(set-logic QF_LIA)
(declare-const pPri Int)
(declare-const vPri Int)
(declare-const used Int)
(declare-const vReq Int)
(declare-const pReq Int)
(declare-const cap Int)
(declare-const pdbOk Bool)
(assert (and (> pPri 0) (>= used 0) (> vReq 0) (> pReq 0) (> cap 0) (<= vReq used) (<= used cap)))
(define-fun canEvict () Bool (and (< vPri pPri) pdbOk (<= (+ (- used vReq) pReq) cap)))
(assert (and canEvict (or (>= vPri pPri) (not pdbOk) (> (+ (- used vReq) pReq) cap))))
"""
    check(model)
    check(model.replace("(< vPri pPri)", "(<= vPri pPri)"), "sat")
    check(model.replace("(< vPri pPri) pdbOk", "(< vPri pPri) true"), "sat")


if __name__ == "__main__":
    raft_quorum_safety()
    round_coverage()
    print('PASS queued majority and image coverage, 4 counterexamples')
    print("PASS Raft quorum equivalence and intersection safety for all N>=1, 4 counterexamples")
    raft_page_delta_bounds()
    print("PASS Raft 4 KiB page delta bounds and exact framing, 2 counterexamples")
    cidr_except_disjointness()
    print("PASS NetworkPolicy ipBlock CIDR except exclusion soundness, 2 counterexamples")
    scheduler_resource_binpacking()
    print("PASS Scheduler CPU/Memory bin-packing non-oversubscription, 2 counterexamples")
    pdb_eviction_safety()
    print("PASS PodDisruptionBudget eviction minAvailable safety, 2 counterexamples")
    scheduler_preemption_safety()
    print("PASS Scheduler priority preemption PDB & capacity safety, 2 counterexamples")
    pvc_ack_batch()
    print("PASS PVC reply capacity, batch acknowledgement and rollback, 4 counterexamples")
    restore_comparison()
    print("PASS restore prefix, EOF and publication checks, 10 counterexamples")
    pod_cidr_disjointness()
    print("PASS IPv4 overlap, per-node /24 disjointness, least free slot and exhaustion for 1..254, 7 counterexamples")
    taint_toleration_safety()
    print("PASS NoSchedule/NoExecute taint-toleration scheduler safety, 2 counterexamples")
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
    tls_growth()
    print("PASS unique TLS activation across eight lanes, 2 counterexamples")
    print("PASS managed and standalone TLS initial capacity, 2 counterexamples")
    print("PASS TLS growth request capacity and monotonic worker targets, 3 counterexamples")
    node_capacity()
    print("PASS serialized scheduler and DaemonSet capacity checks, 3 counterexamples")
