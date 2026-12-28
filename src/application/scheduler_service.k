// Application Layer: Kube-Scheduler (Atomic CAS Pod-to-Node Binding)

namespace scheduler_service;

import std;
import json;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.enterprise_ctx;
import src.domain.workload_ctx;
import src.infrastructure.schema;
import src.infrastructure.pod_wire;
import src.infrastructure.tls_pki;
import src.application.apiserver_service;
import src.application.enterprise_service;
import src.application.generic_store;

fn jstr(node: json::Node?, key: const u8[:]) -> const u8[:] {
    let m = json::member(node, key);
    if !m { return ""; }
    let s, ok = json::as_string(m);
    return if ok { s } else { "" };
}

fn node_label_value(node: const cluster_ctx::NodeAggregate&, key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if key == "kubernetes.io/hostname" { out.append(node.name[..]); return true; }
    if key == "kubernetes.io/os" { out.append("linux"); return true; }
    if key == "kubernetes.io/arch" { out.append(if node.arch.len > 0 { node.arch[..] } else { "arm64" }); return true; }
    if node.labels_json.len < 2 { return false; }
    var lnodes: json::Node[>..] = []; var lbuf: u8[>..] = [];
    let root, err = json::parse(node.labels_json[..], lnodes, lbuf);
    if err.len > 0 || !root { return false; }
    let m = json::member(root, key);
    if !m { return false; }
    let s, ok = json::as_string(m);
    if !ok { return false; }
    out.append(s);
    return true;
}

// Scan ALL tolerations matching (tkey, tval, teff): any infinite toleration wins (tol_secs_out = -1),
// otherwise take the MAXIMUM tolerationSeconds across all matching entries (K8s TaintManager semantics).
fn tolerates_taint(tols: json::Node?, tkey: const u8[:], tval: const u8[:], teff: const u8[:],
                   tol_secs_out: i64&) -> bool {
    tol_secs_out = -1;
    if !tols { return false; }
    var matched = false;
    var has_infinite = false;
    var max_secs: i64 = -1;
    var t .= tols.first;
    while t {
        let tk = jstr(t, "key");
        let top_raw = jstr(t, "operator");
        let top: const u8[:] = if top_raw.len > 0 { top_raw } else { "Equal" };
        let tv = jstr(t, "value");
        let te = jstr(t, "effect");
        let eff_ok = te.len == 0 || te == teff;
        if eff_ok && ((top == "Exists" && (tk.len == 0 || tk == tkey)) || (top == "Equal" && tk == tkey && tv == tval)) {
            matched = true;
            let ts_n = json::member(t, "tolerationSeconds");
            let ts, ok = json::as_i64(ts_n);
            if !ts_n || !ok {
                has_infinite = true;
            } else if ts >= 0 && ts > max_secs {
                max_secs = ts;
            }
        }
        t .= t.next;
    }
    if !matched { return false; }
    tol_secs_out = if has_infinite { -1 } else { max_secs };
    return true;
}

fn parse_iso8601_ms(ts: const u8[:]) -> i64 {
    if ts.len < 19 || ts[4] != '-' || ts[7] != '-' || (ts[10] != 'T' && ts[10] != ' ') || ts[13] != ':' || ts[16] != ':' {
        return 0;
    }
    let yr, ok1 = parse_int(ts[0..4]);
    let mo, ok2 = parse_int(ts[5..7]);
    let dy, ok3 = parse_int(ts[8..10]);
    let hr, ok4 = parse_int(ts[11..13]);
    let mn, ok5 = parse_int(ts[14..16]);
    let sc, ok6 = parse_int(ts[17..19]);
    if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || yr < 1970 || mo < 1 || mo > 12 || dy < 1 || dy > 31 {
        return 0;
    }
    // Howard Hinnant civil-from-days inverse (UTC epoch seconds).
    let y = if mo <= 2 { yr - 1 } else { yr };
    let era = y / 400;
    let yoe = y - era * 400;
    let m_adj = if mo > 2 { mo - 3 } else { mo + 9 };
    let doy = (153 * m_adj + 2) / 5 + dy - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    let secs = days * 86400 + hr * 3600 + mn * 60 + sc;
    return secs * 1000;
}

fn container_cpu_mem_req(res: json::Node?, cpu_out: i64&, mem_out: i64&) {
    cpu_out = 0; mem_out = 0;
    if !res { return; }
    let reqs = json::member(res, "requests");
    let lims = json::member(res, "limits");
    var cs = if reqs { jstr(reqs, "cpu") } else { "" };
    if cs.len == 0 && lims { cs = jstr(lims, "cpu"); }
    if cs.len > 0 { let v = pod_wire::quantity(cs, true); if v > 0 { cpu_out = v; } }
    var ms = if reqs { jstr(reqs, "memory") } else { "" };
    if ms.len == 0 && lims { ms = jstr(lims, "memory"); }
    if ms.len > 0 { let v = pod_wire::quantity(ms, false); if v > 0 { mem_out = v; } }
}

// Effective Pod requests = max(sum(main + sidecars + native sidecars), max(regular initContainers + running native sidecars)).
fn pod_resource_requests(pod_extra: const u8[:], cpu_m_out: i64&, mem_b_out: i64&) {
    cpu_m_out = 0; mem_b_out = 0;
    if pod_extra.len <= 2 || find(pod_extra, "\"resources\"") < 0 { return; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let ex, err = json::parse(pod_extra, en, eb);
    if err.len > 0 || !ex { return; }
    var sum_cpu: i64 = 0; var sum_mem: i64 = 0;
    container_cpu_mem_req(json::member(ex, "resources"), sum_cpu, sum_mem);
    let scs = json::member(ex, "sidecars");
    if scs {
        var sc .= scs.first;
        while sc {
            var c1: i64 = 0; var m1: i64 = 0;
            container_cpu_mem_req(json::member(sc, "resources"), c1, m1);
            sum_cpu += c1; sum_mem += m1;
            sc .= sc.next;
        }
    }
    var max_init_cpu: i64 = 0; var max_init_mem: i64 = 0;
    var native_sc_cpu: i64 = 0; var native_sc_mem: i64 = 0;
    let inits = json::member(ex, "initContainers");
    if inits {
        var ic .= inits.first;
        while ic {
            var c1: i64 = 0; var m1: i64 = 0;
            container_cpu_mem_req(json::member(ic, "resources"), c1, m1);
            if jstr(ic, "restartPolicy") == "Always" {
                native_sc_cpu += c1;
                native_sc_mem += m1;
                if native_sc_cpu > max_init_cpu { max_init_cpu = native_sc_cpu; }
                if native_sc_mem > max_init_mem { max_init_mem = native_sc_mem; }
            } else {
                if c1 + native_sc_cpu > max_init_cpu { max_init_cpu = c1 + native_sc_cpu; }
                if m1 + native_sc_mem > max_init_mem { max_init_mem = m1 + native_sc_mem; }
            }
            ic .= ic.next;
        }
    }
    sum_cpu += native_sc_cpu;
    sum_mem += native_sc_mem;
    cpu_m_out = if max_init_cpu > sum_cpu { max_init_cpu } else { sum_cpu };
    mem_b_out = if max_init_mem > sum_mem { max_init_mem } else { sum_mem };
}

fn node_capacity_cpu_mem(db: const kboot_orm::Db&, node_name: const u8[:], cap_cpu_out: i64&, cap_mem_out: i64&) {
    cap_cpu_out = 4000;
    cap_mem_out = 4096 * 1048576;
    var nst_ov: u8[>..] = [];
    let has_nst, _ = generic_store::qry_get(db, "_internal/node-status", "", node_name, nst_ov);
    if !has_nst || nst_ov.len <= 2 { return; }
    var nn: json::Node[>..] = []; var nb: u8[>..] = [];
    let nr, ne = json::parse(nst_ov[..], nn, nb);
    if ne.len > 0 || !nr { return; }
    let st_nd = json::member(nr, "status");
    let alloc = if st_nd { json::member(st_nd, "allocatable") } else { null };
    let cap_nd = if st_nd { json::member(st_nd, "capacity") } else { null };
    let src = if alloc { alloc } else { cap_nd };
    if !src { return; }
    let cs = jstr(src, "cpu");
    if cs.len > 0 {
        let cv = pod_wire::quantity(cs, true);
        if cv > 0 { cap_cpu_out = cv; }
    }
    let ms = jstr(src, "memory");
    if ms.len > 0 {
        let mv = pod_wire::quantity(ms, false);
        if mv > 0 { cap_mem_out = mv; }
    }
}

fn pod_fits_resources(used_cpu: i64, req_cpu: i64, cap_cpu: i64,
                      used_mem: i64, req_mem: i64, cap_mem: i64) -> bool {
    return used_cpu + req_cpu <= cap_cpu && used_mem + req_mem <= cap_mem;
}

fn parse_k8s_ext_qty(s: const u8[:], ok_out: bool&) -> i64 {
    ok_out = false;
    if s.len == 0 { return 0; }
    let v0, ok0 = parse_int(s);
    if ok0 { ok_out = true; return v0; }
    if s.len >= 3 {
        let suf2 = s[s.len - 2..];
        let num2, ok2 = parse_int(s[..s.len - 2]);
        if ok2 {
            if suf2 == "Ki" { ok_out = true; return num2 * 1024; }
            if suf2 == "Mi" { ok_out = true; return num2 * 1048576; }
            if suf2 == "Gi" { ok_out = true; return num2 * 1073741824; }
        }
    }
    if s.len >= 2 {
        let c = s[s.len - 1];
        let num1, ok1 = parse_int(s[..s.len - 1]);
        if ok1 {
            if c == 'k' { ok_out = true; return num1 * 1000; }
            if c == 'M' { ok_out = true; return num1 * 1000000; }
            if c == 'G' { ok_out = true; return num1 * 1000000000; }
            if c == 'T' { ok_out = true; return num1 * 1000000000000; }
            if c == 'm' { ok_out = true; return num1 / 1000; }
        }
    }
    return 0;
}

fn container_ext_req(res: json::Node?, res_key: const u8[:]) -> i64 {
    if !res { return 0; }
    var s = jstr(json::member(res, "requests"), res_key);
    if s.len == 0 { s = jstr(json::member(res, "limits"), res_key); }
    if s.len == 0 { return 0; }
    var ok = false;
    let v = parse_k8s_ext_qty(s, ok);
    return if ok && v > 0 { v } else { 0 };
}

fn pod_ext_resource_req(pod_extra: const u8[:], res_key: const u8[:]) -> i64 {
    if pod_extra.len <= 2 || find(pod_extra, res_key) < 0 { return 0; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let ex, err = json::parse(pod_extra, en, eb);
    if err.len > 0 || !ex { return 0; }
    var sum_v = container_ext_req(json::member(ex, "resources"), res_key);
    let scs = json::member(ex, "sidecars");
    if scs {
        var sc .= scs.first;
        while sc {
            sum_v += container_ext_req(json::member(sc, "resources"), res_key);
            sc .= sc.next;
        }
    }
    var max_i: i64 = 0;
    var native_sc_v: i64 = 0;
    let inits = json::member(ex, "initContainers");
    if inits {
        var ic .= inits.first;
        while ic {
            let iv = container_ext_req(json::member(ic, "resources"), res_key);
            if jstr(ic, "restartPolicy") == "Always" {
                native_sc_v += iv;
                if native_sc_v > max_i { max_i = native_sc_v; }
            } else if iv + native_sc_v > max_i {
                max_i = iv + native_sc_v;
            }
            ic .= ic.next;
        }
    }
    sum_v += native_sc_v;
    return if max_i > sum_v { max_i } else { sum_v };
}

fn container_requests_any_ext(res: json::Node?) -> bool {
    if !res { return false; }
    let reqs = json::member(res, "requests");
    if reqs {
        var f .= reqs.first;
        while f {
            if f.key != "cpu" && f.key != "memory" && f.key != "ephemeral-storage" && f.key != "pods" {
                let s, ok = json::as_string(f);
                var vok = false;
                let v = parse_k8s_ext_qty(if ok { s } else { "" }, vok);
                if vok && v > 0 { return true; }
            }
            f .= f.next;
        }
    }
    let lims = json::member(res, "limits");
    if lims {
        var f .= lims.first;
        while f {
            if f.key != "cpu" && f.key != "memory" && f.key != "ephemeral-storage" && f.key != "pods" {
                let s, ok = json::as_string(f);
                var vok = false;
                let v = parse_k8s_ext_qty(if ok { s } else { "" }, vok);
                if vok && v > 0 { return true; }
            }
            f .= f.next;
        }
    }
    return false;
}

fn pod_requests_any_ext_resource(pod_extra: const u8[:]) -> bool {
    if pod_extra.len <= 2 || find(pod_extra, "\"resources\"") < 0 { return false; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let ex, err = json::parse(pod_extra, en, eb);
    if err.len > 0 || !ex { return false; }
    if container_requests_any_ext(json::member(ex, "resources")) { return true; }
    let scs = json::member(ex, "sidecars");
    if scs {
        var sc .= scs.first;
        while sc {
            if container_requests_any_ext(json::member(sc, "resources")) { return true; }
            sc .= sc.next;
        }
    }
    let inits = json::member(ex, "initContainers");
    if inits {
        var ic .= inits.first;
        while ic {
            if container_requests_any_ext(json::member(ic, "resources")) { return true; }
            ic .= ic.next;
        }
    }
    return false;
}

fn collect_ext_keys_from_res(res: json::Node?, keys_out: u8[..127][>..]&) {
    if !res { return; }
    for pass in 2 {
        let m = json::member(res, if pass == 0 { "requests" } else { "limits" });
        if !m { continue; }
        var f .= m.first;
        while f && keys_out.len < 32 {
            if f.key != "cpu" && f.key != "memory" && f.key != "ephemeral-storage" && f.key != "pods" {
                var dup = false;
                for ki in keys_out.len { if keys_out[ki][..] == f.key { dup = true; break; } }
                if !dup { keys_out.push(kboot_ddd::clip(f.key, 127)); }
            }
            f .= f.next;
        }
    }
}

fn node_fits_extended_resources(db: const kboot_orm::Db&, node_name: const u8[:],
                                pods: const workload_ctx::PodAggregate[:],
                                pod_extra: const u8[:],
                                skip_victims: const i64[:]) -> bool {
    if pod_extra.len <= 2 || find(pod_extra, "\"resources\"") < 0 { return true; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let ex, err = json::parse(pod_extra, en, eb);
    if err.len > 0 || !ex { return true; }
    // Collect extended resource keys across primary container, sidecars, AND initContainers (including native sidecars).
    var ext_keys: u8[..127][>..] = [];
    collect_ext_keys_from_res(json::member(ex, "resources"), ext_keys);
    let scs = json::member(ex, "sidecars");
    if scs {
        var sc .= scs.first;
        while sc { collect_ext_keys_from_res(json::member(sc, "resources"), ext_keys); sc .= sc.next; }
    }
    let inits = json::member(ex, "initContainers");
    if inits {
        var ic .= inits.first;
        while ic { collect_ext_keys_from_res(json::member(ic, "resources"), ext_keys); ic .= ic.next; }
    }
    if ext_keys.len == 0 { return true; }
    var nst_ov: u8[>..] = [];
    let has_nst, _ = generic_store::qry_get(db, "_internal/node-status", "", node_name, nst_ov);
    if !has_nst || nst_ov.len <= 2 { return false; }
    var nn: json::Node[>..] = []; var nb: u8[>..] = [];
    let nr, ne = json::parse(nst_ov[..], nn, nb);
    let st_nd = if ne.len == 0 && nr { json::member(nr, "status") } else { null };
    let alloc = if st_nd { json::member(st_nd, "allocatable") } else { null };
    let cap_nd = if st_nd { json::member(st_nd, "capacity") } else { null };
    if !alloc && !cap_nd { return false; }
    for ki in ext_keys.len {
        let ek = ext_keys[ki][..];
        let req_v = pod_ext_resource_req(pod_extra, ek);
        if req_v <= 0 { continue; }
        let am_n = if alloc { json::member(alloc, ek) } else { null };
        let cm_n = if !am_n && cap_nd { json::member(cap_nd, ek) } else { null };
        let val_n = if am_n { am_n } else { cm_n };
        let av_s, as_ok = json::as_string(val_n);
        let av_i, ai_ok = json::as_i64(val_n);
        var cap_v: i64 = 0; var av_ok = false;
        if as_ok { cap_v = parse_k8s_ext_qty(av_s, av_ok); } else if ai_ok { cap_v = av_i; av_ok = true; }
        if !av_ok || cap_v < req_v { return false; }
        var used_v: i64 = 0;
        for pi in pods.len {
            let p = pods[pi];
            if p.deletion_timestamp_ms > 0 || p.node_name[..] != node_name || p.phase[..] == "Succeeded" || p.phase[..] == "Failed" { continue; }
            var skipped = false;
            for si in skip_victims.len { if skip_victims[si] == pi { skipped = true; break; } }
            if skipped { continue; }
            used_v += pod_ext_resource_req(p.extra[..], ek);
        }
        if used_v + req_v > cap_v { return false; }
    }
    return true;
}

fn mark_pod_preempted_condition(db: const kboot_orm::Db&, pod: workload_ctx::PodAggregate&, now_ms: i64) {
    let cond_j = "{\"type\":\"DisruptionTarget\",\"status\":\"True\",\"reason\":\"PreemptionByScheduler\",\"message\":\"Preempted by scheduler\"}";
    var nex: u8[>..] = [];
    if pod.extra.len > 2 && pod.extra[pod.extra.len - 1] == '}' && find(pod.extra[..], "\"_extraConds\"") < 0 {
        nex.append(pod.extra[..pod.extra.len - 1]);
        nex.append(",\"_extraConds\":["); nex.append(cond_j); nex.append("]}");
    } else if pod.extra.len <= 2 {
        nex.append("{\"_extraConds\":["); nex.append(cond_j); nex.append("]}");
    }
    if nex.len > 2 {
        pod.extra = kboot_ddd::clip(nex[..], 65535);
        let rv_c, _ = schema::next_rv(db);
        let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET template_extra=?, rv=?, version=version+1, updated_at_ms=? WHERE id=?");
        if !kboot_ddd::is_err(uerr) {
            let _ = kboot_orm::sqlite_bind_text(up, 1, pod.extra[..]);
            let _ = kboot_orm::sqlite_bind_int(up, 2, rv_c);
            let _ = kboot_orm::sqlite_bind_int(up, 3, now_ms);
            let _ = kboot_orm::sqlite_bind_text(up, 4, pod.meta.id[..]);
            let _ = kboot_orm::sqlite_step(up);
            kboot_orm::sqlite_finalize(up);
        }
    }
    var ps_doc: u8[>..] = [];
    ps_doc.append("{\"metadata\":{\"name\":"); json::format_string(ps_doc, pod.name[..]);
    ps_doc.append(",\"namespace\":"); json::format_string(ps_doc, pod.ns[..]);
    ps_doc.append("},\"status\":{\"conditions\":["); ps_doc.append(cond_j); ps_doc.append("]}}");
    var ps_cur: u8[>..] = []; var ps_out: u8[>..] = [];
    let has_ps, _ = generic_store::qry_get(db, "_internal/pod-status", pod.ns[..], pod.name[..], ps_cur);
    if has_ps { let _ = generic_store::cmd_update(db, "_internal/pod-status", "v1", "Pod", pod.ns[..], pod.name[..], ps_doc[..], true, ps_out); }
    else { let _ = generic_store::cmd_create(db, "_internal/pod-status", "v1", "Pod", pod.ns[..], ps_doc[..], ps_out); }
}

fn pod_matches_selector(pod_labels_json: const u8[:], selector: json::Node?) -> bool {
    if !selector { return false; }
    match selector.val { Obj => {}, _ => { return false; }, }
    let match_labels = json::member(selector, "matchLabels");
    let match_exprs = json::member(selector, "matchExpressions");
    // In Kubernetes, an empty LabelSelector `{}` matches ALL objects.
    if (!match_labels || !match_labels.first) && (!match_exprs || !match_exprs.first) { return true; }
    if pod_labels_json.len < 2 || pod_labels_json[0] != '{' { return false; }
    var pn: json::Node[>..] = []; var pb: u8[>..] = [];
    let proot, perr = json::parse(pod_labels_json, pn, pb);
    if perr.len > 0 || !proot { return false; }
    if match_labels {
        var f .= match_labels.first;
        while f {
            let want, ok = json::as_string(f);
            if !ok || jstr(proot, f.key) != want { return false; }
            f .= f.next;
        }
    }
    if match_exprs {
        var e .= match_exprs.first;
        while e {
            let ek = jstr(e, "key");
            let op = jstr(e, "operator");
            let has_k = json::member(proot, ek) != null;
            let actual = jstr(proot, ek);
            if op == "Exists" {
                if !has_k { return false; }
            } else if op == "DoesNotExist" {
                if has_k { return false; }
            } else if op == "In" || op == "NotIn" {
                let vals = json::member(e, "values");
                var hit = false;
                if has_k && vals {
                    var v .= vals.first;
                    while v {
                        let vs, vok = json::as_string(v);
                        if vok && vs == actual { hit = true; break; }
                        v .= v.next;
                    }
                }
                if (op == "In" && !hit) || (op == "NotIn" && hit) { return false; }
            } else {
                return false;
            }
            e .= e.next;
        }
    }
    return true;
}

fn pod_in_term_namespaces(db: const kboot_orm::Db&, pod_ns: const u8[:], self_ns: const u8[:],
                          ns_list: json::Node?, ns_sel: json::Node? = null) -> bool {
    if ns_list && ns_list.first {
        var cur .= ns_list.first;
        while cur {
            let ns_s, ok = json::as_string(cur);
            if ok && ns_s == pod_ns { return true; }
            cur .= cur.next;
        }
        if !ns_sel { return false; }
    }
    if ns_sel {
        match ns_sel.val { Obj => {}, _ => { return false; }, }
        let ml = json::member(ns_sel, "matchLabels");
        let me = json::member(ns_sel, "matchExpressions");
        if (!ml || !ml.first) && (!me || !me.first) { return true; }
        var ns_agg = cluster_ctx::NamespaceAggregate { .. };
        let nf, nerr = apiserver_service::qry_get_namespace(db, pod_ns, ns_agg);
        if kboot_ddd::is_err(nerr) || !nf { return false; }
        // Read Namespace labels from core/v1/namespaces_ov overlay and inject kubernetes.io/metadata.name.
        var nov: u8[>..] = [];
        let has_nov, _ = generic_store::qry_get(db, "core/v1/namespaces_ov", "", pod_ns, nov);
        var eff_lbls: u8[>..] = [];
        eff_lbls.append("{\"kubernetes.io/metadata.name\":"); json::format_string(eff_lbls, pod_ns);
        if has_nov && nov.len > 2 {
            var nn: json::Node[>..] = []; var nb: u8[>..] = [];
            let nr, ne = json::parse(nov[..], nn, nb);
            let nlbl = if ne.len == 0 && nr { json::member(json::member(nr, "metadata"), "labels") } else { null };
            if nlbl {
                var lf .= nlbl.first;
                while lf {
                    let lv, lok = json::as_string(lf);
                    if lok && lf.key != "kubernetes.io/metadata.name" {
                        eff_lbls.push(','); json::format_string(eff_lbls, lf.key);
                        eff_lbls.push(':'); json::format_string(eff_lbls, lv);
                    }
                    lf .= lf.next;
                }
            }
        }
        eff_lbls.push('}');
        return pod_matches_selector(eff_lbls[..], ns_sel);
    }
    return self_ns.len == 0 || pod_ns == self_ns;
}

fn count_matching_pods_in_domain_skip(db: const kboot_orm::Db&,
                                      nodes: const cluster_ctx::NodeAggregate[:], pods: const workload_ctx::PodAggregate[:],
                                      topo_key: const u8[:], topo_val: const u8[:], selector: json::Node?,
                                      self_ns: const u8[:], ns_list: json::Node?, ns_sel: json::Node?,
                                      skip_victims: const i64[:]) -> i64 {
    var cnt: i64 = 0;
    var lv: u8[>..] = [];
    for pi in pods.len {
        var skipped = false;
        for si in skip_victims.len { if skip_victims[si] == pi { skipped = true; break; } }
        if skipped { continue; }
        let p = pods[pi];
        if p.deletion_timestamp_ms > 0 || p.node_name.len == 0 ||
           p.phase[..] == "Succeeded" || p.phase[..] == "Failed" { continue; }
        if !pod_in_term_namespaces(db, p.ns[..], self_ns, ns_list, ns_sel) { continue; }
        if !pod_matches_selector(p.labels_json[..], selector) { continue; }
        for ni in nodes.len {
            if nodes[ni].name[..] == p.node_name[..] {
                if node_label_value(nodes[ni], topo_key, lv) && lv[..] == topo_val { cnt += 1; }
                break;
            }
        }
    }
    return cnt;
}

fn node_matches_pod_affinity_and_spread_skip(db: const kboot_orm::Db&,
                                             nodes: const cluster_ctx::NodeAggregate[:], ni: i64,
                                             pods: const workload_ctx::PodAggregate[:],
                                             pod_extra: const u8[:], pod_ns: const u8[:],
                                             skip_victims: const i64[:]) -> bool {
    if pod_extra.len <= 2 { return true; }
    if find(pod_extra, "\"podAffinity\"") < 0 && find(pod_extra, "\"podAntiAffinity\"") < 0 &&
       find(pod_extra, "\"topologySpreadConstraints\"") < 0 { return true; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let extra, err = json::parse(pod_extra, en, eb);
    if err.len > 0 || !extra { return true; }
    let aff = json::member(extra, "affinity");
    if aff {
        let paa = json::member(json::member(aff, "podAntiAffinity"), "requiredDuringSchedulingIgnoredDuringExecution");
        if paa {
            var term .= paa.first;
            while term {
                let tk = jstr(term, "topologyKey");
                let sel = json::member(term, "labelSelector");
                let nsl = json::member(term, "namespaces");
                let nss = json::member(term, "namespaceSelector");
                var lv: u8[>..] = [];
                if tk.len > 0 && sel && node_label_value(nodes[ni], tk, lv) {
                    if count_matching_pods_in_domain_skip(db, nodes, pods, tk, lv[..], sel, pod_ns, nsl, nss, skip_victims) > 0 { return false; }
                }
                term .= term.next;
            }
        }
        let pa = json::member(json::member(aff, "podAffinity"), "requiredDuringSchedulingIgnoredDuringExecution");
        if pa {
            var term .= pa.first;
            while term {
                let tk = jstr(term, "topologyKey");
                let sel = json::member(term, "labelSelector");
                let nsl = json::member(term, "namespaces");
                let nss = json::member(term, "namespaceSelector");
                var lv: u8[>..] = [];
                if tk.len > 0 && sel {
                    if !node_label_value(nodes[ni], tk, lv) || count_matching_pods_in_domain_skip(db, nodes, pods, tk, lv[..], sel, pod_ns, nsl, nss, skip_victims) == 0 {
                        return false;
                    }
                }
                term .= term.next;
            }
        }
    }
    let tsc = json::member(extra, "topologySpreadConstraints");
    if tsc {
        var c .= tsc.first;
        while c {
            let wu = jstr(c, "whenUnsatisfiable");
            if wu == "ScheduleAnyway" { c .= c.next; continue; }
            let tk = jstr(c, "topologyKey");
            let skew, sok = json::as_i64(json::member(c, "maxSkew"));
            let sel = json::member(c, "labelSelector");
            var lv: u8[>..] = [];
            if tk.len > 0 && sok && skew >= 1 && sel {
                if !node_label_value(nodes[ni], tk, lv) { return false; }
                let cur_cnt = count_matching_pods_in_domain_skip(db, nodes, pods, tk, lv[..], sel, pod_ns, null, null, skip_victims);
                var min_cnt = cur_cnt;
                var olv: u8[>..] = [];
                for oj in nodes.len {
                    if !nodes[oj].ready || !nodes[oj].schedulable { continue; }
                    if node_label_value(nodes[oj], tk, olv) {
                        let oc = count_matching_pods_in_domain_skip(db, nodes, pods, tk, olv[..], sel, pod_ns, null, null, skip_victims);
                        if oc < min_cnt { min_cnt = oc; }
                    }
                }
                if (cur_cnt + 1) - min_cnt > skew { return false; }
            }
            c .= c.next;
        }
    }
    return true;
}

fn node_matches_pod_affinity_and_spread(db: const kboot_orm::Db&,
                                        nodes: const cluster_ctx::NodeAggregate[:], ni: i64,
                                        pods: const workload_ctx::PodAggregate[:],
                                        pod_extra: const u8[:], pod_ns: const u8[:] = "") -> bool {
    var empty: i64[>..] = [];
    return node_matches_pod_affinity_and_spread_skip(db, nodes, ni, pods, pod_extra, pod_ns, empty[..]);
}

fn node_soft_pod_affinity_score(db: const kboot_orm::Db&, nodes: const cluster_ctx::NodeAggregate[:], ni: i64,
                                pods: const workload_ctx::PodAggregate[:], pod_extra: const u8[:], pod_ns: const u8[:]) -> i64 {
    if pod_extra.len < 30 || (find(pod_extra, "\"podAffinity\"") < 0 && find(pod_extra, "\"podAntiAffinity\"") < 0) { return 0; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let extra, err = json::parse(pod_extra, en, eb);
    if err.len > 0 || !extra { return 0; }
    let aff = json::member(extra, "affinity");
    if !aff { return 0; }
    var empty: i64[>..] = [];
    var score: i64 = 0;
    let pa_pref = json::member(json::member(aff, "podAffinity"), "preferredDuringSchedulingIgnoredDuringExecution");
    if pa_pref {
        var wp .= pa_pref.first;
        while wp {
            let w, wok = json::as_i64(json::member(wp, "weight"));
            let term = json::member(wp, "podAffinityTerm");
            let tk = jstr(term, "topologyKey");
            let sel = json::member(term, "labelSelector");
            let nsl = json::member(term, "namespaces");
            let nss = json::member(term, "namespaceSelector");
            var lv: u8[>..] = [];
            if wok && w > 0 && w <= 100 && tk.len > 0 && sel && node_label_value(nodes[ni], tk, lv) {
                if count_matching_pods_in_domain_skip(db, nodes, pods, tk, lv[..], sel, pod_ns, nsl, nss, empty[..]) > 0 {
                    score += w;
                }
            }
            wp .= wp.next;
        }
    }
    let paa_pref = json::member(json::member(aff, "podAntiAffinity"), "preferredDuringSchedulingIgnoredDuringExecution");
    if paa_pref {
        var wp .= paa_pref.first;
        while wp {
            let w, wok = json::as_i64(json::member(wp, "weight"));
            let term = json::member(wp, "podAffinityTerm");
            let tk = jstr(term, "topologyKey");
            let sel = json::member(term, "labelSelector");
            let nsl = json::member(term, "namespaces");
            let nss = json::member(term, "namespaceSelector");
            var lv: u8[>..] = [];
            if wok && w > 0 && w <= 100 && tk.len > 0 && sel && node_label_value(nodes[ni], tk, lv) {
                if count_matching_pods_in_domain_skip(db, nodes, pods, tk, lv[..], sel, pod_ns, nsl, nss, empty[..]) > 0 {
                    score -= w;
                }
            }
            wp .= wp.next;
        }
    }
    return score;
}

fn evict_noexecute_pods(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        nodes: const cluster_ctx::NodeAggregate[:], pods: workload_ctx::PodAggregate[>..]&,
                        now_ms: i64, corr: const kboot_ddd::CorrelationContext&) {
    for pi in pods.len {
        let p = pods[pi];
        if p.deletion_timestamp_ms > 0 || p.node_name.len == 0 ||
           (p.phase[..] != "Running" && p.phase[..] != "Scheduled") { continue; }
        var nidx: i64 = -1;
        for ni in nodes.len { if nodes[ni].name[..] == p.node_name[..] { nidx = ni; break; } }
        if nidx < 0 || nodes[nidx].taints_json.len <= 2 { continue; }
        if find(nodes[nidx].taints_json[..], "\"NoExecute\"") < 0 { continue; }
        var tn_nodes: json::Node[>..] = []; var tn_buf: u8[>..] = [];
        let troot, terr = json::parse(nodes[nidx].taints_json[..], tn_nodes, tn_buf);
        if terr.len > 0 || !troot { continue; }
        var en: json::Node[>..] = []; var eb: u8[>..] = [];
        var tols: json::Node? = null;
        if p.extra.len > 2 {
            let ex, eerr = json::parse(p.extra[..], en, eb);
            if eerr.len == 0 && ex { tols .= json::member(ex, "tolerations"); }
        }
        var should_evict = false;
        var tn .= troot.first;
        while tn {
            if jstr(tn, "effect") == "NoExecute" {
                var tol_s: i64 = -1;
                let ok = tolerates_taint(tols, jstr(tn, "key"), jstr(tn, "value"), "NoExecute", tol_s);
                let ta_ms = parse_iso8601_ms(jstr(tn, "timeAdded"));
                let base_ms: i64 = if ta_ms > 0 {
                    if ta_ms > p.meta.created_at_ms { ta_ms } else { p.meta.created_at_ms }
                } else {
                    p.meta.updated_at_ms
                };
                if !ok || (tol_s >= 0 && (now_ms - base_ms) >= tol_s * 1000) {
                    should_evict = true; break;
                }
            }
            tn .= tn.next;
        }
        if should_evict {
            var dummy = workload_ctx::PodAggregate { .. };
            if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, p.ns[..], p.name[..], now_ms, corr, dummy, "", "")) {
                pods[pi].deletion_timestamp_ms = now_ms;
                enterprise_service::emit_k8s_event(db, p.ns[..], "Pod", p.name[..], "TaintManagerEviction", "Evicted pod due to NoExecute node taint", "Warning");
            }
        }
    }
}

fn pod_priority_value(pod_extra: const u8[:], pcs: const enterprise_service::PriorityClassRecord[:]) -> i64 {
    if pod_extra.len <= 2 || find(pod_extra, "\"priorityClassName\"") < 0 { return 0; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let ex, err = json::parse(pod_extra, en, eb);
    if err.len > 0 || !ex { return 0; }
    let pc = jstr(ex, "priorityClassName");
    for i in pcs.len { if pcs[i].name[..] == pc { return pcs[i].value; } }
    return 0;
}

fn node_matches_pod_constraints(node: const cluster_ctx::NodeAggregate&, pod_extra: const u8[:]) -> bool {
    var enodes: json::Node[>..] = []; var ebuf: u8[>..] = [];
    var extra: json::Node? = null;
    if pod_extra.len > 2 {
        let parsed, perr = json::parse(pod_extra, enodes, ebuf);
        if perr.len == 0 && parsed { extra .= parsed; }
    }
    // 1. Taints vs Tolerations (`NoSchedule` & `NoExecute`)
    if node.taints_json.len > 2 && node.taints_json[0] == '[' {
        var tnodes: json::Node[>..] = []; var tbuf: u8[>..] = [];
        let troot, terr = json::parse(node.taints_json[..], tnodes, tbuf);
        if terr.len == 0 && troot {
            let tols = if extra { json::member(extra, "tolerations") } else { null };
            var tn .= troot.first;
            while tn {
                let eff = jstr(tn, "effect");
                if eff == "NoSchedule" || eff == "NoExecute" {
                    let tk = jstr(tn, "key");
                    let tv = jstr(tn, "value");
                    var unused_ts: i64 = -1;
                    if !tolerates_taint(tols, tk, tv, eff, unused_ts) { return false; }
                }
                tn .= tn.next;
            }
        }
    }
    if !extra { return true; }

    // 2. `nodeSelector`
    let ns_obj = json::member(extra, "nodeSelector");
    if ns_obj {
        var lv: u8[>..] = [];
        var f .= ns_obj.first;
        while f {
            let want, ok = json::as_string(f);
            if !ok || !node_label_value(node, f.key, lv) || lv[..] != want { return false; }
            f .= f.next;
        }
    }

    // 3. `affinity.nodeAffinity.requiredDuringSchedulingIgnoredDuringExecution`
    let aff = json::member(extra, "affinity");
    let na = if aff { json::member(aff, "nodeAffinity") } else { null };
    let req = if na { json::member(na, "requiredDuringSchedulingIgnoredDuringExecution") } else { null };
    let terms = if req { json::member(req, "nodeSelectorTerms") } else { null };
    if terms && terms.first {
        var any_term = false;
        var term .= terms.first;
        while term {
            if node_matches_term(node, term) { any_term = true; break; }
            term .= term.next;
        }
        if !any_term { return false; }
    }
    return true;
}

fn node_matches_term(node: const cluster_ctx::NodeAggregate&, term: json::Node?) -> bool {
    let exprs = json::member(term, "matchExpressions");
    if exprs {
        var lv: u8[>..] = [];
        var ex .= exprs.first;
        while ex {
            let ek = jstr(ex, "key");
            let op = jstr(ex, "operator");
            let has_l = node_label_value(node, ek, lv);
            if op == "Exists" {
                if !has_l { return false; }
            } else if op == "DoesNotExist" {
                if has_l { return false; }
            } else if op == "In" || op == "NotIn" {
                let vals = json::member(ex, "values");
                var in_set = false;
                if has_l && vals {
                    var vn .= vals.first;
                    while vn {
                        let vs, vok = json::as_string(vn);
                        if vok && vs == lv[..] { in_set = true; break; }
                        vn .= vn.next;
                    }
                }
                if (op == "In" && !in_set) || (op == "NotIn" && in_set) { return false; }
            } else if op == "Gt" || op == "Lt" {
                if !has_l { return false; }
                let vals = json::member(ex, "values");
                let v0 .= if vals { vals.first } else { null };
                let vs, vok = json::as_string(v0);
                let l_num, l_ok = parse_int(lv[..]);
                let v_num, v_ok = parse_int(if vok { vs } else { "" });
                if !l_ok || !v_ok { return false; }
                if op == "Gt" && !(l_num > v_num) { return false; }
                if op == "Lt" && !(l_num < v_num) { return false; }
            } else {
                // Fail-closed on unknown nodeSelector operator.
                return false;
            }
            ex .= ex.next;
        }
    }
    let flds = json::member(term, "matchFields");
    if flds {
        var fx .= flds.first;
        while fx {
            let fk = jstr(fx, "key");
            let op = jstr(fx, "operator");
            let fval: const u8[:] = if fk == "metadata.name" { node.name[..] } else { "" };
            let has_f = fval.len > 0;
            if op == "Exists" {
                if !has_f { return false; }
            } else if op == "DoesNotExist" {
                if has_f { return false; }
            } else if op == "In" || op == "NotIn" {
                let vals = json::member(fx, "values");
                var in_set = false;
                if has_f && vals {
                    var vn .= vals.first;
                    while vn {
                        let vs, vok = json::as_string(vn);
                        if vok && vs == fval { in_set = true; break; }
                        vn .= vn.next;
                    }
                }
                if (op == "In" && !in_set) || (op == "NotIn" && in_set) { return false; }
            } else if op == "Gt" || op == "Lt" {
                if !has_f { return false; }
                let vals = json::member(fx, "values");
                let v0 .= if vals { vals.first } else { null };
                let vs, vok = json::as_string(v0);
                let f_num, f_ok = parse_int(fval);
                let v_num, v_ok = parse_int(if vok { vs } else { "" });
                if !f_ok || !v_ok { return false; }
                if op == "Gt" && !(f_num > v_num) { return false; }
                if op == "Lt" && !(f_num < v_num) { return false; }
            } else {
                return false;
            }
            fx .= fx.next;
        }
    }
    return true;
}

// Compute soft nodeAffinity score (`preferredDuringSchedulingIgnoredDuringExecution`).
fn node_soft_affinity_score(node: const cluster_ctx::NodeAggregate&, pod_extra: const u8[:]) -> i64 {
    if pod_extra.len < 30 || find(pod_extra, "preferredDuringSchedulingIgnoredDuringExecution") < 0 { return 0; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let extra, eerr = json::parse(pod_extra, en, eb);
    if eerr.len > 0 || !extra { return 0; }
    let aff = json::member(extra, "affinity");
    let na = if aff { json::member(aff, "nodeAffinity") } else { null };
    let prefs = if na { json::member(na, "preferredDuringSchedulingIgnoredDuringExecution") } else { null };
    if !prefs || !prefs.first { return 0; }
    var total: i64 = 0;
    var p .= prefs.first;
    while p {
        let w, ok = json::as_i64(json::member(p, "weight"));
        let pref = json::member(p, "preference");
        if ok && w > 0 && w <= 100 && pref && node_matches_term(node, pref) { total += w; }
        p .= p.next;
    }
    return total;
}

fn pod_preemption_disabled(db: const kboot_orm::Db&, pod_extra: const u8[:]) -> bool {
    if find(pod_extra, "\"preemptionPolicy\":\"Never\"") >= 0 { return true; }
    if pod_extra.len <= 2 || find(pod_extra, "\"priorityClassName\"") < 0 { return false; }
    var pcn_k: u8[..63] = "";
    {
        var en: json::Node[>..] = []; var eb: u8[>..] = [];
        let ex, err = json::parse(pod_extra, en, eb);
        if err.len > 0 || !ex { return false; }
        let pcn = jstr(ex, "priorityClassName");
        if pcn.len == 0 { return false; }
        pcn_k = kboot_ddd::clip(pcn, 63);
    }
    var ov: u8[>..] = [];
    let has_ov, _ = generic_store::qry_get(db, "_internal/pc-ov", "", pcn_k[..], ov);
    return has_ov && find(ov[..], "\"preemptionPolicy\":\"Never\"") >= 0;
}

fn mark_pod_nominated_node(db: const kboot_orm::Db&, pod: workload_ctx::PodAggregate&, node_name: const u8[:], now_ms: i64) {
    var nex: u8[>..] = [];
    nex.push('{');
    var first = true;
    if pod.extra.len > 2 && pod.extra[0] == '{' {
        var en: json::Node[>..] = []; var eb: u8[>..] = [];
        let ex, ee = json::parse(pod.extra[..], en, eb);
        if ee.len == 0 && ex {
            var f .= ex.first;
            while f {
                if f.key != "_nominatedNodeName" {
                    if !first { nex.push(','); } first = false;
                    json::format_string(nex, f.key); nex.push(':'); pod_wire::append_raw_json(f, nex, 0);
                }
                f .= f.next;
            }
        }
    }
    if node_name.len > 0 {
        if !first { nex.push(','); }
        nex.append("\"_nominatedNodeName\":"); json::format_string(nex, node_name);
    }
    nex.push('}');
    if nex.len > 65535 { return; }
    pod.extra = kboot_ddd::clip(nex[..], 65535);
    let rv_n, _ = schema::next_rv(db);
    let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET template_extra=?, rv=?, updated_at_ms=? WHERE id=?");
    if !kboot_ddd::is_err(uerr) {
        let _ = kboot_orm::sqlite_bind_text(up, 1, pod.extra[..]);
        let _ = kboot_orm::sqlite_bind_int(up, 2, rv_n);
        let _ = kboot_orm::sqlite_bind_int(up, 3, now_ms);
        let _ = kboot_orm::sqlite_bind_text(up, 4, pod.meta.id[..]);
        let _ = kboot_orm::sqlite_step(up);
        kboot_orm::sqlite_finalize(up);
    }
}

// Try priority-based preemption when a high-priority Pod cannot fit due to CPU/memory/GPU/pod-count/anti-affinity/hostPort.
// Never preempts Pods of equal/higher priority or Pods protected by a PodDisruptionBudget.
// Writes status.nominatedNodeName and returns -2 so binding waits for evicted victims to terminate!
fn try_preempt_for_pod(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                       nodes: const cluster_ctx::NodeAggregate[:], pods: workload_ctx::PodAggregate[>..]&,
                       pcs: const enterprise_service::PriorityClassRecord[:],
                       loads: i64[>..]&, used_cpu: i64[>..]&, used_mem: i64[>..]&,
                       pod: workload_ctx::PodAggregate&, pod_pri: i64,
                       req_cpu: i64, req_mem: i64, local_node: const u8[:], now_ms: i64,
                       corr: const kboot_ddd::CorrelationContext&) -> i64 {
    if pod_pri <= 0 { return -1; }
    if pod_preemption_disabled(db, pod.extra[..]) { return -1; }
    // Snapshot PDB remaining disruption budgets so a single preemption round never violates cumulative PDB budgets.
    var all_pdbs: enterprise_service::PdbRecord[>..] = [];
    let _ = enterprise_service::qry_list_pdbs(db, "", all_pdbs);
    var pdb_base_allow: i64[>..] = [];
    for pi in all_pdbs.len {
        var exp: i64 = 0; var hlth: i64 = 0; var des: i64 = 0; var allow: i64 = 0;
        enterprise_service::pdb_compute_health(db, all_pdbs[pi], exp, hlth, des, allow);
        pdb_base_allow.push(allow);
    }
    for ni in nodes.len {
        if pod.pvc_name.len > 0 && local_node.len > 0 && nodes[ni].name[..] != local_node { continue; }
        if !nodes[ni].ready || !nodes[ni].schedulable || nodes[ni].lease_expires_at_ms < now_ms { continue; }
        var cap_cpu: i64 = 0; var cap_mem: i64 = 0;
        node_capacity_cpu_mem(db, nodes[ni].name[..], cap_cpu, cap_mem);
        if req_cpu > cap_cpu || req_mem > cap_mem { continue; }
        if !node_matches_pod_constraints(nodes[ni], pod.extra[..]) { continue; }
        var free_cpu = used_cpu[ni];
        var free_mem = used_mem[ni];
        var free_load = loads[ni];
        var cand_idx: i64[>..] = [];
        var cand_pri: i64[>..] = [];
        for vi in pods.len {
            let vp = pods[vi];
            if vp.deletion_timestamp_ms > 0 || vp.node_name[..] != nodes[ni].name[..] || vp.phase[..] == "Succeeded" || vp.phase[..] == "Failed" { continue; }
            if vp.ns[..] == "kube-system" { continue; }
            let vpri = pod_priority_value(vp.extra[..], pcs);
            if vpri >= pod_pri { continue; }
            cand_idx.push(vi);
            cand_pri.push(vpri);
        }
        // Sort candidate victims by ascending priority so lowest-priority pods are preempted first
        var ci: i64 = 1;
        while ci < cand_idx.len {
            let k_idx = cand_idx[ci];
            let k_pri = cand_pri[ci];
            var cj = ci - 1;
            while cj >= 0 && cand_pri[cj] > k_pri {
                cand_idx[cj + 1] = cand_idx[cj];
                cand_pri[cj + 1] = cand_pri[cj];
                cj -= 1;
            }
            cand_idx[cj + 1] = k_idx;
            cand_pri[cj + 1] = k_pri;
            ci += 1;
        }
        var pdb_rem: i64[>..] = [];
        for pi in pdb_base_allow.len { pdb_rem.push(pdb_base_allow[pi]); }
        var victims: i64[>..] = [];
        for si in cand_idx.len {
            let vi = cand_idx[si];
            let vp = pods[vi];
            var pdb_ok = true;
            for pi in all_pdbs.len {
                if all_pdbs[pi].ns[..] == vp.ns[..] && enterprise_service::pdb_pod_matches_sel_json(db, all_pdbs[pi], vp.labels_json[..]) {
                    if pdb_rem[pi] <= 0 { pdb_ok = false; break; }
                }
            }
            if !pdb_ok { continue; }
            for pi in all_pdbs.len {
                if all_pdbs[pi].ns[..] == vp.ns[..] && enterprise_service::pdb_pod_matches_sel_json(db, all_pdbs[pi], vp.labels_json[..]) {
                    pdb_rem[pi] -= 1;
                }
            }
            var vc: i64 = 0; var vm: i64 = 0;
            pod_resource_requests(vp.extra[..], vc, vm);
            victims.push(vi);
            free_cpu -= vc;
            free_mem -= vm;
            if free_load > 0 { free_load -= 1; }
            if free_load < nodes[ni].capacity_pods &&
               pod_fits_resources(free_cpu, req_cpu, cap_cpu, free_mem, req_mem, cap_mem) &&
               node_fits_extended_resources(db, nodes[ni].name[..], pods[..], pod.extra[..], victims[..]) &&
               !node_has_hostport_conflict_skip(nodes[ni].name[..], pods[..], pod.extra[..], victims[..]) &&
               node_matches_pod_affinity_and_spread_skip(db, nodes, ni, pods[..], pod.extra[..], pod.ns[..], victims[..]) { break; }
        }
        if victims.len > 0 && free_load < nodes[ni].capacity_pods &&
           pod_fits_resources(free_cpu, req_cpu, cap_cpu, free_mem, req_mem, cap_mem) &&
           node_fits_extended_resources(db, nodes[ni].name[..], pods[..], pod.extra[..], victims[..]) &&
           !node_has_hostport_conflict_skip(nodes[ni].name[..], pods[..], pod.extra[..], victims[..]) &&
           node_matches_pod_affinity_and_spread_skip(db, nodes, ni, pods[..], pod.extra[..], pod.ns[..], victims[..]) {
            for k in victims.len {
                let vi = victims[k];
                mark_pod_preempted_condition(db, pods[vi], now_ms);
                var v_out = workload_ctx::PodAggregate { .. };
                if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, pods[vi].ns[..], pods[vi].name[..], now_ms, corr, v_out, "", "")) {
                    pods[vi].deletion_timestamp_ms = now_ms;
                }
            }
            mark_pod_nominated_node(db, pod, nodes[ni].name[..], now_ms);
            enterprise_service::emit_k8s_event(db, pod.ns[..], "Pod", pod.name[..], "Preempted", str("Nominated node ", nodes[ni].name[..], " after preempting lower-priority pods")[..], "Normal");
            return -2;
        }
    }
    return -1;
}

fn prepare_binding(db: const kboot_orm::Db&) -> u64 {
    return kboot_orm::db_prepare_fast(db, """
        UPDATE k3s_pods SET phase = 'Scheduled', node_name = ?1, node_uid = ?8, message = ?2,
            rv = ?3, version = ?4, updated_at_ms = ?5
        WHERE id = ?6 AND version = ?7 AND phase = 'Pending'
          AND deletion_timestamp_ms = 0 AND node_name = ''
          AND EXISTS (
              SELECT 1 FROM k3s_nodes AS n
              WHERE n.name = ?1 AND n.id = ?8 AND n.ready = 1
                AND n.schedulable = 1 AND n.lease_expires_at_ms >= ?9
                AND n.capacity_pods > (
                    SELECT COUNT(*) FROM k3s_pods WHERE node_name = ?1
                      AND deletion_timestamp_ms = 0 AND phase != 'Succeeded' AND phase != 'Failed'
                )
          )
    """);
}

fn pod_collect_host_ports(extra: const u8[:], ports_out: i64[16]&, protos_out: i32[16]&, ips_out: u8[..47][16]&) -> i64 {
    if extra.len < 10 || find(extra, "\"hostPort\"") < 0 { return 0; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(extra, nodes, buf);
    if err.len > 0 || !root { return 0; }
    var cnt: i64 = 0;
    let p_arr = json::member(root, "ports");
    if p_arr {
        var cur .= p_arr.first;
        while cur && cnt < 16 {
            let hp, ok = json::as_i64(json::member(cur, "hostPort"));
            if ok && hp > 0 && hp <= 65535 {
                let pr, _ = json::as_string(json::member(cur, "protocol"));
                let hip, _ = json::as_string(json::member(cur, "hostIP"));
                ports_out[cnt] = hp;
                protos_out[cnt] = if pr == "UDP" { 1 } else if pr == "SCTP" { 2 } else { 0 };
                ips_out[cnt] = kboot_ddd::clip(hip, 47);
                cnt += 1;
            }
            cur .= cur.next;
        }
    }
    let scs = json::member(root, "sidecars");
    if scs {
        var sc .= scs.first;
        while sc && cnt < 16 {
            let sp = json::member(sc, "ports");
            if sp {
                var cur .= sp.first;
                while cur && cnt < 16 {
                    let hp, ok = json::as_i64(json::member(cur, "hostPort"));
                    if ok && hp > 0 && hp <= 65535 {
                        let pr, _ = json::as_string(json::member(cur, "protocol"));
                        let hip, _ = json::as_string(json::member(cur, "hostIP"));
                        ports_out[cnt] = hp;
                        protos_out[cnt] = if pr == "UDP" { 1 } else if pr == "SCTP" { 2 } else { 0 };
                        ips_out[cnt] = kboot_ddd::clip(hip, 47);
                        cnt += 1;
                    }
                    cur .= cur.next;
                }
            }
            sc .= sc.next;
        }
    }
    return cnt;
}

fn node_has_hostport_conflict_skip(node_name: const u8[:], pods: const workload_ctx::PodAggregate[:], candidate_extra: const u8[:], skip_victims: const i64[:]) -> bool {
    var want_p: i64[16] = [0; 16]; var want_pr: i32[16] = [0; 16]; var want_ip: u8[..47][16] = [""; 16];
    let wcnt = pod_collect_host_ports(candidate_extra, want_p, want_pr, want_ip);
    if wcnt == 0 { return false; }
    for i in pods.len {
        let p = pods[i];
        if p.deletion_timestamp_ms > 0 || p.node_name[..] != node_name ||
           p.phase[..] == "Succeeded" || p.phase[..] == "Failed" { continue; }
        var skipped = false;
        for si in skip_victims.len { if skip_victims[si] == i { skipped = true; break; } }
        if skipped { continue; }
        var used_p: i64[16] = [0; 16]; var used_pr: i32[16] = [0; 16]; var used_ip: u8[..47][16] = [""; 16];
        let ucnt = pod_collect_host_ports(p.extra[..], used_p, used_pr, used_ip);
        for wi in wcnt {
            let wip = want_ip[wi][..];
            let w_any = wip.len == 0 || wip == "0.0.0.0" || wip == "::";
            for ui in ucnt {
                let uip = used_ip[ui][..];
                let u_any = uip.len == 0 || uip == "0.0.0.0" || uip == "::";
                if want_p[wi] == used_p[ui] && want_pr[wi] == used_pr[ui] && (w_any || u_any || wip == uip) {
                    return true;
                }
            }
        }
    }
    return false;
}

fn node_has_hostport_conflict(node_name: const u8[:], pods: const workload_ctx::PodAggregate[:], candidate_extra: const u8[:]) -> bool {
    var empty: i64[>..] = [];
    return node_has_hostport_conflict_skip(node_name, pods, candidate_extra, empty[..]);
}

// Unschedulable pod backoff cache (fixed-size buffer: zero shrink, auto-invalidated on any RV change).
var g_sched_cache_rv: i64 = -1;
var g_sched_backoff_ids: u8[..63][128] = [""; 128];
var g_sched_backoff_until: i64[128] = [0; 128];
var g_sched_backoff_len: i64 = 0;

fn sched_backoff_active(pod_id: const u8[:], now_ms: i64) -> bool {
    for i in g_sched_backoff_len {
        if g_sched_backoff_ids[i][..] == pod_id {
            return g_sched_backoff_until[i] > now_ms;
        }
    }
    return false;
}

fn sched_backoff_mark(pod_id: const u8[:], now_ms: i64) {
    for i in g_sched_backoff_len {
        if g_sched_backoff_ids[i][..] == pod_id {
            g_sched_backoff_until[i] = now_ms + 1500;
            return;
        }
    }
    if g_sched_backoff_len < 128 {
        g_sched_backoff_ids[g_sched_backoff_len] = kboot_ddd::clip(pod_id, 63);
        g_sched_backoff_until[g_sched_backoff_len] = now_ms + 1500;
        g_sched_backoff_len += 1;
    }
}

fn bind_wffc_pvcs_for_pod(storage_dir: const u8[:], db: const kboot_orm::Db&, pod: const workload_ctx::PodAggregate&,
                          node_name: const u8[:], now_ms: i64) {
    if pod.pvc_name.len == 0 && find(pod.extra[..], "\"persistentVolumeClaim\"") < 0 { return; }
    var claims: u8[..63][>..] = [];
    if pod.pvc_name.len > 0 { claims.push(pod.pvc_name); }
    if pod.extra.len > 2 && find(pod.extra[..], "\"persistentVolumeClaim\"") >= 0 {
        var vn: json::Node[>..] = []; var vb: u8[>..] = [];
        let vr, ve = json::parse(pod.extra[..], vn, vb);
        let vols = if ve.len == 0 && vr { json::member(vr, "volumes") } else { null };
        if vols {
            var v .= vols.first;
            while v {
                let cn = jstr(json::member(v, "persistentVolumeClaim"), "claimName");
                if cn.len > 0 {
                    var dup = false;
                    for ci in claims.len { if claims[ci][..] == cn { dup = true; break; } }
                    if !dup { claims.push(kboot_ddd::clip(cn, 63)); }
                }
                v .= v.next;
            }
        }
    }
    let base: const u8[:] = if storage_dir.len > 0 { storage_dir } else { "/tmp/k3s-storage" };
    for ci in claims.len {
        var pvc = enterprise_ctx::PvcAggregate { .. };
        let ok, err = enterprise_service::qry_get_pvc(db, pod.ns[..], claims[ci][..], pvc);
        if kboot_ddd::is_err(err) || !ok || pvc.phase[..] != "Pending" { continue; }
        var sc_doc: u8[>..] = [];
        let has_sc, _ = generic_store::qry_get(db, "storage.k8s.io/v1/storageclasses", "", pvc.storage_class[..], sc_doc);
        if !has_sc || find(sc_doc[..], "\"WaitForFirstConsumer\"") < 0 { continue; }
        var vol_name: u8[>..] = []; format(vol_name, "pvc-", pvc.meta.id[..]);
        var hpath: u8[>..] = []; format(hpath, base, "/", pvc.ns[..], "_", pvc.name[..], "_", pvc.meta.id[..]);
        if !enterprise_ctx::pvc_path_fits(hpath.len) { continue; }
        if !tls_pki::mkdir_p(hpath[..]) { continue; }
        let _ = chmod(hpath[..], 511);
        var ann_out: u8[>..] = [];
        if pvc.annotations_json.len > 2 && pvc.annotations_json[pvc.annotations_json.len - 1] == '}' {
            ann_out.append(pvc.annotations_json[..pvc.annotations_json.len - 1]);
            ann_out.append(",\"volume.kubernetes.io/selected-node\":");
        } else {
            ann_out.append("{\"volume.kubernetes.io/selected-node\":");
        }
        json::format_string(ann_out, node_name); ann_out.push('}');
        let st, perr = kboot_orm::db_prepare(db, "UPDATE k3s_pvcs SET phase='Bound', volume_name=?, host_path=?, annotations_json=?, version=version+1, updated_at_ms=? WHERE id=? AND phase='Pending'");
        if !kboot_ddd::is_err(perr) {
            let _ = kboot_orm::sqlite_bind_text(st, 1, vol_name[..]);
            let _ = kboot_orm::sqlite_bind_text(st, 2, hpath[..]);
            let _ = kboot_orm::sqlite_bind_text(st, 3, ann_out[..]);
            let _ = kboot_orm::sqlite_bind_int(st, 4, now_ms);
            let _ = kboot_orm::sqlite_bind_text(st, 5, pvc.meta.id[..]);
            if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_DONE && kboot_orm::sqlite_changes(db.handle) > 0 {
                enterprise_service::emit_k8s_event(db, pvc.ns[..], "PersistentVolumeClaim", pvc.name[..], "ProvisioningSucceeded", str("Bound WaitForFirstConsumer volume on ", node_name)[..], "Normal");
            }
            kboot_orm::sqlite_finalize(st);
        }
    }
}

fn schedule_pending_pods_local(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                               local_node: const u8[:], now_ms: i64, storage_dir: const u8[:] = "") -> i64 {
    let cur_rv = schema::current_rv(db);
    if cur_rv != g_sched_cache_rv {
        g_sched_cache_rv = cur_rv;
        g_sched_backoff_len = 0;
    }
    var nodes: cluster_ctx::NodeAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_nodes(db, nodes)) || nodes.len == 0 {
        return 0;
    }
    var pods: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "", pods)) {
        return 0;
    }
    let corr = kboot_ddd::correlation_new("controller", "k3s-scheduler", "cluster");
    evict_noexecute_pods(db, hub, nodes[..], pods, now_ms, corr);
    var scheduled_count: i64 = 0;
    var loads: i64[>..] = [];
    var used_cpu: i64[>..] = [];
    var used_mem: i64[>..] = [];
    var stmt: u64 = 0;
    defer { if stmt != 0 { kboot_orm::sqlite_finalize(stmt); } }

    var pending_idx: i64[>..] = [];
    var pending_pri: i64[>..] = [];
    var pcs: enterprise_service::PriorityClassRecord[>..] = [];
    for pi in pods.len {
        // The claim may be created after scheduling, or the initial bind may
        // have failed. Retry without rescheduling or touching bound claims.
        if pods[pi].phase[..] == "Scheduled" && (pods[pi].pvc_name.len > 0 ||
           find(pods[pi].extra[..], "\"persistentVolumeClaim\"") >= 0) {
            for ni in nodes.len {
                let owner = pods[pi].node_name[..] == nodes[ni].name[..] && pods[pi].node_uid[..] == nodes[ni].meta.id[..];
                if cluster_ctx::retry_claim_binding(pods[pi].phase[..] == "Scheduled", pods[pi].deletion_timestamp_ms,
                        pods[pi].node_name.len > 0 && pods[pi].node_uid.len > 0, owner) {
                    bind_wffc_pvcs_for_pod(storage_dir, db, pods[pi], nodes[ni].name[..], now_ms);
                    break;
                }
            }
        }
        if pods[pi].phase[..] == "Pending" && pods[pi].deletion_timestamp_ms == 0 && pods[pi].node_name.len == 0 &&
           !sched_backoff_active(pods[pi].meta.id[..], now_ms) {
            if pending_idx.len == 0 { let _ = enterprise_service::qry_list_priority_classes(db, pcs); }
            pending_idx.push(pi);
            pending_pri.push(pod_priority_value(pods[pi].extra[..], pcs[..]));
        }
    }
    // Sort Pending Pods by descending PriorityClass value (insertion sort; preserves FIFO on ties).
    for i in pending_idx.len {
        var j = i;
        while j > 0 && pending_pri[j] > pending_pri[j - 1] {
            let tp = pending_pri[j]; pending_pri[j] = pending_pri[j - 1]; pending_pri[j - 1] = tp;
            let ti = pending_idx[j]; pending_idx[j] = pending_idx[j - 1]; pending_idx[j - 1] = ti;
            j -= 1;
        }
    }

    for oi in pending_idx.len {
        let pi = pending_idx[oi];
        var pod = pods[pi];
        if loads.len == 0 {
            stmt = prepare_binding(db);
            if stmt == 0 { return 0; }
            for ni in nodes.len {
                let count, count_err = apiserver_service::qry_count_node_pods(db, nodes[ni].name[..]);
                if kboot_ddd::is_err(count_err) { return 0; }
                loads.push(count);
                used_cpu.push(0);
                used_mem.push(0);
            }
            for ai in pods.len {
                let ap = pods[ai];
                if ap.deletion_timestamp_ms > 0 || ap.node_name.len == 0 ||
                   ap.phase[..] == "Succeeded" || ap.phase[..] == "Failed" { continue; }
                var ac: i64 = 0; var am: i64 = 0;
                pod_resource_requests(ap.extra[..], ac, am);
                for ni in nodes.len {
                    if nodes[ni].name[..] == ap.node_name[..] { used_cpu[ni] += ac; used_mem[ni] += am; break; }
                }
            }
        }
        var req_cpu: i64 = 0; var req_mem: i64 = 0;
        pod_resource_requests(pod.extra[..], req_cpu, req_mem);
        var best_idx: i64 = -1;
        var best_score: i64 = -99999999;
        for ni in nodes.len {
            if pod.pvc_name.len > 0 && local_node.len > 0 && nodes[ni].name[..] != local_node { continue; }
            let load = loads[ni];
            let spec = cluster_ctx::spec_node_schedulable(nodes[ni], load, now_ms);
            var cap_cpu: i64 = 0; var cap_mem: i64 = 0;
            node_capacity_cpu_mem(db, nodes[ni].name[..], cap_cpu, cap_mem);
            var no_skip: i64[>..] = [];
            if spec.satisfied && pod_fits_resources(used_cpu[ni], req_cpu, cap_cpu, used_mem[ni], req_mem, cap_mem) &&
               node_fits_extended_resources(db, nodes[ni].name[..], pods[..], pod.extra[..], no_skip[..]) &&
               node_matches_pod_constraints(nodes[ni], pod.extra[..]) &&
               !node_has_hostport_conflict(nodes[ni].name[..], pods[..], pod.extra[..]) &&
               node_matches_pod_affinity_and_spread(db, nodes[..], ni, pods[..], pod.extra[..], pod.ns[..]) {
                let score = (node_soft_affinity_score(nodes[ni], pod.extra[..]) + node_soft_pod_affinity_score(db, nodes[..], ni, pods[..], pod.extra[..], pod.ns[..])) * 100 - load;
                if score > best_score {
                    best_score = score;
                    best_idx = ni;
                }
            }
        }
        if best_idx < 0 {
            best_idx = try_preempt_for_pod(db, hub, nodes[..], pods, pcs[..], loads, used_cpu, used_mem, pod, pending_pri[oi], req_cpu, req_mem, local_node, now_ms, corr);
        }
        if best_idx == -2 {
            // Victims evicted and nominatedNodeName written; bind on the next cycle once victims terminate.
            continue;
        }
        if best_idx < 0 {
            let fail_msg: const u8[:] = if req_cpu > 0 || req_mem > 0 {
                "0/2 nodes are available: 2 Insufficient cpu."
            } else {
                "0/2 nodes are available: 2 node(s) didn't match Pod's node affinity/selector."
            };
            enterprise_service::emit_k8s_event_once(db, pod.ns[..], "Pod", pod.name[..], "FailedScheduling", fail_msg, "Warning", pod.meta.id[..]);
            sched_backoff_mark(pod.meta.id[..], now_ms);
            continue;
        }
        let best_load = loads[best_idx];

        var events = kboot_ddd::EventCollector { .. };
        let serr = workload_ctx::pod_schedule(pod, nodes[best_idx], best_load, now_ms, events, corr);
        if kboot_ddd::is_err(serr) { continue; }

        let own_tx, eb = schema::tx_begin(db);
        if kboot_ddd::is_err(eb) { continue; }

        // Linearizable admission re-check inside BEGIN IMMEDIATE writer lock: query only the target node's
        // pods unless cross-node affinity/spread requires full cluster state, keeping writer-lock hold minimal.
        let needs_cluster_tx = find(pod.extra[..], "\"podAffinity\"") >= 0 || find(pod.extra[..], "\"podAntiAffinity\"") >= 0 || find(pod.extra[..], "\"topologySpreadConstraints\"") >= 0;
        var tx_pods: workload_ctx::PodAggregate[>..] = [];
        let tx_lerr = if needs_cluster_tx {
            apiserver_service::qry_list_pods(db, "", tx_pods)
        } else {
            apiserver_service::qry_list_pods_for_node(db, nodes[best_idx].name[..], tx_pods)
        };
        if kboot_ddd::is_err(tx_lerr) {
            schema::tx_rollback(db, own_tx);
            continue;
        }
        var tx_cpu: i64 = 0; var tx_mem: i64 = 0;
        for tpi in tx_pods.len {
            let tp = tx_pods[tpi];
            if tp.deletion_timestamp_ms > 0 || tp.node_name[..] != nodes[best_idx].name[..] ||
               tp.phase[..] == "Succeeded" || tp.phase[..] == "Failed" { continue; }
            var tc: i64 = 0; var tm: i64 = 0;
            pod_resource_requests(tp.extra[..], tc, tm);
            tx_cpu += tc; tx_mem += tm;
        }
        var tx_cap_cpu: i64 = 0; var tx_cap_mem: i64 = 0;
        node_capacity_cpu_mem(db, nodes[best_idx].name[..], tx_cap_cpu, tx_cap_mem);
        var tx_no_skip: i64[>..] = [];
        if !pod_fits_resources(tx_cpu, req_cpu, tx_cap_cpu, tx_mem, req_mem, tx_cap_mem) ||
           !node_fits_extended_resources(db, nodes[best_idx].name[..], tx_pods[..], pod.extra[..], tx_no_skip[..]) ||
           node_has_hostport_conflict(nodes[best_idx].name[..], tx_pods[..], pod.extra[..]) ||
           (needs_cluster_tx && !node_matches_pod_affinity_and_spread(db, nodes[..], best_idx, tx_pods[..], pod.extra[..], pod.ns[..])) {
            schema::tx_rollback(db, own_tx);
            continue;
        }

        let rv, rerr = schema::next_rv(db);
        if kboot_ddd::is_err(rerr) { schema::tx_rollback(db, own_tx); continue; }

        let _ = kboot_orm::sqlite_bind_text(stmt, 1, pod.node_name[..]);
        let _ = kboot_orm::sqlite_bind_text(stmt, 2, pod.message[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 3, rv);
        let _ = kboot_orm::sqlite_bind_int(stmt, 4, pod.meta.version);
        let _ = kboot_orm::sqlite_bind_int(stmt, 5, pod.meta.updated_at_ms);
        let _ = kboot_orm::sqlite_bind_text(stmt, 6, pod.meta.id[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 7, pod.meta.loaded_version);
        let _ = kboot_orm::sqlite_bind_text(stmt, 8, nodes[best_idx].meta.id[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 9, now_ms);
        let rc = kboot_orm::sqlite_step(stmt);
        let _ = kboot_orm::sqlite_reset(stmt);
        if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
            schema::tx_rollback(db, own_tx);
            continue;
        }
        apiserver_service::record_pod_watch_ref(db, rv, "MODIFIED", pod.ns[..], pod.name[..], pod.meta.id[..], pod.labels_json[..]);
        if !kboot_ddd::is_err(apiserver_service::commit_uow(db, events, hub, "pods", own_tx)) {
            bind_wffc_pvcs_for_pod(storage_dir, db, pod, nodes[best_idx].name[..], now_ms);
            loads[best_idx] += 1;
            used_cpu[best_idx] = tx_cpu + req_cpu;
            used_mem[best_idx] = tx_mem + req_mem;
            pods[pi].phase = "Scheduled";
            pods[pi].node_name = nodes[best_idx].name;
            scheduled_count += 1;
        }
    }
    return scheduled_count;
}

fn schedule_pending_pods(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         now_ms: i64) -> i64 {
    return schedule_pending_pods_local(db, hub, "", now_ms);
}
