// Application Layer: Generic Full-Fidelity Kubernetes Resource Document Store
// Serves standard Conformance APIs (PodTemplate, PersistentVolume, VolumeAttachment,
// VolumeAttributesClass, CSIDriver, CSINode, CSR, ClusterTrustBundle, IPAddress,
// ServiceCIDR, Events v1, manual Endpoints/EndpointSlices/ReplicaSets/ReplicationControllers).

namespace generic_store;

import std;
import time;
import json;
import kboot_ddd;
import kboot_orm;
import src.domain.cluster_ctx;
import src.domain.enterprise_ctx;
import src.domain.raft_ctx;
import src.infrastructure.schema;
import src.infrastructure.pod_wire;

fn col_s(stmt: u64, col: i32, out: u8[>..]&) {
    out.clear();
    let _ = kboot_orm::sqlite_col_text(stmt, col, out);
}

fn format_ts(ms: i64, out: u8[>..]&) {
    out.clear();
    if ms <= 0 || !time::format_rfc3339(ms / 1000, out) {
        out.append("1970-01-01T00:00:00Z");
    }
}

fn jstr(node: json::Node?, key: const u8[:]) -> const u8[:] {
    let s, ok = json::as_string(json::member(node, key));
    return if ok { s } else { "" };
}

recursive fn write_json(node: json::Node?, out: u8[>..]&, depth: i32) {
    guard node else { out.append("null"); return; }
    if depth > 24 { out.append("null"); return; }
    match node.val {
        Str s => { json::format_string(out, s.s); },
        Int n => { format(out, n.v); },
        Num f => { format(out, f.v); },
        Bool b => { out.append(if b.v { "true" } else { "false" }); },
        Arr => {
            out.push('[');
            var cur .= node.first;
            while cur {
                write_json(cur, out, depth + 1);
                cur .= cur.next;
                if cur { out.push(','); }
            }
            out.push(']');
        },
        Obj => {
            out.push('{');
            var cur .= node.first;
            while cur {
                json::format_string(out, cur.key);
                out.push(':');
                write_json(cur, out, depth + 1);
                cur .= cur.next;
                if cur { out.push(','); }
            }
            out.push('}');
        },
        _ => { out.append("null"); },
    }
}

// Shallow/recursive JSON merge patch (RFC 7396)
recursive fn merge_json_nodes(base: json::Node?, patch: json::Node?, out: u8[>..]&, depth: i32) {
    if depth > 24 { write_json(patch, out, 0); return; }
    if !patch { write_json(base, out, depth); return; }
    var p_is_obj = false;
    match patch.val { Obj => { p_is_obj = true; }, _ => {}, }
    if !p_is_obj { write_json(patch, out, depth); return; }
    var b_is_obj = false;
    if base { match base.val { Obj => { b_is_obj = true; }, _ => {}, } }
    if !b_is_obj {
        out.push('{');
        var first = true;
        var pf .= patch.first;
        while pf {
            var is_n = false;
            match pf.val { Null => { is_n = true; }, _ => {}, }
            if !is_n {
                if !first { out.push(','); }
                first = false;
                json::format_string(out, pf.key);
                out.push(':');
                write_json(pf, out, depth + 1);
            }
            pf .= pf.next;
        }
        out.push('}');
        return;
    }
    out.push('{');
    var first = true;
    guard base else { out.push('}'); return; }
    var bf .= base.first;
    while bf {
        let pm = json::member(patch, bf.key);
        if pm {
            var is_n = false;
            match pm.val { Null => { is_n = true; }, _ => {}, }
            if !is_n {
                if !first { out.push(','); }
                first = false;
                json::format_string(out, bf.key);
                out.push(':');
                merge_json_nodes(bf, pm, out, depth + 1);
            }
        } else {
            if !first { out.push(','); }
            first = false;
            json::format_string(out, bf.key);
            out.push(':');
            write_json(bf, out, depth + 1);
        }
        bf .= bf.next;
    }
    var pf .= patch.first;
    while pf {
        if !json::member(base, pf.key) {
            var is_n = false;
            match pf.val { Null => { is_n = true; }, _ => {}, }
            if !is_n {
                if !first { out.push(','); }
                first = false;
                json::format_string(out, pf.key);
                out.push(':');
                merge_json_nodes(null, pf, out, depth + 1);
            }
        }
        pf .= pf.next;
    }
    out.push('}');
}

fn gen_suffix(out: u8[>..]&) {
    let tid = kboot_ddd::fast_trace_id_trc();
    var s = tid[..];
    if s.len > 5 { s = s[s.len - 5..]; }
    out.append(s);
}

fn resolve_name(meta: json::Node?, out: u8[>..]&) -> bool {
    out.clear();
    let nm = jstr(meta, "name");
    if nm.len > 0 {
        out.append(nm);
        return true;
    }
    let gn = jstr(meta, "generateName");
    if gn.len > 0 {
        var pfx = gn;
        if pfx.len > 50 { pfx = pfx[..50]; }
        out.append(pfx);
        let tid = kboot_ddd::fast_trace_id_trc();
        var sfx = tid[..];
        if sfx.len > 8 { sfx = sfx[sfx.len - 8..]; }
        out.append(sfx);
        return true;
    }
    return false;
}

// Rebuild document JSON with authoritative apiVersion, kind, and metadata fields.
fn normalize_doc(raw_json: const u8[:], api_ver: const u8[:], kind: const u8[:],
                 ns: const u8[:], name: const u8[:], uid: const u8[:],
                 rv: i64, gen: i64, created_ms: i64, out: u8[>..]&) -> bool {
    out.clear();
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(raw_json, nodes, buf);
    if err.len > 0 || !root { return false; }
    match root.val { Obj => {}, _ => { return false; }, }
    var ts: u8[>..] = [];
    format_ts(created_ms, ts);
    out.append("{\"apiVersion\":"); json::format_string(out, api_ver);
    out.append(",\"kind\":"); json::format_string(out, kind);
    out.append(",\"metadata\":{\"name\":"); json::format_string(out, name);
    if ns.len > 0 {
        out.append(",\"namespace\":"); json::format_string(out, ns);
    }
    out.append(",\"uid\":"); json::format_string(out, uid);
    format(out, ",\"resourceVersion\":\"", rv, "\",\"generation\":", gen, ",\"creationTimestamp\":\"", ts[..], "\"");
    let meta = json::member(root, "metadata");
    if meta {
        var mf .= meta.first;
        while mf {
            let k = mf.key;
            if k != "name" && k != "namespace" && k != "uid" && k != "resourceVersion" &&
               k != "generation" && k != "creationTimestamp" {
                out.push(',');
                json::format_string(out, k);
                out.push(':');
                write_json(mf, out, 0);
            }
            mf .= mf.next;
        }
    }
    out.push('}');
    var rf .= root.first;
    while rf {
        let k = rf.key;
        if k != "apiVersion" && k != "kind" && k != "metadata" {
            out.push(',');
            json::format_string(out, k);
            out.push(':');
            write_json(rf, out, 0);
        }
        rf .= rf.next;
    }
    out.push('}');
    return true;
}

fn doc_matches_label_selector(doc_json: const u8[:], sel: const u8[:]) -> bool {
    if sel.len == 0 { return true; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(doc_json, nodes, buf);
    if err.len > 0 || !root { return false; }
    let lbls = json::member(json::member(root, "metadata"), "labels");
    var pos: i64 = 0;
    while pos < sel.len {
        var end = pos;
        var pdepth: i32 = 0;
        while end < sel.len {
            if sel[end] == '(' { pdepth += 1; }
            else if sel[end] == ')' && pdepth > 0 { pdepth -= 1; }
            else if sel[end] == ',' && pdepth == 0 { break; }
            end += 1;
        }
        let part = trim(sel[pos..end]);
        pos = end + 1;
        if part.len == 0 { continue; }
        let notin_p = find(part, " notin ");
        let in_p = if notin_p > 0 { -1 } else { find(part, " in ") };
        if notin_p > 0 || in_p > 0 {
            let is_not = notin_p > 0;
            let k = trim(part[..if is_not { notin_p } else { in_p }]);
            var rhs = trim(part[(if is_not { notin_p + 7 } else { in_p + 4 })..]);
            if rhs.len >= 2 && rhs[0] == '(' && rhs[rhs.len - 1] == ')' { rhs = rhs[1..rhs.len - 1]; }
            let has_k = lbls && json::member(lbls, k);
            let actual = if has_k { jstr(lbls, k) } else { "" };
            var matched = false;
            var vp: i64 = 0;
            while vp <= rhs.len {
                var ve = vp;
                while ve < rhs.len && rhs[ve] != ',' { ve += 1; }
                let cand = trim(rhs[vp..ve]);
                if has_k && cand == actual { matched = true; break; }
                if ve >= rhs.len { break; }
                vp = ve + 1;
            }
            if is_not { if matched { return false; } }
            else { if !matched { return false; } }
            continue;
        }
        let neq = find(part, "!=");
        if neq > 0 {
            let k = trim(part[..neq]);
            let v = trim(part[neq + 2..]);
            if lbls && jstr(lbls, k) == v { return false; }
            continue;
        }
        let eq = find(part, "=");
        if eq > 0 {
            let k = trim(part[..eq]);
            var v = trim(part[eq + 1..]);
            if v.len > 0 && v[0] == '=' { v = trim(v[1..]); }
            if !lbls || !json::member(lbls, k) || jstr(lbls, k) != v { return false; }
            continue;
        }
        if starts_with(part, "!") {
            let k = trim(part[1..]);
            if lbls && json::member(lbls, k) { return false; }
        } else {
            if !lbls || !json::member(lbls, part) { return false; }
        }
    }
    return true;
}

fn resolve_json_dot_path(root: json::Node?, path: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if !root || path.len == 0 { return false; }
    var cur: json::Node? = null;
    cur .= root;
    var p: i64 = 0;
    while p < path.len {
        var e = p;
        while e < path.len && path[e] != '.' { e += 1; }
        let seg = path[p..e];
        p = e + 1;
        if seg.len == 0 { return false; }
        cur .= json::member(cur, seg);
        if !cur { return false; }
    }
    let sv, sok = json::as_string(cur);
    if sok { out.append(sv); return true; }
    let iv, iok = json::as_i64(cur);
    if iok { format(out, iv); return true; }
    let bv, bok = json::as_bool(cur);
    if bok { out.append(if bv { "true" } else { "false" }); return true; }
    return false;
}

fn doc_matches_field_selector(doc_json: const u8[:], ns: const u8[:], name: const u8[:], sel: const u8[:]) -> bool {
    if sel.len == 0 { return true; }
    var pos: i64 = 0;
    while pos < sel.len {
        var end = pos;
        while end < sel.len && sel[end] != ',' { end += 1; }
        let part = trim(sel[pos..end]);
        pos = end + 1;
        if part.len == 0 { continue; }
        let eq = find(part, "=");
        if eq <= 0 { continue; }
        let neg = part[eq - 1] == '!';
        let k = trim(if neg { part[..eq - 1] } else { part[..eq] });
        var v = trim(part[eq + 1..]);
        if !neg && v.len > 0 && v[0] == '=' { v = trim(v[1..]); }
        var actual: u8[>..] = [];
        var checked = false;
        var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
        if k == "metadata.name" { actual.append(name); checked = true; }
        else if k == "metadata.namespace" { actual.append(ns); checked = true; }
        else if k.len > 0 {
            let dr, dpe = json::parse(doc_json, dn, dbuf);
            if dpe.len == 0 && dr {
                checked = true;
                if k == "source" || k == "source.component" || k == "reportingComponent" || k == "reportingController" {
                    let s1, ok1 = json::as_string(json::member(json::member(dr, "source"), "component"));
                    if ok1 && s1.len > 0 { actual.append(s1); }
                    else {
                        let s1b, ok1b = json::as_string(json::member(dr, "reportingComponent"));
                        if ok1b && s1b.len > 0 { actual.append(s1b); }
                        else {
                            let s1c, ok1c = json::as_string(json::member(dr, "reportingController"));
                            if ok1c { actual.append(s1c); }
                        }
                    }
                } else if starts_with(k, "involvedObject.") {
                    let s2, ok2 = json::as_string(json::member(json::member(dr, "involvedObject"), k[15..]));
                    if ok2 { actual.append(s2); }
                    else {
                        let s2b, ok2b = json::as_string(json::member(json::member(dr, "regarding"), k[15..]));
                        if ok2b { actual.append(s2b); }
                    }
                } else if starts_with(k, "regarding.") {
                    let s2, ok2 = json::as_string(json::member(json::member(dr, "regarding"), k[10..]));
                    if ok2 { actual.append(s2); }
                } else {
                    let _ = resolve_json_dot_path(dr, k, actual);
                }
            }
        }
        if checked {
            if neg { if actual[..] == v { return false; } }
            else { if actual[..] != v { return false; } }
        }
    }
    return true;
}

fn record_watch_event_checked(db: const kboot_orm::Db&, rv: i64, gvk_key: const u8[:],
                              ns: const u8[:], name: const u8[:], ev_type: const u8[:], obj_json: const u8[:]) -> bool {
    if starts_with(gvk_key, "_internal/") { return true; }
    let st, err = kboot_orm::db_prepare(db, "INSERT INTO k3s_watch_events (rv, gvk_key, namespace, name, ev_type, obj_json) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(rv, gvk_key, namespace, name) DO UPDATE SET ev_type=excluded.ev_type, obj_json=excluded.obj_json");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    if kboot_orm::sqlite_bind_int(st, 1, rv) != 0 ||
       kboot_orm::sqlite_bind_text(st, 2, gvk_key) != 0 ||
       kboot_orm::sqlite_bind_text(st, 3, ns) != 0 ||
       kboot_orm::sqlite_bind_text(st, 4, name) != 0 ||
       kboot_orm::sqlite_bind_text(st, 5, ev_type) != 0 ||
       kboot_orm::sqlite_bind_text(st, 6, obj_json) != 0 {
        return false;
    }
    return kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_DONE;
}

fn record_watch_event(db: const kboot_orm::Db&, rv: i64, gvk_key: const u8[:],
                      ns: const u8[:], name: const u8[:], ev_type: const u8[:], obj_json: const u8[:]) {
    let _ = record_watch_event_checked(db, rv, gvk_key, ns, name, ev_type, obj_json);
}

fn prune_watch_events(db: const kboot_orm::Db&, keep_window: i64) {
    let cur = schema::current_rv(db);
    let win = if keep_window < 100 { 100 } else if keep_window > 100000 { 100000 } else { keep_window };
    if cur < 0 || cur > 9223372036854775000 { return; }
    let cutoff = raft_ctx::watch_prune_cutoff(cur, win);
    if cutoff > 0 {
        let pst, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_watch_events WHERE rv < ?");
        if !kboot_ddd::is_err(perr) {
            let _ = kboot_orm::sqlite_bind_int(pst, 1, cutoff);
            let _ = kboot_orm::sqlite_step(pst);
            kboot_orm::sqlite_finalize(pst);
        }
    }
    // Hard row-count ceiling so bursty reconciles cannot bloat Raft state.db snapshots.
    let cst, cerr = kboot_orm::db_prepare(db, "DELETE FROM k3s_watch_events WHERE rv < COALESCE((SELECT rv FROM k3s_watch_events ORDER BY rv DESC LIMIT 1 OFFSET ?), 0)");
    if !kboot_ddd::is_err(cerr) {
        let _ = kboot_orm::sqlite_bind_int(cst, 1, win);
        let _ = kboot_orm::sqlite_step(cst);
        kboot_orm::sqlite_finalize(cst);
    }
}

fn qry_watch_events(db: const kboot_orm::Db&, gvk_key: const u8[:], ns: const u8[:],
                    label_sel: const u8[:], field_sel: const u8[:], since_rv: i64,
                    last_rv_out: i64&, events_out: u8[>..]&) -> i64 {
    last_rv_out = since_rv;
    let sql: const u8[:] = if ns.len > 0 {
        "SELECT rv, namespace, name, ev_type, obj_json FROM k3s_watch_events WHERE gvk_key=? AND namespace=? AND rv>? ORDER BY rv ASC"
    } else {
        "SELECT rv, namespace, name, ev_type, obj_json FROM k3s_watch_events WHERE gvk_key=? AND rv>? ORDER BY rv ASC"
    };
    let st, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return 0; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, gvk_key);
    if ns.len > 0 {
        let _ = kboot_orm::sqlite_bind_text(st, 2, ns);
        let _ = kboot_orm::sqlite_bind_int(st, 3, since_rv);
    } else {
        let _ = kboot_orm::sqlite_bind_int(st, 2, since_rv);
    }
    var cnt: i64 = 0;
    var rns: u8[>..] = []; var rnm: u8[>..] = []; var rtype: u8[>..] = []; var rdoc: u8[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let rv = kboot_orm::sqlite_col_int(st, 0);
        if rv > last_rv_out { last_rv_out = rv; }
        col_s(st, 1, rns); col_s(st, 2, rnm); col_s(st, 3, rtype); col_s(st, 4, rdoc);
        if !doc_matches_field_selector(rdoc[..], rns[..], rnm[..], field_sel) { continue; }
        if !doc_matches_label_selector(rdoc[..], label_sel) { continue; }
        events_out.append("{\"type\":\"");
        events_out.append(rtype[..]);
        events_out.append("\",\"object\":");
        events_out.append(rdoc[..]);
        events_out.append("}\n");
        cnt += 1;
    }
    return cnt;
}

fn qry_watch_events_tracked(db: const kboot_orm::Db&, gvk_key: const u8[:], ns: const u8[:],
                            label_sel: const u8[:], field_sel: const u8[:], since_rv: i64,
                            last_rv_out: i64&, tracked_keys: u8[..320][>..]&, events_out: u8[>..]&) -> i64 {
    last_rv_out = since_rv;
    let sql: const u8[:] = if ns.len > 0 {
        "SELECT rv, namespace, name, ev_type, obj_json FROM k3s_watch_events WHERE gvk_key=? AND namespace=? AND rv>? ORDER BY rv ASC"
    } else {
        "SELECT rv, namespace, name, ev_type, obj_json FROM k3s_watch_events WHERE gvk_key=? AND rv>? ORDER BY rv ASC"
    };
    let st, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return 0; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, gvk_key);
    if ns.len > 0 {
        let _ = kboot_orm::sqlite_bind_text(st, 2, ns);
        let _ = kboot_orm::sqlite_bind_int(st, 3, since_rv);
    } else {
        let _ = kboot_orm::sqlite_bind_int(st, 2, since_rv);
    }
    var cnt: i64 = 0;
    var rns: u8[>..] = []; var rnm: u8[>..] = []; var rtype: u8[>..] = []; var rdoc: u8[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        let rv = kboot_orm::sqlite_col_int(st, 0);
        if rv > last_rv_out { last_rv_out = rv; }
        col_s(st, 1, rns); col_s(st, 2, rnm); col_s(st, 3, rtype); col_s(st, 4, rdoc);
        let key = str(rns[..], "/", rnm[..]);
        var found_idx: i64 = -1;
        for ti in tracked_keys.len {
            if tracked_keys[ti][..] == key[..] { found_idx = ti; break; }
        }
        let matches = doc_matches_field_selector(rdoc[..], rns[..], rnm[..], field_sel) &&
                      doc_matches_label_selector(rdoc[..], label_sel);
        var emit_type: const u8[:] = "";
        if rtype[..] == "DELETED" {
            if found_idx >= 0 {
                tracked_keys[found_idx] = "";
                emit_type = "DELETED";
            } else if matches {
                emit_type = "DELETED";
            }
        } else if matches {
            if rtype[..] == "ADDED" {
                if found_idx < 0 { tracked_keys.push(kboot_ddd::clip(key[..], 320)); }
                emit_type = "ADDED";
            } else if found_idx < 0 {
                tracked_keys.push(kboot_ddd::clip(key[..], 320));
                // If an earlier event at rv <= since_rv already matched this selector (e.g. object was deleted
                // before the follow-watch opened, so initial list was empty), preserve MODIFIED instead of turning it into ADDED.
                var existed_at_since = false;
                if since_rv > 0 {
                    let pst, perr = kboot_orm::db_prepare(db, "SELECT ev_type, obj_json FROM k3s_watch_events WHERE gvk_key=? AND namespace=? AND name=? AND rv<=? ORDER BY rv DESC LIMIT 1");
                    if !kboot_ddd::is_err(perr) {
                        let _ = kboot_orm::sqlite_bind_text(pst, 1, gvk_key);
                        let _ = kboot_orm::sqlite_bind_text(pst, 2, rns[..]);
                        let _ = kboot_orm::sqlite_bind_text(pst, 3, rnm[..]);
                        let _ = kboot_orm::sqlite_bind_int(pst, 4, since_rv);
                        if kboot_orm::sqlite_step(pst) == kboot_orm::SQLITE_ROW {
                            var pt: u8[>..] = []; var pd: u8[>..] = [];
                            col_s(pst, 0, pt); col_s(pst, 1, pd);
                            if pt[..] != "DELETED" &&
                               doc_matches_field_selector(pd[..], rns[..], rnm[..], field_sel) &&
                               doc_matches_label_selector(pd[..], label_sel) {
                                existed_at_since = true;
                            }
                        }
                        kboot_orm::sqlite_finalize(pst);
                    }
                }
                emit_type = if existed_at_since { "MODIFIED" } else { "ADDED" };
            } else {
                emit_type = "MODIFIED";
            }
        } else if found_idx >= 0 {
            tracked_keys[found_idx] = "";
            emit_type = "DELETED";
        }
        if emit_type.len > 0 {
            events_out.append("{\"type\":\"");
            events_out.append(emit_type);
            events_out.append("\",\"object\":");
            events_out.append(rdoc[..]);
            events_out.append("}\n");
            cnt += 1;
        }
    }
    // Compact deleted tombstones so long-lived selector watches stay O(live) instead of O(churn).
    var widx: i64 = 0;
    for ri in tracked_keys.len {
        if tracked_keys[ri].len > 0 {
            if widx != ri { tracked_keys[widx] = tracked_keys[ri]; }
            widx += 1;
        }
    }
    if widx < tracked_keys.len { tracked_keys.resize(widx); }
    return cnt;
}

// Invalid creates never reach INSERT's namespace guard. Recheck the same
// condition and name uniqueness in one snapshot before reporting 422.
fn reject_limit_range_create(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let st, err = kboot_orm::db_prepare(db, "SELECT EXISTS(SELECT 1 FROM k3s_generic_docs d WHERE d.gvk_key='v1/limitranges' AND d.namespace=n.name AND d.name=?) FROM k3s_namespaces n WHERE n.name=? AND n.phase='Active'");
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(st);
    if kboot_orm::sqlite_bind_text(st,1,name) != 0 || kboot_orm::sqlite_bind_text(st,2,ns) != 0 {
        return kboot_ddd::err_infra("namespace_bind","cannot bind LimitRange namespace");
    }
    let rc = kboot_orm::sqlite_step(st);
    if rc == kboot_orm::SQLITE_DONE { return kboot_ddd::err_not_found("namespace",ns); }
    if rc != kboot_orm::SQLITE_ROW {
        return kboot_ddd::err_infra("namespace_read","cannot check LimitRange namespace");
    }
    let exists = kboot_orm::sqlite_col_int(st,0);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_DONE || (exists != 0 && exists != 1) {
        return kboot_ddd::err_infra("namespace_read","incomplete LimitRange identity check");
    }
    if exists == 1 { return kboot_ddd::err_conflict("resource_exists",name); }
    return kboot_ddd::err_validation("spec.limits","invalid LimitRange specification");
}

fn cmd_create(db: const kboot_orm::Db&, gvk_key: const u8[:], api_ver: const u8[:], kind: const u8[:],
              ns: const u8[:], raw_body: const u8[:], out_doc: u8[>..]&) -> kboot_ddd::DomainError {
    out_doc.clear();
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(raw_body, nodes, buf);
    if perr.len > 0 || !root { return kboot_ddd::err_validation("body", "invalid JSON body"); }
    var nm: u8[>..] = [];
    if !resolve_name(json::member(root, "metadata"), nm) || nm.len == 0 || nm.len > 253 {
        return kboot_ddd::err_validation("metadata.name", "name or generateName is required");
    }
    if gvk_key == "v1/resourcequotas" && !enterprise_ctx::valid_quota_hard(json::member(json::member(root, "spec"), "hard")) {
        return kboot_ddd::err_validation("spec.hard", "invalid ResourceQuota hard limits");
    }
    if gvk_key == "v1/limitranges" && !pod_wire::valid_limit_range(root) {
        return reject_limit_range_create(db,ns,nm[..]);
    }
    var meta = kboot_ddd::aggregate_create("doc");
    let in_uid = jstr(json::member(root, "metadata"), "uid");
    if (gvk_key == "apps/v1/replicasets" && starts_with(in_uid, "rs_dep_")) ||
       (starts_with(gvk_key, "_internal/") && in_uid.len > 0) {
        meta.id = kboot_ddd::clip(in_uid, 63);
    } else {
        var raw_u: u8[>..] = [];
        kboot_ddd::uuid_v4(raw_u);
        meta.id = kboot_ddd::clip(raw_u[..], 63);
    }
    let own_tx = kboot_orm::orm_in_autocommit(db.handle);
    if own_tx {
        let berr = kboot_orm::db_begin(db);
        if kboot_ddd::is_err(berr) { return berr; }
    } else {
        let sperr = kboot_orm::db_exec(db, "SAVEPOINT gs_create_sp");
        if kboot_ddd::is_err(sperr) { return sperr; }
    }
    var committed = false;
    defer {
        if !committed {
            if own_tx { let _ = kboot_orm::db_rollback(db); }
            else { let _ = kboot_orm::db_exec(db, "ROLLBACK TO SAVEPOINT gs_create_sp; RELEASE SAVEPOINT gs_create_sp"); }
        }
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    if !normalize_doc(raw_body, api_ver, kind, ns, nm[..], meta.id[..], rv, 1, meta.created_at_ms, out_doc) {
        return kboot_ddd::err_validation("body", "failed normalizing document");
    }
    // Admission can race namespace termination. Check again in the INSERT
    // snapshot and publish ADDED only when a row was actually created.
    let stmt, err = kboot_orm::db_prepare(db, "INSERT INTO k3s_generic_docs (id, gvk_key, namespace, name, body_json, rv, version, created_at_ms, updated_at_ms) SELECT ?, ?, ?, ?, ?, ?, 1, ?, ? WHERE ?3='' OR EXISTS (SELECT 1 FROM k3s_namespaces WHERE name=?3 AND phase='Active')");
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt, 1, meta.id[..]) != 0 ||
       kboot_orm::sqlite_bind_text(stmt, 2, gvk_key) != 0 ||
       kboot_orm::sqlite_bind_text(stmt, 3, ns) != 0 ||
       kboot_orm::sqlite_bind_text(stmt, 4, nm[..]) != 0 ||
       kboot_orm::sqlite_bind_text(stmt, 5, out_doc[..]) != 0 ||
       kboot_orm::sqlite_bind_int(stmt, 6, rv) != 0 ||
       kboot_orm::sqlite_bind_int(stmt, 7, meta.created_at_ms) != 0 ||
       kboot_orm::sqlite_bind_int(stmt, 8, meta.updated_at_ms) != 0 {
        return kboot_ddd::err_infra("generic_bind","failed binding document");
    }
    let rc = kboot_orm::sqlite_step(stmt);
    if rc != kboot_orm::SQLITE_DONE {
        // SQLite extended constraint codes retain SQLITE_CONSTRAINT (19)
        // in the low byte. An I/O failure must never look like a duplicate.
        if (rc & 255) == 19 { return kboot_ddd::err_conflict("resource_exists",nm[..]); }
        return kboot_ddd::err_infra("document_insert","failed writing document");
    }
    if kboot_orm::sqlite_changes(db.handle) != 1 {
        out_doc.clear();
        return kboot_ddd::err_not_found("namespace",ns);
    }
    if !record_watch_event_checked(db, rv, gvk_key, ns, nm[..], "ADDED", out_doc[..]) {
        out_doc.clear();
        return kboot_ddd::err_infra("watch_event", "failed recording watch event");
    }
    if own_tx {
        let cerr = kboot_orm::db_commit(db);
        if kboot_ddd::is_err(cerr) { out_doc.clear(); return cerr; }
    } else {
        let rerr2 = kboot_orm::db_exec(db, "RELEASE SAVEPOINT gs_create_sp");
        if kboot_ddd::is_err(rerr2) { out_doc.clear(); return rerr2; }
    }
    committed = true;
    return kboot_ddd::ok_err();
}

fn qry_get(db: const kboot_orm::Db&, gvk_key: const u8[:], ns: const u8[:], name: const u8[:],
           out_doc: u8[>..]&) -> bool, kboot_ddd::DomainError {
    out_doc.clear();
    let stmt, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key=? AND namespace=? AND name=?");
    if kboot_ddd::is_err(err) { return false, err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,gvk_key) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,2,ns) != 0 || kboot_orm::sqlite_bind_text(stmt,3,name) != 0 {
        return false,kboot_ddd::err_infra("document_bind","cannot bind document identity");
    }
    let rc = kboot_orm::sqlite_step(stmt);
    if rc == kboot_orm::SQLITE_DONE { return false,kboot_ddd::ok_err(); }
    if rc != kboot_orm::SQLITE_ROW || kboot_orm::sqlite_col_text(stmt,0,out_doc) != 1 {
        return false,kboot_ddd::err_infra("document_read","cannot read document");
    }
    return true, kboot_ddd::ok_err();
}

fn qry_append_raw_items(db: const kboot_orm::Db&, gvk_key: const u8[:], ns: const u8[:],
                        label_sel: const u8[:], field_sel: const u8[:],
                        out: u8[>..]&, existing_count: i64) {
    let sql: const u8[:] = if ns.len > 0 {
        "SELECT namespace, name, body_json FROM k3s_generic_docs WHERE gvk_key=? AND namespace=? ORDER BY name ASC"
    } else {
        "SELECT namespace, name, body_json FROM k3s_generic_docs WHERE gvk_key=? ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, gvk_key);
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns); }
    var emitted = existing_count;
    var rns: u8[>..] = []; var rnm: u8[>..] = []; var rdoc: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, rns); col_s(stmt, 1, rnm); col_s(stmt, 2, rdoc);
        if !doc_matches_field_selector(rdoc[..], rns[..], rnm[..], field_sel) { continue; }
        if !doc_matches_label_selector(rdoc[..], label_sel) { continue; }
        if emitted > 0 { out.push(','); }
        out.append(rdoc[..]);
        emitted += 1;
    }
}

fn qry_list_json(db: const kboot_orm::Db&, gvk_key: const u8[:], api_ver: const u8[:], list_kind: const u8[:],
                 ns: const u8[:], label_sel: const u8[:], field_sel: const u8[:],
                 limit_n: i64, cont_offset: i64, out_json: u8[>..]&, fixed_rv: i64 = 0) -> kboot_ddd::DomainError {
    out_json.clear();
    let own_read_tx = kboot_orm::orm_in_autocommit(db.handle);
    if own_read_tx {
        let _ = kboot_orm::db_exec(db, "BEGIN");
    }
    defer { if own_read_tx { let _ = kboot_orm::db_exec(db, "COMMIT"); } }
    var matched_docs: u8[>..] = [];
    var matched_count: i64 = 0;
    var emitted: i64 = 0;
    var has_more = false;
    var row_ns: u8[>..] = []; var row_nm: u8[>..] = []; var row_doc: u8[>..] = [];
    // Push LIMIT/OFFSET down to SQLite when no post-filter selector is active.
    if label_sel.len == 0 && field_sel.len == 0 && limit_n > 0 {
        let sql_p: const u8[:] = if ns.len > 0 {
            "SELECT namespace, name, body_json FROM k3s_generic_docs WHERE gvk_key=? AND namespace=? ORDER BY name ASC LIMIT ? OFFSET ?"
        } else {
            "SELECT namespace, name, body_json FROM k3s_generic_docs WHERE gvk_key=? ORDER BY namespace ASC, name ASC LIMIT ? OFFSET ?"
        };
        let pst, perr = kboot_orm::db_prepare(db, sql_p);
        if kboot_ddd::is_err(perr) { return perr; }
        defer kboot_orm::sqlite_finalize(pst);
        let _ = kboot_orm::sqlite_bind_text(pst, 1, gvk_key);
        if ns.len > 0 {
            let _ = kboot_orm::sqlite_bind_text(pst, 2, ns);
            let _ = kboot_orm::sqlite_bind_int(pst, 3, limit_n + 1);
            let _ = kboot_orm::sqlite_bind_int(pst, 4, cont_offset);
        } else {
            let _ = kboot_orm::sqlite_bind_int(pst, 2, limit_n + 1);
            let _ = kboot_orm::sqlite_bind_int(pst, 3, cont_offset);
        }
        while kboot_orm::sqlite_step(pst) == kboot_orm::SQLITE_ROW {
            col_s(pst, 2, row_doc);
            if emitted >= limit_n {
                has_more = true;
                break;
            }
            if emitted > 0 { matched_docs.push(','); }
            matched_docs.append(row_doc[..]);
            emitted += 1;
        }
        if has_more {
            let csql: const u8[:] = if ns.len > 0 {
                "SELECT COUNT(*) FROM k3s_generic_docs WHERE gvk_key=? AND namespace=?"
            } else {
                "SELECT COUNT(*) FROM k3s_generic_docs WHERE gvk_key=?"
            };
            let cst, cerr = kboot_orm::db_prepare(db, csql);
            if !kboot_ddd::is_err(cerr) {
                defer kboot_orm::sqlite_finalize(cst);
                let _ = kboot_orm::sqlite_bind_text(cst, 1, gvk_key);
                if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(cst, 2, ns); }
                if kboot_orm::sqlite_step(cst) == kboot_orm::SQLITE_ROW {
                    matched_count = kboot_orm::sqlite_col_int(cst, 0);
                }
            }
        }
    } else {
        let sql: const u8[:] = if ns.len > 0 {
            "SELECT namespace, name, body_json FROM k3s_generic_docs WHERE gvk_key=? AND namespace=? ORDER BY name ASC"
        } else {
            "SELECT namespace, name, body_json FROM k3s_generic_docs WHERE gvk_key=? ORDER BY namespace ASC, name ASC"
        };
        let stmt, err = kboot_orm::db_prepare(db, sql);
        if kboot_ddd::is_err(err) { return err; }
        defer kboot_orm::sqlite_finalize(stmt);
        let _ = kboot_orm::sqlite_bind_text(stmt, 1, gvk_key);
        if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns); }
        while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
            col_s(stmt, 0, row_ns); col_s(stmt, 1, row_nm); col_s(stmt, 2, row_doc);
            if !doc_matches_field_selector(row_doc[..], row_ns[..], row_nm[..], field_sel) { continue; }
            if !doc_matches_label_selector(row_doc[..], label_sel) { continue; }
            let idx = matched_count;
            matched_count += 1;
            if idx < cont_offset { continue; }
            if limit_n > 0 && emitted >= limit_n {
                has_more = true;
                continue;
            }
            if emitted > 0 { matched_docs.push(','); }
            matched_docs.append(row_doc[..]);
            emitted += 1;
        }
    }
    let rv = if fixed_rv > 0 { fixed_rv } else { schema::current_rv(db) };
    out_json.append("{\"apiVersion\":"); json::format_string(out_json, api_ver);
    out_json.append(",\"kind\":"); json::format_string(out_json, list_kind);
    format(out_json, ",\"metadata\":{\"resourceVersion\":\"", rv, "\"");
    if has_more {
        let next_off = cont_offset + emitted;
        let rem = matched_count - next_off;
        let now_s = kboot_ddd::now_ms() / 1000;
        format(out_json, ",\"continue\":\"c_", next_off, "_", now_s, "_", rv, "\",\"remainingItemCount\":", rem);
    }
    out_json.append("},\"items\":[");
    out_json.append(matched_docs[..]);
    out_json.append("]}");
    return kboot_ddd::ok_err();
}

fn cmd_update(db: const kboot_orm::Db&, gvk_key: const u8[:], api_ver: const u8[:], kind: const u8[:],
              ns: const u8[:], name: const u8[:], body: const u8[:], is_patch: bool,
              out_doc: u8[>..]&) -> kboot_ddd::DomainError {
    out_doc.clear();
    let own_tx = kboot_orm::orm_in_autocommit(db.handle);
    if own_tx {
        let berr_tx = kboot_orm::db_begin(db);
        if kboot_ddd::is_err(berr_tx) { return berr_tx; }
    } else {
        let sperr = kboot_orm::db_exec(db, "SAVEPOINT gs_update_sp");
        if kboot_ddd::is_err(sperr) { return sperr; }
    }
    var committed = false;
    defer {
        if !committed {
            if own_tx { let _ = kboot_orm::db_rollback(db); }
            else { let _ = kboot_orm::db_exec(db, "ROLLBACK TO SAVEPOINT gs_update_sp; RELEASE SAVEPOINT gs_update_sp"); }
        }
    }
    let qst, qerr = kboot_orm::db_prepare(db, "SELECT id, body_json, version, created_at_ms, rv FROM k3s_generic_docs WHERE gvk_key=? AND namespace=? AND name=?");
    if kboot_ddd::is_err(qerr) { return qerr; }
    let _ = kboot_orm::sqlite_bind_text(qst, 1, gvk_key);
    let _ = kboot_orm::sqlite_bind_text(qst, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(qst, 3, name);
    var id_s: u8[>..] = []; var cur_doc: u8[>..] = [];
    var cur_ver: i64 = 0; var created_ms: i64 = 0; var cur_rv: i64 = 0;
    let found = kboot_orm::sqlite_step(qst) == kboot_orm::SQLITE_ROW;
    if found {
        col_s(qst, 0, id_s); col_s(qst, 1, cur_doc);
        cur_ver = kboot_orm::sqlite_col_int(qst, 2);
        created_ms = kboot_orm::sqlite_col_int(qst, 3);
        cur_rv = kboot_orm::sqlite_col_int(qst, 4);
    }
    kboot_orm::sqlite_finalize(qst);
    if !found { return kboot_ddd::err_not_found(kind, name); }

    // Enforce optimistic concurrency CAS when a non-patch PUT supplies metadata.resourceVersion.
    if !is_patch && body.len > 2 {
        var in_n: json::Node[>..] = []; var in_b: u8[>..] = [];
        let in_r, in_e = json::parse(body, in_n, in_b);
        if in_e.len == 0 && in_r {
            let want_rv_s = jstr(json::member(in_r, "metadata"), "resourceVersion");
            if want_rv_s.len > 0 {
                let want_rv, ok_rv = parse_int(want_rv_s);
                if !ok_rv || want_rv != cur_rv {
                    return kboot_ddd::err_conflict("resource_version_conflict", name);
                }
            }
        }
    }

    var merged: u8[>..] = [];
    if is_patch {
        var bn: json::Node[>..] = []; var bb: u8[>..] = [];
        let broot, berr = json::parse(cur_doc[..], bn, bb);
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let proot, perr = json::parse(body, pn, pb);
        if berr.len > 0 || perr.len > 0 || !broot || !proot {
            return kboot_ddd::err_validation("patch", "invalid patch JSON");
        }
        merge_json_nodes(broot, proot, merged, 0);
    } else {
        merged.append(body);
    }
    if gvk_key == "v1/resourcequotas" {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(merged[..], nodes, buf);
        if perr.len > 0 || !enterprise_ctx::valid_quota_hard(json::member(json::member(root, "spec"), "hard")) {
            return kboot_ddd::err_validation("spec.hard", "invalid ResourceQuota hard limits");
        }
    }
    if gvk_key == "v1/limitranges" {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(merged[..], nodes, buf);
        if perr.len > 0 || !root || !pod_wire::valid_limit_range(root) {
            return kboot_ddd::err_validation("spec.limits","invalid LimitRange specification");
        }
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let next_ver = if gvk_key == "v1/events" || gvk_key == "events.k8s.io/v1/events" { cur_ver } else { cur_ver + 1 };
    if !normalize_doc(merged[..], api_ver, kind, ns, name, id_s[..], rv, next_ver, created_ms, out_doc) {
        return kboot_ddd::err_validation("body", "failed normalizing updated document");
    }
    let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_generic_docs SET body_json=?, rv=?, version=?, updated_at_ms=? WHERE gvk_key=? AND namespace=? AND name=? AND version=?");
    if kboot_ddd::is_err(uerr) { return uerr; }
    defer kboot_orm::sqlite_finalize(ust);
    let _ = kboot_orm::sqlite_bind_text(ust, 1, out_doc[..]);
    let _ = kboot_orm::sqlite_bind_int(ust, 2, rv);
    let _ = kboot_orm::sqlite_bind_int(ust, 3, next_ver);
    let _ = kboot_orm::sqlite_bind_int(ust, 4, kboot_ddd::now_ms());
    let _ = kboot_orm::sqlite_bind_text(ust, 5, gvk_key);
    let _ = kboot_orm::sqlite_bind_text(ust, 6, ns);
    let _ = kboot_orm::sqlite_bind_text(ust, 7, name);
    let _ = kboot_orm::sqlite_bind_int(ust, 8, cur_ver);
    if kboot_orm::sqlite_step(ust) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_infra("doc_update", "failed updating document");
    }
    if kboot_orm::sqlite_changes(db.handle) != 1 {
        out_doc.clear();
        return kboot_ddd::err_conflict("resource_version_conflict", name);
    }
    if !starts_with(gvk_key, "_internal/") && doc_has_deletion_timestamp(out_doc[..]) && !doc_has_finalizers(out_doc[..]) {
        let dst, derr = kboot_orm::db_prepare(db, "DELETE FROM k3s_generic_docs WHERE gvk_key=? AND namespace=? AND name=?");
        if kboot_ddd::is_err(derr) { out_doc.clear(); return derr; }
        defer kboot_orm::sqlite_finalize(dst);
        let _ = kboot_orm::sqlite_bind_text(dst, 1, gvk_key);
        let _ = kboot_orm::sqlite_bind_text(dst, 2, ns);
        let _ = kboot_orm::sqlite_bind_text(dst, 3, name);
        if kboot_orm::sqlite_step(dst) != kboot_orm::SQLITE_DONE {
            out_doc.clear();
            return kboot_ddd::err_infra("doc_delete", "failed finalizing document");
        }
        if !record_watch_event_checked(db, rv, gvk_key, ns, name, "DELETED", out_doc[..]) {
            out_doc.clear();
            return kboot_ddd::err_infra("watch_event", "failed recording watch event");
        }
    } else {
        if !record_watch_event_checked(db, rv, gvk_key, ns, name, "MODIFIED", out_doc[..]) {
            out_doc.clear();
            return kboot_ddd::err_infra("watch_event", "failed recording watch event");
        }
    }
    if own_tx {
        let cerr = kboot_orm::db_commit(db);
        if kboot_ddd::is_err(cerr) { out_doc.clear(); return cerr; }
    } else {
        let rerr2 = kboot_orm::db_exec(db, "RELEASE SAVEPOINT gs_update_sp");
        if kboot_ddd::is_err(rerr2) { out_doc.clear(); return rerr2; }
    }
    committed = true;
    return kboot_ddd::ok_err();
}

fn doc_has_finalizers(doc: const u8[:]) -> bool {
    if doc.len < 2 || find(doc, "\"finalizers\"") < 0 { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(doc, nodes, buf);
    if err.len > 0 || !root { return false; }
    let fins = json::member(json::member(root, "metadata"), "finalizers");
    return fins != null && fins.first != null;
}

fn doc_has_deletion_timestamp(doc: const u8[:]) -> bool {
    if doc.len < 2 || find(doc, "\"deletionTimestamp\"") < 0 { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(doc, nodes, buf);
    if err.len > 0 || !root { return false; }
    return jstr(json::member(root, "metadata"), "deletionTimestamp").len > 0;
}

fn cmd_delete(db: const kboot_orm::Db&, gvk_key: const u8[:], kind: const u8[:],
              ns: const u8[:], name: const u8[:], out_doc: u8[>..]&) -> kboot_ddd::DomainError {
    let own_tx = kboot_orm::orm_in_autocommit(db.handle);
    if own_tx {
        let berr_tx = kboot_orm::db_begin(db);
        if kboot_ddd::is_err(berr_tx) { return berr_tx; }
    } else {
        let sperr = kboot_orm::db_exec(db, "SAVEPOINT gs_delete_sp");
        if kboot_ddd::is_err(sperr) { return sperr; }
    }
    var committed = false;
    defer {
        if !committed {
            if own_tx { let _ = kboot_orm::db_rollback(db); }
            else { let _ = kboot_orm::db_exec(db, "ROLLBACK TO SAVEPOINT gs_delete_sp; RELEASE SAVEPOINT gs_delete_sp"); }
        }
    }
    let qst, qerr = kboot_orm::db_prepare(db, "SELECT id, body_json, version, created_at_ms FROM k3s_generic_docs WHERE gvk_key=? AND namespace=? AND name=?");
    if kboot_ddd::is_err(qerr) { return qerr; }
    let _ = kboot_orm::sqlite_bind_text(qst, 1, gvk_key);
    let _ = kboot_orm::sqlite_bind_text(qst, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(qst, 3, name);
    var id_s: u8[>..] = []; var cur_ver: i64 = 0; var created_ms: i64 = 0;
    out_doc.clear();
    let found = kboot_orm::sqlite_step(qst) == kboot_orm::SQLITE_ROW;
    if found {
        col_s(qst, 0, id_s); col_s(qst, 1, out_doc);
        cur_ver = kboot_orm::sqlite_col_int(qst, 2);
        created_ms = kboot_orm::sqlite_col_int(qst, 3);
    }
    kboot_orm::sqlite_finalize(qst);
    if !found { return kboot_ddd::err_not_found(kind, name); }

    // Honor metadata.finalizers on non-internal resources: set deletionTimestamp instead of hard-deleting.
    if !starts_with(gvk_key, "_internal/") && doc_has_finalizers(out_doc[..]) {
        if !doc_has_deletion_timestamp(out_doc[..]) {
            let now_m = kboot_ddd::now_ms();
            var ts: u8[>..] = []; format_ts(now_m, ts);
            var patch: u8[>..] = [];
            patch.append("{\"metadata\":{\"deletionTimestamp\":");
            json::format_string(patch, ts[..]);
            patch.append("}}");
            var bn: json::Node[>..] = []; var bb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let br, be = json::parse(out_doc[..], bn, bb);
            let pr, pe = json::parse(patch[..], pn, pb);
            if be.len == 0 && pe.len == 0 && br && pr {
                var merged: u8[>..] = [];
                merge_json_nodes(br, pr, merged, 0);
                let api_v = jstr(br, "apiVersion");
                let rv, rerr = schema::next_rv(db);
                if kboot_ddd::is_err(rerr) { return rerr; }
                var updated: u8[>..] = [];
                if normalize_doc(merged[..], api_v, kind, ns, name, id_s[..], rv, cur_ver + 1, created_ms, updated) {
                    let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_generic_docs SET body_json=?, rv=?, version=?, updated_at_ms=? WHERE gvk_key=? AND namespace=? AND name=? AND version=?");
                    if kboot_ddd::is_err(uerr) { return uerr; }
                    defer kboot_orm::sqlite_finalize(ust);
                    let _ = kboot_orm::sqlite_bind_text(ust, 1, updated[..]);
                    let _ = kboot_orm::sqlite_bind_int(ust, 2, rv);
                    let _ = kboot_orm::sqlite_bind_int(ust, 3, cur_ver + 1);
                    let _ = kboot_orm::sqlite_bind_int(ust, 4, now_m);
                    let _ = kboot_orm::sqlite_bind_text(ust, 5, gvk_key);
                    let _ = kboot_orm::sqlite_bind_text(ust, 6, ns);
                    let _ = kboot_orm::sqlite_bind_text(ust, 7, name);
                    let _ = kboot_orm::sqlite_bind_int(ust, 8, cur_ver);
                    if kboot_orm::sqlite_step(ust) != kboot_orm::SQLITE_DONE {
                        return kboot_ddd::err_infra("doc_delete", "failed marking deletionTimestamp");
                    }
                    out_doc.clear();
                    out_doc.append(updated[..]);
                    if !record_watch_event_checked(db, rv, gvk_key, ns, name, "MODIFIED", out_doc[..]) {
                        out_doc.clear();
                        return kboot_ddd::err_infra("watch_event", "failed recording watch event");
                    }
                }
            }
        }
        if own_tx {
            let cerr = kboot_orm::db_commit(db);
            if kboot_ddd::is_err(cerr) { out_doc.clear(); return cerr; }
        } else {
            let rerr2 = kboot_orm::db_exec(db, "RELEASE SAVEPOINT gs_delete_sp");
            if kboot_ddd::is_err(rerr2) { out_doc.clear(); return rerr2; }
        }
        committed = true;
        return kboot_ddd::ok_err();
    }

    let drv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let stmt, err = kboot_orm::db_prepare(db, "DELETE FROM k3s_generic_docs WHERE gvk_key=? AND namespace=? AND name=?");
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, gvk_key);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        out_doc.clear();
        return kboot_ddd::err_infra("doc_delete", "failed deleting document");
    }
    if kboot_orm::sqlite_changes(db.handle) != 1 {
        out_doc.clear();
        return kboot_ddd::err_not_found(kind, name);
    }
    if !record_watch_event_checked(db, drv, gvk_key, ns, name, "DELETED", out_doc[..]) {
        out_doc.clear();
        return kboot_ddd::err_infra("watch_event", "failed recording watch event");
    }
    if own_tx {
        let cerr = kboot_orm::db_commit(db);
        if kboot_ddd::is_err(cerr) { out_doc.clear(); return cerr; }
    } else {
        let rerr2 = kboot_orm::db_exec(db, "RELEASE SAVEPOINT gs_delete_sp");
        if kboot_ddd::is_err(rerr2) { out_doc.clear(); return rerr2; }
    }
    committed = true;
    return kboot_ddd::ok_err();
}

fn cmd_delete_collection(db: const kboot_orm::Db&, gvk_key: const u8[:], ns: const u8[:],
                         label_sel: const u8[:]) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT name, body_json FROM k3s_generic_docs WHERE gvk_key=? AND namespace=?");
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, gvk_key);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns);
    var names: u8[..253][>..] = [];
    var rnm: u8[>..] = []; var rdoc: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        col_s(stmt, 0, rnm); col_s(stmt, 1, rdoc);
        if label_sel.len == 0 || doc_matches_label_selector(rdoc[..], label_sel) {
            names.push(kboot_ddd::clip(rnm[..], 253));
        }
    }
    kboot_orm::sqlite_finalize(stmt);
    for i in names.len {
        var dummy: u8[>..] = [];
        let _ = cmd_delete(db, gvk_key, "Resource", ns, names[i][..], dummy);
    }
    return kboot_ddd::ok_err();
}

// A partial scan must never authorize a request. Only publish rows on DONE.
fn admission_documents(db: const kboot_orm::Db&, kind: const u8[:], pattern: bool,
                       docs: u8[>..]&, starts: i64[>..]&, ends: i64[>..]&) -> bool {
    let sql = if pattern { "SELECT body_json FROM k3s_generic_docs WHERE gvk_key LIKE ? ORDER BY name ASC" }
              else { "SELECT body_json FROM k3s_generic_docs WHERE gvk_key=? ORDER BY name ASC" };
    let stmt, err = kboot_orm::db_prepare(db,sql);
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,kind) != 0 { return false; }
    var row: u8[>..] = [];
    while true {
        let rc = kboot_orm::sqlite_step(stmt);
        if rc == kboot_orm::SQLITE_DONE { return true; }
        row.clear();
        if rc != kboot_orm::SQLITE_ROW || kboot_orm::sqlite_col_text(stmt,0,row) != 1 ||
           row.len == 0 { return false; }
        starts.push(docs.len);
        docs.append(row[..]);
        ends.push(docs.len);
    }
    return false;
}
