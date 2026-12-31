namespace api_write;

import std;
import krun_client.wire;
import src.domain.cluster_ctx;
import src.domain.enterprise_ctx;
import src.interfaces.k8s_format;
import src.interfaces.k8s_proto;
import json;
import base64;
import kboot_ddd;
import kboot_http;
import kboot_orm;
import kboot_realtime;
import src.infrastructure.yaml_parser;
import src.application.apiserver_service;

fn object(node: json::Node?) -> bool {
    guard node else { return false; }
    match node.val { Obj => { return true; }, _ => { return false; }, }
}

fn is_null(node: json::Node?) -> bool {
    guard node else { return false; }
    match node.val { Null => { return true; }, _ => { return false; }, }
}

fn is_json_patch_ct(mime: const u8[:]) -> bool {
    return mime == "application/json-patch+json" || starts_with(mime, "application/json-patch+json;");
}

fn is_apply_patch_ct(mime: const u8[:]) -> bool {
    return mime == "application/apply-patch+yaml" || starts_with(mime, "application/apply-patch+yaml;") ||
           mime == "application/apply-patch+json" || starts_with(mime, "application/apply-patch+json;");
}

fn is_strategic_merge_ct(mime: const u8[:]) -> bool {
    return mime == "application/strategic-merge-patch+json" || starts_with(mime, "application/strategic-merge-patch+json;");
}

fn query_param_val(query: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var pos: i64 = 0;
    while pos < query.len {
        var amp = pos;
        while amp < query.len && query[amp] != '&' { amp += 1; }
        let part = query[pos..amp];
        pos = amp + 1;
        let eq = find(part, "=");
        if eq == key.len && part[..eq] == key {
            out.append(part[eq + 1..]);
            return true;
        }
    }
    return false;
}

fn smp_merge_key(field_name: const u8[:], patch_arr: json::Node?) -> const u8[:] {
    if field_name == "volumeMounts" { return "mountPath"; }
    // Kubernetes PodSpec.tolerations is an atomic list (never keyed by "key").
    if field_name == "hostAliases" { return "ip"; }
    if field_name == "conditions" { return "type"; }
    if field_name == "taints" { return "taint_key_effect"; }
    if field_name == "ports" {
        if patch_arr {
            var it .= patch_arr.first;
            while it {
                if object(it) {
                    if json::member(it, "containerPort") { return "containerPort"; }
                    if json::member(it, "port") { return "port"; }
                    if json::member(it, "name") { return "name"; }
                }
                it .= it.next;
            }
        }
        return "containerPort";
    }
    if field_name == "containers" || field_name == "initContainers" || field_name == "ephemeralContainers" ||
       field_name == "env" || field_name == "volumes" || field_name == "imagePullSecrets" ||
       field_name == "volumeClaimTemplates" {
        return "name";
    }
    return "";
}

fn smp_item_key_str(item: json::Node?, key_name: const u8[:], out: u8[..127]&) -> bool {
    out = "";
    if !object(item) || key_name.len == 0 { return false; }
    if key_name == "taint_key_effect" {
        let tk, ok1 = json::as_string(json::member(item, "key"));
        if !ok1 { return false; }
        let ef, ok2 = json::as_string(json::member(item, "effect"));
        out = kboot_ddd::clip(str(tk, "/", if ok2 { ef } else { "" })[..], 127);
        return true;
    }
    let m = json::member(item, key_name);
    guard m else { return false; }
    var base_k: u8[..95] = "";
    match m.val {
        Str s => { base_k = kboot_ddd::clip(s.s, 95); },
        Int n => { base_k = kboot_ddd::clip(str(n.v)[..], 95); },
        _ => { return false; },
    }
    // Composite (port/containerPort, protocol) key for K8s ports list (defaults protocol to TCP).
    if key_name == "containerPort" || key_name == "port" {
        let pr, pok = json::as_string(json::member(item, "protocol"));
        let proto: const u8[:] = if pok && pr.len > 0 { pr } else { "TCP" };
        out = kboot_ddd::clip(str(base_k[..], "/", proto)[..], 127);
        return true;
    }
    out = kboot_ddd::clip(base_k[..], 127);
    return true;
}

fn smp_is_directive(node: json::Node?, want: const u8[:]) -> bool {
    if !object(node) { return false; }
    let pv = json::member(node, "$patch");
    guard pv else { return false; }
    let s, ok = json::as_string(pv);
    return ok && s == want;
}

fn smp_in_order_list(order_arr: json::Node?, mkey: const u8[:], item: json::Node?) -> bool {
    if !order_arr || !item { return false; }
    var ikey: u8[..127] = "";
    var okey: u8[..127] = "";
    let has_ik = mkey.len > 0 && smp_item_key_str(item, mkey, ikey);
    var oi .= order_arr.first;
    while oi {
        if has_ik && smp_item_key_str(oi, mkey, okey) {
            if okey[..] == ikey[..] { return true; }
        } else if same_value(oi, item, 0) {
            return true;
        }
        oi .= oi.next;
    }
    return false;
}

fn keep_base_key(restricted: bool, listed: bool) -> bool
    ensures preserve: restricted || result
    ensures exclude: !restricted || listed || !result
    ensures include: !listed || result
{
    return !restricted || listed;
}

fn retained_key(keys: json::Node?, key: const u8[:]) -> bool {
    guard keys else { return true; }
    var item .= keys.first;
    while item {
        let text, ok = json::as_string(item);
        if ok && text == key { return true; }
        item .= item.next;
    }
    return false;
}

// Helm emits $retainKeys when changing the source of a named volume.
// Reject malformed directives before they can remove stored template fields.
recursive fn retain_keys_valid(node: json::Node?, depth: i32) -> bool {
    guard node else { return true; }
    if depth > 64 { return false; }
    let keys = json::member(node, "$retainKeys");
    if keys {
        match keys.val { Arr => {}, _ => { return false; }, }
        var item .= keys.first;
        while item {
            let _, ok = json::as_string(item);
            if !ok { return false; }
            item .= item.next;
        }
    }
    var child .= node.first;
    while child {
        if keys && !starts_with(child.key,"$") && !is_null(child) && !retained_key(keys,child.key) { return false; }
        if !retain_keys_valid(child, depth + 1) { return false; }
        child .= child.next;
    }
    return true;
}

recursive fn strategic_merge_nodes(base: json::Node?, patch: json::Node?, field_name: const u8[:],
                                   out: u8[>..]&, depth: i32, ord_dir: json::Node? = null) {
    if depth > 24 { serialize_json_node(patch, out, 0); return; }
    if !patch { serialize_json_node(base, out, depth); return; }
    var p_is_arr = false;
    var b_is_arr = false;
    match patch.val { Arr => { p_is_arr = true; }, _ => {}, }
    if base { match base.val { Arr => { b_is_arr = true; }, _ => {}, } }
    if p_is_arr {
        let mkey = smp_merge_key(field_name, patch);
        var replace_all = false;
        var ck .= patch.first;
        while ck {
            if smp_is_directive(ck, "replace") { replace_all = true; break; }
            ck .= ck.next;
        }
        if replace_all || !b_is_arr || mkey.len == 0 {
            out.push('[');
            var first = true;
            var pi .= patch.first;
            while pi {
                if !smp_is_directive(pi, "replace") && !smp_is_directive(pi, "delete") {
                    if !first { out.push(','); }
                    first = false;
                    strategic_merge_nodes(null, pi, "", out, depth + 1);
                }
                pi .= pi.next;
            }
            out.push(']');
            return;
        }
        out.push('[');
        var first = true;
        guard base else { out.push(']'); return; }
        var bkey: u8[..127] = "";
        var pkey: u8[..127] = "";
        var okey: u8[..127] = "";
        if ord_dir {
            var oi .= ord_dir.first;
            while oi {
                if smp_item_key_str(oi, mkey, okey) {
                    var bm: json::Node? = null;
                    var pm_m: json::Node? = null;
                    var bi_o .= base.first;
                    while bi_o {
                        if smp_item_key_str(bi_o, mkey, bkey) && bkey[..] == okey[..] { bm .= bi_o; break; }
                        bi_o .= bi_o.next;
                    }
                    var pi_o .= patch.first;
                    while pi_o {
                        if smp_item_key_str(pi_o, mkey, pkey) && pkey[..] == okey[..] { pm_m .= pi_o; break; }
                        pi_o .= pi_o.next;
                    }
                    if bm && pm_m {
                        if !smp_is_directive(pm_m, "delete") {
                            if !first { out.push(','); }
                            first = false;
                            strategic_merge_nodes(bm, pm_m, "", out, depth + 1);
                        }
                    } else if bm {
                        if !first { out.push(','); }
                        first = false;
                        serialize_json_node(bm, out, depth + 1);
                    } else if pm_m && !smp_is_directive(pm_m, "replace") && !smp_is_directive(pm_m, "delete") {
                        if !first { out.push(','); }
                        first = false;
                        strategic_merge_nodes(null, pm_m, "", out, depth + 1);
                    }
                }
                oi .= oi.next;
            }
        }
        var bi .= base.first;
        while bi {
            if ord_dir && smp_in_order_list(ord_dir, mkey, bi) { bi .= bi.next; continue; }
            var matched: json::Node? = null;
            if smp_item_key_str(bi, mkey, bkey) {
                var pi .= patch.first;
                while pi {
                    if smp_item_key_str(pi, mkey, pkey) && pkey[..] == bkey[..] {
                        matched .= pi;
                        break;
                    }
                    pi .= pi.next;
                }
            }
            if matched {
                if !smp_is_directive(matched, "delete") {
                    if !first { out.push(','); }
                    first = false;
                    strategic_merge_nodes(bi, matched, "", out, depth + 1);
                }
            } else {
                if !first { out.push(','); }
                first = false;
                serialize_json_node(bi, out, depth + 1);
            }
            bi .= bi.next;
        }
        var pi2 .= patch.first;
        while pi2 {
            if smp_is_directive(pi2, "replace") || smp_is_directive(pi2, "delete") ||
               (ord_dir && smp_in_order_list(ord_dir, mkey, pi2)) {
                pi2 .= pi2.next;
                continue;
            }
            var already = false;
            if smp_item_key_str(pi2, mkey, pkey) {
                var bi2 .= base.first;
                while bi2 {
                    if smp_item_key_str(bi2, mkey, bkey) && bkey[..] == pkey[..] {
                        already = true;
                        break;
                    }
                    bi2 .= bi2.next;
                }
            }
            if !already {
                if !first { out.push(','); }
                first = false;
                strategic_merge_nodes(null, pi2, "", out, depth + 1);
            }
            pi2 .= pi2.next;
        }
        out.push(']');
        return;
    }
    if !object(patch) { serialize_json_node(patch, out, depth); return; }
    if smp_is_directive(patch, "delete") { out.append("{}"); return; }
    if !object(base) || smp_is_directive(patch, "replace") {
        out.push('{');
        var first = true;
        var pf .= patch.first;
        while pf {
            if pf.key != "$patch" && pf.key != "$retainKeys" && !is_null(pf) {
                if !first { out.push(','); }
                first = false;
                json::format_string(out, pf.key);
                out.push(':');
                strategic_merge_nodes(null, pf, pf.key, out, depth + 1);
            }
            pf .= pf.next;
        }
        out.push('}');
        return;
    }
    out.push('{');
    var first = true;
    guard base else { out.push('}'); return; }
    let retained = json::member(patch, "$retainKeys");
    var bf .= base.first;
    while bf {
        if !keep_base_key(retained != null, retained_key(retained,bf.key)) { bf .= bf.next; continue; }
        let pm = json::member(patch, bf.key);
        let del_dir = smp_find_dir(patch, "$deleteFromPrimitiveList/", bf.key);
        let ord_dir = smp_find_dir(patch, "$setElementOrder/", bf.key);
        if pm {
            if !is_null(pm) && !smp_is_directive(pm, "delete") {
                if !first { out.push(','); }
                first = false;
                json::format_string(out, bf.key);
                out.push(':');
                strategic_merge_nodes(bf, pm, bf.key, out, depth + 1, ord_dir);
            }
        } else if del_dir {
            if !first { out.push(','); }
            first = false;
            json::format_string(out, bf.key);
            out.push(':');
            out.push('[');
            var af = true;
            var bi .= bf.first;
            while bi {
                var drop = false;
                var di .= del_dir.first;
                while di {
                    if same_value(bi, di, 0) { drop = true; break; }
                    di .= di.next;
                }
                if !drop {
                    if !af { out.push(','); }
                    af = false;
                    serialize_json_node(bi, out, depth + 1);
                }
                bi .= bi.next;
            }
            out.push(']');
        } else if ord_dir {
            if !first { out.push(','); }
            first = false;
            json::format_string(out, bf.key);
            out.push(':');
            smp_apply_set_order(bf, ord_dir, bf.key, out, depth + 1);
        } else {
            if !first { out.push(','); }
            first = false;
            json::format_string(out, bf.key);
            out.push(':');
            serialize_json_node(bf, out, depth + 1);
        }
        bf .= bf.next;
    }
    var pf2 .= patch.first;
    while pf2 {
        let is_dir_key = pf2.key == "$patch" || pf2.key == "$retainKeys" || starts_with(pf2.key, "$deleteFromPrimitiveList/") || starts_with(pf2.key, "$setElementOrder/");
        if !is_dir_key && !json::member(base, pf2.key) && !is_null(pf2) && !smp_is_directive(pf2, "delete") {
            if !first { out.push(','); }
            first = false;
            json::format_string(out, pf2.key);
            out.push(':');
            strategic_merge_nodes(null, pf2, pf2.key, out, depth + 1);
        }
        pf2 .= pf2.next;
    }
    out.push('}');
}

fn smp_find_dir(patch: json::Node?, pfx: const u8[:], field: const u8[:]) -> json::Node? {
    if !patch { return null; }
    var f .= patch.first;
    while f {
        if f.key.len == pfx.len + field.len && starts_with(f.key, pfx) && f.key[pfx.len..] == field {
            return f;
        }
        f .= f.next;
    }
    return null;
}

fn smp_apply_set_order(arr: json::Node?, order_arr: json::Node?, field_name: const u8[:],
                       out: u8[>..]&, depth: i32) {
    guard arr else { out.append("[]"); return; }
    guard order_arr else { serialize_json_node(arr, out, depth); return; }
    let mkey = smp_merge_key(field_name, arr);
    out.push('[');
    var first = true;
    var emitted: bool[64] = [false; 64];
    var oi .= order_arr.first;
    var okey: u8[..127] = "";
    var akey: u8[..127] = "";
    while oi {
        var ai .= arr.first;
        var aidx: i64 = 0;
        while ai {
            let match_el = if mkey.len > 0 && smp_item_key_str(oi, mkey, okey) && smp_item_key_str(ai, mkey, akey) {
                okey[..] == akey[..]
            } else {
                same_value(oi, ai, 0)
            };
            if match_el && (aidx >= 64 || !emitted[aidx]) {
                if aidx < 64 { emitted[aidx] = true; }
                if !first { out.push(','); }
                first = false;
                serialize_json_node(ai, out, depth);
                break;
            }
            ai .= ai.next; aidx += 1;
        }
        oi .= oi.next;
    }
    var ai2 .= arr.first;
    var aidx2: i64 = 0;
    while ai2 {
        if aidx2 >= 64 || !emitted[aidx2] {
            if !first { out.push(','); }
            first = false;
            serialize_json_node(ai2, out, depth);
        }
        ai2 .= ai2.next; aidx2 += 1;
    }
    out.push(']');
}

fn ssa_skip_top_or_meta(prefix: const u8[:], key: const u8[:]) -> bool {
    if prefix.len == 0 {
        return key == "apiVersion" || key == "kind" || key == "status";
    }
    if prefix == "metadata" {
        return key == "name" || key == "namespace" || key == "uid" || key == "resourceVersion" ||
               key == "generation" || key == "creationTimestamp" || key == "managedFields" ||
               key == "selfLink" || key == "deletionTimestamp" || key == "deletionGracePeriodSeconds";
    }
    return false;
}

fn ssa_escape_seg(seg: const u8[:], out: u8[..511]&) {
    var tmp: u8[>..] = [];
    for c in seg {
        if c == '\\' || c == '.' || c == '[' || c == ']' { tmp.push('\\'); }
        tmp.push(c);
    }
    out = kboot_ddd::clip(tmp[..], 511);
}

recursive fn ssa_collect_leaf_paths(node: json::Node?, prefix: const u8[:],
                                    out_paths: u8[..511][>..]&, depth: i32) {
    if depth > 16 || !node || out_paths.len >= 4096 { return; }
    match node.val {
        Obj => {
            var f .= node.first;
            var any = false;
            while f {
                if !ssa_skip_top_or_meta(prefix, f.key) {
                    any = true;
                    var esc_k: u8[..511] = "";
                    ssa_escape_seg(f.key, esc_k);
                    var next_p: u8[..511] = "";
                    if prefix.len > 0 { next_p = kboot_ddd::clip(str(prefix, ".", esc_k[..])[..], 511); }
                    else { next_p = esc_k; }
                    ssa_collect_leaf_paths(f, next_p[..], out_paths, depth + 1);
                }
                f .= f.next;
            }
            if !any && prefix.len > 0 && prefix != "metadata" {
                out_paths.push(kboot_ddd::clip(prefix, 511));
            }
        },
        Arr => {
            var it .= node.first;
            var keyed = false;
            if it && object(it) && json::member(it, "name") { keyed = true; }
            if keyed {
                var ik: u8[..127] = "";
                while it {
                    if smp_item_key_str(it, "name", ik) {
                        let next_p: u8[..511] = kboot_ddd::clip(str(prefix, "[name=", ik[..], "]")[..], 511);
                        ssa_collect_leaf_paths(it, next_p[..], out_paths, depth + 1);
                    }
                    it .= it.next;
                }
            } else if prefix.len > 0 {
                out_paths.push(kboot_ddd::clip(prefix, 511));
            }
        },
        _ => {
            if prefix.len > 0 {
                out_paths.push(kboot_ddd::clip(prefix, 511));
            }
        },
    }
}

fn ssa_resolve_path(root: json::Node?, path: const u8[:]) -> json::Node? {
    var cur: json::Node? = null;
    cur .= root;
    var p: i64 = 0;
    while p < path.len && cur {
        var seg: u8[>..] = [];
        var e = p;
        while e < path.len {
            if path[e] == '\\' && e + 1 < path.len {
                seg.push(path[e + 1]);
                e += 2;
                continue;
            }
            if path[e] == '.' || path[e] == '[' { break; }
            seg.push(path[e]);
            e += 1;
        }
        if seg.len > 0 {
            cur .= json::member(cur, seg[..]);
            if !cur { return null; }
        }
        if e < path.len && path[e] == '[' {
            let rb = find(path[e..], "]");
            if rb < 7 || !starts_with(path[e..], "[name=") { return null; }
            let want = path[e + 6..e + rb];
            var found_el: json::Node? = null;
            var ik: u8[..127] = "";
            var it .= cur.first;
            while it {
                if smp_item_key_str(it, "name", ik) && ik[..] == want {
                    found_el .= it;
                    break;
                }
                it .= it.next;
            }
            cur .= found_el;
            p = e + rb + 1;
            if p < path.len && path[p] == '.' { p += 1; }
        } else {
            p = e + 1;
        }
    }
    return cur;
}

fn ssa_path_in_list(paths: const u8[..511][:], want: const u8[:]) -> bool {
    for i in paths.len {
        if paths[i][..] == want { return true; }
    }
    return false;
}

recursive fn ssa_prune_node(node: json::Node?, prefix: const u8[:],
                            prune_paths: const u8[..511][:], out: u8[>..]&, depth: i32) {
    if !node || depth > 24 { out.append("null"); return; }
    match node.val {
        Obj => {
            out.push('{');
            var first = true;
            var f .= node.first;
            while f {
                var esc_k: u8[..511] = "";
                ssa_escape_seg(f.key, esc_k);
                var next_p: u8[..511] = "";
                if prefix.len > 0 { next_p = kboot_ddd::clip(str(prefix, ".", esc_k[..])[..], 511); }
                else { next_p = esc_k; }
                if !ssa_path_in_list(prune_paths, next_p[..]) {
                    if !first { out.push(','); }
                    first = false;
                    json::format_string(out, f.key);
                    out.push(':');
                    ssa_prune_node(f, next_p[..], prune_paths, out, depth + 1);
                }
                f .= f.next;
            }
            out.push('}');
        },
        Arr => {
            out.push('[');
            var first = true;
            var it .= node.first;
            var ik: u8[..127] = "";
            while it {
                if !first { out.push(','); }
                first = false;
                if object(it) && smp_item_key_str(it, "name", ik) {
                    let next_p: u8[..511] = kboot_ddd::clip(str(prefix, "[name=", ik[..], "]")[..], 511);
                    ssa_prune_node(it, next_p[..], prune_paths, out, depth + 1);
                } else {
                    generic_store::write_json(it, out, depth);
                }
                it .= it.next;
            }
            out.push(']');
        },
        _ => { generic_store::write_json(node, out, depth); },
    }
}

// Walk both standard nested Kubernetes FieldsV1 trees and legacy flat "f:a.b" entries into canonical paths.
recursive fn ssa_fv1_collect_paths(node: json::Node?, prefix: const u8[:],
                                   out: u8[..511][>..]&, depth: i32) {
    if !node || depth > 16 || out.len >= 4096 { return; }
    var f .= node.first;
    while f {
        var next_p: u8[..511] = "";
        if starts_with(f.key, "f:") {
            let raw_seg = f.key[2..];
            // Legacy flat format had no children and already-escaped dot paths at root.
            if prefix.len == 0 && !f.first && (find(raw_seg, ".") >= 0 || find(raw_seg, "[name=") >= 0) {
                next_p = kboot_ddd::clip(raw_seg, 511);
            } else {
                var esc_k: u8[..511] = "";
                ssa_escape_seg(raw_seg, esc_k);
                if prefix.len > 0 { next_p = kboot_ddd::clip(str(prefix, ".", esc_k[..])[..], 511); }
                else { next_p = esc_k; }
            }
        } else if starts_with(f.key, "k:") {
            var kn: json::Node[>..] = []; var kb: u8[>..] = [];
            let kr, ke = json::parse(f.key[2..], kn, kb);
            if ke.len == 0 && kr {
                let nm_v, nm_ok = json::as_string(json::member(kr, "name"));
                if nm_ok {
                    next_p = kboot_ddd::clip(str(prefix, "[name=", nm_v, "]")[..], 511);
                }
            }
        }
        if next_p.len > 0 {
            if f.first {
                ssa_fv1_collect_paths(f, next_p[..], out, depth + 1);
            } else {
                out.push(next_p);
            }
        }
        f .= f.next;
    }
}

// Encode a single canonical SSA leaf path (e.g. "spec.containers[name=app].image") as a nested FieldsV1 JSON object.
fn ssa_path_to_fv1_json(path: const u8[:], out: u8[>..]&) {
    out.clear();
    var opens: i64 = 0;
    var p: i64 = 0;
    while p < path.len {
        var seg: u8[>..] = [];
        var e = p;
        while e < path.len {
            if path[e] == '\\' && e + 1 < path.len { seg.push(path[e + 1]); e += 2; continue; }
            if path[e] == '.' || path[e] == '[' { break; }
            seg.push(path[e]);
            e += 1;
        }
        if seg.len > 0 {
            out.push('{');
            var fk: u8[>..] = [];
            fk.append("f:"); fk.append(seg[..]);
            json::format_string(out, fk[..]);
            out.push(':');
            opens += 1;
        }
        if e < path.len && path[e] == '[' {
            let rb = find(path[e..], "]");
            if rb >= 7 && starts_with(path[e..], "[name=") {
                let want = path[e + 6..e + rb];
                out.push('{');
                var kk: u8[>..] = [];
                kk.append("k:{\"name\":"); json::format_string(kk, want); kk.push('}');
                json::format_string(out, kk[..]);
                out.push(':');
                opens += 1;
                p = e + rb + 1;
                if p < path.len && path[p] == '.' { p += 1; }
                continue;
            }
        }
        p = e + 1;
    }
    out.append("{}");
    for _ in opens { out.push('}'); }
}

fn ssa_emit_nested_fv1(paths: const u8[..511][:], out: u8[>..]&) {
    var acc: u8[>..] = [];
    acc.append("{}");
    var one: u8[>..] = [];
    for i in paths.len {
        if paths[i].len == 0 { continue; }
        ssa_path_to_fv1_json(paths[i][..], one);
        var an: json::Node[>..] = []; var ab: u8[>..] = [];
        var bn: json::Node[>..] = []; var bb: u8[>..] = [];
        let ar, ae = json::parse(acc[..], an, ab);
        let br, be = json::parse(one[..], bn, bb);
        if ae.len == 0 && ar && be.len == 0 && br {
            var merged: u8[>..] = [];
            generic_store::merge_json_nodes(ar, br, merged, 0);
            acc.clear(); acc.append(merged[..]);
        }
    }
    out.append(acc[..]);
}

fn ssa_find_owner(cur_root: json::Node?, path: const u8[:], field_manager: const u8[:], owner_out: u8[>..]&) -> bool {
    owner_out.clear();
    let meta = json::member(cur_root, "metadata");
    let mfs = if meta { json::member(meta, "managedFields") } else { null };
    if !mfs { return false; }
    var self_owned = false;
    var entry .= mfs.first;
    while entry {
        let fv1 = json::member(entry, "fieldsV1");
        if fv1 {
            var owned: u8[..511][>..] = [];
            ssa_fv1_collect_paths(fv1, "", owned, 0);
            if ssa_path_in_list(owned[..], path) {
                let mgr, ok = json::as_string(json::member(entry, "manager"));
                if ok && mgr.len > 0 {
                    if mgr != field_manager {
                        owner_out.append(mgr);
                        return true;
                    }
                    self_owned = true;
                }
            }
        }
        entry .= entry.next;
    }
    if self_owned {
        owner_out.append(field_manager);
        return true;
    }
    return false;
}

fn ssa_apply_document(cur_json: const u8[:], apply_json: const u8[:],
                      field_manager: const u8[:], force: bool,
                      out_body: u8[>..]&) -> kboot_ddd::DomainError {
    out_body.clear();
    var an: json::Node[>..] = []; var ab: u8[>..] = [];
    let aroot, aerr = json::parse(apply_json, an, ab);
    if aerr.len > 0 || !aroot || !object(aroot) {
        return kboot_ddd::err_validation("patch", "invalid server-side apply document");
    }
    var cn: json::Node[>..] = []; var cb: u8[>..] = [];
    let croot, cerr = json::parse(if cur_json.len >= 2 { cur_json } else { "{}" }, cn, cb);
    if cerr.len > 0 || !croot || !object(croot) {
        return kboot_ddd::err_infra("ssa", "invalid stored object");
    }
    var apply_paths: u8[..511][>..] = [];
    ssa_collect_leaf_paths(aroot, "", apply_paths, 0);
    var owner: u8[>..] = [];
    for i in apply_paths.len {
        let p = apply_paths[i][..];
        let has_owner = ssa_find_owner(croot, p, field_manager, owner);
        let same_mgr = has_owner && owner[..] == field_manager;
        let cur_v = ssa_resolve_path(croot, p);
        let new_v = ssa_resolve_path(aroot, p);
        let val_changed = !same_value(cur_v, new_v, 0);
        if enterprise_ctx::ssa_field_conflict(has_owner, same_mgr, val_changed, force) {
            var msg: u8[>..] = [];
            format(msg, "Apply failed with 1 conflict: conflict with \"", owner[..], "\" on field .", p);
            return kboot_ddd::err_conflict("apply_conflict", msg[..]);
        }
    }
    // Prune fields previously owned exclusively by field_manager that were omitted from this apply.
    var prune_paths: u8[..511][>..] = [];
    let cmeta_p = json::member(croot, "metadata");
    let old_mfs_p = if cmeta_p { json::member(cmeta_p, "managedFields") } else { null };
    if old_mfs_p {
        var pe .= old_mfs_p.first;
        while pe {
            let pmgr, pmok = json::as_string(json::member(pe, "manager"));
            let pfv1 = json::member(pe, "fieldsV1");
            if pmok && pmgr == field_manager && pfv1 && object(pfv1) {
                var prev_paths: u8[..511][>..] = [];
                ssa_fv1_collect_paths(pfv1, "", prev_paths, 0);
                for pi in prev_paths.len {
                    let p_only = prev_paths[pi][..];
                    if p_only.len > 0 && !ssa_path_in_list(apply_paths[..], p_only) {
                        var other_o: u8[>..] = [];
                        let has_other = ssa_find_owner(croot, p_only, field_manager, other_o) && other_o[..] != field_manager;
                        if !has_other {
                            prune_paths.push(kboot_ddd::clip(p_only, 511));
                        }
                    }
                }
            }
            pe .= pe.next;
        }
    }
    var merged_base: u8[>..] = [];
    if prune_paths.len > 0 {
        var pruned_raw: u8[>..] = [];
        ssa_prune_node(croot, "", prune_paths[..], pruned_raw, 0);
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let proot, perr = json::parse(pruned_raw[..], pn, pb);
        if perr.len == 0 && proot {
            strategic_merge_nodes(proot, aroot, "", merged_base, 0);
        } else {
            strategic_merge_nodes(croot, aroot, "", merged_base, 0);
        }
    } else {
        strategic_merge_nodes(croot, aroot, "", merged_base, 0);
    }

    // Build updated metadata.managedFields array (preserving other managers minus force-transferred paths).
    var mf_json: u8[>..] = [];
    mf_json.append("{\"metadata\":{\"managedFields\":[");
    var first_m = true;
    let cmeta = json::member(croot, "metadata");
    let old_mfs = if cmeta { json::member(cmeta, "managedFields") } else { null };
    if old_mfs {
        var entry .= old_mfs.first;
        while entry {
            let mgr, mok = json::as_string(json::member(entry, "manager"));
            let fv1 = json::member(entry, "fieldsV1");
            if mok && mgr.len > 0 && mgr != field_manager && fv1 && object(fv1) {
                var other_all: u8[..511][>..] = [];
                ssa_fv1_collect_paths(fv1, "", other_all, 0);
                var kept_paths: u8[..511][>..] = [];
                for oi in other_all.len {
                    if !force || !ssa_path_in_list(apply_paths[..], other_all[oi][..]) {
                        kept_paths.push(other_all[oi]);
                    }
                }
                if kept_paths.len > 0 {
                    if !first_m { mf_json.push(','); }
                    first_m = false;
                    mf_json.append("{\"manager\":"); json::format_string(mf_json, mgr);
                    mf_json.append(",\"operation\":\"Apply\",\"fieldsType\":\"FieldsV1\",\"fieldsV1\":");
                    ssa_emit_nested_fv1(kept_paths[..], mf_json);
                    mf_json.push('}');
                }
            }
            entry .= entry.next;
        }
    }
    if !first_m { mf_json.push(','); }
    mf_json.append("{\"manager\":"); json::format_string(mf_json, field_manager);
    mf_json.append(",\"operation\":\"Apply\",\"fieldsType\":\"FieldsV1\",\"fieldsV1\":");
    ssa_emit_nested_fv1(apply_paths[..], mf_json);
    mf_json.append("}]}}");

    var mn: json::Node[>..] = []; var mb: u8[>..] = [];
    var fn_: json::Node[>..] = []; var fb_: u8[>..] = [];
    let mroot, merr = json::parse(merged_base[..], mn, mb);
    let froot, ferr = json::parse(mf_json[..], fn_, fb_);
    if merr.len > 0 || !mroot || ferr.len > 0 || !froot {
        out_body.append(merged_base[..]);
        return kboot_ddd::ok_err();
    }
    strategic_merge_nodes(mroot, froot, "", out_body, 0);
    return kboot_ddd::ok_err();
}

fn prepare_patch_body(req: const kboot_http::RequestSync&, current: const u8[:],
                      out_body: u8[>..]&, is_full_replace: bool&) -> kboot_ddd::DomainError {
    out_body.clear();
    is_full_replace = false;
    let mime = kboot_http::req_header(req, "Content-Type");
    if req.method[..] == "PATCH" && is_json_patch_ct(mime) {
        if !apply_json_patch(current, req.body[..], out_body) {
            return kboot_ddd::err_validation("patch", "invalid RFC 6902 json-patch");
        }
        is_full_replace = true;
        return kboot_ddd::ok_err();
    }
    if req.method[..] == "PATCH" && is_strategic_merge_ct(mime) && current.len > 2 {
        var cn: json::Node[>..] = []; var cb: u8[>..] = [];
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let croot, cerr = json::parse(current, cn, cb);
        let proot, perr = json::parse(req.body[..], pn, pb);
        if cerr.len == 0 && croot && perr.len == 0 && proot {
            if !retain_keys_valid(proot,0) { return kboot_ddd::err_validation("patch","invalid $retainKeys directive"); }
            strategic_merge_nodes(croot, proot, "", out_body, 0);
            is_full_replace = true;
            return kboot_ddd::ok_err();
        }
    }
    if req.method[..] == "PATCH" && is_apply_patch_ct(mime) {
        var fm: u8[>..] = [];
        if !query_param_val(req.query[..], "fieldManager", fm) || fm.len == 0 {
            return kboot_ddd::err_validation("fieldManager", "fieldManager query parameter is required for server-side apply");
        }
        var force_s: u8[>..] = [];
        let force = query_param_val(req.query[..], "force", force_s) && force_s[..] == "true";
        let body = trim(req.body[..]);
        var json_in: u8[>..] = [];
        if body.len > 0 && body[0] != '{' {
            if !yaml_parser::yaml_doc_to_json(body, json_in) {
                return kboot_ddd::err_validation("patch", "invalid server-side apply YAML");
            }
        } else {
            json_in.append(body);
        }
        let serr = ssa_apply_document(current, json_in[..], fm[..], force, out_body);
        if kboot_ddd::is_err(serr) { return serr; }
        if current.len > 2 { is_full_replace = true; }
        return kboot_ddd::ok_err();
    }
    out_body.append(req.body[..]);
    return kboot_ddd::ok_err();
}

fn unescape_json_ptr_token(seg: const u8[:], out: u8[>..]&) {
    out.clear();
    var i: i64 = 0;
    while i < seg.len {
        if seg[i] == '~' && i + 1 < seg.len {
            if seg[i + 1] == '1' { out.push('/'); i += 2; continue; }
            if seg[i + 1] == '0' { out.push('~'); i += 2; continue; }
        }
        out.push(seg[i]);
        i += 1;
    }
}

recursive fn serialize_json_node(node: json::Node?, out: u8[>..]&, depth: i32) {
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
                serialize_json_node(cur, out, depth + 1);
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
                serialize_json_node(cur, out, depth + 1);
                cur .= cur.next;
                if cur { out.push(','); }
            }
            out.push('}');
        },
        _ => { out.append("null"); },
    }
}

// Pure-K RFC 6902 JSON Patch applier supporting arbitrary depth of nested objects and arrays.
recursive fn apply_json_patch_node(node: json::Node?, segs: const u8[..127][:], depth: i64,
                                   op: const u8[:], val_s: const u8[:], out: u8[>..]&) -> bool {
    guard node else { return false; }
    if depth < 0 || depth >= segs.len || depth > 24 { return false; }
    let seg = segs[depth][..];
    let is_last = (depth + 1 == segs.len);
    match node.val {
        Obj => {
            out.push('{');
            var first = true;
            var found = false;
            var f .= node.first;
            while f {
                if f.key == seg {
                    found = true;
                    if is_last {
                        if op == "remove" { f .= f.next; continue; }
                        if !first { out.push(','); }
                        first = false;
                        json::format_string(out, seg); out.push(':'); out.append(val_s);
                    } else {
                        if !first { out.push(','); }
                        first = false;
                        json::format_string(out, seg); out.push(':');
                        if !apply_json_patch_node(f, segs, depth + 1, op, val_s, out) { return false; }
                    }
                } else {
                    if !first { out.push(','); }
                    first = false;
                    json::format_string(out, f.key); out.push(':'); serialize_json_node(f, out, 0);
                }
                f .= f.next;
            }
            if !found {
                // RFC 6902 §4.1: "add" requires parent object to already exist (never auto-vivify missing parents).
                if op != "add" || !is_last { return false; }
                if !first { out.push(','); }
                json::format_string(out, seg); out.push(':');
                out.append(val_s);
            }
            out.push('}');
            return true;
        },
        Arr => {
            var count: i64 = 0;
            var it0 .= node.first;
            while it0 { count += 1; it0 .= it0.next; }
            var target_idx: i64 = -1;
            if seg == "-" {
                if !is_last || op != "add" { return false; }
                target_idx = count;
            } else {
                // RFC 6901 §4: array index MUST NOT have leading zeros (except "0").
                if seg.len == 0 || (seg.len > 1 && seg[0] == '0') { return false; }
                let idx_v, ok = parse_int(seg);
                if !ok || idx_v < 0 { return false; }
                target_idx = idx_v;
            }
            if is_last {
                if op == "add" && target_idx > count { return false; }
                if (op == "replace" || op == "remove") && target_idx >= count { return false; }
            } else if target_idx >= count {
                return false;
            }
            out.push('[');
            var first = true;
            var cur_idx: i64 = 0;
            var it .= node.first;
            while it {
                if cur_idx == target_idx {
                    if is_last {
                        if op == "add" {
                            if !first { out.push(','); }
                            first = false;
                            out.append(val_s);
                            out.push(',');
                            serialize_json_node(it, out, 0);
                        } else if op == "replace" {
                            if !first { out.push(','); }
                            first = false;
                            out.append(val_s);
                        }
                        // op == "remove": skip element
                    } else {
                        if !first { out.push(','); }
                        first = false;
                        if !apply_json_patch_node(it, segs, depth + 1, op, val_s, out) { return false; }
                    }
                } else {
                    if !first { out.push(','); }
                    first = false;
                    serialize_json_node(it, out, 0);
                }
                cur_idx += 1;
                it .= it.next;
            }
            if is_last && op == "add" && target_idx == count {
                if !first { out.push(','); }
                out.append(val_s);
            }
            out.push(']');
            return true;
        },
        _ => { return false; },
    }
}

fn json_patch_parse_ptr(ptr: const u8[:], segs: u8[..127][>..]&) -> bool {
    segs.clear();
    if ptr.len < 1 || ptr[0] != '/' { return false; }
    var pos: i64 = 1;
    while pos <= ptr.len {
        var end = pos;
        while end < ptr.len && ptr[end] != '/' { end += 1; }
        var decoded: u8[>..] = [];
        unescape_json_ptr_token(ptr[pos..end], decoded);
        if decoded.len > 127 { return false; }
        segs.push(kboot_ddd::clip(decoded[..], 127));
        if end >= ptr.len { break; }
        pos = end + 1;
    }
    return segs.len >= 1 && segs.len <= 16;
}

fn json_patch_resolve(root: json::Node?, segs: const u8[..127][:]) -> json::Node? {
    var cur: json::Node? = null;
    cur .= root;
    for d in segs.len {
        let seg = segs[d][..];
        var next_n: json::Node? = null;
        guard cur else { return null; }
        match cur.val {
            Obj => { next_n .= json::member(cur, seg); },
            Arr => {
                if seg.len == 0 || (seg.len > 1 && seg[0] == '0') { return null; }
                let idx_v, ok = parse_int(seg);
                if !ok || idx_v < 0 { return null; }
                var it .= cur.first;
                var ci: i64 = 0;
                while it && ci < idx_v { it .= it.next; ci += 1; }
                next_n .= it;
            },
            _ => { return null; },
        }
        if !next_n { return null; }
        cur .= next_n;
    }
    return cur;
}

fn apply_json_patch_single(doc_json: const u8[:], op: const u8[:], ptr: const u8[:],
                           val_s: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var segs: u8[..127][>..] = [];
    if !json_patch_parse_ptr(ptr, segs) { return false; }
    if op != "remove" && val_s.len == 0 { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(doc_json, nodes, buf);
    guard root else { return false; }
    if err.len > 0 || !object(root) { return false; }
    return apply_json_patch_node(root, segs[..], 0, op, val_s, out);
}

fn json_patch_extract_str(doc_json: const u8[:], ptr: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var segs: u8[..127][>..] = [];
    if !json_patch_parse_ptr(ptr, segs) { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(doc_json, nodes, buf);
    guard root else { return false; }
    if err.len > 0 { return false; }
    let target = json_patch_resolve(root, segs[..]);
    if !target { return false; }
    serialize_json_node(target, out, 0);
    return true;
}

fn json_patch_test(doc_json: const u8[:], ptr: const u8[:], val_s: const u8[:]) -> bool {
    var segs: u8[..127][>..] = [];
    if !json_patch_parse_ptr(ptr, segs) { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(doc_json, nodes, buf);
    guard root else { return false; }
    if err.len > 0 { return false; }
    let cur = json_patch_resolve(root, segs[..]);
    if !cur { return false; }
    var vnodes: json::Node[>..] = []; var vbuf: u8[>..] = [];
    let exp_n, verr = json::parse(val_s, vnodes, vbuf);
    if verr.len > 0 || !exp_n { return false; }
    return same_value(cur, exp_n, 0);
}

struct JsonPatchOp {
    op: u8[..15] = "",
    path: u8[..255] = "",
    from_path: u8[..255] = "",
    val_json: u8[..32767] = "",
}

fn apply_json_patch(current_json: const u8[:], patch_body: const u8[:], out_json: u8[>..]&) -> bool {
    out_json.clear();
    var ops_list: JsonPatchOp[>..] = [];
    {
        var pnodes: json::Node[>..] = []; var pbuf: u8[>..] = [];
        let ops, perr = json::parse(patch_body, pnodes, pbuf);
        if perr.len > 0 || !ops { return false; }
        match ops.val { Arr => {}, _ => { return false; }, }
        var item .= ops.first;
        while item {
            if ops_list.len >= 64 || !object(item) { return false; }
            let op, ok1 = json::as_string(json::member(item, "op"));
            let path, ok2 = json::as_string(json::member(item, "path"));
            if !ok1 || !ok2 || (op != "add" && op != "replace" && op != "remove" && op != "test" && op != "move" && op != "copy") || path.len > 255 { return false; }
            var from_s: u8[..255] = "";
            var vj: u8[>..] = [];
            if op == "move" || op == "copy" {
                let fp, okf = json::as_string(json::member(item, "from"));
                if !okf || fp.len == 0 || fp.len > 255 { return false; }
                from_s = kboot_ddd::clip(fp, 255);
            } else if op != "remove" {
                let vn = json::member(item, "value");
                if !vn { return false; }
                serialize_json_node(vn, vj, 0);
                if vj.len > 32767 { return false; }
            }
            ops_list.push(JsonPatchOp {
                op: kboot_ddd::clip(op, 15),
                path: kboot_ddd::clip(path, 255),
                from_path: from_s,
                val_json: kboot_ddd::clip(vj[..], 32767),
            });
            item .= item.next;
        }
    }
    if ops_list.len == 0 { return false; }
    var cur_doc: u8[>..] = [];
    cur_doc.append(current_json);
    var next_doc: u8[>..] = [];
    for i in ops_list.len {
        let cur_op = ops_list[i].op[..];
        if cur_op == "test" {
            if !json_patch_test(cur_doc[..], ops_list[i].path[..], ops_list[i].val_json[..]) {
                return false;
            }
            continue;
        }
        if cur_op == "copy" {
            var copied: u8[>..] = [];
            if !json_patch_extract_str(cur_doc[..], ops_list[i].from_path[..], copied) { return false; }
            if !apply_json_patch_single(cur_doc[..], "add", ops_list[i].path[..], copied[..], next_doc) { return false; }
            cur_doc.clear(); cur_doc.append(next_doc[..]);
            continue;
        }
        if cur_op == "move" {
            let fp = ops_list[i].from_path[..];
            let tp = ops_list[i].path[..];
            // RFC 6902 §4.4: "from" location MUST NOT be a proper prefix of "path".
            if tp.len > fp.len && starts_with(tp, fp) && tp[fp.len] == '/' { return false; }
            var moved: u8[>..] = [];
            if !json_patch_extract_str(cur_doc[..], fp, moved) { return false; }
            if fp == tp { continue; }
            var mid_doc: u8[>..] = [];
            if !apply_json_patch_single(cur_doc[..], "remove", fp, "", mid_doc) { return false; }
            if !apply_json_patch_single(mid_doc[..], "add", tp, moved[..], next_doc) { return false; }
            cur_doc.clear(); cur_doc.append(next_doc[..]);
            continue;
        }
        if !apply_json_patch_single(cur_doc[..], cur_op, ops_list[i].path[..], ops_list[i].val_json[..], next_doc) {
            return false;
        }
        cur_doc.clear();
        cur_doc.append(next_doc[..]);
    }
    out_json.append(cur_doc[..]);
    return true;
}

fn check_identity(req: const kboot_http::RequestSync&, root: json::Node?, ns: const u8[:],
                  name: const u8[:], current: const kboot_ddd::AggregateMeta&, metadata: bool = false,
                  global_rv: i64 = 0) -> kboot_ddd::DomainError {
    if !object(root) { return kboot_ddd::err_validation("body","object required"); }
    if req.method[..] == "PATCH" {
        let mime = kboot_http::req_header(req,"Content-Type");
        if mime != "application/merge-patch+json" && mime != "application/strategic-merge-patch+json" &&
           !is_json_patch_ct(mime) && !is_apply_patch_ct(mime) {
            return kboot_ddd::err_validation("patch","expected a merge patch");
        }
    }
    let meta = json::member(root,"metadata");
    if meta {
        if !object(meta) { return kboot_ddd::err_validation("metadata","expected object"); }
        var f .= meta.first;
        while f {
            let v, ok = json::as_string(f);
            if f.key == "uid" || f.key == "resourceVersion" {
                if !ok || v.len == 0 { return kboot_ddd::err_validation("metadata","invalid precondition"); }
                if (f.key == "uid" && v != current.id[..]) || (f.key == "resourceVersion" && v != str(current.version)[..] && !(global_rv > 0 && v == str(global_rv)[..])) {
                    return kboot_ddd::err_conflict("preconditions","stale UID or resourceVersion");
                }
            } else if f.key == "name" || f.key == "namespace" {
                if !ok || (f.key == "name" && v != name) || (f.key == "namespace" && v != ns) {
                    return kboot_ddd::err_validation("metadata","identity differs from URL");
                }
            } else if !metadata && f.key != "creationTimestamp" && f.key != "annotations" && f.key != "labels" &&
                      f.key != "generation" && f.key != "managedFields" && f.key != "finalizers" &&
                      f.key != "ownerReferences" && f.key != "selfLink" && f.key != "deletionTimestamp" &&
                      f.key != "deletionGracePeriodSeconds" {
                return kboot_ddd::err_validation("metadata","unsupported metadata change");
            }
            f .= f.next;
        }
    }
    return kboot_ddd::ok_err();
}

// Apply a merge in memory. Never pass a Secret's decrypted values to SQL.
// store_b64: keep valid base64 values encoded (binary-safe for Helm v3 / arbitrary binary Secrets & ConfigMap binaryData).
// key_prefix: optional prefix added to emitted keys (e.g. "__k3s_bin__:" for ConfigMap binaryData).
fn append_entries(obj: json::Node?, shadow: json::Node?, extra: json::Node?,
                  encoded: bool, merge: bool, out: u8[>..]&, qualified: bool = false,
                  store_b64: bool = false, key_prefix: const u8[:] = "") -> bool {
    guard obj else { return true; }
    if merge && is_null(obj) { return true; }
    if !object(obj) { return false; }
    var f .= obj.first;
    while f {
        let key = f.key;
        if key == "__k3s_b64__" { f .= f.next; continue; }
        let logical_key: const u8[:] = if starts_with(key, "__k3s_bin__:") { key[12..] } else { key };
        if logical_key.len == 0 || logical_key.len > 253 { return false; }
        for ch in logical_key {
            if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                 (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' || (qualified && ch == '/')) { return false; }
        }
        let v, valid = json::as_string(f);
        if !valid && !(merge && is_null(f)) { return false; }
        var decoded: u8[>..] = [];
        if valid && encoded && !base64::decode(decoded,v) { return false; }
        if valid && !json::member(shadow,logical_key) && !json::member(extra,logical_key) {
            if out.len > 1 { out.push(','); }
            if key_prefix.len > 0 && !starts_with(key, key_prefix) {
                var pk: u8[>..] = [];
                pk.append(key_prefix);
                pk.append(key);
                json::format_string(out, pk[..]);
            } else {
                json::format_string(out, key);
            }
            out.push(':');
            if store_b64 {
                if encoded {
                    // Canonicalize valid base64 without putting raw non-UTF-8 bytes into JSON!
                    var canon: u8[>..] = [];
                    base64::encode(canon, decoded[..]);
                    json::format_string(out, canon[..]);
                } else {
                    var b64v: u8[>..] = [];
                    base64::encode(b64v, v);
                    json::format_string(out, b64v[..]);
                }
            } else {
                json::format_string(out,if encoded { decoded[..] } else { v });
            }
        }
        f .= f.next;
    }
    return true;
}

fn data_map(root: json::Node?, prior: const u8[:], secret: bool, merge: bool, out: u8[>..]&) -> bool {
    let data = json::member(root,"data");
    let bdata = json::member(root,"binaryData");
    let text = json::member(root,"stringData");
    if !secret && text { return false; }
    if secret && bdata { return false; }
    guard root else { return false; }
    var f .= root.first;
    while f {
        if f.key == "immutable" {
            let _, valid = json::as_bool(f);
            if !valid { return false; }
        } else if f.key == "kind" || f.key == "apiVersion" || (secret && f.key == "type") {
            let value, valid = json::as_string(f);
            if !valid || value.len == 0 { return false; }
            if f.key == "kind" && value != (if secret { "Secret" } else { "ConfigMap" }) { return false; }
            if f.key == "apiVersion" && value != "v1" { return false; }
        } else if f.key != "metadata" && f.key != "data" && f.key != "stringData" && f.key != "binaryData" {
            return false;
        }
        f .= f.next;
    }
    out.push('{');
    if secret {
        out.append("\"__k3s_b64__\":\"1\"");
    }
    if merge && !is_null(data) {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let base, err = json::parse(prior,nodes,buf);
        if err.len > 0 { return false; }
        let prior_is_b64 = secret && json::member(base, "__k3s_b64__") != null;
        if !append_entries(base,data,if secret { text } else { bdata },prior_is_b64,false,out,false,secret) { return false; }
    }
    if secret {
        if !append_entries(data,text,null,true,merge,out,false,true) ||
           !append_entries(text,null,null,false,merge,out,false,true) { return false; }
    } else {
        if !append_entries(data,bdata,null,false,merge,out,false,false) ||
           !append_entries(bdata,null,null,true,merge,out,false,true,"__k3s_bin__:") { return false; }
    }
    out.push('}');
    return true;
}

fn metadata_map(patch: json::Node?, merge: bool, prior: const u8[:], out: u8[>..]&) -> bool {
    out.push('{');
    if merge && !is_null(patch) {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let base, err = json::parse(prior,nodes,buf);
        if err.len > 0 || !append_entries(base,patch,null,false,false,out,true) { return false; }
    }
    if !append_entries(patch,null,null,false,merge,out,true) { return false; }
    out.push('}');
    return true;
}

fn metadata_maps(root: json::Node?, merge: bool, old_labels: const u8[:], old_annotations: const u8[:],
                 labels: u8[>..]&, annotations: u8[>..]&) -> bool {
    let meta = json::member(root,"metadata");
    return metadata_map(json::member(meta,"labels"),merge,old_labels,labels) &&
           metadata_map(json::member(meta,"annotations"),merge,old_annotations,annotations) &&
           labels.len <= 511 && annotations.len <= 4095;
}

// Compare read-only fields structurally. Object key order is not significant.
recursive fn same_value(a: json::Node?, b: json::Node?, depth: i32) -> bool {
    if !a || !b || depth > 32 { return false; }
    match a.val {
        Null => { return is_null(b); },
        Str val => { let s,ok = json::as_string(b); return ok && s == val.s; },
        Int val => { let n,ok = json::as_i64(b); return ok && n == val.v; },
        Num val => {
            match b.val { Num ob => { return ob.v == val.v; }, _ => { return false; }, }
        },
        Bool val => { let v,ok = json::as_bool(b); return ok && v == val.v; },
        Obj obj => {
            match b.val { Obj other => { if obj.count != other.count { return false; } }, _ => { return false; }, }
            var f .= a.first;
            while f {
                if !same_value(f,json::member(b,f.key),depth+1) { return false; }
                f .= f.next;
            }
            return true;
        },
        Arr arr => {
            match b.val { Arr other => { if arr.count != other.count { return false; } }, _ => { return false; }, }
            var x .= a.first;
            var y .= b.first;
            while x && y {
                if !same_value(x,y,depth+1) { return false; }
                x .= x.next; y .= y.next;
            }
            return !x && !y;
        },
        _ => { return false; },
    }
}

// Validate fields before any write, including fields omitted by merge-patch nulls.
fn validate_update_fields(root: json::Node?, kind: const u8[:]) -> kboot_ddd::DomainError {
    let supplied = json::member(root, "kind");
    if supplied {
        let value, valid = json::as_string(supplied);
        if !valid || value != kind { return kboot_ddd::err_validation("kind", "resource kind differs from URL"); }
    }
    let finalizers = json::member(json::member(root, "metadata"), "finalizers");
    if finalizers && !is_null(finalizers) {
        match finalizers.val { Arr => {}, _ => { return kboot_ddd::err_validation("finalizers", "expected array"); }, }
        var f .= finalizers.first;
        while f {
            let name, ok = json::as_string(f);
            if !ok || (name != "kubernetes" && (find(name, "/") <= 0 || ends_with(name, "/"))) {
                return kboot_ddd::err_validation("finalizers", "qualified finalizer required");
            }
            f .= f.next;
        }
    }
    let spec = json::member(root, "spec");
    if spec && !object(spec) { return kboot_ddd::err_validation("spec", "expected object"); }
    if spec {
        var field .= spec.first;
        while field {
            let key = field.key;
            let valid = if kind == "Pod" {
                k8s_proto::pod_spec_field(key)
            } else if kind == "Service" {
                key == "ports" || key == "selector" || key == "clusterIP" || key == "clusterIPs" ||
                key == "type" || key == "externalIPs" || key == "sessionAffinity" || key == "loadBalancerIP" ||
                key == "loadBalancerSourceRanges" || key == "externalName" || key == "externalTrafficPolicy" ||
                key == "healthCheckNodePort" || key == "publishNotReadyAddresses" || key == "sessionAffinityConfig" ||
                key == "ipFamilies" || key == "ipFamilyPolicy" || key == "allocateLoadBalancerNodePorts" ||
                key == "loadBalancerClass" || key == "internalTrafficPolicy" || key == "trafficDistribution"
            } else if kind == "DaemonSet" {
                key == "selector" || key == "template" || key == "updateStrategy" || key == "minReadySeconds" || key == "revisionHistoryLimit"
            } else if kind == "PersistentVolumeClaim" {
                key == "accessModes" || key == "selector" || key == "resources" || key == "volumeName" ||
                key == "storageClassName" || key == "volumeMode" || key == "dataSource" || key == "dataSourceRef" || key == "volumeAttributesClassName"
            } else if kind == "Ingress" {
                key == "ingressClassName" || key == "defaultBackend" || key == "tls" || key == "rules"
            } else { true };
            if !valid { return kboot_ddd::err_validation("spec", "unsupported resource field"); }
            field .= field.next;
        }
    }
    return kboot_ddd::ok_err();
}

fn metadata_update(req: const kboot_http::RequestSync&, db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                   resource: apiserver_service::MetaResource, ns: const u8[:], name: const u8[:], actor: const u8[:],
                   current: const u8[:], meta: kboot_ddd::AggregateMeta&,
                   labels: u8[..511]&, annotations: u8[..4095]&, global_rv: i64 = 0) -> kboot_ddd::DomainError {
    var eff_body: u8[>..] = [];
    var is_jp = false;
    let p_err = prepare_patch_body(req, current, eff_body, is_jp);
    if kboot_ddd::is_err(p_err) { return p_err; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(eff_body[..],nodes,buf);
    if err.len > 0 || !root { return kboot_ddd::err_validation("body","invalid update"); }
    let pre = check_identity(req,root,ns,name,meta,true,global_rv);
    if kboot_ddd::is_err(pre) { return pre; }
    var doc: json::Node[>..] = []; var prior: u8[>..] = [];
    let old, invalid = json::parse(current,doc,prior);
    if invalid.len > 0 || !old { return kboot_ddd::err_infra("metadata","invalid stored object"); }
    let kind, _ = json::as_string(json::member(old, "kind"));
    let validation = validate_update_fields(root, kind);
    if kboot_ddd::is_err(validation) { return validation; }
    var field .= root.first;
    while field {
        if field.key != "metadata" && field.key != "status" && field.key != "apiVersion" && field.key != "kind" {
            let of = json::member(old, field.key);
            if field.key == "spec" && of {
                // Reject only when an immutable core spec field actually changed; allow Go client-go defaulted fields on full PUT.
                var sp .= of.first;
                while sp {
                    let nf = json::member(field, sp.key);
                    if nf && (sp.key == "nodeName" || sp.key == "restartPolicy" || sp.key == "clusterIP" || sp.key == "replicas") &&
                       !same_value(nf, sp, 0) {
                        return kboot_ddd::err_validation("body","only labels and annotations may change");
                    }
                    if sp.key == "containers" && nf && sp.first && nf.first {
                        let oc = sp.first;
                        let nc = nf.first;
                        let oi = json::member(oc, "image"); let ni = json::member(nc, "image");
                        if oi && ni && !same_value(ni, oi, 0) {
                            return kboot_ddd::err_validation("body","only labels and annotations may change");
                        }
                    }
                    sp .= sp.next;
                }
            } else if !same_value(field, of, 0) {
                return kboot_ddd::err_validation("body","only labels and annotations may change");
            }
        }
        field .= field.next;
    }
    let attrs = json::member(root,"metadata");
    if !attrs {
        if req.method[..] == "PATCH" && (kind == "Service" || kind == "Ingress") && json::member(root, "spec") {
            return kboot_ddd::ok_err();
        }
        return kboot_ddd::err_validation("metadata","metadata required");
    }
    var f .= attrs.first;
    while f {
        if f.key != "labels" && f.key != "annotations" && f.key != "resourceVersion" && f.key != "uid" &&
           f.key != "creationTimestamp" && f.key != "managedFields" && f.key != "generation" &&
           f.key != "finalizers" && f.key != "ownerReferences" && f.key != "name" && f.key != "namespace" &&
           !same_value(f,json::member(json::member(old,"metadata"),f.key),0) {
            return kboot_ddd::err_validation("metadata","unsupported metadata change");
        }
        f .= f.next;
    }
    var next_labels: u8[>..] = []; var next_annotations: u8[>..] = [];
    let merge = req.method[..]=="PATCH" && !is_jp;
    if !metadata_map(json::member(attrs,"labels"),merge,labels[..],next_labels) ||
       !metadata_map(json::member(attrs,"annotations"),merge,annotations[..],next_annotations) {
        return kboot_ddd::err_validation("metadata","invalid labels or annotations");
    }
    let corr = kboot_ddd::correlation_new("user",actor,ns);
    let failure = apiserver_service::cmd_write_metadata(db,hub,resource,meta,next_labels[..],next_annotations[..],corr,ns,name);
    if kboot_ddd::is_err(failure) { return failure; }
    labels = kboot_ddd::clip(next_labels[..],511);
    annotations = kboot_ddd::clip(next_annotations[..],4095);
    return kboot_ddd::ok_err();
}

// Keep generated identity labels out of storage. A full PUT can echo them.
fn node_labels(node: cluster_ctx::NodeAggregate&, patch: json::Node?, merge: bool) -> bool {
    var rendered: u8[>..] = [];
    k8s_format::node_identity_labels(node,rendered);
    rendered.push('}');
    var generated: json::Node[>..] = []; var buf: u8[>..] = [];
    let fixed, err = json::parse(rendered[..],generated,buf);
    if err.len > 0 || !fixed { return false; }
    var f .= fixed.first;
    while f {
        let provided = json::member(patch,f.key);
        if provided && !same_value(f,provided,0) { return false; }
        f .= f.next;
    }
    var out: u8[>..] = [];
    out.push('{');
    if merge && !is_null(patch) {
        var old: json::Node[>..] = []; var prior: u8[>..] = [];
        let base, invalid = json::parse(node.labels_json[..],old,prior);
        if invalid.len > 0 || !append_entries(base,patch,fixed,false,false,out,true) { return false; }
    }
    if !append_entries(patch,fixed,null,false,merge,out,true) { return false; }
    out.push('}');
    if out.len > 511 { return false; }
    node.labels_json = out[..];
    return true;
}

fn parse_taints_array(taints: json::Node?, out: u8[>..]&) -> bool {
    out.clear();
    if is_null(taints) { out.append("[]"); return true; }
    guard taints else { out.append("[]"); return true; }
    match taints.val { Arr => {}, _ => { return false; }, }
    out.push('[');
    var first = true;
    var item .= taints.first;
    while item {
        if !object(item) { return false; }
        let k, ok_k = json::as_string(json::member(item, "key"));
        let eff, ok_e = json::as_string(json::member(item, "effect"));
        if !ok_k || k.len == 0 || !ok_e || (eff != "NoSchedule" && eff != "PreferNoSchedule" && eff != "NoExecute") {
            return false;
        }
        let vn = json::member(item, "value");
        var v: u8[>..] = [];
        if vn && !is_null(vn) {
            let vs, ok_v = json::as_string(vn);
            if !ok_v { return false; }
            v.append(vs);
        }
        if !first { out.push(','); }
        first = false;
        out.append("{\"key\":"); json::format_string(out, k);
        out.append(",\"value\":"); json::format_string(out, v[..]);
        out.append(",\"effect\":"); json::format_string(out, eff);
        if eff == "NoExecute" {
            let ta_n = json::member(item, "timeAdded");
            let ta_s, ta_ok = json::as_string(ta_n);
            let now_ts = k8s_format::timestamp(kboot_ddd::now_ms());
            let eff_ta: const u8[:] = if ta_ok && ta_s.len >= 19 { ta_s } else { now_ts[..] };
            out.append(",\"timeAdded\":"); json::format_string(out, eff_ta);
        }
        out.push('}');
        if out.len > 510 { return false; }
        item .= item.next;
    }
    out.push(']');
    return true;
}

fn edit_node(req: const kboot_http::RequestSync&, node: cluster_ctx::NodeAggregate&) -> kboot_ddd::DomainError {
    var current: u8[>..] = [];
    k8s_format::format_node(node,current);
    var eff_body: u8[>..] = [];
    var is_jp = false;
    let p_err = prepare_patch_body(req, current[..], eff_body, is_jp);
    if kboot_ddd::is_err(p_err) { return p_err; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(eff_body[..],nodes,buf);
    if err.len > 0 || !root { return kboot_ddd::err_validation("body","invalid node"); }
    let pre = check_identity(req,root,"",node.name[..],node.meta,true);
    if kboot_ddd::is_err(pre) { return pre; }
    var doc: json::Node[>..] = []; var prior: u8[>..] = [];
    let old, invalid = json::parse(current[..],doc,prior);
    if invalid.len > 0 { return kboot_ddd::err_infra("node","invalid stored node"); }
    var field .= root.first;
    while field {
        let original = json::member(old,field.key);
        if field.key == "spec" || field.key == "metadata" {
            if !object(field) { return kboot_ddd::err_validation("node","object required"); }
            var saw_unsched = false;
            var saw_taints = false;
            var f .= field.first;
            while f {
                if field.key == "spec" && f.key == "unschedulable" {
                    saw_unsched = true;
                    if is_null(f) {
                        node.schedulable = true;
                    } else {
                        let value, ok = json::as_bool(f);
                        if !ok { return kboot_ddd::err_validation("unschedulable","boolean required"); }
                        node.schedulable = !value;
                    }
                } else if field.key == "spec" && f.key == "taints" {
                    saw_taints = true;
                    var tj: u8[>..] = [];
                    if !parse_taints_array(f, tj) {
                        return kboot_ddd::err_validation("taints","invalid node taints");
                    }
                    node.taints_json = kboot_ddd::clip(tj[..], 511);
                } else if field.key == "metadata" && f.key == "labels" {
                    if !node_labels(node,f,req.method[..]=="PATCH" && !is_jp) {
                        return kboot_ddd::err_validation("labels","invalid node labels");
                    }
                } else if field.key == "metadata" && (f.key == "annotations" || f.key == "finalizers" || f.key == "managedFields" || f.key == "ownerReferences" || f.key == "creationTimestamp" || f.key == "generation") {
                    // Accepted node metadata fields
                } else if field.key == "spec" && (f.key == "podCIDR" || f.key == "podCIDRs" || f.key == "providerID" || f.key == "externalID" || f.key == "configSource") {
                    // Accepted node spec fields
                } else if !same_value(f,json::member(original,f.key),0) {
                    return kboot_ddd::err_validation("node","unsupported node change");
                }
                f .= f.next;
            }
            if field.key == "spec" && (req.method[..] == "PUT" || is_jp) {
                if !saw_unsched { node.schedulable = true; }
                if !saw_taints { node.taints_json = "[]"; }
            }
        } else if field.key == "status" {
            // Node status updates on main endpoint ignored per K8s spec
        } else if !same_value(field,original,0) {
            return kboot_ddd::err_validation("node","unsupported node change");
        }
        field .= field.next;
    }
    return kboot_ddd::ok_err();
}

// Return one length-delimited field, rejecting truncation and ambiguous duplicates.
fn pb_part(buf: const u8[:], wanted: u32, out: u8[>..]&) -> bool {
    var p: i64 = 0;
    var found = false;
    out.clear();
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf,p,buf.len);
        if !ok { return false; }
        if tag == wanted {
            if found || wt != krun_cri::PB_WIRE_BYTES { return false; }
            let start, n, end, good = krun_cri::pb_read_bytes_range(buf,next,buf.len);
            if !good { return false; }
            out.append(buf[start..start+n]); found = true; p = end;
        } else {
            let end, good = krun_cri::pb_skip_field(buf,next,buf.len,wt,1);
            if !good { return false; }
            p = end;
        }
    }
    return true;
}

fn delete_options(body: const u8[:], uid: u8[>..]&, version: u8[>..]&) -> bool {
    if body.len == 0 { return true; }
    if body.len >= 4 && body[..3] == "k8s" && body[3] == 0 {
        var payload: u8[>..] = []; var pre: u8[>..] = [];
        return pb_part(body[4..],2,payload) && pb_part(payload[..],2,pre) &&
               pb_part(pre[..],1,uid) && pb_part(pre[..],2,version);
    }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(body,nodes,buf);
    if err.len > 0 || !object(root) { return false; }
    let pre = json::member(root,"preconditions");
    guard pre else { return true; }
    if !object(pre) { return false; }
    let u = json::member(pre,"uid");
    let rv = json::member(pre,"resourceVersion");
    if u {
        let value, ok = json::as_string(u);
        if !ok || value.len == 0 { return false; }
        uid.append(value);
    }
    if rv {
        let value, ok = json::as_string(rv);
        if !ok || value.len == 0 { return false; }
        version.append(value);
    }
    return true;
}
