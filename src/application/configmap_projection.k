namespace configmap_projection;

import std;
import os;
import json;
import base64;
import kboot_auth;
import kboot_ddd;
import kboot_orm;
import src.domain.cluster_ctx;
import src.domain.config_ctx;
import src.domain.enterprise_ctx;
import src.domain.workload_ctx;
import src.infrastructure.cri_runtime;
import src.infrastructure.pod_wire;
import src.infrastructure.tls_pki;
import src.application.apiserver_service;
import src.application.controller_service;
import src.application.enterprise_service;
import src.application.generic_store;

// S1: one bind tree. Only leaf names, never arbitrary paths, enter host paths.
fn leaf(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 253 || s == "." || starts_with(s,"..") { return false; }
    for c in s {
        if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
           c != '.' && c != '-' && c != '_' { return false; }
    }
    return true;
}

fn norm_path(s: const u8[:]) -> const u8[:] {
    return if s.len > 2 && s[s.len - 1] == '/' { s[..s.len - 1] } else { s };
}

fn destination(raw: const u8[:]) -> bool {
    let s = norm_path(raw);
    if s.len < 2 || s.len > 127 || s[0] != '/' { return false; }
    var start: i64 = 1;
    for i in s.len {
        if i > 0 && s[i] == '/' {
            if !leaf(s[start..i]) { return false; }
            start = i+1;
        }
    }
    return leaf(s[start..]);
}

fn array(node: json::Node?) -> bool {
    if !node { return false; }
    match node.val { Arr => { return true; }, _ => { return false; }, }
}

fn fields(node: json::Node?, a: const u8[:], b: const u8[:], c: const u8[:] = "", d: const u8[:] = "") -> bool {
    if !node { return false; }
    match node.val { Obj => {}, _ => { return false; }, }
    var f = node.first;
    while f {
        let member = json::member(node,f.key);
        if !member || f.key.len == 0 || (f.key != a && f.key != b && f.key != c && f.key != d) ||
           member != f { return false; }
        f .= f.next;
    }
    return true;
}

fn default_mode(mode: json::Node?) -> bool {
    if !mode { return true; }
    let n, ok = json::as_i64(mode);
    return ok && n >= 0 && n <= 511;
}

fn mode_or_default(mode: json::Node?, fallback: i32) -> i32 {
    if !mode { return fallback; }
    let n, ok = json::as_i64(mode);
    return if ok && n >= 0 && n <= 511 { n as! i32 } else { fallback };
}

fn node_hosts(db: const kboot_orm::Db&, out: u8[>..]&) -> bool {
    var nodes: cluster_ctx::NodeAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_nodes(db,nodes)) { return false; }
    for i in nodes.len {
        let ip = nodes[i].internal_ip[..];
        if ip.len == 0 { continue; }
        if !cluster_ctx::dns_label_valid(nodes[i].name[..]) { return false; }
        for c in ip {
            if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') && !(c >= 'A' && c <= 'F') &&
               c != ':' && c != '.' { return false; }
        }
        format(out,ip," ",nodes[i].name[..],"\n");
    }
    return out.len > 0;
}

fn rel_path(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 253 || s[0] == '/' || s[s.len - 1] == '/' { return false; }
    var pos: i64 = 0;
    while pos < s.len {
        var end = pos;
        while end < s.len && s[end] != '/' { end += 1; }
        if !leaf(s[pos..end]) { return false; }
        pos = end + 1;
    }
    return true;
}

fn put(dir: const u8[:], name: const u8[:], value: const u8[:], overwrite: bool = false, mode: i32 = 420) -> bool {
    if !rel_path(name) { return false; }
    var cur_dir: u8[>..] = [];
    cur_dir.append(dir);
    var pos: i64 = 0;
    while pos < name.len {
        var sl = pos;
        while sl < name.len && name[sl] != '/' { sl += 1; }
        if sl < name.len {
            cur_dir.push('/'); cur_dir.append(name[pos..sl]);
            let dk = stat_kind(cur_dir[..], false);
            if dk == 0 {
                if !make_dir(cur_dir[..]) || !chmod(cur_dir[..], 493) { return false; }
            } else if dk != 2 { return false; }
        }
        pos = sl + 1;
    }
    let path = str(dir,"/",name);
    let kind = stat_kind(path[..],false);
    if kind != 0 && (!overwrite || kind != 1) { return false; }
    return write_file_atomic(path[..],value) && chmod(path[..],mode);
}

fn remove_stale_files(dir: const u8[:], keep_nl: const u8[:]) {
    if stat_kind(dir, false) != 2 { return; }
    var root_real: u8[>..] = [];
    if !realpath(dir, root_real) || root_real.len == 0 { return; }
    var qdirs: u8[..511][>..] = [];
    var qrels: u8[..255][>..] = [];
    qdirs.push(kboot_ddd::clip(root_real[..], 511));
    qrels.push("");
    var qi: i64 = 0;
    while qi < qdirs.len && qi < 512 {
        let cur_dir = qdirs[qi][..];
        let cur_rel = qrels[qi][..];
        qi += 1;
        var entries: u8[>..] = [];
        if stat_kind(cur_dir, false) != 2 || !list_dir(cur_dir, entries) { continue; }
        var pos: i64 = 0;
        while pos < entries.len {
            var end = pos;
            while end < entries.len && entries[end] != '\n' { end += 1; }
            let name = entries[pos..end];
            if name.len > 0 && name != "." && name != ".." && !starts_with(name, "..") && !contains(name, 47) {
                let child = str(cur_dir, "/", name);
                let rel = if cur_rel.len > 0 { str(cur_rel, "/", name) } else { str(name) };
                let ck = stat_kind(child[..], false);
                if ck == 1 || ck == 3 {
                    let needle = str("\n", rel[..], "\n");
                    if find(keep_nl, needle[..]) < 0 {
                        let _ = delete_file(child[..]);
                    }
                } else if ck == 2 && qdirs.len < 512 {
                    var creal: u8[>..] = [];
                    if realpath(child[..], creal) && workload_ctx::host_path_matches_prefix(creal[..], root_real[..]) {
                        qdirs.push(kboot_ddd::clip(child[..], 511));
                        qrels.push(kboot_ddd::clip(rel[..], 255));
                    }
                }
            }
            pos = end + 1;
        }
    }
    var ri = qdirs.len - 1;
    while ri >= 1 {
        let _ = delete_dir(qdirs[ri][..]);
        ri -= 1;
    }
}

// Kubernetes AtomicWriter `..data` symlink swap: stages a generation dir `..<ts>_<nonce>`,
// atomically swaps `..data` symlink, refreshes top-level symlinks `<entry> -> ..data/<entry>`,
// and deletes stale symlinks + superseded `..ts_` directories.
fn publish_atomic_data(dir: const u8[:], stage_name: const u8[:], top_entries_nl: const u8[:]) -> bool {
    let data_link = str(dir, "/..data");
    var prev_target: u8[>..] = [];
    let had_prev = readlink(data_link[..], prev_target);
    let tmp_link = str(dir, "/..data_tmp");
    let _ = delete_file(tmp_link[..]);
    if !symlink(stage_name, tmp_link[..]) || !rename_file(tmp_link[..], data_link[..]) {
        let _ = delete_file(tmp_link[..]);
        return false;
    }
    // Create/refresh top-level `<entry> -> ..data/<entry>` symlinks atomically.
    var pos: i64 = 0;
    while pos < top_entries_nl.len {
        var end = pos;
        while end < top_entries_nl.len && top_entries_nl[end] != '\n' { end += 1; }
        let entry = top_entries_nl[pos..end];
        pos = end + 1;
        if entry.len == 0 || starts_with(entry, "..") || contains(entry, 47) { continue; }
        let want_tgt = str("..data/", entry);
        let dst = str(dir, "/", entry);
        var cur_tgt: u8[>..] = [];
        if readlink(dst[..], cur_tgt) && cur_tgt[..] == want_tgt[..] { continue; }
        let tmp_e = str(dir, "/..tmp_", entry);
        let _ = delete_file(tmp_e[..]);
        if !symlink(want_tgt[..], tmp_e[..]) || !rename_file(tmp_e[..], dst[..]) {
            let _ = delete_file(tmp_e[..]);
            return false;
        }
    }
    // Remove stale top-level entries not present in top_entries_nl (excluding `..*` metadata).
    var ents: u8[>..] = [];
    if list_dir(dir, ents) {
        var ep: i64 = 0;
        while ep < ents.len {
            var ee = ep;
            while ee < ents.len && ents[ee] != '\n' { ee += 1; }
            let nm = ents[ep..ee];
            ep = ee + 1;
            if nm.len == 0 || nm == "." || nm == ".." || starts_with(nm, "..") { continue; }
            let needle = str("\n", nm, "\n");
            if find(top_entries_nl, needle[..]) < 0 {
                let child = str(dir, "/", nm);
                let ck = stat_kind(child[..], false);
                if ck == 1 || ck == 3 { let _ = delete_file(child[..]); }
                else if ck == 2 { let _ = controller_service::remove_volume_tree(child[..]); }
            }
        }
    }
    if had_prev && prev_target.len > 0 && starts_with(prev_target[..], "..ts_") && prev_target[..] != stage_name {
        let _ = controller_service::remove_volume_tree(str(dir, "/", prev_target[..])[..]);
    }
    return true;
}

fn collect_top_entries(keep_nl: const u8[:], top_nl: u8[>..]&) {
    top_nl.clear();
    top_nl.push('\n');
    var pos: i64 = 0;
    while pos < keep_nl.len {
        var end = pos;
        while end < keep_nl.len && keep_nl[end] != '\n' { end += 1; }
        let rel = keep_nl[pos..end];
        pos = end + 1;
        if rel.len == 0 { continue; }
        let sl = find(rel, "/");
        let top = if sl > 0 { rel[..sl] } else { rel };
        if top.len > 0 && !starts_with(top, "..") {
            let needle = str("\n", top, "\n");
            if find(top_nl[..], needle[..]) < 0 {
                top_nl.append(top);
                top_nl.push('\n');
            }
        }
    }
}

fn make_atomic_stage(dir: const u8[:], stage_name_out: u8[>..]&, stage_dir_out: u8[>..]&) -> bool {
    stage_name_out.clear(); stage_dir_out.clear();
    var nonce: u8[8] = [0; 8];
    if !random_bytes(nonce[..]) { return false; }
    var hex: u8[>..] = []; kboot_auth::hex_encode(nonce[..], hex);
    format(stage_name_out, "..ts_", kboot_ddd::now_ms(), "_", hex[..]);
    format(stage_dir_out, dir, "/", stage_name_out[..]);
    if !make_dir(stage_dir_out[..]) || !chmod(stage_dir_out[..], 493) { return false; }
    return true;
}

fn lookup_kv_value(data: json::Node?, key: const u8[:], is_cm: bool, sec_b64: bool, val_out: u8[>..]&) -> bool {
    val_out.clear();
    let direct = json::member(data, key);
    if direct {
        let raw, ok = json::as_string(direct);
        if !ok { return false; }
        if !is_cm && sec_b64 {
            return base64::decode(val_out, raw);
        }
        val_out.append(raw);
        return true;
    }
    if is_cm {
        var bkey: u8[>..] = [];
        bkey.append("__k3s_bin__:");
        bkey.append(key);
        let bn = json::member(data, bkey[..]);
        if bn {
            let raw, ok = json::as_string(bn);
            if !ok { return false; }
            return base64::decode(val_out, raw);
        }
    }
    return false;
}

fn materialize_kv(keep: u8[>..]&, db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                  found: bool, data_json: const u8[:], source: json::Node?, dir: const u8[:],
                  optional: bool, sub_path: const u8[:], overwrite: bool, is_cm: bool,
                  sub_target_name: const u8[:] = "", fallback_mode: i32 = 420) -> bool {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let raw_j: const u8[:] = if found && data_json.len >= 2 { data_json } else { "{}" };
    let data, failure = json::parse(raw_j, nodes, buf);
    if failure.len > 0 || !data { return false; }
    match data.val { Obj => {}, _ => { return false; }, }
    let sec_b64 = !is_cm && pod_wire::field(data, "__k3s_b64__") == "1";
    let fmode = mode_or_default(json::member(source, "defaultMode"), fallback_mode);
    if sub_path.len > 0 {
        let out_name: const u8[:] = if sub_target_name.len > 0 { sub_target_name } else { sub_path };
        let items = json::member(source, "items");
        if items && array(items) && items.first {
            var it .= items.first;
            while it {
                if pod_wire::field(it, "path") == sub_path {
                    let k = pod_wire::field(it, "key");
                    let imode = mode_or_default(json::member(it, "mode"), fmode);
                    var v: u8[>..] = [];
                    if lookup_kv_value(data, k, is_cm, sec_b64, v) { return put(dir, out_name, v[..], overwrite, imode); }
                    return optional;
                }
                it .= it.next;
            }
            // Security: when `items:` restricts projected keys, never fall back to exposing undeclared keys via subPath!
            return false;
        }
        var value: u8[>..] = [];
        if lookup_kv_value(data, sub_path, is_cm, sec_b64, value) { return put(dir, out_name, value[..], overwrite, fmode); }
        return optional;
    }
    let items = json::member(source, "items");
    if items && !array(items) { return false; }
    var entry .= data.first;
    while entry {
        if !is_cm && entry.key == "__k3s_b64__" { entry .= entry.next; continue; }
        let value, ok = json::as_string(entry);
        let original = json::member(data, entry.key);
        if !ok || !original || original != entry { return false; }
        if !items {
            if is_cm && starts_with(entry.key, "__k3s_bin__:") {
                let bname = entry.key[12..];
                var dec: u8[>..] = [];
                if !base64::decode(dec, value) || !put(dir, bname, dec[..], overwrite, fmode) { return false; }
                keep.append(bname); keep.push('\n');
            } else if !is_cm && sec_b64 {
                var dec: u8[>..] = [];
                if !base64::decode(dec, value) || !put(dir, entry.key, dec[..], overwrite, fmode) { return false; }
                keep.append(entry.key); keep.push('\n');
            } else {
                if !put(dir, entry.key, value, overwrite, fmode) { return false; }
                keep.append(entry.key); keep.push('\n');
            }
        }
        entry .= entry.next;
    }
    if !items {
        return true;
    }
    if !items.first { return false; }
    var item .= items.first;
    while item {
        if !fields(item, "key", "path", "mode") || !default_mode(json::member(item, "mode")) { return false; }
        let key = pod_wire::field(item, "key");
        let path = pod_wire::field(item, "path");
        let imode = mode_or_default(json::member(item, "mode"), fmode);
        if !leaf(key) || !rel_path(path) { return false; }
        var value: u8[>..] = [];
        if lookup_kv_value(data, key, is_cm, sec_b64, value) {
            if !put(dir, path, value[..], overwrite, imode) { return false; }
            keep.append(path); keep.push('\n');
        } else if is_cm && found && ns == "kube-system" && name == "coredns" && key == "NodeHosts" {
            var hosts: u8[>..] = [];
            if !node_hosts(db, hosts) || !put(dir, path, hosts[..], overwrite, imode) { return false; }
            keep.append(path); keep.push('\n');
        } else if !optional { return false; }
        item .= item.next;
    }
    return true;
}

fn collect_configmap(keep: u8[>..]&, db: const kboot_orm::Db&, ns: const u8[:], source: json::Node?, dir: const u8[:],
               sub_path: const u8[:] = "", overwrite: bool = false, sub_target_name: const u8[:] = "",
               fallback_mode: i32 = 420) -> bool {
    if !fields(source,"name","items","optional","defaultMode") || !default_mode(json::member(source,"defaultMode")) { return false; }
    let name = pod_wire::field(source,"name");
    let flag = json::member(source,"optional");
    let optional, valid = json::as_bool(flag);
    if !cluster_ctx::dns_subdomain_valid(name) || (flag && !valid) { return false; }
    var cm = config_ctx::ConfigMapAggregate { .. };
    let found, err = apiserver_service::qry_get_configmap(db,ns,name,cm);
    if kboot_ddd::is_err(err) || (!found && !optional) { return false; }
    return materialize_kv(keep, db, ns, name, found, cm.data_json[..], source, dir, optional, sub_path, overwrite, true, sub_target_name, fallback_mode);
}

fn collect_secret(keep: u8[>..]&, db: const kboot_orm::Db&, ns: const u8[:], source: json::Node?, dir: const u8[:],
                      name_key: const u8[:], sub_path: const u8[:] = "", overwrite: bool = false, sub_target_name: const u8[:] = "",
                      fallback_mode: i32 = 420) -> bool {
    let name = pod_wire::field(source, name_key);
    let flag = json::member(source, "optional");
    let optional, valid = json::as_bool(flag);
    if !cluster_ctx::dns_subdomain_valid(name) || (flag && !valid) { return false; }
    var sec = config_ctx::SecretAggregate { .. };
    var plain: u8[>..] = [];
    let found, err = apiserver_service::qry_get_secret_decrypted(db, ns, name, sec, plain);
    if kboot_ddd::is_err(err) || (!found && !optional) { return false; }
    return materialize_kv(keep, db, ns, name, found, plain[..], source, dir, optional, sub_path, overwrite, false, sub_target_name, fallback_mode);
}

fn materialize(db: const kboot_orm::Db&, ns: const u8[:], source: json::Node?, dir: const u8[:],
               sub_path: const u8[:] = "", overwrite: bool = false, sub_target_name: const u8[:] = "",
               fallback_mode: i32 = 420) -> bool {
    var keep: u8[>..] = []; keep.push('\n');
    if sub_path.len == 0 {
        var st_nm: u8[>..] = []; var st_dir: u8[>..] = [];
        if !make_atomic_stage(dir, st_nm, st_dir) { return false; }
        if !collect_configmap(keep, db, ns, source, st_dir[..], "", true, "", fallback_mode) {
            let _ = controller_service::remove_volume_tree(st_dir[..]);
            return false;
        }
        var top_nl: u8[>..] = [];
        collect_top_entries(keep[..], top_nl);
        if !publish_atomic_data(dir, st_nm[..], top_nl[..]) {
            let _ = controller_service::remove_volume_tree(st_dir[..]);
            return false;
        }
        return true;
    }
    return collect_configmap(keep, db, ns, source, dir, sub_path, overwrite, sub_target_name, fallback_mode);
}

fn materialize_secret(db: const kboot_orm::Db&, ns: const u8[:], source: json::Node?, dir: const u8[:],
                      name_key: const u8[:], sub_path: const u8[:] = "", overwrite: bool = false, sub_target_name: const u8[:] = "",
                      fallback_mode: i32 = 420) -> bool {
    var keep: u8[>..] = []; keep.push('\n');
    if sub_path.len == 0 {
        var st_nm: u8[>..] = []; var st_dir: u8[>..] = [];
        if !make_atomic_stage(dir, st_nm, st_dir) { return false; }
        if !collect_secret(keep, db, ns, source, st_dir[..], name_key, "", true, "", fallback_mode) {
            let _ = controller_service::remove_volume_tree(st_dir[..]);
            return false;
        }
        var top_nl: u8[>..] = [];
        collect_top_entries(keep[..], top_nl);
        if !publish_atomic_data(dir, st_nm[..], top_nl[..]) {
            let _ = controller_service::remove_volume_tree(st_dir[..]);
            return false;
        }
        return true;
    }
    return collect_secret(keep, db, ns, source, dir, name_key, sub_path, overwrite, sub_target_name, fallback_mode);
}

fn materialize_downward(pod: const workload_ctx::PodAggregate&, dapi: json::Node?, dir: const u8[:], overwrite: bool,
                        sub_path: const u8[:] = "", sub_target_name: const u8[:] = "",
                        fallback_mode: i32 = 420) -> bool {
    let items = json::member(dapi, "items");
    if !items || !array(items) { return false; }
    let fmode = mode_or_default(json::member(dapi, "defaultMode"), fallback_mode);
    var item .= items.first;
    while item {
        let p = pod_wire::field(item, "path");
        if sub_path.len > 0 && p != sub_path { item .= item.next; continue; }
        let fp = pod_wire::field(json::member(item, "fieldRef"), "fieldPath");
        let rref = json::member(item, "resourceFieldRef");
        let imode = mode_or_default(json::member(item, "mode"), fmode);
        var val: u8[>..] = [];
        if rref {
            cri_runtime::resolve_resource_field(pod, pod_wire::field(rref, "resource"), pod_wire::field(rref, "divisor"), val);
        } else if fp == "metadata.name" { val.append(pod.name[..]); }
        else if fp == "metadata.namespace" { val.append(pod.ns[..]); }
        else if fp == "metadata.uid" { val.append(pod.meta.id[..]); }
        else if fp == "spec.nodeName" { val.append(pod.node_name[..]); }
        else if fp == "status.podIP" { val.append(pod.pod_ip[..]); }
        else if fp == "metadata.labels" || fp == "metadata.annotations" {
            let src_j: const u8[:] = if fp == "metadata.labels" { pod.labels_json[..] } else { pod.annotations_json[..] };
            var mn: json::Node[>..] = []; var mb: u8[>..] = [];
            let mr, me = json::parse(src_j, mn, mb);
            if me.len == 0 && mr {
                var f .= mr.first;
                while f {
                    let s, sok = json::as_string(f);
                    if sok {
                        if val.len > 0 { val.push('\n'); }
                        format(val, f.key, "=\"", s, "\"");
                    }
                    f .= f.next;
                }
            }
        }
        let out_name: const u8[:] = if sub_path.len > 0 && sub_target_name.len > 0 { sub_target_name } else { p };
        if !put(dir, out_name, val[..], overwrite, imode) { return false; }
        item .= item.next;
    }
    return true;
}

fn materialize_ctb(db: const kboot_orm::Db&, pctb: json::Node?, dir: const u8[:], overwrite: bool,
                   fmode: i32, sub_path: const u8[:] = "", sub_target_name: const u8[:] = "") -> bool {
    let cpath = pod_wire::field(pctb, "path");
    if cpath.len == 0 { return false; }
    if sub_path.len > 0 && cpath != sub_path { return true; }
    var pem_out: u8[>..] = [];
    if !apiserver_service::resolve_trust_bundle(db,pctb,pem_out) { return false; }
    let out_name: const u8[:] = if sub_path.len > 0 && sub_target_name.len > 0 { sub_target_name } else { cpath };
    return put(dir, out_name, pem_out[..], overwrite, fmode);
}

fn materialize_pod_cert(db: const kboot_orm::Db&, pod: const workload_ctx::PodAggregate&, pcert: json::Node?,
                        dir: const u8[:], overwrite: bool, fmode: i32) -> bool {
    let signer_nm = pod_wire::field(pcert, "signerName");
    let bundle_p = pod_wire::field(pcert, "credentialBundlePath");
    let key_p = pod_wire::field(pcert, "keyPath");
    let chain_p = pod_wire::field(pcert, "certificateChainPath");
    let max_exp_v, max_exp_ok = json::as_i64(json::member(pcert, "maxExpirationSeconds"));
    let max_exp: i64 = if max_exp_ok && max_exp_v > 0 { max_exp_v } else { 86400 };
    let check_path: const u8[:] = if bundle_p.len > 0 { bundle_p } else if chain_p.len > 0 { chain_p } else { "" };
    if signer_nm.len == 0 || check_path.len == 0 { return false; }
    let target_f = str(dir, "/", check_path);
    if stat_kind(target_f[..], false) != 0 { return true; }
    // Persist PCR state in the pod's stable `.k3s-configmap-<hash>` parent dir so stage cleanup on retry does not wipe it.
    var pcr_state_dir: const u8[:] = dir;
    let cm_idx = find(dir, "/.k3s-configmap-");
    if cm_idx >= 0 {
        var sl_e = cm_idx + 16;
        while sl_e < dir.len && dir[sl_e] != '/' { sl_e += 1; }
        if sl_e > cm_idx + 16 { pcr_state_dir = dir[..sl_e]; }
    }
    let nm_f = str(pcr_state_dir, "/.k3s_pcr_name");
    let ky_f = str(pcr_state_dir, "/.k3s_pcr_key");
    var pcr_nm: u8[>..] = [];
    var key_pem: u8[>..] = [];
    if !read_file(nm_f[..], pcr_nm) || pcr_nm.len == 0 || !read_file(ky_f[..], key_pem) || key_pem.len == 0 {
        pcr_nm.clear(); key_pem.clear();
        var spki_der: u8[>..] = []; var pop_sig: u8[>..] = [];
        if !tls_pki::build_p256_pod_cert_req(pod.meta.id[..], spki_der, pop_sig, key_pem) { return false; }
        var spki_b64: u8[>..] = []; var pop_b64: u8[>..] = [];
        base64::encode(spki_b64, spki_der[..]);
        base64::encode(pop_b64, pop_sig[..]);
        var sa_nm: u8[..63] = "default";
        if pod.extra.len > 2 {
            var pn2: json::Node[>..] = []; var pb2: u8[>..] = [];
            let pr2, pe2 = json::parse(pod.extra[..], pn2, pb2);
            if pe2.len == 0 && pr2 {
                let san = pod_wire::field(pr2, "serviceAccountName");
                if san.len > 0 { sa_nm = kboot_ddd::clip(san, 63); }
            }
        }
        var pcr_body: u8[>..] = [];
        pcr_body.append("{\"apiVersion\":\"certificates.k8s.io/v1\",\"kind\":\"PodCertificateRequest\",\"metadata\":{\"generateName\":\"pcr-\",\"namespace\":");
        json::format_string(pcr_body, pod.ns[..]);
        pcr_body.append("},\"spec\":{\"podName\":"); json::format_string(pcr_body, pod.name[..]);
        pcr_body.append(",\"podUID\":"); json::format_string(pcr_body, pod.meta.id[..]);
        pcr_body.append(",\"serviceAccountName\":"); json::format_string(pcr_body, sa_nm[..]);
        pcr_body.append(",\"serviceAccountUID\":\"sa-uid\",\"nodeName\":"); json::format_string(pcr_body, pod.node_name[..]);
        pcr_body.append(",\"nodeUID\":\"node-uid\",\"signerName\":"); json::format_string(pcr_body, signer_nm);
        format(pcr_body, ",\"maxExpirationSeconds\":", max_exp, ",\"pkixPublicKey\":");
        json::format_string(pcr_body, spki_b64[..]);
        pcr_body.append(",\"stubPKCS10Request\":"); json::format_string(pcr_body, pop_b64[..]);
        pcr_body.append(",\"proofOfPossession\":"); json::format_string(pcr_body, pop_b64[..]);
        let uann = json::member(pcert, "userAnnotations");
        if uann && uann.first {
            pcr_body.append(",\"unverifiedUserAnnotations\":");
            generic_store::write_json(uann, pcr_body, 0);
        }
        pcr_body.append("}}");
        var created_j: u8[>..] = [];
        let cerr = generic_store::cmd_create(db, "certificates.k8s.io/v1/podcertificaterequests",
            "certificates.k8s.io/v1", "PodCertificateRequest", pod.ns[..], pcr_body[..], created_j);
        if kboot_ddd::is_err(cerr) { return false; }
        var cn: json::Node[>..] = []; var cb: u8[>..] = [];
        let cr, ce = json::parse(created_j[..], cn, cb);
        if ce.len != 0 || !cr { return false; }
        let nm_s = pod_wire::field(json::member(cr, "metadata"), "name");
        if nm_s.len == 0 { return false; }
        pcr_nm.append(nm_s);
        let _ = tls_pki::write_secret_file_atomic(nm_f[..], pcr_nm[..]);
        let _ = tls_pki::write_secret_file_atomic(ky_f[..], key_pem[..]);
    }
    var gdoc: u8[>..] = [];
    let found, _ = generic_store::qry_get(db, "certificates.k8s.io/v1/podcertificaterequests", pod.ns[..], pcr_nm[..], gdoc);
    if !found { return false; }
    var gn: json::Node[>..] = []; var gb: u8[>..] = [];
    let gr, ge = json::parse(gdoc[..], gn, gb);
    if ge.len != 0 || !gr { return false; }
    let cc = pod_wire::field(json::member(gr, "status"), "certificateChain");
    if cc.len == 0 { return false; }
    if bundle_p.len > 0 {
        var bund: u8[>..] = [];
        bund.append(key_pem[..]);
        if bund.len > 0 && bund[bund.len - 1] != '\n' { bund.push('\n'); }
        bund.append(cc);
        let _ = put(dir, bundle_p, bund[..], overwrite, fmode);
    }
    if key_p.len > 0 { let _ = put(dir, key_p, key_pem[..], overwrite, fmode); }
    if chain_p.len > 0 { let _ = put(dir, chain_p, cc, overwrite, fmode); }
    let _ = delete_file(nm_f[..]);
    let _ = delete_file(ky_f[..]);
    return true;
}

fn materialize_projected(db: const kboot_orm::Db&, pod: const workload_ctx::PodAggregate&, proj: json::Node?,
                         dir: const u8[:], sub_path: const u8[:], overwrite: bool, sub_target_name: const u8[:] = "",
                         jwt_secret: const u8[:] = "") -> bool {
    let srcs = json::member(proj, "sources");
    if !srcs || !array(srcs) { return false; }
    let fmode = mode_or_default(json::member(proj, "defaultMode"), 420);
    var st_nm: u8[>..] = []; var st_dir: u8[>..] = [];
    let use_atomic = sub_path.len == 0;
    if use_atomic && !make_atomic_stage(dir, st_nm, st_dir) { return false; }
    let target_dir: const u8[:] = if use_atomic { st_dir[..] } else { dir };
    let eff_ow = if use_atomic { true } else { overwrite };
    var keep: u8[>..] = []; keep.push('\n');
    var s .= srcs.first;
    while s {
        let cm = json::member(s, "configMap");
        let sec = json::member(s, "secret");
        let dapi = json::member(s, "downwardAPI");
        let ctb = json::member(s, "clusterTrustBundle");
        let pcert = json::member(s, "podCertificate");
        let psat = json::member(s, "serviceAccountToken");
        if cm && !collect_configmap(keep, db, pod.ns[..], cm, target_dir, sub_path, eff_ow, sub_target_name, fmode) {
            if use_atomic { let _ = controller_service::remove_volume_tree(st_dir[..]); }
            return false;
        }
        if sec && !collect_secret(keep, db, pod.ns[..], sec, target_dir, "name", sub_path, eff_ow, sub_target_name, fmode) {
            if use_atomic { let _ = controller_service::remove_volume_tree(st_dir[..]); }
            return false;
        }
        if dapi && !materialize_downward(pod, dapi, target_dir, eff_ow, sub_path, sub_target_name, fmode) {
            if use_atomic { let _ = controller_service::remove_volume_tree(st_dir[..]); }
            return false;
        }
        if ctb && !materialize_ctb(db, ctb, target_dir, eff_ow, fmode, sub_path, sub_target_name) {
            if use_atomic { let _ = controller_service::remove_volume_tree(st_dir[..]); }
            return false;
        }
        if pcert && !materialize_pod_cert(db, pod, pcert, target_dir, eff_ow, fmode) {
            if use_atomic { let _ = controller_service::remove_volume_tree(st_dir[..]); }
            return false;
        }
        if psat {
            let spath = pod_wire::field(psat, "path");
            if spath.len == 0 {
                if use_atomic { let _ = controller_service::remove_volume_tree(st_dir[..]); }
                return false;
            }
            if sub_path.len == 0 || spath == sub_path {
                let aud_s = pod_wire::field(psat, "audience");
                let exp_v, exp_ok = json::as_i64(json::member(psat, "expirationSeconds"));
                let exp_s: i64 = workload_ctx::projection_lifetime(if exp_ok && exp_v > 0 { exp_v } else { 3600 });
                let out_name: const u8[:] = if sub_path.len > 0 && sub_target_name.len > 0 { sub_target_name } else { spath };
                let existing_path = str(dir, "/", out_name);
                let now_sec = kboot_ddd::now_ms() / 1000;
                let written = stat_mtime(existing_path[..], true);
                var tok: u8[>..] = [];
                var reuse_ok = false;
                if overwrite && written > 0 && written <= now_sec && (now_sec - written) < (exp_s * 2) / 3 {
                    if read_file(existing_path[..], tok) && tok.len > 0 { reuse_ok = true; }
                }
                if !reuse_ok {
                    tok.clear();
                    var sa_nm: u8[..63] = "default";
                    if pod.extra.len > 2 {
                        var sn2: json::Node[>..] = []; var sb2: u8[>..] = [];
                        let sr2, se2 = json::parse(pod.extra[..], sn2, sb2);
                        if se2.len == 0 && sr2 {
                            let sname = pod_wire::field(sr2, "serviceAccountName");
                            if sname.len > 0 { sa_nm = kboot_ddd::clip(sname, 63); }
                        }
                    }
                    let terr = enterprise_service::cmd_mint_sa_token(db, jwt_secret, pod.ns[..], sa_nm[..], exp_s, tok, pod.name[..], pod.meta.id[..], pod.node_name[..], pod.node_uid[..], aud_s);
                    if kboot_ddd::is_err(terr) || tok.len == 0 {
                        if use_atomic { let _ = controller_service::remove_volume_tree(st_dir[..]); }
                        return false;
                    }
                }
                if !put(target_dir, out_name, tok[..], eff_ow, fmode) {
                    if use_atomic { let _ = controller_service::remove_volume_tree(st_dir[..]); }
                    return false;
                }
            }
        }
        if dapi {
            let items = json::member(dapi, "items");
            if items {
                var entry .= items.first;
                while entry {
                    keep.append(pod_wire::field(entry, "path")); keep.push('\n');
                    entry .= entry.next;
                }
            }
        }
        if psat { keep.append(pod_wire::field(psat, "path")); keep.push('\n'); }
        if ctb { keep.append(pod_wire::field(ctb, "path")); keep.push('\n'); }
        if pcert {
            keep.append(pod_wire::field(pcert, "credentialBundlePath")); keep.push('\n');
            keep.append(pod_wire::field(pcert, "keyPath")); keep.push('\n');
            keep.append(pod_wire::field(pcert, "certificateChainPath")); keep.push('\n');
        }
        s .= s.next;
    }
    if use_atomic {
        var top_nl: u8[>..] = [];
        collect_top_entries(keep[..], top_nl);
        if !publish_atomic_data(dir, st_nm[..], top_nl[..]) {
            let _ = controller_service::remove_volume_tree(st_dir[..]);
            return false;
        }
    }
    return true;
}

fn parent_dir(p: const u8[:]) -> const u8[:] {
    var i = p.len;
    while i > 0 {
        i -= 1;
        if p[i] == '/' { return if i == 0 { "/" } else { p[..i] }; }
    }
    return "/";
}

fn base_name(p: const u8[:]) -> const u8[:] {
    var i = p.len;
    while i > 0 {
        i -= 1;
        if p[i] == '/' { return p[i + 1..]; }
    }
    return p;
}

fn merge_mount_list(mounts: json::Node?, common: u8[>..]&) {
    if !mounts || !mounts.first { return; }
    var cur_common: u8[>..] = [];
    cur_common.append(common[..]);
    var m .= mounts.first;
    while m {
        if pod_wire::field(m, "name") == "kube-api-access-k3s" { m .= m.next; continue; }
        let raw_p = norm_path(pod_wire::field(m, "mountPath"));
        let sp = pod_wire::field(m, "subPath");
        let eff_p: const u8[:] = if sp.len > 0 && parent_dir(raw_p).len > 1 { parent_dir(raw_p) } else { raw_p };
        if cur_common.len == 0 {
            cur_common.append(eff_p);
        } else {
            var k: i64 = 0;
            let lim = if cur_common.len < eff_p.len { cur_common.len } else { eff_p.len };
            while k < lim && cur_common[k] == eff_p[k] { k += 1; }
            if k == cur_common.len && k == eff_p.len {
                // exact match: keep cur_common unchanged
            } else if k < cur_common.len && (k == eff_p.len && cur_common[k] == '/') {
                cur_common.resize(k);
            } else if k < eff_p.len && (k == cur_common.len && eff_p[k] == '/') {
                // cur_common is already a directory prefix of eff_p
            } else {
                while k > 0 && cur_common[k - 1] != '/' { k -= 1; }
                if k > 1 { k -= 1; }
                cur_common.resize(k);
            }
        }
        m .= m.next;
    }
    common.clear();
    common.append(cur_common[..]);
}

fn compute_mount_base(spec: json::Node?, mounts: json::Node?, out: u8[>..]&) {
    out.clear();
    var common: u8[>..] = [];
    merge_mount_list(mounts, common);
    let sidecars = json::member(spec, "sidecars");
    if sidecars {
        var sc .= sidecars.first;
        while sc {
            merge_mount_list(json::member(sc, "volumeMounts"), common);
            sc .= sc.next;
        }
    }
    out.append(common[..]);
}

fn populate(db: const kboot_orm::Db&, pod: const workload_ctx::PodAggregate&, volumes: json::Node?, mounts: json::Node?,
            base: const u8[:], root: const u8[:], overwrite: bool = false, jwt_secret: const u8[:] = "") -> bool {
    if !volumes || !mounts { return false; }
    var volume .= volumes.first;
    while volume {
        let name = pod_wire::field(volume,"name");
        if !cluster_ctx::dns_label_valid(name) { return false; }
        var prev .= volumes.first;
        while prev && prev != volume {
            if pod_wire::field(prev,"name") == name { return false; }
            prev .= prev.next;
        }
        volume .= volume.next;
    }
    var mount .= mounts.first;
    var mounted_any = false;
    while mount {
        if !fields(mount,"name","mountPath","readOnly","subPath") { return false; }
        let ro = json::member(mount,"readOnly");
        let _, valid = json::as_bool(ro);
        if ro && !valid { return false; }
        let name = pod_wire::field(mount,"name");
        if name == "kube-api-access-k3s" { mount .= mount.next; continue; }
        let path = norm_path(pod_wire::field(mount,"mountPath"));
        let sub_path = pod_wire::field(mount,"subPath");
        volume .= volumes.first;
        while volume && pod_wire::field(volume,"name") != name { volume .= volume.next; }
        if !volume { return false; }
        var dir: u8[>..] = []; dir.append(root);
        var sub_target: u8[..127] = "";
        if sub_path.len > 0 && parent_dir(path) == base && leaf(base_name(path)) {
            sub_target = kboot_ddd::clip(base_name(path), 127);
        } else if path != base {
            if !starts_with(path,base) || path.len <= base.len+1 || path[base.len] != '/' || !leaf(path[base.len+1..]) { return false; }
            dir.append(path[base.len..]);
            let dk = stat_kind(dir[..],false);
            if dk == 0 {
                if !make_dir(dir[..]) || !chmod(dir[..],493) { return false; }
            } else if !overwrite || dk != 2 { return false; }
        }
        if json::member(volume, "emptyDir") {
            if !overwrite && !chmod(dir[..], 511) { return false; }
        } else if json::member(volume, "hostPath") {
            let hp_n = json::member(volume, "hostPath");
            let hp = pod_wire::field(hp_n, "path");
            if !safe_host_path(hp, parent_dir(root)) { return false; }
            let hpt = pod_wire::field(hp_n, "type");
            if stat_kind(hp, false) == 0 {
                if !host_path_create_allowed(hp) { return false; }
                if hpt == "FileOrCreate" { let _ = write_file_atomic(hp, ""); let _ = chmod(hp, 416); }
                else if hpt == "DirectoryOrCreate" { let _ = make_dir_all(hp); let _ = chmod(hp, 488); }
            }
            if stat_kind(hp, false) == 1 && stat_size(hp, false) <= 4194304 {
                var fb: u8[>..] = [];
                if read_file(hp, fb) {
                    let bn = base_name(path);
                    if bn.len > 0 { let _ = put(dir[..], bn, fb[..], overwrite, 420); }
                }
            }
        } else if json::member(volume, "secret") {
            if !materialize_secret(db, pod.ns[..], json::member(volume, "secret"), dir[..], "secretName", sub_path, overwrite, sub_target[..]) { return false; }
        } else if json::member(volume, "projected") {
            if !materialize_projected(db, pod, json::member(volume, "projected"), dir[..], sub_path, overwrite, sub_target[..], jwt_secret) { return false; }
        } else if json::member(volume, "downwardAPI") {
            if !materialize_downward(pod, json::member(volume, "downwardAPI"), dir[..], overwrite, sub_path, sub_target[..]) { return false; }
        } else {
            if !materialize(db, pod.ns[..], json::member(volume, "configMap"), dir[..], sub_path, overwrite, sub_target[..]) { return false; }
        }
        mounted_any = true;
        mount .= mount.next;
    }
    return mounted_any;
}

// Validate emptyDir/subPath segment-by-segment without following symlinks (prevents CVE-2017-1002101).
fn safe_subpath_under(vol_root: const u8[:], sp: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var root_real: u8[>..] = [];
    if !realpath(vol_root, root_real) || root_real.len == 0 { return false; }
    out.append(root_real[..]);
    if sp.len == 0 { return true; }
    if sp[0] == '/' || contains(sp, 0) { return false; }
    var pos: i64 = 0;
    while pos < sp.len {
        var end = pos;
        while end < sp.len && sp[end] != '/' { end += 1; }
        let seg = sp[pos..end];
        if seg == "." || seg == ".." { return false; }
        if seg.len > 0 {
            out.push('/');
            out.append(seg);
            let k = stat_kind(out[..], false);
            if k == 3 { return false; }
            if k == 0 {
                if !make_dir(out[..]) { return false; }
                let _ = chmod(out[..], 511);
            } else if k != 1 && k != 2 {
                return false;
            }
            var seg_real: u8[>..] = [];
            if !realpath(out[..], seg_real) || !workload_ctx::host_path_matches_prefix(seg_real[..], root_real[..]) {
                return false;
            }
        }
        pos = end + 1;
    }
    return true;
}

var g_allow_host_path_prefix: u8[..1023] = "";

fn set_allow_host_path_prefix(pfx: const u8[:]) {
    g_allow_host_path_prefix = kboot_ddd::clip(pfx, 1023);
}

fn effective_allow_host_path_prefix(out: u8[>..]&) {
    out.clear();
    if g_allow_host_path_prefix.len > 0 {
        out.append(g_allow_host_path_prefix[..]);
        return;
    }
    let _ = env("K3S_ALLOW_HOST_PATH_PREFIX", out);
}

fn host_path_create_allowed(hp: const u8[:]) -> bool {
    var allow_pfx: u8[>..] = [];
    effective_allow_host_path_prefix(allow_pfx);
    if allow_pfx.len == 0 { return false; }
    return workload_ctx::host_path_in_allow_list(hp, allow_pfx[..]);
}

// Validate hostPath against domain policy AND canonicalize existing path/nearest parent to block symlink escapes.
fn safe_host_path(hp: const u8[:], blocked_root: const u8[:] = "") -> bool {
    var blocked_real: u8[>..] = [];
    if blocked_root.len > 0 && !realpath(blocked_root, blocked_real) {
        blocked_real.clear();
        blocked_real.append(blocked_root);
    }
    var allow_pfx: u8[>..] = [];
    effective_allow_host_path_prefix(allow_pfx);
    if !workload_ctx::host_path_allowed(hp, blocked_real[..], allow_pfx[..]) { return false; }
    var probe: u8[>..] = [];
    probe.append(hp);
    var resolved: u8[>..] = [];
    while probe.len > 1 {
        if realpath(probe[..], resolved) {
            return workload_ctx::host_path_allowed(resolved[..], blocked_real[..], allow_pfx[..]);
        }
        var ls: i64 = probe.len - 1;
        while ls > 0 && probe[ls] != '/' { ls -= 1; }
        if ls <= 0 { break; }
        probe.resize(ls, 0);
    }
    return false;
}

fn private_dir(data_dir: const u8[:], pod: const workload_ctx::PodAggregate&, out: u8[>..]&) -> bool {
    if data_dir.len == 0 || contains(data_dir,0) || pod.meta.id.len == 0 || pod.node_uid.len == 0 || !realpath(data_dir,out) { return false; }
    let digest = kboot_auth::sha256(str(pod.node_uid.len,"-",pod.node_uid[..],pod.meta.id[..])[..]);
    var tag: u8[>..] = [];
    kboot_auth::hex_encode(digest[..],tag);
    out.append("/.k3s-configmap-");
    out.append(tag[..]);
    return true;
}

fn expand_subpath_expr_local(pod: const workload_ctx::PodAggregate&, expr: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if expr.len == 0 { return false; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let er, ee = json::parse(if pod.env_json.len > 2 { pod.env_json[..] } else { "{}" }, en, eb);
    var an: json::Node[>..] = []; var ab: u8[>..] = [];
    let ar, ae = json::parse(if pod.annotations_json.len > 2 { pod.annotations_json[..] } else { "{}" }, an, ab);
    var ln: json::Node[>..] = []; var lb: u8[>..] = [];
    let lr, le = json::parse(if pod.labels_json.len > 2 { pod.labels_json[..] } else { "{}" }, ln, lb);
    var i: i64 = 0;
    while i < expr.len {
        if expr[i] == '$' && i + 2 < expr.len && expr[i + 1] == '(' {
            var e = i + 2;
            while e < expr.len && expr[e] != ')' { e += 1; }
            if e < expr.len {
                let vn = expr[i + 2..e];
                var resolved = false;
                if ee.len == 0 && er {
                    let ev = json::member(er, vn);
                    if ev {
                        let s, ok = json::as_string(ev);
                        let fp_obj = if !ok { pod_wire::field(ev, "fieldPath") } else { "" };
                        let fp: const u8[:] = if ok && starts_with(s, "\x1fref:") { s[5..] } else { fp_obj };
                        if fp.len > 0 {
                            if fp == "metadata.name" { out.append(pod.name[..]); resolved = true; }
                            else if fp == "metadata.namespace" { out.append(pod.ns[..]); resolved = true; }
                            else if fp == "metadata.uid" { out.append(pod.meta.id[..]); resolved = true; }
                            else if fp == "spec.nodeName" { out.append(pod.node_name[..]); resolved = true; }
                            else if fp == "status.podIP" { out.append(pod.pod_ip[..]); resolved = true; }
                            else if starts_with(fp, "metadata.annotations['") && ends_with(fp, "']") && fp.len > 24 {
                                let ak = fp[22..fp.len - 2];
                                if ae.len == 0 && ar && json::member(ar, ak) {
                                    let av, aok = json::as_string(json::member(ar, ak));
                                    if aok && av.len > 0 { out.append(av); resolved = true; }
                                }
                            } else if starts_with(fp, "metadata.labels['") && ends_with(fp, "']") && fp.len > 19 {
                                let lk = fp[17..fp.len - 2];
                                if le.len == 0 && lr && json::member(lr, lk) {
                                    let lv, lok = json::as_string(json::member(lr, lk));
                                    if lok && lv.len > 0 { out.append(lv); resolved = true; }
                                }
                            }
                        } else if ok {
                            out.append(s); resolved = true;
                        }
                    }
                }
                if !resolved { return false; }
                i = e + 1;
                continue;
            }
        }
        out.push(expr[i]);
        i += 1;
    }
    return out.len > 0 && out[0] != '/' && find(out[..], "..") < 0 && find(out[..], "`") < 0;
}

fn project_multi_mount_list(db: const kboot_orm::Db&, pod: const workload_ctx::PodAggregate&,
                            volumes: json::Node?, mounts: json::Node?,
                            parent: const u8[:], cname: const u8[:], slot_idx: i64&,
                            multi: u8[>..]&, cnt: i64&, jwt_secret: const u8[:] = "") -> bool {
    if !volumes || !mounts { return true; }
    var m .= mounts.first;
    while m {
        let mname = pod_wire::field(m, "name");
        if mname == "kube-api-access-k3s" { m .= m.next; continue; }
        let mpath = norm_path(pod_wire::field(m, "mountPath"));
        if !destination(mpath) { return false; }
        var v .= volumes.first;
        while v && pod_wire::field(v, "name") != mname { v .= v.next; }
        if !v { return false; }
        var sp_buf: u8[>..] = [];
        let sp_raw = pod_wire::field(m, "subPath");
        let spe_raw = pod_wire::field(m, "subPathExpr");
        if sp_raw.len > 0 {
            if sp_raw[0] == '/' || find(sp_raw, "..") >= 0 { return false; }
            sp_buf.append(sp_raw);
        } else if spe_raw.len > 0 {
            if !expand_subpath_expr_local(pod, spe_raw, sp_buf) { return false; }
        }
        let sp = sp_buf[..];
        let idx = slot_idx;
        slot_idx += 1;
        var hpath: u8[>..] = [];
        var is_rw_vol = false;
        let ed_n = json::member(v, "emptyDir");
        let pvc_n = json::member(v, "persistentVolumeClaim");
        let hp_n = json::member(v, "hostPath");
        let img_n = json::member(v, "image");
        let cm_n = json::member(v, "configMap");
        let sec_n = json::member(v, "secret");
        let dapi_n = json::member(v, "downwardAPI");
        let proj_n = json::member(v, "projected");
        if ed_n {
            is_rw_vol = true;
            var vol_root: u8[>..] = [];
            format(vol_root, parent, "/vol_", mname);
            if stat_kind(vol_root[..], false) == 0 {
                if !make_dir(vol_root[..]) { return false; }
                let _ = chmod(vol_root[..], 511);
            }
            if !safe_subpath_under(vol_root[..], sp, hpath) { return false; }
        } else if pvc_n {
            let cname = pod_wire::field(pvc_n, "claimName");
            if cname.len == 0 { return false; }
            var pvc = enterprise_ctx::PvcAggregate { .. };
            let ok_pvc, perr_pvc = enterprise_service::qry_get_pvc(db, pod.ns[..], cname, pvc);
            if kboot_ddd::is_err(perr_pvc) || !ok_pvc || pvc.phase[..] != "Bound" || pvc.host_path.len == 0 {
                return false;
            }
            if stat_kind(pvc.host_path[..], false) != 2 { return false; }
            let pvc_ro, pvc_ro_ok = json::as_bool(json::member(pvc_n, "readOnly"));
            is_rw_vol = !(pvc_ro_ok && pvc_ro);
            if !safe_subpath_under(pvc.host_path[..], sp, hpath) { return false; }
        } else if hp_n {
            let hp = pod_wire::field(hp_n, "path");
            if !safe_host_path(hp, parent_dir(parent)) { return false; }
            let hpt = pod_wire::field(hp_n, "type");
            if stat_kind(hp, false) == 0 {
                if !host_path_create_allowed(hp) { return false; }
                if hpt == "FileOrCreate" { let _ = write_file_atomic(hp, ""); let _ = chmod(hp, 416); }
                else if hpt == "DirectoryOrCreate" || hpt.len == 0 { let _ = make_dir_all(hp); let _ = chmod(hp, 488); }
            }
            is_rw_vol = true;
            if sp.len > 0 {
                if !safe_subpath_under(hp, sp, hpath) { return false; }
            } else {
                hpath.append(hp);
            }
        } else if img_n {
            let iref = pod_wire::field(img_n, "reference");
            if !workload_ctx::image_ref_valid(iref) || !workload_ctx::mount_field_safe(iref) { return false; }
            hpath.append("image://");
            hpath.append(iref);
        } else {
            var target: u8[>..] = [];
            format(target, parent, "/m_", idx);
            if stat_kind(target[..], false) == 0 {
                if !make_dir(target[..]) || !chmod(target[..], 493) { return false; }
            }
            if cm_n {
                if !materialize(db, pod.ns[..], cm_n, target[..], sp, true, "") { return false; }
            } else if sec_n {
                if !materialize_secret(db, pod.ns[..], sec_n, target[..], "secretName", sp, true, "") { return false; }
            } else if dapi_n {
                if !materialize_downward(pod, dapi_n, target[..], true, sp, "") { return false; }
            } else if proj_n {
                if !materialize_projected(db, pod, proj_n, target[..], sp, true, "", jwt_secret) { return false; }
            } else {
                return false;
            }
            if sp.len > 0 {
                format(hpath, target[..], "/", sp);
            } else {
                hpath.append(target[..]);
            }
        }
        let ro_v, ro_ok = json::as_bool(json::member(m, "readOnly"));
        let ro_flag: u8 = if (ro_ok && ro_v) || !is_rw_vol { '1' } else { '0' };
        if !workload_ctx::mount_field_safe(cname) || !workload_ctx::mount_field_safe(mpath) || !workload_ctx::mount_field_safe(hpath[..]) {
            return false;
        }
        multi.append(cname); multi.push('\t');
        multi.append(mpath); multi.push('\t');
        multi.append(hpath[..]); multi.push('\t');
        multi.push(ro_flag); multi.push('\n');
        cnt += 1;
        m .= m.next;
    }
    return true;
}

fn project_multi_emptydir(db: const kboot_orm::Db&, data_dir: const u8[:], pod: const workload_ctx::PodAggregate&,
                          spec: json::Node?, volumes: json::Node?, mounts: json::Node?, bind: u8[>..]&,
                          jwt_secret: const u8[:] = "") -> bool {
    let sctls = if spec { json::member(spec, "sysctls") } else { null };
    let has_sctls = sctls && sctls.first;
    let sidecars = if spec { json::member(spec, "sidecars") } else { null };
    let inits = if spec { json::member(spec, "initContainers") } else { null };
    if !volumes && !has_sctls { return false; }
    var parent: u8[>..] = [];
    if !private_dir(data_dir, pod, parent) { return false; }
    if stat_kind(parent[..], false) == 0 && !make_dir(parent[..]) { return false; }
    if stat_kind(parent[..], false) != 2 || !chmod(parent[..], 493) { return false; }
    let c0_nm: const u8[:] = if pod.container_name.len > 0 { pod.container_name[..] } else { "main" };
    var multi: u8[>..] = [];
    multi.append("multi:");
    var cnt: i64 = 0;
    var slot_idx: i64 = 0;
    if volumes && mounts && mounts.first {
        if !project_multi_mount_list(db, pod, volumes, mounts, parent[..], c0_nm, slot_idx, multi, cnt, jwt_secret) { return false; }
    }
    if volumes && sidecars {
        var sc .= sidecars.first;
        while sc {
            let sm = json::member(sc, "volumeMounts");
            if sm && sm.first {
                let snm = pod_wire::field(sc, "name");
                let sc_cn: const u8[:] = if snm.len > 0 { snm } else { "sidecar" };
                if !project_multi_mount_list(db, pod, volumes, sm, parent[..], sc_cn, slot_idx, multi, cnt, jwt_secret) { return false; }
            }
            sc .= sc.next;
        }
    }
    if volumes && inits {
        var ic .= inits.first;
        while ic {
            let im = json::member(ic, "volumeMounts");
            if im && im.first {
                let inm = pod_wire::field(ic, "name");
                let ic_cn: const u8[:] = if inm.len > 0 { inm } else { "init" };
                if !project_multi_mount_list(db, pod, volumes, im, parent[..], ic_cn, slot_idx, multi, cnt, jwt_secret) { return false; }
            }
            ic .= ic.next;
        }
    }
    if sctls && sctls.first {
        var sc_i .= sctls.first;
        while sc_i {
            let sn = pod_wire::field(sc_i, "name");
            let sv = pod_wire::field(sc_i, "value");
            if sn.len > 0 && sn.len <= 128 && find(sn, "..") < 0 && find(sn, "/") < 0 {
                var gpath: u8[>..] = [];
                gpath.append("/proc/sys/");
                for k in sn.len { gpath.push(if sn[k] == '.' { '/' } else { sn[k] }); }
                var sfile: u8[>..] = [];
                format(sfile, parent[..], "/sysctl_", slot_idx);
                slot_idx += 1;
                if write_file_atomic(sfile[..], str(sv, "\n")[..]) {
                    let _ = chmod(sfile[..], 292);
                    multi.append("*\t");
                    multi.append(gpath[..]); multi.push('\t');
                    multi.append(sfile[..]); multi.append("\t1\n");
                    cnt += 1;
                }
            }
            sc_i .= sc_i.next;
        }
    }
    if cnt == 0 { return false; }
    bind.append(multi[..]);
    return true;
}

// A retry never writes through an old bind, even after an ambiguous CRI failure.
fn project(db: const kboot_orm::Db&, data_dir: const u8[:], pod: workload_ctx::PodAggregate&, bind: u8[>..]&,
           jwt_secret: const u8[:] = "") -> bool {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let spec, err = json::parse(pod.extra[..],nodes,buf);
    if err.len > 0 || !spec { return false; }
    let volumes = json::member(spec,"volumes");
    let mounts = json::member(spec,"volumeMounts");
    let sctls = json::member(spec, "sysctls");
    let has_sctls = sctls && sctls.first;
    var has_init_mounts = false;
    let inits_p = json::member(spec, "initContainers");
    if inits_p {
        var ic_p .= inits_p.first;
        while ic_p && !has_init_mounts {
            let im_p = json::member(ic_p, "volumeMounts");
            if im_p {
                var im_i .= im_p.first;
                while im_i {
                    if pod_wire::field(im_i, "name") != "kube-api-access-k3s" { has_init_mounts = true; break; }
                    im_i .= im_i.next;
                }
            }
            ic_p .= ic_p.next;
        }
    }
    var has_sc_mounts = false;
    let scs_p = json::member(spec, "sidecars");
    if scs_p {
        var sc_p .= scs_p.first;
        while sc_p && !has_sc_mounts {
            let sm_p = json::member(sc_p, "volumeMounts");
            if sm_p {
                var sm_i .= sm_p.first;
                while sm_i {
                    if pod_wire::field(sm_i, "name") != "kube-api-access-k3s" { has_sc_mounts = true; break; }
                    sm_i .= sm_i.next;
                }
            }
            sc_p .= sc_p.next;
        }
    }
    var has_non_sa_vol = false;
    var has_img_vol = false;
    var has_pvc_vol = false;
    if volumes {
        var iv_p .= volumes.first;
        while iv_p {
            if pod_wire::field(iv_p, "name") != "kube-api-access-k3s" { has_non_sa_vol = true; }
            if json::member(iv_p, "image") { has_img_vol = true; }
            if json::member(iv_p, "persistentVolumeClaim") { has_pvc_vol = true; }
            iv_p .= iv_p.next;
        }
    }
    var has_non_sa_mnt = false;
    if mounts {
        var im_p .= mounts.first;
        while im_p {
            if pod_wire::field(im_p, "name") != "kube-api-access-k3s" { has_non_sa_mnt = true; }
            im_p .= im_p.next;
        }
    }
    if (!has_non_sa_vol && !has_non_sa_mnt && !has_sctls && !has_init_mounts && !has_sc_mounts) { return true; }
    if bind.len > 0 || (pod.pvc_name.len > 0 && !has_pvc_vol) { return false; }
    if has_sctls || has_init_mounts || has_sc_mounts || has_img_vol || has_pvc_vol {
        return project_multi_emptydir(db, data_dir, pod, spec, volumes, mounts, bind, jwt_secret);
    }
    if !array(volumes) || !mounts || !array(mounts) || !mounts.first { return false; }
    var mount .= mounts.first;
    var has_real_mount = false;
    while mount {
        if pod_wire::field(mount, "name") == "kube-api-access-k3s" { mount .= mount.next; continue; }
        has_real_mount = true;
        let path = norm_path(pod_wire::field(mount,"mountPath"));
        if !destination(path) { return false; }
        mount .= mount.next;
    }
    if !has_real_mount { return true; }
    // Direct hostPath bind for single-mount hostPath volumes (e.g. /etc/hosts FileOrCreate),
    // including multi-container pods where every container mounts the same hostPath at the same path.
    {
        let sidecars_chk = json::member(spec, "sidecars");
        var real_cnt: i64 = 0;
        var single_m: json::Node? = null;
        var mchk .= mounts.first;
        while mchk {
            if pod_wire::field(mchk, "name") != "kube-api-access-k3s" { real_cnt += 1; single_m .= mchk; }
            mchk .= mchk.next;
        }
        if volumes && real_cnt == 1 && single_m {
            let sm_nm = pod_wire::field(single_m, "name");
            let mp = norm_path(pod_wire::field(single_m, "mountPath"));
            var sc_same = true;
            if sidecars_chk && sidecars_chk.first {
                var sc .= sidecars_chk.first;
                while sc && sc_same {
                    let sm = json::member(sc, "volumeMounts");
                    if sm && sm.first {
                        var smi .= sm.first;
                        while smi {
                            let snm = pod_wire::field(smi, "name");
                            if snm != "kube-api-access-k3s" {
                                if snm != sm_nm || norm_path(pod_wire::field(smi, "mountPath")) != mp {
                                    sc_same = false; break;
                                }
                            }
                            smi .= smi.next;
                        }
                    }
                    sc .= sc.next;
                }
            }
            if sc_same {
                var vchk .= volumes.first;
                while vchk && pod_wire::field(vchk, "name") != sm_nm { vchk .= vchk.next; }
                let hp_n = if vchk { json::member(vchk, "hostPath") } else { null };
                if hp_n {
                    let hp = pod_wire::field(hp_n, "path");
                    if !safe_host_path(hp, data_dir) { return false; }
                    let hpt = pod_wire::field(hp_n, "type");
                    if stat_kind(hp, false) == 0 {
                        if !host_path_create_allowed(hp) { return false; }
                        if hpt == "FileOrCreate" { let _ = write_file_atomic(hp, ""); let _ = chmod(hp, 416); }
                        else if hpt == "DirectoryOrCreate" || hpt.len == 0 { let _ = make_dir_all(hp); let _ = chmod(hp, 488); }
                    }
                    pod.mount_path = kboot_ddd::clip(mp, 127);
                    bind.append(hp);
                    return true;
                }
            }
        }
    }
    var base_buf: u8[>..] = [];
    compute_mount_base(spec, mounts, base_buf);
    let base = base_buf[..];
    if find(pod.extra[..], "\"subPathExpr\"") >= 0 || !destination(base) {
        return project_multi_emptydir(db, data_dir, pod, spec, volumes, mounts, bind, jwt_secret);
    }
    if pod.mount_path.len > 0 && pod.mount_path[..] != base { return false; }
    var parent: u8[>..] = [];
    if !private_dir(data_dir,pod,parent) { return false; }
    if stat_kind(parent[..],false) == 0 && !make_dir(parent[..]) { return false; }
    if stat_kind(parent[..],false) != 2 || !chmod(parent[..],493) { return false; }
    // Publish once per Pod UID. Image pull retries must not grow the tree.
    let root = str(parent[..],"/snapshot");
    let sidecars = json::member(spec, "sidecars");
    var has_sc_mounts = false;
    if stat_kind(root[..],false) == 0 {
        var nonce: u8[16] = [0;16];
        if !random_bytes(nonce[..]) { return false; }
        var tag: u8[>..] = []; kboot_auth::hex_encode(nonce[..],tag);
        let stage = str(parent[..],"/",tag[..]);
        if stat_kind(stage[..],false) != 0 || !make_dir(stage[..]) { return false; }
        var pop_ok = populate(db,pod,volumes,mounts,base,stage[..],false,jwt_secret);
        if pop_ok && sidecars {
            var sc .= sidecars.first;
            while sc && pop_ok {
                let sm = json::member(sc, "volumeMounts");
                if sm && sm.first {
                    has_sc_mounts = true;
                    pop_ok = populate(db, pod, volumes, sm, base, stage[..], false, jwt_secret);
                }
                sc .= sc.next;
            }
        }
        if !pop_ok || !chmod(stage[..], if find(pod.extra[..], "\"emptyDir\"") >= 0 { 511 } else { 493 }) || !rename_file(stage[..],root[..]) {
            let _ = controller_service::remove_volume_tree(stage[..]);
            return false;
        }
    }
    if stat_kind(root[..],false) != 2 { return false; }
    pod.mount_path = kboot_ddd::clip(base,127);
    let mf .= mounts.first;
    if mf && !mf.next && !has_sc_mounts {
        let sp = pod_wire::field(mf, "subPath");
        let mp = norm_path(pod_wire::field(mf, "mountPath"));
        if sp.len > 0 && parent_dir(mp) == "/" && leaf(sp) {
            let fbind = str(root[..], "/", sp);
            if stat_kind(fbind[..], false) == 1 {
                bind.append(fbind[..]);
                return true;
            }
        }
    }
    bind.append(root[..]);
    return true;
}

// Live ConfigMap/Secret/Projected volume hot-reload: atomically updates files inside the running Pod's snapshot tree.
fn refresh(db: const kboot_orm::Db&, data_dir: const u8[:], pod: const workload_ctx::PodAggregate&,
           jwt_secret: const u8[:] = "") -> bool {
    if pod.extra.len <= 2 { return false; }
    if find(pod.extra[..], "\"configMap\"") < 0 && find(pod.extra[..], "\"secret\"") < 0 &&
       find(pod.extra[..], "\"projected\"") < 0 && find(pod.extra[..], "\"downwardAPI\"") < 0 {
        return false;
    }
    var parent: u8[>..] = [];
    if !private_dir(data_dir, pod, parent) { return false; }
    let root = str(parent[..], "/snapshot");
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let spec, err = json::parse(pod.extra[..], nodes, buf);
    if err.len > 0 || !spec { return false; }
    let mounts = json::member(spec, "volumeMounts");
    let volumes = json::member(spec, "volumes");
    if stat_kind(root[..], false) != 2 {
        if stat_kind(parent[..], false) != 2 { return false; }
        var dummy_bind: u8[>..] = [];
        return project_multi_emptydir(db, data_dir, pod, spec, volumes, mounts, dummy_bind, jwt_secret);
    }
    if !mounts || !array(mounts) || !mounts.first { return false; }
    var base_buf: u8[>..] = [];
    compute_mount_base(spec, mounts, base_buf);
    var ok = populate(db, pod, volumes, mounts, base_buf[..], root[..], true, jwt_secret);
    let sidecars = json::member(spec, "sidecars");
    if ok && sidecars {
        var sc .= sidecars.first;
        while sc && ok {
            let sm = json::member(sc, "volumeMounts");
            if sm && sm.first {
                ok = populate(db, pod, volumes, sm, base_buf[..], root[..], true, jwt_secret);
            }
            sc .= sc.next;
        }
    }
    return ok;
}

fn retire(data_dir: const u8[:], pod: const workload_ctx::PodAggregate&) -> bool {
    var parent: u8[>..] = [];
    if !private_dir(data_dir,pod,parent) { return false; }
    return stat_kind(parent[..],false) == 0 || controller_service::remove_volume_tree(parent[..]);
}

fn sa_private_dir(data_dir: const u8[:], pod: const workload_ctx::PodAggregate&, out: u8[>..]&) -> bool {
    if data_dir.len == 0 || contains(data_dir,0) || pod.meta.id.len == 0 || pod.node_uid.len == 0 || !realpath(data_dir,out) { return false; }
    let digest = kboot_auth::sha256(str(pod.node_uid.len,"-",pod.node_uid[..],pod.meta.id[..])[..]);
    var tag: u8[>..] = [];
    kboot_auth::hex_encode(digest[..],tag);
    out.append("/.k3s-sa-");
    out.append(tag[..]);
    return true;
}

fn project_sa(db: const kboot_orm::Db&, data_dir: const u8[:], ca_cert_path: const u8[:], jwt_secret: const u8[:],
              pod: const workload_ctx::PodAggregate&, sa_dir_out: u8[>..]&, cached_ca: const u8[:] = "") -> bool {
    sa_dir_out.clear();
    if data_dir.len == 0 || ca_cert_path.len == 0 || jwt_secret.len == 0 { return true; }
    var sa_name: u8[..63] = "default";
    if pod.extra.len > 0 {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let spec, err = json::parse(pod.extra[..], nodes, buf);
        if err.len == 0 && spec {
            let am = json::member(spec, "automountServiceAccountToken");
            if am {
                let flag, ok = json::as_bool(am);
                if ok && !flag { return true; }
            }
            let nsm = json::member(spec, "_noSaMount");
            if nsm {
                let nf, nok = json::as_bool(nsm);
                if nok && nf { return true; }
            }
            let sn = pod_wire::field(spec, "serviceAccountName");
            if sn.len > 0 { sa_name = kboot_ddd::clip(sn, 63); }
        }
    }
    var parent: u8[>..] = [];
    if !sa_private_dir(data_dir, pod, parent) { return false; }
    if stat_kind(parent[..], false) == 0 && !make_dir(parent[..]) { return false; }
    if stat_kind(parent[..], false) != 2 || !chmod(parent[..], 448) { return false; }
    let root = str(parent[..], "/snapshot");
    if stat_kind(root[..], false) == 0 {
        let now_sec = kboot_ddd::now_ms() / 1000;
        let exp_sec = now_sec + 86400;
        let sub = str("system:serviceaccount:", pod.ns[..], ":", sa_name[..]);
        var sa_uid: u8[>..] = [];
        let st_sa, es_sa = kboot_orm::db_prepare(db, "SELECT id FROM k3s_service_accounts WHERE namespace=? AND name=?");
        if !kboot_ddd::is_err(es_sa) {
            let _ = kboot_orm::sqlite_bind_text(st_sa, 1, pod.ns[..]);
            let _ = kboot_orm::sqlite_bind_text(st_sa, 2, sa_name[..]);
            if kboot_orm::sqlite_step(st_sa) == kboot_orm::SQLITE_ROW {
                let _ = kboot_orm::sqlite_col_text(st_sa, 0, sa_uid);
            }
            kboot_orm::sqlite_finalize(st_sa);
        }
        var payload: u8[>..] = [];
        payload.append("{\"iss\":\"k8s/sa\",\"aud\":\"https://kubernetes.default.svc.cluster.local\",\"sub\":");
        json::format_string(payload, sub[..]);
        payload.append(",\"role\":\"serviceaccount\",\"ns\":");
        json::format_string(payload, pod.ns[..]);
        if sa_uid.len > 0 { payload.append(",\"saUID\":"); json::format_string(payload, sa_uid[..]); }
        if pod.meta.id.len > 0 { payload.append(",\"pu\":"); json::format_string(payload, pod.meta.id[..]); }
        format(payload, ",\"iat\":", now_sec, ",\"exp\":", exp_sec, "}");
        var tok: u8[>..] = [];
        kboot_auth::jwt_sign_hs256(payload[..], jwt_secret, tok);
        var nonce: u8[16] = [0; 16];
        if !random_bytes(nonce[..]) { return false; }
        var tag: u8[>..] = []; kboot_auth::hex_encode(nonce[..], tag);
        let stage = str(parent[..], "/", tag[..]);
        if stat_kind(stage[..], false) != 0 || !make_dir(stage[..]) { return false; }
        var ca_pem: u8[>..] = [];
        let have_ca = if cached_ca.len > 0 { true } else { read_file(ca_cert_path, ca_pem) && ca_pem.len > 0 };
        let ca_bytes: const u8[:] = if cached_ca.len > 0 { cached_ca } else { ca_pem[..] };
        let tok_mode: i32 = if pod.security.uid > 0 { 420 } else { 384 };
        let ok = have_ca &&
                 write_file(str(stage[..], "/token")[..], tok[..]) && chmod(str(stage[..], "/token")[..], tok_mode) &&
                 write_file(str(stage[..], "/ca.crt")[..], ca_bytes) && chmod(str(stage[..], "/ca.crt")[..], 420) &&
                 write_file(str(stage[..], "/namespace")[..], pod.ns[..]) && chmod(str(stage[..], "/namespace")[..], 420) &&
                 chmod(stage[..], 493) && rename_file(stage[..], root[..]);
        if !ok {
            let _ = controller_service::remove_volume_tree(stage[..]);
            return false;
        }
    }
    if stat_kind(root[..], false) != 2 { return false; }
    sa_dir_out.append(root[..]);
    return true;
}

// Refresh default ServiceAccount token when >=80% of its 24h TTL has elapsed.
fn refresh_sa(db: const kboot_orm::Db&, data_dir: const u8[:], jwt_secret: const u8[:],
              pod: const workload_ctx::PodAggregate&) {
    if data_dir.len == 0 || jwt_secret.len == 0 { return; }
    var parent: u8[>..] = [];
    if !sa_private_dir(data_dir, pod, parent) { return; }
    let tok_path = str(parent[..], "/snapshot/token");
    if stat_kind(tok_path[..], false) != 1 { return; }
    let now_sec = kboot_ddd::now_ms() / 1000;
    let mtime = stat_mtime(tok_path[..], false);
    if mtime > 0 && mtime <= now_sec && (now_sec - mtime) < (86400 * 4) / 5 { return; }
    var sa_name: u8[..63] = "default";
    if pod.extra.len > 2 {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let spec, err = json::parse(pod.extra[..], nodes, buf);
        if err.len == 0 && spec {
            let sn = pod_wire::field(spec, "serviceAccountName");
            if sn.len > 0 { sa_name = kboot_ddd::clip(sn, 63); }
        }
    }
    let exp_sec = now_sec + 86400;
    let sub = str("system:serviceaccount:", pod.ns[..], ":", sa_name[..]);
    var sa_uid: u8[>..] = [];
    let st_sa, es_sa = kboot_orm::db_prepare(db, "SELECT id FROM k3s_service_accounts WHERE namespace=? AND name=?");
    if !kboot_ddd::is_err(es_sa) {
        let _ = kboot_orm::sqlite_bind_text(st_sa, 1, pod.ns[..]);
        let _ = kboot_orm::sqlite_bind_text(st_sa, 2, sa_name[..]);
        if kboot_orm::sqlite_step(st_sa) == kboot_orm::SQLITE_ROW {
            let _ = kboot_orm::sqlite_col_text(st_sa, 0, sa_uid);
        }
        kboot_orm::sqlite_finalize(st_sa);
    }
    var payload: u8[>..] = [];
    payload.append("{\"iss\":\"k8s/sa\",\"aud\":\"https://kubernetes.default.svc.cluster.local\",\"sub\":");
    json::format_string(payload, sub[..]);
    payload.append(",\"role\":\"serviceaccount\",\"ns\":");
    json::format_string(payload, pod.ns[..]);
    if sa_uid.len > 0 { payload.append(",\"saUID\":"); json::format_string(payload, sa_uid[..]); }
    if pod.meta.id.len > 0 { payload.append(",\"pu\":"); json::format_string(payload, pod.meta.id[..]); }
    format(payload, ",\"iat\":", now_sec, ",\"exp\":", exp_sec, "}");
    var tok: u8[>..] = [];
    kboot_auth::jwt_sign_hs256(payload[..], jwt_secret, tok);
    let tok_mode: i32 = if pod.security.uid > 0 { 420 } else { 384 };
    if write_file_atomic(tok_path[..], tok[..]) {
        let _ = chmod(tok_path[..], tok_mode);
    }
}

fn retire_sa(data_dir: const u8[:], pod: const workload_ctx::PodAggregate&) -> bool {
    var parent: u8[>..] = [];
    if !sa_private_dir(data_dir, pod, parent) { return true; }
    return stat_kind(parent[..], false) == 0 || controller_service::remove_volume_tree(parent[..]);
}
