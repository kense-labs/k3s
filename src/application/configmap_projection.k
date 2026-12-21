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
import src.domain.workload_ctx;
import src.infrastructure.pod_wire;
import src.infrastructure.tls_pki;
import src.application.apiserver_service;
import src.application.controller_service;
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

fn put(dir: const u8[:], name: const u8[:], value: const u8[:], overwrite: bool = false, mode: i32 = 420) -> bool {
    if !leaf(name) { return false; }
    let path = str(dir,"/",name);
    let kind = stat_kind(path[..],false);
    if kind != 0 && (!overwrite || kind != 1) { return false; }
    return write_file_atomic(path[..],value) && chmod(path[..],mode);
}

fn remove_stale_files(dir: const u8[:], keep_nl: const u8[:]) {
    var entries: u8[>..] = [];
    if stat_kind(dir, false) != 2 || !list_dir(dir, entries) { return; }
    var pos: i64 = 0;
    while pos < entries.len {
        var end = pos;
        while end < entries.len && entries[end] != '\n' { end += 1; }
        let name = entries[pos..end];
        if name.len > 0 && name != "." && name != ".." && !contains(name, 47) {
            let needle = str("\n", name, "\n");
            if find(keep_nl, needle[..]) < 0 {
                let child = str(dir, "/", name);
                if stat_kind(child[..], false) == 1 { let _ = delete_file(child[..]); }
            }
        }
        pos = end + 1;
    }
}

fn materialize_kv(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                  found: bool, data_json: const u8[:], source: json::Node?, dir: const u8[:],
                  optional: bool, sub_path: const u8[:], overwrite: bool, is_cm: bool,
                  sub_target_name: const u8[:] = "") -> bool {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let raw_j: const u8[:] = if found && data_json.len >= 2 { data_json } else { "{}" };
    let data, failure = json::parse(raw_j, nodes, buf);
    if failure.len > 0 || !data { return false; }
    match data.val { Obj => {}, _ => { return false; }, }
    let fmode = mode_or_default(json::member(source, "defaultMode"), 420);
    if sub_path.len > 0 {
        let out_name: const u8[:] = if sub_target_name.len > 0 { sub_target_name } else { sub_path };
        let items = json::member(source, "items");
        if items && array(items) {
            var it .= items.first;
            while it {
                if pod_wire::field(it, "path") == sub_path {
                    let k = pod_wire::field(it, "key");
                    let imode = mode_or_default(json::member(it, "mode"), fmode);
                    let v, ok = json::as_string(json::member(data, k));
                    if ok { return put(dir, out_name, v, overwrite, imode); }
                    return optional;
                }
                it .= it.next;
            }
        }
        let value, ok = json::as_string(json::member(data, sub_path));
        if ok { return put(dir, out_name, value, overwrite, fmode); }
        return optional;
    }
    let items = json::member(source, "items");
    if items && !array(items) { return false; }
    var keep: u8[>..] = []; keep.push('\n');
    var entry .= data.first;
    while entry {
        let value, ok = json::as_string(entry);
        let original = json::member(data, entry.key);
        if !ok || !original || original != entry { return false; }
        if !items {
            if !put(dir, entry.key, value, overwrite, fmode) { return false; }
            keep.append(entry.key); keep.push('\n');
        }
        entry .= entry.next;
    }
    if !items {
        if overwrite { remove_stale_files(dir, keep[..]); }
        return true;
    }
    if !items.first { return false; }
    var item .= items.first;
    while item {
        if !fields(item, "key", "path", "mode") || !default_mode(json::member(item, "mode")) { return false; }
        let key = pod_wire::field(item, "key");
        let path = pod_wire::field(item, "path");
        let imode = mode_or_default(json::member(item, "mode"), fmode);
        if !leaf(key) || !leaf(path) { return false; }
        let value, ok = json::as_string(json::member(data, key));
        if ok {
            if !put(dir, path, value, overwrite, imode) { return false; }
            keep.append(path); keep.push('\n');
        } else if is_cm && found && ns == "kube-system" && name == "coredns" && key == "NodeHosts" {
            var hosts: u8[>..] = [];
            if !node_hosts(db, hosts) || !put(dir, path, hosts[..], overwrite, imode) { return false; }
            keep.append(path); keep.push('\n');
        } else if !optional { return false; }
        item .= item.next;
    }
    if overwrite { remove_stale_files(dir, keep[..]); }
    return true;
}

fn materialize(db: const kboot_orm::Db&, ns: const u8[:], source: json::Node?, dir: const u8[:],
               sub_path: const u8[:] = "", overwrite: bool = false, sub_target_name: const u8[:] = "") -> bool {
    if !fields(source,"name","items","optional","defaultMode") || !default_mode(json::member(source,"defaultMode")) { return false; }
    let name = pod_wire::field(source,"name");
    let flag = json::member(source,"optional");
    let optional, valid = json::as_bool(flag);
    if !cluster_ctx::dns_subdomain_valid(name) || (flag && !valid) { return false; }
    var cm = config_ctx::ConfigMapAggregate { .. };
    let found, err = apiserver_service::qry_get_configmap(db,ns,name,cm);
    if kboot_ddd::is_err(err) || (!found && !optional) { return false; }
    return materialize_kv(db, ns, name, found, cm.data_json[..], source, dir, optional, sub_path, overwrite, true, sub_target_name);
}

fn materialize_secret(db: const kboot_orm::Db&, ns: const u8[:], source: json::Node?, dir: const u8[:],
                      name_key: const u8[:], sub_path: const u8[:] = "", overwrite: bool = false, sub_target_name: const u8[:] = "") -> bool {
    let name = pod_wire::field(source, name_key);
    let flag = json::member(source, "optional");
    let optional, valid = json::as_bool(flag);
    if !cluster_ctx::dns_subdomain_valid(name) || (flag && !valid) { return false; }
    var sec = config_ctx::SecretAggregate { .. };
    var plain: u8[>..] = [];
    let found, err = apiserver_service::qry_get_secret_decrypted(db, ns, name, sec, plain);
    if kboot_ddd::is_err(err) || (!found && !optional) { return false; }
    return materialize_kv(db, ns, name, found, plain[..], source, dir, optional, sub_path, overwrite, false, sub_target_name);
}

fn materialize_downward(pod: const workload_ctx::PodAggregate&, dapi: json::Node?, dir: const u8[:], overwrite: bool,
                        sub_path: const u8[:] = "", sub_target_name: const u8[:] = "") -> bool {
    let items = json::member(dapi, "items");
    if !items || !array(items) { return false; }
    let fmode = mode_or_default(json::member(dapi, "defaultMode"), 420);
    var item .= items.first;
    while item {
        let p = pod_wire::field(item, "path");
        if sub_path.len > 0 && p != sub_path { item .= item.next; continue; }
        let fp = pod_wire::field(json::member(item, "fieldRef"), "fieldPath");
        let imode = mode_or_default(json::member(item, "mode"), fmode);
        let val: const u8[:] = if fp == "metadata.name" { pod.name[..] }
            else if fp == "metadata.namespace" { pod.ns[..] }
            else if fp == "metadata.uid" { pod.meta.id[..] }
            else if fp == "spec.nodeName" { pod.node_name[..] }
            else if fp == "status.podIP" { pod.pod_ip[..] }
            else { "" };
        let out_name: const u8[:] = if sub_path.len > 0 && sub_target_name.len > 0 { sub_target_name } else { p };
        if !put(dir, out_name, val, overwrite, imode) { return false; }
        item .= item.next;
    }
    return true;
}

fn materialize_ctb(db: const kboot_orm::Db&, pctb: json::Node?, dir: const u8[:], overwrite: bool,
                   fmode: i32, sub_path: const u8[:] = "", sub_target_name: const u8[:] = "") -> bool {
    let cpath = pod_wire::field(pctb, "path");
    if cpath.len == 0 { return false; }
    if sub_path.len > 0 && cpath != sub_path { return true; }
    let cname_b = pod_wire::field(pctb, "name");
    let csigner = pod_wire::field(pctb, "signerName");
    let copt_v, copt_ok = json::as_bool(json::member(pctb, "optional"));
    let copt = copt_ok && copt_v;
    var pem_out: u8[>..] = [];
    let sql: const u8[:] = if cname_b.len > 0 {
        "SELECT body_json FROM k3s_generic_docs WHERE (gvk_key='certificates.k8s.io/v1/clustertrustbundles' OR gvk_key='certificates.k8s.io/v1beta1/clustertrustbundles') AND name=?"
    } else {
        "SELECT body_json FROM k3s_generic_docs WHERE (gvk_key='certificates.k8s.io/v1/clustertrustbundles' OR gvk_key='certificates.k8s.io/v1beta1/clustertrustbundles') ORDER BY name ASC"
    };
    let st, err = kboot_orm::db_prepare(db, sql);
    if !kboot_ddd::is_err(err) {
        if cname_b.len > 0 { let _ = kboot_orm::sqlite_bind_text(st, 1, cname_b); }
        var doc: u8[>..] = [];
        while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
            doc.clear();
            let _ = kboot_orm::sqlite_col_text(st, 0, doc);
            var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
            let dr, dpe = json::parse(doc[..], dn, dbuf);
            if dpe.len != 0 || !dr { continue; }
            let spc = json::member(dr, "spec");
            var sel_ok = csigner.len == 0 || pod_wire::field(spc, "signerName") == csigner;
            if sel_ok {
                let ctb_sel = json::member(pctb, "labelSelector");
                if !ctb_sel {
                    sel_ok = false;
                } else {
                    let ci_lbls = json::member(json::member(dr, "metadata"), "labels");
                    let ml = json::member(ctb_sel, "matchLabels");
                    if ml {
                        var mf .= ml.first;
                        while mf {
                            let mv, mok = json::as_string(mf);
                            if mok && (!ci_lbls || !json::member(ci_lbls, mf.key) || pod_wire::field(ci_lbls, mf.key) != mv) { sel_ok = false; break; }
                            mf .= mf.next;
                        }
                    }
                    let me = json::member(ctb_sel, "matchExpressions");
                    if sel_ok && me {
                        var ef .= me.first;
                        while ef {
                            let ek = pod_wire::field(ef, "key");
                            let eop = pod_wire::field(ef, "operator");
                            let has_k = ci_lbls && json::member(ci_lbls, ek);
                            let got = if has_k { pod_wire::field(ci_lbls, ek) } else { "" };
                            if eop == "Exists" && !has_k { sel_ok = false; break; }
                            if eop == "DoesNotExist" && has_k { sel_ok = false; break; }
                            if eop == "In" || eop == "NotIn" {
                                var inv = false;
                                let evs = json::member(ef, "values");
                                if evs && has_k {
                                    var vi .= evs.first;
                                    while vi {
                                        let vs, vok = json::as_string(vi);
                                        if vok && vs == got { inv = true; break; }
                                        vi .= vi.next;
                                    }
                                }
                                if (eop == "In" && !inv) || (eop == "NotIn" && inv) { sel_ok = false; break; }
                            }
                            ef .= ef.next;
                        }
                    }
                }
            }
            if sel_ok {
                let tb = pod_wire::field(spc, "trustBundle");
                if tb.len > 0 {
                    if pem_out.len > 0 && pem_out[pem_out.len - 1] != '\n' { pem_out.push('\n'); }
                    pem_out.append(tb);
                }
            }
        }
        kboot_orm::sqlite_finalize(st);
    }
    if pem_out.len > 0 || copt {
        let out_name: const u8[:] = if sub_path.len > 0 && sub_target_name.len > 0 { sub_target_name } else { cpath };
        return put(dir, out_name, pem_out[..], overwrite, fmode);
    }
    return false;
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
        let _ = write_file(nm_f[..], pcr_nm[..]);
        let _ = write_file(ky_f[..], key_pem[..]);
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
                         dir: const u8[:], sub_path: const u8[:], overwrite: bool, sub_target_name: const u8[:] = "") -> bool {
    let srcs = json::member(proj, "sources");
    if !srcs || !array(srcs) { return false; }
    let fmode = mode_or_default(json::member(proj, "defaultMode"), 420);
    var s .= srcs.first;
    while s {
        let cm = json::member(s, "configMap");
        let sec = json::member(s, "secret");
        let dapi = json::member(s, "downwardAPI");
        let ctb = json::member(s, "clusterTrustBundle");
        let pcert = json::member(s, "podCertificate");
        if cm && !materialize(db, pod.ns[..], cm, dir, sub_path, overwrite, sub_target_name) { return false; }
        if sec && !materialize_secret(db, pod.ns[..], sec, dir, "name", sub_path, overwrite, sub_target_name) { return false; }
        if dapi && !materialize_downward(pod, dapi, dir, overwrite, sub_path, sub_target_name) { return false; }
        if ctb && !materialize_ctb(db, ctb, dir, overwrite, fmode, sub_path, sub_target_name) { return false; }
        if pcert && !materialize_pod_cert(db, pod, pcert, dir, overwrite, fmode) { return false; }
        s .= s.next;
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
    var m .= mounts.first;
    while m {
        if pod_wire::field(m, "name") == "kube-api-access-k3s" { m .= m.next; continue; }
        let raw_p = norm_path(pod_wire::field(m, "mountPath"));
        let sp = pod_wire::field(m, "subPath");
        let eff_p: const u8[:] = if sp.len > 0 && parent_dir(raw_p).len > 1 { parent_dir(raw_p) } else { raw_p };
        if common.len == 0 {
            common.append(eff_p);
        } else {
            var k: i64 = 0;
            let lim = if common.len < eff_p.len { common.len } else { eff_p.len };
            while k < lim && common[k] == eff_p[k] { k += 1; }
            if k < common.len && (k == eff_p.len && common[k] == '/') {
                common.resize(k);
            } else if k < eff_p.len && (k == common.len && eff_p[k] == '/') {
                // common is already a directory prefix of eff_p
            } else {
                while k > 0 && common[k - 1] != '/' { k -= 1; }
                if k > 1 { k -= 1; }
                common.resize(k);
            }
        }
        m .= m.next;
    }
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
            base: const u8[:], root: const u8[:], overwrite: bool = false) -> bool {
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
            if hp.len == 0 || hp[0] != '/' || find(hp, "..") >= 0 { return false; }
            let hpt = pod_wire::field(hp_n, "type");
            if stat_kind(hp, false) == 0 {
                if hpt == "FileOrCreate" { let _ = write_file_atomic(hp, ""); }
                else if hpt == "DirectoryOrCreate" { let _ = make_dir_all(hp); }
            }
            if stat_kind(hp, false) == 1 {
                var fb: u8[>..] = [];
                if read_file(hp, fb) {
                    let bn = base_name(path);
                    if bn.len > 0 { let _ = put(dir[..], bn, fb[..], overwrite, 420); }
                }
            }
        } else if json::member(volume, "secret") {
            if !materialize_secret(db, pod.ns[..], json::member(volume, "secret"), dir[..], "secretName", sub_path, overwrite, sub_target[..]) { return false; }
        } else if json::member(volume, "projected") {
            if !materialize_projected(db, pod, json::member(volume, "projected"), dir[..], sub_path, overwrite, sub_target[..]) { return false; }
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

fn private_dir(data_dir: const u8[:], pod: const workload_ctx::PodAggregate&, out: u8[>..]&) -> bool {
    if data_dir.len == 0 || contains(data_dir,0) || pod.meta.id.len == 0 || pod.node_uid.len == 0 || !realpath(data_dir,out) { return false; }
    let digest = kboot_auth::sha256(str(pod.node_uid.len,"-",pod.node_uid[..],pod.meta.id[..])[..]);
    var tag: u8[>..] = [];
    kboot_auth::hex_encode(digest[..],tag);
    out.append("/.k3s-configmap-");
    out.append(tag[..]);
    return true;
}

// A retry never writes through an old bind, even after an ambiguous CRI failure.
fn project(db: const kboot_orm::Db&, data_dir: const u8[:], pod: workload_ctx::PodAggregate&, bind: u8[>..]&) -> bool {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let spec, err = json::parse(pod.extra[..],nodes,buf);
    if err.len > 0 || !spec { return false; }
    let volumes = json::member(spec,"volumes");
    let mounts = json::member(spec,"volumeMounts");
    if !volumes && !mounts { return true; }
    if bind.len > 0 || pod.pvc_name.len > 0 { return false; }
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
    // Direct hostPath bind for single-mount hostPath volumes (e.g. /etc/hosts FileOrCreate).
    {
        let sidecars_chk = json::member(spec, "sidecars");
        var real_cnt: i64 = 0;
        var single_m: json::Node? = null;
        var mchk .= mounts.first;
        while mchk {
            if pod_wire::field(mchk, "name") != "kube-api-access-k3s" { real_cnt += 1; single_m .= mchk; }
            mchk .= mchk.next;
        }
        if volumes && real_cnt == 1 && single_m && (!sidecars_chk || !sidecars_chk.first) {
            let sm_nm = pod_wire::field(single_m, "name");
            var vchk .= volumes.first;
            while vchk && pod_wire::field(vchk, "name") != sm_nm { vchk .= vchk.next; }
            let hp_n = if vchk { json::member(vchk, "hostPath") } else { null };
            if hp_n {
                let hp = pod_wire::field(hp_n, "path");
                if hp.len == 0 || hp[0] != '/' || find(hp, "..") >= 0 { return false; }
                let hpt = pod_wire::field(hp_n, "type");
                if stat_kind(hp, false) == 0 {
                    if hpt == "FileOrCreate" { let _ = write_file_atomic(hp, ""); }
                    else if hpt == "DirectoryOrCreate" { let _ = make_dir_all(hp); }
                }
                let mp = norm_path(pod_wire::field(single_m, "mountPath"));
                pod.mount_path = kboot_ddd::clip(mp, 127);
                bind.append(hp);
                return true;
            }
        }
    }
    var base_buf: u8[>..] = [];
    compute_mount_base(spec, mounts, base_buf);
    let base = base_buf[..];
    if !destination(base) { return false; }
    if pod.mount_path.len > 0 && pod.mount_path[..] != base { return false; }
    var parent: u8[>..] = [];
    if !private_dir(data_dir,pod,parent) { return false; }
    if stat_kind(parent[..],false) == 0 && !make_dir(parent[..]) { return false; }
    if stat_kind(parent[..],false) != 2 || !chmod(parent[..],448) { return false; }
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
        var pop_ok = populate(db,pod,volumes,mounts,base,stage[..],false);
        if pop_ok && sidecars {
            var sc .= sidecars.first;
            while sc && pop_ok {
                let sm = json::member(sc, "volumeMounts");
                if sm && sm.first {
                    has_sc_mounts = true;
                    pop_ok = populate(db, pod, volumes, sm, base, stage[..], false);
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
fn refresh(db: const kboot_orm::Db&, data_dir: const u8[:], pod: const workload_ctx::PodAggregate&) -> bool {
    if pod.extra.len <= 2 { return false; }
    if find(pod.extra[..], "\"configMap\"") < 0 && find(pod.extra[..], "\"secret\"") < 0 &&
       find(pod.extra[..], "\"projected\"") < 0 && find(pod.extra[..], "\"downwardAPI\"") < 0 {
        return false;
    }
    var parent: u8[>..] = [];
    if !private_dir(data_dir, pod, parent) { return false; }
    let root = str(parent[..], "/snapshot");
    if stat_kind(root[..], false) != 2 { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let spec, err = json::parse(pod.extra[..], nodes, buf);
    if err.len > 0 || !spec { return false; }
    let mounts = json::member(spec, "volumeMounts");
    if !mounts || !array(mounts) || !mounts.first { return false; }
    var base_buf: u8[>..] = [];
    compute_mount_base(spec, mounts, base_buf);
    let volumes = json::member(spec, "volumes");
    var ok = populate(db, pod, volumes, mounts, base_buf[..], root[..], true);
    let sidecars = json::member(spec, "sidecars");
    if ok && sidecars {
        var sc .= sidecars.first;
        while sc && ok {
            let sm = json::member(sc, "volumeMounts");
            if sm && sm.first {
                ok = populate(db, pod, volumes, sm, base_buf[..], root[..], true);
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

fn project_sa(data_dir: const u8[:], ca_cert_path: const u8[:], jwt_secret: const u8[:],
              pod: const workload_ctx::PodAggregate&, sa_dir_out: u8[>..]&) -> bool {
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
    if stat_kind(parent[..], false) != 2 || !chmod(parent[..], 493) { return false; }
    let root = str(parent[..], "/snapshot");
    if stat_kind(root[..], false) == 0 {
        let now_sec = kboot_ddd::now_ms() / 1000;
        let exp_sec = now_sec + 86400;
        let sub = str("system:serviceaccount:", pod.ns[..], ":", sa_name[..]);
        var payload: u8[>..] = [];
        payload.append("{\"iss\":\"k8s/sa\",\"sub\":");
        json::format_string(payload, sub[..]);
        payload.append(",\"role\":\"serviceaccount\",\"ns\":");
        json::format_string(payload, pod.ns[..]);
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
        let ok = read_file(ca_cert_path, ca_pem) && ca_pem.len > 0 &&
                 write_file(str(stage[..], "/token")[..], tok[..]) && chmod(str(stage[..], "/token")[..], 420) &&
                 write_file(str(stage[..], "/ca.crt")[..], ca_pem[..]) && chmod(str(stage[..], "/ca.crt")[..], 420) &&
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

fn retire_sa(data_dir: const u8[:], pod: const workload_ctx::PodAggregate&) -> bool {
    var parent: u8[>..] = [];
    if !sa_private_dir(data_dir, pod, parent) { return true; }
    return stat_kind(parent[..], false) == 0 || controller_service::remove_volume_tree(parent[..]);
}
