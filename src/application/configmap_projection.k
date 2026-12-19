namespace configmap_projection;

import std;
import os;
import json;
import kboot_auth;
import kboot_ddd;
import kboot_orm;
import src.domain.cluster_ctx;
import src.domain.config_ctx;
import src.domain.workload_ctx;
import src.infrastructure.pod_wire;
import src.application.apiserver_service;
import src.application.controller_service;

// S1: one bind tree. Only leaf names, never arbitrary paths, enter host paths.
fn leaf(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 253 || s == "." || starts_with(s,"..") { return false; }
    for c in s {
        if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
           c != '.' && c != '-' && c != '_' { return false; }
    }
    return true;
}

fn destination(s: const u8[:]) -> bool {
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
    return ok && n == 420;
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

fn put(dir: const u8[:], name: const u8[:], value: const u8[:], overwrite: bool = false) -> bool {
    if !leaf(name) { return false; }
    let path = str(dir,"/",name);
    let kind = stat_kind(path[..],false);
    if kind != 0 && (!overwrite || kind != 1) { return false; }
    return write_file_atomic(path[..],value) && chmod(path[..],420);
}

fn materialize_kv(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                  found: bool, data_json: const u8[:], source: json::Node?, dir: const u8[:],
                  optional: bool, sub_path: const u8[:], overwrite: bool, is_cm: bool) -> bool {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let raw_j: const u8[:] = if found && data_json.len >= 2 { data_json } else { "{}" };
    let data, failure = json::parse(raw_j, nodes, buf);
    if failure.len > 0 || !data { return false; }
    match data.val { Obj => {}, _ => { return false; }, }
    if sub_path.len > 0 {
        let value, ok = json::as_string(json::member(data, sub_path));
        if ok { return put(dir, sub_path, value, overwrite); }
        return optional;
    }
    let items = json::member(source, "items");
    if items && !array(items) { return false; }
    var entry .= data.first;
    while entry {
        let value, ok = json::as_string(entry);
        let original = json::member(data, entry.key);
        if !ok || !original || original != entry || (!items && !put(dir, entry.key, value, overwrite)) { return false; }
        entry .= entry.next;
    }
    if !items { return true; }
    if !items.first { return false; }
    var item .= items.first;
    while item {
        if !fields(item, "key", "path", "mode") || !default_mode(json::member(item, "mode")) { return false; }
        let key = pod_wire::field(item, "key");
        let path = pod_wire::field(item, "path");
        if !leaf(key) || !leaf(path) { return false; }
        let value, ok = json::as_string(json::member(data, key));
        if ok {
            if !put(dir, path, value, overwrite) { return false; }
        } else if is_cm && found && ns == "kube-system" && name == "coredns" && key == "NodeHosts" {
            var hosts: u8[>..] = [];
            if !node_hosts(db, hosts) || !put(dir, path, hosts[..], overwrite) { return false; }
        } else if !optional { return false; }
        item .= item.next;
    }
    return true;
}

fn materialize(db: const kboot_orm::Db&, ns: const u8[:], source: json::Node?, dir: const u8[:],
               sub_path: const u8[:] = "", overwrite: bool = false) -> bool {
    if !fields(source,"name","items","optional","defaultMode") || !default_mode(json::member(source,"defaultMode")) { return false; }
    let name = pod_wire::field(source,"name");
    let flag = json::member(source,"optional");
    let optional, valid = json::as_bool(flag);
    if !cluster_ctx::dns_label_valid(name) || (flag && !valid) { return false; }
    var cm = config_ctx::ConfigMapAggregate { .. };
    let found, err = apiserver_service::qry_get_configmap(db,ns,name,cm);
    if kboot_ddd::is_err(err) || (!found && !optional) { return false; }
    return materialize_kv(db, ns, name, found, cm.data_json[..], source, dir, optional, sub_path, overwrite, true);
}

fn materialize_secret(db: const kboot_orm::Db&, ns: const u8[:], source: json::Node?, dir: const u8[:],
                      name_key: const u8[:], sub_path: const u8[:] = "", overwrite: bool = false) -> bool {
    let name = pod_wire::field(source, name_key);
    let flag = json::member(source, "optional");
    let optional, valid = json::as_bool(flag);
    if !cluster_ctx::dns_label_valid(name) || (flag && !valid) { return false; }
    var sec = config_ctx::SecretAggregate { .. };
    var plain: u8[>..] = [];
    let found, err = apiserver_service::qry_get_secret_decrypted(db, ns, name, sec, plain);
    if kboot_ddd::is_err(err) || (!found && !optional) { return false; }
    return materialize_kv(db, ns, name, found, plain[..], source, dir, optional, sub_path, overwrite, false);
}

fn materialize_downward(pod: const workload_ctx::PodAggregate&, dapi: json::Node?, dir: const u8[:], overwrite: bool) -> bool {
    let items = json::member(dapi, "items");
    if !items || !array(items) { return false; }
    var item .= items.first;
    while item {
        let p = pod_wire::field(item, "path");
        let fp = pod_wire::field(json::member(item, "fieldRef"), "fieldPath");
        let val: const u8[:] = if fp == "metadata.name" { pod.name[..] }
            else if fp == "metadata.namespace" { pod.ns[..] }
            else if fp == "metadata.uid" { pod.meta.id[..] }
            else if fp == "spec.nodeName" { pod.node_name[..] }
            else if fp == "status.podIP" { pod.pod_ip[..] }
            else { "" };
        if !put(dir, p, val, overwrite) { return false; }
        item .= item.next;
    }
    return true;
}

fn materialize_projected(db: const kboot_orm::Db&, pod: const workload_ctx::PodAggregate&, proj: json::Node?,
                         dir: const u8[:], sub_path: const u8[:], overwrite: bool) -> bool {
    let srcs = json::member(proj, "sources");
    if !srcs || !array(srcs) { return false; }
    var s .= srcs.first;
    while s {
        let cm = json::member(s, "configMap");
        let sec = json::member(s, "secret");
        let dapi = json::member(s, "downwardAPI");
        if cm && !materialize(db, pod.ns[..], cm, dir, sub_path, overwrite) { return false; }
        if sec && !materialize_secret(db, pod.ns[..], sec, dir, "name", sub_path, overwrite) { return false; }
        if dapi && !materialize_downward(pod, dapi, dir, overwrite) { return false; }
        s .= s.next;
    }
    return true;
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
    var seen_root = false;
    while mount {
        if !fields(mount,"name","mountPath","readOnly","subPath") { return false; }
        let ro = json::member(mount,"readOnly");
        let _, valid = json::as_bool(ro);
        if ro && !valid { return false; }
        let name = pod_wire::field(mount,"name");
        let path = pod_wire::field(mount,"mountPath");
        let sub_path = pod_wire::field(mount,"subPath");
        volume .= volumes.first;
        while volume && pod_wire::field(volume,"name") != name { volume .= volume.next; }
        if !volume { return false; }
        var dir: u8[>..] = []; dir.append(root);
        if path == base {
            if seen_root { return false; }
            seen_root = true;
        } else {
            if !starts_with(path,base) || path.len <= base.len+1 || path[base.len] != '/' || !leaf(path[base.len+1..]) { return false; }
            dir.append(path[base.len..]);
            let dk = stat_kind(dir[..],false);
            if dk == 0 {
                if !make_dir(dir[..]) || !chmod(dir[..],493) { return false; }
            } else if !overwrite || dk != 2 { return false; }
        }
        if json::member(volume, "emptyDir") {
            if !overwrite && !chmod(dir[..], 511) { return false; }
        } else if json::member(volume, "secret") {
            if !materialize_secret(db, pod.ns[..], json::member(volume, "secret"), dir[..], "secretName", sub_path, overwrite) { return false; }
        } else if json::member(volume, "projected") {
            if !materialize_projected(db, pod, json::member(volume, "projected"), dir[..], sub_path, overwrite) { return false; }
        } else {
            if !materialize(db, pod.ns[..], json::member(volume, "configMap"), dir[..], sub_path, overwrite) { return false; }
        }
        mount .= mount.next;
    }
    return seen_root;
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
    var base: const u8[:] = pod_wire::field(mounts.first,"mountPath");
    var mount .= mounts.first;
    while mount {
        let path = pod_wire::field(mount,"mountPath");
        if !destination(path) { return false; }
        if path.len < base.len { base = path; }
        mount .= mount.next;
    }
    if pod.mount_path.len > 0 && pod.mount_path[..] != base { return false; }
    var parent: u8[>..] = [];
    if !private_dir(data_dir,pod,parent) { return false; }
    if stat_kind(parent[..],false) == 0 && !make_dir(parent[..]) { return false; }
    if stat_kind(parent[..],false) != 2 || !chmod(parent[..],448) { return false; }
    // Publish once per Pod UID. Image pull retries must not grow the tree.
    let root = str(parent[..],"/snapshot");
    if stat_kind(root[..],false) == 0 {
        var nonce: u8[16] = [0;16];
        if !random_bytes(nonce[..]) { return false; }
        var tag: u8[>..] = []; kboot_auth::hex_encode(nonce[..],tag);
        let stage = str(parent[..],"/",tag[..]);
        if stat_kind(stage[..],false) != 0 || !make_dir(stage[..]) { return false; }
        if !populate(db,pod,volumes,mounts,base,stage[..],false) || !chmod(stage[..], if find(pod.extra[..], "\"emptyDir\"") >= 0 { 511 } else { 493 }) || !rename_file(stage[..],root[..]) {
            let _ = controller_service::remove_volume_tree(stage[..]);
            return false;
        }
    }
    if stat_kind(root[..],false) != 2 { return false; }
    pod.mount_path = kboot_ddd::clip(base,127);
    bind.append(root[..]);
    return true;
}

// Live ConfigMap/Secret/Projected volume hot-reload: atomically updates files inside the running Pod's snapshot tree.
fn refresh(db: const kboot_orm::Db&, data_dir: const u8[:], pod: const workload_ctx::PodAggregate&) -> bool {
    if pod.extra.len <= 2 { return false; }
    if find(pod.extra[..], "\"configMap\"") < 0 && find(pod.extra[..], "\"secret\"") < 0 && find(pod.extra[..], "\"projected\"") < 0 {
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
    var base: const u8[:] = pod_wire::field(mounts.first, "mountPath");
    var m .= mounts.first;
    while m {
        let p = pod_wire::field(m, "mountPath");
        if p.len > 0 && p.len < base.len { base = p; }
        m .= m.next;
    }
    return populate(db, pod, json::member(spec, "volumes"), mounts, base, root[..], true);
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
        payload.append("{\"iss\":\"kubernetes/serviceaccount\",\"sub\":");
        json::format_string(payload, sub[..]);
        payload.append(",\"role\":\"serviceaccount\",\"kubernetes.io/serviceaccount/namespace\":");
        json::format_string(payload, pod.ns[..]);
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
