namespace api_write;

import std;
import krun_client.wire;
import src.domain.cluster_ctx;
import src.interfaces.k8s_format;
import json;
import base64;
import kboot_ddd;
import kboot_http;
import kboot_orm;
import kboot_realtime;
import src.application.apiserver_service;

fn object(node: json::Node?) -> bool {
    guard node else { return false; }
    match node.val { Obj => { return true; }, _ => { return false; }, }
}

fn is_null(node: json::Node?) -> bool {
    guard node else { return false; }
    match node.val { Null => { return true; }, _ => { return false; }, }
}

fn check_identity(req: const kboot_http::Request&, root: json::Node?, ns: const u8[:],
                  name: const u8[:], current: const kboot_ddd::AggregateMeta&, metadata: bool = false) -> kboot_ddd::DomainError {
    if !object(root) { return kboot_ddd::err_validation("body","object required"); }
    if req.method[..] == "PATCH" {
        let mime = kboot_http::req_header(req,"Content-Type");
        if mime != "application/merge-patch+json" && mime != "application/strategic-merge-patch+json" {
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
                if (f.key == "uid" && v != current.id[..]) || (f.key == "resourceVersion" && v != str(current.version)[..]) {
                    return kboot_ddd::err_conflict("preconditions","stale UID or resourceVersion");
                }
            } else if f.key == "name" || f.key == "namespace" {
                if !ok || (f.key == "name" && v != name) || (f.key == "namespace" && v != ns) {
                    return kboot_ddd::err_validation("metadata","identity differs from URL");
                }
            } else if !metadata && f.key != "creationTimestamp" {
                return kboot_ddd::err_validation("metadata","unsupported metadata change");
            }
            f .= f.next;
        }
    }
    return kboot_ddd::ok_err();
}

// Apply a merge in memory. Never pass a Secret's decrypted values to SQL.
fn append_entries(obj: json::Node?, shadow: json::Node?, extra: json::Node?,
                  encoded: bool, merge: bool, out: u8[>..]&, qualified: bool = false) -> bool {
    guard obj else { return true; }
    if merge && is_null(obj) { return true; }
    if !object(obj) { return false; }
    var f .= obj.first;
    while f {
        let key = f.key;
        if key.len == 0 || key.len > 253 { return false; }
        for ch in key {
            if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                 (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' || (qualified && ch == '/')) { return false; }
        }
        let v, valid = json::as_string(f);
        if !valid && !(merge && is_null(f)) { return false; }
        var decoded: u8[>..] = [];
        if valid && encoded && !base64::decode(decoded,v) { return false; }
        if valid && !json::member(shadow,key) && !json::member(extra,key) {
            if out.len > 1 { out.push(','); }
            json::format_string(out,key); out.push(':');
            json::format_string(out,if encoded { decoded[..] } else { v });
        }
        f .= f.next;
    }
    return true;
}

fn data_map(root: json::Node?, prior: const u8[:], secret: bool, merge: bool, out: u8[>..]&) -> bool {
    let data = json::member(root,"data");
    let text = json::member(root,"stringData");
    if !secret && text { return false; }
    guard root else { return false; }
    var f .= root.first;
    while f {
        if f.key == "immutable" {
            let _, valid = json::as_bool(f);
            if secret || !valid { return false; }
        } else if f.key == "kind" || f.key == "apiVersion" || (secret && f.key == "type") {
            let value, valid = json::as_string(f);
            if !valid || value.len == 0 { return false; }
            if f.key == "kind" && value != (if secret { "Secret" } else { "ConfigMap" }) { return false; }
            if f.key == "apiVersion" && value != "v1" { return false; }
        } else if f.key != "metadata" && f.key != "data" && f.key != "stringData" {
            return false;
        }
        f .= f.next;
    }
    out.push('{');
    if merge && !is_null(data) {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let base, err = json::parse(prior,nodes,buf);
        if err.len > 0 || !append_entries(base,data,text,false,false,out) { return false; }
    }
    if !append_entries(data,text,null,secret,merge,out) || !append_entries(text,null,null,false,merge,out) { return false; }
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

fn metadata_update(req: const kboot_http::Request&, db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                   resource: apiserver_service::MetaResource, ns: const u8[:], name: const u8[:], actor: const u8[:],
                   current: const u8[:], meta: kboot_ddd::AggregateMeta&,
                   labels: u8[..511]&, annotations: u8[..4095]&) -> kboot_ddd::DomainError {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(req.body[..],nodes,buf);
    if err.len > 0 || !root { return kboot_ddd::err_validation("body","invalid update"); }
    let pre = check_identity(req,root,ns,name,meta,true);
    if kboot_ddd::is_err(pre) { return pre; }
    var doc: json::Node[>..] = []; var prior: u8[>..] = [];
    let old, invalid = json::parse(current,doc,prior);
    if invalid.len > 0 || !old { return kboot_ddd::err_infra("metadata","invalid stored object"); }
    var field .= root.first;
    while field {
        if field.key != "metadata" && !same_value(field,json::member(old,field.key),0) {
            return kboot_ddd::err_validation("body","only labels and annotations may change");
        }
        field .= field.next;
    }
    let attrs = json::member(root,"metadata");
    if !attrs { return kboot_ddd::err_validation("metadata","metadata required"); }
    var f .= attrs.first;
    while f {
        if f.key != "labels" && f.key != "annotations" && f.key != "resourceVersion" && f.key != "uid" &&
           !same_value(f,json::member(json::member(old,"metadata"),f.key),0) {
            return kboot_ddd::err_validation("metadata","unsupported metadata change");
        }
        f .= f.next;
    }
    var next_labels: u8[>..] = []; var next_annotations: u8[>..] = [];
    let merge = req.method[..]=="PATCH";
    if !metadata_map(json::member(attrs,"labels"),merge,labels[..],next_labels) ||
       !metadata_map(json::member(attrs,"annotations"),merge,annotations[..],next_annotations) {
        return kboot_ddd::err_validation("metadata","invalid labels or annotations");
    }
    let corr = kboot_ddd::correlation_new("user",actor,ns);
    let failure = apiserver_service::cmd_write_metadata(db,hub,resource,meta,next_labels[..],next_annotations[..],corr);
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

fn edit_node(req: const kboot_http::Request&, node: cluster_ctx::NodeAggregate&) -> kboot_ddd::DomainError {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(req.body[..],nodes,buf);
    if err.len > 0 || !root { return kboot_ddd::err_validation("body","invalid node"); }
    let pre = check_identity(req,root,"",node.name[..],node.meta,true);
    if kboot_ddd::is_err(pre) { return pre; }
    var current: u8[>..] = [];
    k8s_format::format_node(node,current);
    var doc: json::Node[>..] = []; var prior: u8[>..] = [];
    let old, invalid = json::parse(current[..],doc,prior);
    if invalid.len > 0 { return kboot_ddd::err_infra("node","invalid stored node"); }
    var field .= root.first;
    while field {
        let original = json::member(old,field.key);
        if field.key == "spec" || field.key == "metadata" {
            if !object(field) { return kboot_ddd::err_validation("node","object required"); }
            var f .= field.first;
            while f {
                if field.key == "spec" && f.key == "unschedulable" {
                    let value, ok = json::as_bool(f);
                    if !ok { return kboot_ddd::err_validation("unschedulable","boolean required"); }
                    node.schedulable = !value;
                } else if field.key == "metadata" && f.key == "labels" {
                    if !node_labels(node,f,req.method[..]=="PATCH") {
                        return kboot_ddd::err_validation("labels","invalid node labels");
                    }
                } else if !same_value(f,json::member(original,f.key),0) {
                    return kboot_ddd::err_validation("node","unsupported node change");
                }
                f .= f.next;
            }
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
