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
    return mime == "application/apply-patch+yaml" || starts_with(mime, "application/apply-patch+yaml;");
}

fn prepare_patch_body(req: const kboot_http::Request&, current: const u8[:],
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
    if req.method[..] == "PATCH" && is_apply_patch_ct(mime) {
        if find(req.query[..], "fieldManager=") < 0 {
            return kboot_ddd::err_validation("fieldManager", "fieldManager query parameter is required for server-side apply");
        }
        let body = trim(req.body[..]);
        if body.len > 0 && body[0] != '{' {
            if !yaml_parser::yaml_doc_to_json(body, out_body) {
                return kboot_ddd::err_validation("patch", "invalid server-side apply YAML");
            }
            return kboot_ddd::ok_err();
        }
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

// Pure-K RFC 6902 JSON Patch applier on a JSON object string (supports add/replace/remove on
// 1-level, 2-level, and 3-level object paths such as `/metadata/labels/foo`, `/spec/replicas`, `/spec/taints`).
// Strictly requires a JSON Array of valid patch ops; returns false on non-array (e.g. `{}`).
fn apply_json_patch_single(doc_json: const u8[:], op: const u8[:], ptr: const u8[:],
                           val_s: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if ptr.len < 2 || ptr[0] != '/' { return false; }
    var segs: u8[..127][>..] = [];
    var pos: i64 = 1;
    while pos <= ptr.len {
        var end = pos;
        while end < ptr.len && ptr[end] != '/' { end += 1; }
        var decoded: u8[>..] = [];
        unescape_json_ptr_token(ptr[pos..end], decoded);
        if decoded.len == 0 || decoded.len > 127 { return false; }
        segs.push(kboot_ddd::clip(decoded[..], 127));
        if end >= ptr.len { break; }
        pos = end + 1;
    }
    if segs.len < 1 || segs.len > 3 { return false; }
    if op != "remove" && val_s.len == 0 { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(doc_json, nodes, buf);
    guard root else { return false; }
    if err.len > 0 || !object(root) { return false; }

    // Rebuild root object with the targeted 1-, 2-, or 3-segment path updated/added/removed
    let k0 = segs[0][..];
    out.push('{');
    var first0 = true;
    var found0 = false;
    var f0 .= root.first;
    while f0 {
        if f0.key == k0 {
            found0 = true;
            if segs.len == 1 {
                if op == "remove" { f0 .= f0.next; continue; }
                if !first0 { out.push(','); }
                first0 = false;
                json::format_string(out, k0); out.push(':'); out.append(val_s);
            } else {
                if !object(f0) { return false; }
                let k1 = segs[1][..];
                if !first0 { out.push(','); }
                first0 = false;
                json::format_string(out, k0); out.append(":{");
                var first1 = true;
                var found1 = false;
                var f1 .= f0.first;
                while f1 {
                    if f1.key == k1 {
                        found1 = true;
                        if segs.len == 2 {
                            if op == "remove" { f1 .= f1.next; continue; }
                            if !first1 { out.push(','); }
                            first1 = false;
                            json::format_string(out, k1); out.push(':'); out.append(val_s);
                        } else {
                            if !object(f1) { return false; }
                            let k2 = segs[2][..];
                            if !first1 { out.push(','); }
                            first1 = false;
                            json::format_string(out, k1); out.append(":{");
                            var first2 = true;
                            var found2 = false;
                            var f2 .= f1.first;
                            while f2 {
                                if f2.key == k2 {
                                    found2 = true;
                                    if op == "remove" { f2 .= f2.next; continue; }
                                    if !first2 { out.push(','); }
                                    first2 = false;
                                    json::format_string(out, k2); out.push(':'); out.append(val_s);
                                } else {
                                    if !first2 { out.push(','); }
                                    first2 = false;
                                    json::format_string(out, f2.key); out.push(':'); serialize_json_node(f2, out, 0);
                                }
                                f2 .= f2.next;
                            }
                            if !found2 {
                                if op == "remove" || op == "replace" { return false; }
                                if !first2 { out.push(','); }
                                json::format_string(out, k2); out.push(':'); out.append(val_s);
                            }
                            out.push('}');
                        }
                    } else {
                        if !first1 { out.push(','); }
                        first1 = false;
                        json::format_string(out, f1.key); out.push(':'); serialize_json_node(f1, out, 0);
                    }
                    f1 .= f1.next;
                }
                if !found1 {
                    if op == "remove" || (op == "replace" && segs.len == 2) { return false; }
                    if segs.len == 2 {
                        if !first1 { out.push(','); }
                        json::format_string(out, k1); out.push(':'); out.append(val_s);
                    } else {
                        if op != "add" { return false; }
                        if !first1 { out.push(','); }
                        json::format_string(out, k1); out.append(":{");
                        json::format_string(out, segs[2][..]); out.push(':'); out.append(val_s);
                        out.push('}');
                    }
                }
                out.push('}');
            }
        } else {
            if !first0 { out.push(','); }
            first0 = false;
            json::format_string(out, f0.key); out.push(':'); serialize_json_node(f0, out, 0);
        }
        f0 .= f0.next;
    }
    if !found0 {
        if op != "add" { return false; }
        if !first0 { out.push(','); }
        if segs.len == 1 {
            json::format_string(out, k0); out.push(':'); out.append(val_s);
        } else if segs.len == 2 {
            json::format_string(out, k0); out.append(":{");
            json::format_string(out, segs[1][..]); out.push(':'); out.append(val_s);
            out.push('}');
        } else {
            json::format_string(out, k0); out.append(":{");
            json::format_string(out, segs[1][..]); out.append(":{");
            json::format_string(out, segs[2][..]); out.push(':'); out.append(val_s);
            out.append("}}");
        }
    }
    out.push('}');
    return true;
}

struct JsonPatchOp {
    op: u8[..15] = "",
    path: u8[..255] = "",
    val_json: u8[..2047] = "",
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
            if !ok1 || !ok2 || (op != "add" && op != "replace" && op != "remove") || path.len > 255 { return false; }
            var vj: u8[>..] = [];
            if op != "remove" {
                let vn = json::member(item, "value");
                if !vn { return false; }
                serialize_json_node(vn, vj, 0);
                if vj.len > 2047 { return false; }
            }
            ops_list.push(JsonPatchOp {
                op: kboot_ddd::clip(op, 15),
                path: kboot_ddd::clip(path, 255),
                val_json: kboot_ddd::clip(vj[..], 2047),
            });
            item .= item.next;
        }
    }
    if ops_list.len == 0 { return false; }
    var cur_doc: u8[>..] = [];
    cur_doc.append(current_json);
    var next_doc: u8[>..] = [];
    for i in ops_list.len {
        if !apply_json_patch_single(cur_doc[..], ops_list[i].op[..], ops_list[i].path[..], ops_list[i].val_json[..], next_doc) {
            return false;
        }
        cur_doc.clear();
        cur_doc.append(next_doc[..]);
    }
    out_json.append(cur_doc[..]);
    return true;
}

fn check_identity(req: const kboot_http::Request&, root: json::Node?, ns: const u8[:],
                  name: const u8[:], current: const kboot_ddd::AggregateMeta&, metadata: bool = false) -> kboot_ddd::DomainError {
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
    var eff_body: u8[>..] = [];
    var is_jp = false;
    let p_err = prepare_patch_body(req, current, eff_body, is_jp);
    if kboot_ddd::is_err(p_err) { return p_err; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(eff_body[..],nodes,buf);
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
    let merge = req.method[..]=="PATCH" && !is_jp;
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
        out.push('}');
        if out.len > 510 { return false; }
        item .= item.next;
    }
    out.push(']');
    return true;
}

fn edit_node(req: const kboot_http::Request&, node: cluster_ctx::NodeAggregate&) -> kboot_ddd::DomainError {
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
                } else if !same_value(f,json::member(original,f.key),0) {
                    return kboot_ddd::err_validation("node","unsupported node change");
                }
                f .= f.next;
            }
            if field.key == "spec" && (req.method[..] == "PUT" || is_jp) {
                if !saw_unsched { node.schedulable = true; }
                if !saw_taints { node.taints_json = "[]"; }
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
