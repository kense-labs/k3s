namespace api_write;

import std;
import krun_client.wire;
import src.domain.cluster_ctx;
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
    return mime == "application/apply-patch+yaml" || starts_with(mime, "application/apply-patch+yaml;");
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
                if op != "add" { return false; }
                if !first { out.push(','); }
                json::format_string(out, seg); out.push(':');
                if is_last {
                    out.append(val_s);
                } else {
                    // Auto-create intermediate objects for deep add paths
                    var d = depth + 1;
                    while d < segs.len - 1 {
                        out.push('{'); json::format_string(out, segs[d][..]); out.push(':');
                        d += 1;
                    }
                    out.push('{'); json::format_string(out, segs[segs.len - 1][..]); out.push(':');
                    out.append(val_s);
                    var c = depth + 1;
                    while c < segs.len { out.push('}'); c += 1; }
                }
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
    if segs.len < 1 || segs.len > 16 { return false; }
    if op != "remove" && val_s.len == 0 { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(doc_json, nodes, buf);
    guard root else { return false; }
    if err.len > 0 || !object(root) { return false; }
    return apply_json_patch_node(root, segs[..], 0, op, val_s, out);
}

fn json_patch_test(doc_json: const u8[:], ptr: const u8[:], val_s: const u8[:]) -> bool {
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
    if segs.len < 1 || segs.len > 16 { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(doc_json, nodes, buf);
    guard root else { return false; }
    if err.len > 0 { return false; }
    var cur: json::Node? = null;
    cur .= root;
    for d in segs.len {
        let seg = segs[d][..];
        var next_n: json::Node? = null;
        guard cur else { return false; }
        match cur.val {
            Obj => { next_n .= json::member(cur, seg); },
            Arr => {
                let idx_v, ok = parse_int(seg);
                if !ok || idx_v < 0 { return false; }
                var it .= cur.first;
                var ci: i64 = 0;
                while it && ci < idx_v { it .= it.next; ci += 1; }
                next_n .= it;
            },
            _ => { return false; },
        }
        if !next_n { return false; }
        cur .= next_n;
    }
    var actual: u8[>..] = [];
    serialize_json_node(cur, actual, 0);
    return actual[..] == val_s;
}

struct JsonPatchOp {
    op: u8[..15] = "",
    path: u8[..255] = "",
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
            if !ok1 || !ok2 || (op != "add" && op != "replace" && op != "remove" && op != "test") || path.len > 255 { return false; }
            var vj: u8[>..] = [];
            if op != "remove" {
                let vn = json::member(item, "value");
                if !vn { return false; }
                serialize_json_node(vn, vj, 0);
                if vj.len > 32767 { return false; }
            }
            ops_list.push(JsonPatchOp {
                op: kboot_ddd::clip(op, 15),
                path: kboot_ddd::clip(path, 255),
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
        if ops_list[i].op[..] == "test" {
            if !json_patch_test(cur_doc[..], ops_list[i].path[..], ops_list[i].val_json[..]) {
                return false;
            }
            continue;
        }
        if !apply_json_patch_single(cur_doc[..], ops_list[i].op[..], ops_list[i].path[..], ops_list[i].val_json[..], next_doc) {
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
    if merge && !is_null(data) {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let base, err = json::parse(prior,nodes,buf);
        if err.len > 0 || !append_entries(base,data,text,false,false,out) { return false; }
    }
    if !append_entries(data,text,bdata,secret,merge,out) ||
       !append_entries(bdata,text,null,true,merge,out) ||
       !append_entries(text,null,null,false,merge,out) { return false; }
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
    if !attrs { return kboot_ddd::err_validation("metadata","metadata required"); }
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
