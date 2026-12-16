// Interfaces Layer: Kubernetes API Server HTTP/1.1 Router powered by KBoot HTTP

namespace k8s_router;

import std;
import src.application.endpoint_view;
import net;
import json;
import base64;
import src.infrastructure.pod_wire;
import krun_client.wire;
import kboot_ddd;
import kboot_config;
import kboot_http;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;
import src.domain.config_ctx;
import src.domain.enterprise_ctx;
import src.infrastructure.schema;
import src.infrastructure.cri_runtime;
import src.infrastructure.net_services;
import src.application.apiserver_service;
import src.application.enterprise_service;
import src.application.scheduler_service;
import src.application.controller_service;
import src.domain.runtime_ctx;
import src.application.kubelet_service;
import src.interfaces.k8s_format;
import src.interfaces.api_write;
import src.interfaces.auth_middleware;
import src.interfaces.enterprise_router;

struct ServerCtx {
    port: i32 = 6443,
    https_port: i32 = 6443,
    node_name: u8[..63] = "k3s-node-1",
    node_ip: u8[..63] = "127.0.0.1",
    admin_token: u8[..127] = "",
    jwt_secret: u8[..127] = "",
    storage_dir: u8[..255] = "/tmp/k3s-storage",
    tls_internal_secret: u8[..63] = "",
    audit_log_path: u8[..255] = "",
    krun: cri_runtime::RuntimeClient = cri_runtime::RuntimeClient { .. },
}

fn reply_err(resp: kboot_http::Response&, err: kboot_ddd::DomainError) {
    var out: u8[>..] = [];
    let code = k8s_format::format_domain_status(err, out);
    kboot_http::resp_json(resp, code, out[..]);
}

fn reply_auth_err(resp: kboot_http::Response&, code: i32, msg: const u8[:]) {
    var out: u8[>..] = [];
    let reason = if code == 401 { "Unauthorized" } else { "Forbidden" };
    k8s_format::format_k8s_status(code, reason, msg, out);
    kboot_http::resp_json(resp, code, out[..]);
}

fn extract_ns_from_path(path: const u8[:]) -> const u8[:] {
    let idx = find(path, "/namespaces/");
    if idx < 0 { return ""; }
    let rest = path[idx + 12..];
    let sl = find(rest, "/");
    // `/api/v1/namespaces/<name>` targets the cluster-scoped Namespace resource itself -> req_ns = ""
    return if sl > 0 { rest[..sl] } else { "" };
}

fn wants_table(req: const kboot_http::Request&) -> bool {
    let acc = kboot_http::req_header(req, "Accept");
    return find(acc, "as=Table") >= 0;
}

fn hex_nibble(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return (c - '0') as! i32; }
    if c >= 'a' && c <= 'f' { return (c - 'a' + 10) as! i32; }
    if c >= 'A' && c <= 'F' { return (c - 'A' + 10) as! i32; }
    return -1;
}

fn url_decode_into(src: const u8[:], out: u8[>..]&) {
    var i: i64 = 0;
    while i < src.len {
        if src[i] == '%' && i + 2 < src.len {
            let hi = hex_nibble(src[i + 1]);
            let lo = hex_nibble(src[i + 2]);
            if hi >= 0 && lo >= 0 {
                out.push(((hi << 4) | lo) as! u8);
                i += 3;
                continue;
            }
        }
        if src[i] == '+' { out.push(' '); }
        else { out.push(src[i]); }
        i += 1;
    }
}

fn query_param(query: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var pos: i64 = 0;
    while pos < query.len {
        var amp = pos;
        while amp < query.len && query[amp] != '&' { amp += 1; }
        let part = query[pos..amp];
        let eq = find(part, "=");
        if eq > 0 && part[..eq] == key {
            url_decode_into(part[eq + 1..], out);
            return true;
        }
        pos = amp + 1;
    }
    return false;
}

fn matches_label_selector(labels_json: const u8[:], sel: const u8[:]) -> bool {
    if sel.len == 0 { return true; }
    var pos: i64 = 0;
    while pos < sel.len {
        var comma = pos;
        while comma < sel.len && sel[comma] != ',' { comma += 1; }
        let term = trim(sel[pos..comma]);
        pos = comma + 1;
        if term.len == 0 { continue; }
        var neg = false;
        var k = term[..0];
        var v = term[..0];
        var has_val = false;
        let neq = find(term, "!=");
        if neq > 0 {
            neg = true;
            k = trim(term[..neq]);
            v = trim(term[neq + 2..]);
            has_val = true;
        } else {
            let eq = find(term, "=");
            if eq > 0 {
                k = trim(term[..eq]);
                var voff: i64 = eq + 1;
                if voff < term.len && term[voff] == '=' { voff += 1; }
                v = trim(term[voff..]);
                has_val = true;
            } else {
                k = term;
            }
        }
        var found_key = false;
        var matched_val = false;
        if labels_json.len >= 2 && labels_json[0] == '{' {
            var r = json::reader(labels_json);
            var sc: u8[>..] = [];
            json::each_member(r) { mk =>
                sc.clear();
                let mv = json::read_string(r, sc);
                if mk == k {
                    found_key = true;
                    if !has_val || mv == v { matched_val = true; }
                }
            }
        }
        if neg {
            if found_key && matched_val { return false; }
        } else {
            if !found_key || !matched_val { return false; }
        }
    }
    return true;
}

struct PodField {
    key: u8[..31],
    value: u8[..255],
    negate: bool,
}

// Validate once even when the inventory is empty. Never broaden a query by
// silently dropping a field the server does not understand.
fn parse_pod_fields(sel: const u8[:], fields: PodField[>..]&) -> bool {
    var pos: i64 = 0;
    while pos < sel.len {
        var end = pos;
        while end < sel.len && sel[end] != ',' { end += 1; }
        let term = trim(sel[pos..end]);
        let eq = find(term,"=");
        if eq <= 0 { return false; }
        let neg = term[eq-1] == '!';
        let key = trim(term[..if neg { eq-1 } else { eq }]);
        if key != "status.phase" && key != "metadata.name" &&
           key != "metadata.namespace" && key != "spec.nodeName" { return false; }
        var start = eq + 1;
        if !neg && start < term.len && term[start] == '=' { start += 1; }
        let value = trim(term[start..]);
        if value.len > 255 || find(value,"=") >= 0 || end+1 == sel.len { return false; }
        fields.push(PodField { kboot_ddd::clip(key,31), kboot_ddd::clip(value,255), neg });
        pos = end + 1;
    }
    return true;
}

fn matches_pod_fields(p: const workload_ctx::PodAggregate&, fields: const PodField[:]) -> bool {
    for i in fields.len {
        let key = fields[i].key[..];
        let actual = if key == "status.phase" { p.phase[..] }
            else if key == "metadata.name" { p.name[..] }
            else if key == "metadata.namespace" { p.ns[..] }
            else { p.node_name[..] };
        if (actual == fields[i].value[..]) == fields[i].negate { return false; }
    }
    return true;
}

fn require_access(ctx: const ServerCtx&, db: const kboot_orm::Db&, req: const kboot_http::Request&, resp: kboot_http::Response&,
                  resource: const u8[:], id_out: auth_middleware::AuthIdentity&) -> bool {
    return enterprise_router::check_auth(db,req,resp,ctx.admin_token[..],ctx.jwt_secret[..],
                                         ctx.tls_internal_secret[..],ctx.audit_log_path[..],resource,
                                         extract_ns_from_path(req.path[..]),id_out);
}

// Helper: extract string member cleanly
fn jstr(node: json::Node?, key: const u8[:]) -> const u8[:] {
    let s, ok = json::as_string(json::member(node, key));
    return if ok { s } else { "" };
}

fn jint(node: json::Node?, key: const u8[:], defv: i64) -> i64 {
    let v, ok = json::as_i64(json::member(node, key));
    return if ok { v } else { defv };
}

fn jbool(node: json::Node?, key: const u8[:], defv: bool) -> bool {
    let v, ok = json::as_bool(json::member(node, key));
    return if ok { v } else { defv };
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

fn single_key(obj: json::Node?, key: const u8[:]) -> bool {
    if !obj { return false; }
    var entry = obj.first;
    return entry && !entry.next && entry.key == key;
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
    if err.len > 0 || !api_write::object(root) { return false; }
    let pre = json::member(root,"preconditions");
    guard pre else { return true; }
    if !api_write::object(pre) { return false; }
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

fn pb_review(raw: const u8[:], ns: u8[>..]&, verb: u8[>..]&, resource: u8[>..]&, sub: u8[>..]&) -> bool {
    var review: u8[>..] = []; var spec: u8[>..] = []; var attrs: u8[>..] = [];
    return pb_part(raw,2,review) && pb_part(review[..],2,spec) && pb_part(spec[..],1,attrs) &&
           pb_part(attrs[..],1,ns) && pb_part(attrs[..],2,verb) &&
           pb_part(attrs[..],5,resource) && pb_part(attrs[..],6,sub);
}

// Objects are published only after the entire message and all selected map
// entries have passed the same bounded wire checks as the CRI client.
fn pb_map_entry(entry: const u8[:], encoded: bool, out: u8[>..]&) -> bool {
    var key: u8[>..] = []; var value: u8[>..] = [];
    if !pb_part(entry,1,key) || key.len == 0 || !pb_part(entry,2,value) { return false; }
    if out.len > 0 { out.push(','); }
    json::format_string(out,key[..]); out.push(':');
    if encoded {
        var b64: u8[>..] = [];
        base64::encode(b64,value[..]);
        json::format_string(out,b64[..]);
    } else { json::format_string(out,value[..]); }
    return true;
}

fn decode_k8s_pb_to_json(raw: const u8[:], kind: const u8[:], out: u8[>..]&) -> bool {
    if raw.len < 5 || raw[..4] != "k8s\0" { return false; }
    var header: u8[>..] = []; var actual: u8[>..] = []; var version: u8[>..] = [];
    var payload: u8[>..] = []; var meta: u8[>..] = []; var name: u8[>..] = [];
    if !pb_part(raw[4..],1,header) || !pb_part(header[..],1,version) || version[..] != "v1" ||
       !pb_part(header[..],2,actual) || actual[..] != kind || !pb_part(raw[4..],2,payload) ||
       !pb_part(payload[..],1,meta) || !pb_part(meta[..],1,name) || name.len == 0 { return false; }
    let secret = kind == "Secret";
    var labels: u8[>..] = []; var data: u8[>..] = []; var text: u8[>..] = [];
    var immutable = false;
    var seen_immutable = false;
    for layer in 2 {
        let msg = if layer == 0 { meta[..] } else { payload[..] };
        var p: i64 = 0;
        while p < msg.len {
            let tag, wt, next, valid = krun_cri::pb_read_tag(msg,p,msg.len);
            if !valid { return false; }
            if (layer == 0 && tag == 11) ||
               (layer == 1 && kind != "Namespace" && (tag == 2 || (secret && tag == 4))) {
                if wt != krun_cri::PB_WIRE_BYTES { return false; }
                let start, _, end, ok = krun_cri::pb_read_bytes_range(msg,next,msg.len);
                if !ok { return false; }
                let entry = msg[start..end];
                if layer == 0 {
                    if !pb_map_entry(entry,false,labels) { return false; }
                } else if tag == 4 {
                    if !pb_map_entry(entry,false,text) { return false; }
                } else if !pb_map_entry(entry,secret,data) { return false; }
                p = end;
            } else if layer == 1 && ((kind == "ConfigMap" && tag == 4) || (secret && tag == 5)) {
                if wt != krun_cri::PB_WIRE_VARINT || seen_immutable { return false; }
                let value, end, ok = krun_cri::pb_decode_varint(msg,next,msg.len);
                if !ok || value > 1 || (secret && value != 0) { return false; }
                seen_immutable = true;
                immutable = value == 1;
                p = end;
            } else {
                let end, ok = krun_cri::pb_skip_field(msg,next,msg.len,wt,1);
                if !ok || (layer == 1 && kind == "ConfigMap" && tag == 3) { return false; }
                p = end;
            }
        }
    }
    out.clear();
    out.append("{\"metadata\":{\"name\":");
    json::format_string(out,name[..]);
    out.append(",\"labels\":{"); out.append(labels[..]); out.append("}}");
    if kind != "Namespace" {
        out.append(",\"data\":{"); out.append(data[..]); out.push('}');
    }
    if secret {
        var stype: u8[>..] = [];
        if !pb_part(payload[..],3,stype) { return false; }
        if stype.len > 0 { out.append(",\"type\":"); json::format_string(out,stype[..]); }
        out.append(",\"stringData\":{"); out.append(text[..]); out.push('}');
    }
    if immutable { out.append(",\"immutable\":true"); }
    out.push('}');
    return true;
}

// Trigger full control-plane + kubelet reconciliation pass
fn run_reconcile_pass(ctx: const ServerCtx&, db: const kboot_orm::Db&,
                      hub: kboot_realtime::WakeHub&, now_ms: i64,
                      out_json: u8[>..]&) {
    let c_ops = controller_service::reconcile_controllers_ext(db, hub, ctx.storage_dir[..], now_ms);
    let s_ops = scheduler_service::schedule_pending_pods_local(db, hub, ctx.node_name[..], now_ms);
    var live:runtime_ctx::RuntimeIdentity[>..]=[];
    let k_ops = kubelet_service::sync_observed(db,ctx.krun,hub,ctx.node_name[..],ctx.node_ip[..],now_ms,live);
    let e_ops = controller_service::reconcile_endpoints(db, now_ms);
    controller_service::project_runtime(db,ctx.storage_dir[..],now_ms,live[..]);
    format(out_json, "{\"controller_ops\":", c_ops, ",\"scheduled\":", s_ops, ",\"kubelet_ops\":", k_ops, ",\"endpoints_synced\":", e_ops, "}");
}

// ---------------------------------------------------------------------------
// Main HTTP Request Dispatcher
// ---------------------------------------------------------------------------

// The list RV is a cluster cursor. A bounded watch retains only the two
// filtered snapshots for this request, never a transaction across an await.
struct WatchRow {
    ns: u8[..63], name: u8[..63], uid: u8[..63],
    created: i64, start: i64, end: i64,
}
root struct WatchFrame {
    deadline: i64 = 0, rv: i64 = 0,
    kind: u8[..31] = "",
    rows: WatchRow[>..<] = [],
    data: u8[>..] = [],
}

fn watch_requested(req: const kboot_http::Request&) -> bool {
    var flag: u8[>..] = [];
    return query_param(req.query[..],"watch",flag) && (flag[..] == "true" || flag[..] == "1");
}

fn order_text(a: const u8[:], b: const u8[:]) -> i64 {
    for i in min(a.len,b.len) {
        if a[i] != b[i] { return (a[i] as i64) - b[i]; }
    }
    return a.len-b.len;
}

// Match SQLite's inventory order. A same-name replacement has a different UID.
fn watch_order(a: const WatchRow&, b: const WatchRow&) -> i64 {
    let ns = order_text(a.ns[..],b.ns[..]);
    if ns != 0 { return ns; }
    if a.created != b.created { return if a.created < b.created { -1 } else { 1 }; }
    return order_text(a.name[..],b.name[..]);
}

fn watch_event(kind: const u8[:], obj: const u8[:], rv: i64, out: u8[>..]&) {
    // Both formatters emit metadata.resourceVersion before any user fields.
    let marker = "\"resourceVersion\":\"";
    let start = find(obj,marker)+marker.len;
    let end = start+find(obj[start..],"\"");
    format(out,"{\"type\":\"",kind,"\",\"object\":",obj[..start],rv,obj[end..],"}\n");
}

fn watch_delta(old: const WatchFrame&, fresh: const WatchFrame&, rv: i64, out: u8[>..]&) {
    var i: i64 = 0; var j: i64 = 0;
    while i < old.rows.len || j < fresh.rows.len {
        let order = if i == old.rows.len { 1 } else if j == fresh.rows.len { -1 }
                    else { watch_order(old.rows[i],fresh.rows[j]) };
        if order < 0 || (order == 0 && old.rows[i].uid[..] != fresh.rows[j].uid[..]) {
            let a = old.rows[i];
            watch_event("DELETED",old.data[a.start..a.end],rv,out);
            i += 1;
        } else {
            let b = fresh.rows[j];
            let obj = fresh.data[b.start..b.end];
            if order > 0 { watch_event("ADDED",obj,rv,out); }
            else {
                let a = old.rows[i];
                if old.data[a.start..a.end] != obj { watch_event("MODIFIED",obj,rv,out); }
                i += 1;
            }
            j += 1;
        }
    }
}

fn dispatch(ctx: const ServerCtx&, db: const kboot_orm::Db&,
                  hub: kboot_realtime::WakeHub&, metrics: kboot_config::Metrics&,
                  req: kboot_http::Request&, resp: kboot_http::Response&, tls: bool,
                  first: WatchFrame&) -> bool {
    kboot_config::metric_inc(metrics, "k3s_apiserver_requests_total", 1);
    var cursor: u8[>..] = [];
    let follow = req.method[..] == "GET" && query_param(req.query[..],"resourceVersion",cursor) &&
                 cursor.len > 0 && cursor[..] != "0";
    route(ctx,db,hub,metrics,req,resp,tls,follow,first);
    if first.kind.len == 0 || resp.status != 200 { return false; }
    let requested, valid = parse_int(cursor[..]);
    var limit: u8[>..] = [];
    let _ = query_param(req.query[..],"timeoutSeconds",limit);
    let seconds, ok = parse_int(limit[..]);
    if !valid || requested < 1 || (limit.len > 0 && (!ok || seconds < 0)) {
        reply_err(resp,kboot_ddd::err_validation("watch","invalid revision or timeout"));
        return false;
    }
    let rv = schema::current_rv(db);
    if requested != rv {
        var expired: u8[>..] = [];
        k8s_format::format_k8s_status(410,"Expired","watch history unavailable, list again",expired);
        kboot_http::resp_json(resp,410,expired[..]);
        return false;
    }
    first.deadline = clock_ns() + (if seconds == 1 { 1000000000 } else { 2000000000 });
    first.rv = rv;
    return true;
}

fn poll_watch(ctx: const ServerCtx&, db: const kboot_orm::Db&,
              hub: kboot_realtime::WakeHub&, metrics: kboot_config::Metrics&,
              req: kboot_http::Request&, resp: kboot_http::Response&, tls: bool, first: WatchFrame&) -> bool {
    let rv = schema::current_rv(db);
    var events: u8[>..] = [];
    if rv != first.rv {
        first.rv = rv;
        var current = WatchFrame { .. };
        route(ctx,db,hub,metrics,req,resp,tls,true,current);
        if resp.status != 200 { return false; }
        watch_delta(first,current,rv,events);
    }
    if events.len == 0 && clock_ns() < first.deadline { return true; }
    var bookmarks: u8[>..] = [];
    if events.len == 0 && query_param(req.query[..],"allowWatchBookmarks",bookmarks) && bookmarks[..] == "true" {
        let api = if first.kind[..] == "Deployment" { "apps/v1" } else { "v1" };
        format(events,"{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"",api,"\",\"kind\":\"",first.kind[..],
                      "\",\"metadata\":{\"resourceVersion\":\"",rv,"\"}}}\n");
    }
    kboot_http::resp_bytes(resp,200,"application/json",events[..]);
    return false;
}

fn route(ctx: const ServerCtx&, db: const kboot_orm::Db&,
            hub: kboot_realtime::WakeHub&, metrics: kboot_config::Metrics&,
            req: kboot_http::Request&, resp: kboot_http::Response&, tls: bool,
            follow: bool, frame: WatchFrame&) {

    // 1. Unauthenticated Health & Discovery endpoints (kubectl compatibility)
    if kboot_http::match_route("GET", "/healthz", req) || kboot_http::match_route("GET", "/livez", req) || kboot_http::match_route("GET", "/readyz", req) {
        kboot_http::resp_text(resp, 200, "ok\n");
        return;
    }
    if kboot_http::match_route("GET", "/version", req) {
        kboot_http::resp_json(resp, 200, "{\"major\":\"1\",\"minor\":\"37\",\"gitVersion\":\"v1.37.9+k3s1\",\"platform\":\"k3s/krun\"}");
        return;
    }
    if kboot_http::match_route("GET", "/api", req) {
        var out: u8[>..] = [];
        k8s_format::format_api_discovery(ctx.port, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_core_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis", req) {
        var crds: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, crds);
        var out: u8[>..] = [];
        k8s_format::format_apis_groups_with_crds(crds[..], out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_apps_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/batch/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_batch_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/networking.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_networking_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_rbac_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/apiextensions.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_apiext_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/storage.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_storage_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/authorization.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_authz_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/openapi/v2", req) {
        if find(kboot_http::req_header(req, "Accept"), "protobuf") >= 0 {
            var pb: u8[5] = [0x0a, 0x03, '2', '.', '0'];
            kboot_http::resp_bytes(resp, 200, "application/octet-stream", pb[..]);
            return;
        }
        kboot_http::resp_json(resp, 200, "{\"swagger\":\"2.0\",\"info\":{\"title\":\"Kubernetes\",\"version\":\"v1.37.9+k3s1\"},\"paths\":{},\"definitions\":{}}");
        return;
    }
    if kboot_http::match_route("GET", "/openapi/v3", req) {
        kboot_http::resp_json(resp, 200, "{\"paths\":{}}");
        return;
    }
    if kboot_http::match_route("GET", "/metrics", req) {
        var out: u8[>..] = [];
        kboot_config::metrics_render_prometheus(metrics, out);
        kboot_http::resp_bytes(resp, 200, "text/plain; version=0.0.4", out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/k3s/ddd", req) {
        var out: u8[>..] = [];
        out.append("{\"architecture\":\"KBoot-DDD-4-Layer\",\"edition\":\"Enterprise-GA\",\"runtime\":\"krun\",\"bounded_contexts\":[\"cluster\",\"workload\",\"configuration\",\"runtime\",\"enterprise\"],\"runtime_endpoint\":");
        json::format_string(out, ctx.krun.socket_path[..]);
        out.append(",\"krun_alive\":");
        out.append(if ctx.krun.socket_path.len > 0 && cri_runtime::ready(ctx.krun) { "true" } else { "false" });
        out.push('}');
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }

    // 2. Manual reconcile endpoint (authenticated admin)
    if kboot_http::match_route("POST", "/k3s/reconcile", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        var out: u8[>..] = [];
        run_reconcile_pass(ctx, db, hub, kboot_ddd::now_ms(), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }

    // 3. Namespaces
    if kboot_http::match_route("GET", "/api/v1/namespaces", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "namespaces", id) { return; }
        var items: cluster_ctx::NamespaceAggregate[>..] = [];
        let err = apiserver_service::qry_list_namespaces(db, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_namespace_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "namespaces", id) { return; }
        var pb_json: u8[>..] = [];
        let body_slice = if decode_k8s_pb_to_json(req.body[..], "Namespace", pb_json) { pb_json[..] } else { req.body[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(body_slice, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let meta = json::member(root, "metadata");
        var nm = jstr(meta, "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        var psa = jstr(json::member(meta, "labels"), "pod-security.kubernetes.io/enforce");
        if psa.len == 0 { psa = jstr(root, "psaEnforce"); }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], "cluster");
        var created = cluster_ctx::NamespaceAggregate { .. };
        let err = apiserver_service::cmd_create_namespace(db, hub, nm, psa, corr, created);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_namespace(created, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "namespaces", id) { return; }
        let name = kboot_http::req_param(req, "name");
        var ns = cluster_ctx::NamespaceAggregate { .. };
        let found, err = apiserver_service::qry_get_namespace(db, name, ns);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("namespace", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_namespace(ns, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "namespaces", id) { return; }
        let name = kboot_http::req_param(req, "name");
        let corr = kboot_ddd::correlation_new("user", id.subject[..], "cluster");
        var uid: u8[>..] = []; var version: u8[>..] = [];
        if !delete_options(req.body[..],uid,version) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
        }
        let err = apiserver_service::cmd_delete_namespace(db, hub, name, corr, uid[..], version[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    // 4. Nodes (GET list with Table support, POST agent registration/heartbeat, GET single)
    let node_watch = kboot_http::match_route("GET", "/api/v1/watch/nodes", req);
    if node_watch || kboot_http::match_route("GET", "/api/v1/nodes", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        var selector: u8[>..] = []; var labels: u8[>..] = [];
        let _ = query_param(req.query[..], "fieldSelector", selector);
        let _ = query_param(req.query[..], "labelSelector", labels);
        var fields: PodField[>..] = [];
        var valid = parse_pod_fields(selector[..],fields);
        for field in fields {
            if field.key[..] != "metadata.name" { valid = false; }
        }
        if !valid {
            reply_err(resp,kboot_ddd::err_validation("fieldSelector","invalid Node field selector"));
            return;
        }
        var inventory: cluster_ctx::NodeAggregate[>..] = [];
        let err = apiserver_service::qry_list_nodes(db, inventory);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var items: cluster_ctx::NodeAggregate[>..] = [];
        var out: u8[>..] = [];
        let stream = node_watch || watch_requested(req);
        if stream && follow { frame.kind = "Node"; }
        for i in inventory.len {
            var keep = true;
            for field in fields {
                if (inventory[i].name[..] == field.value[..]) == field.negate { keep = false; }
            }
            if !keep { continue; }
            if labels.len > 0 {
                var effective: u8[>..] = [];
                k8s_format::format_node_labels(inventory[i],effective);
                if !matches_label_selector(effective[..],labels[..]) { continue; }
            }
            if !stream { items.push(inventory[i]); continue; }
            if follow {
                let start = frame.data.len;
                k8s_format::format_node(inventory[i],frame.data);
                frame.rows.push(WatchRow { "",inventory[i].name,inventory[i].meta.id,0,start,frame.data.len });
            } else {
                out.append("{\"type\":\"ADDED\",\"object\":");
                k8s_format::format_node(inventory[i],out);
                out.append("}\n");
            }
        }
        if stream {
            kboot_http::resp_bytes(resp,200,"application/json",out[..]);
            return;
        }
        if wants_table(req) { k8s_format::format_nodes_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_node_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/nodes", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        var nm = jstr(json::member(root, "metadata"), "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        let ip = jstr(root, "ip");
        if !enterprise_router::check_worker(id,if nm == ctx.node_name[..] { "" } else { nm },req,"nodes",ctx.audit_log_path[..]) {
            reply_auth_err(resp,403,"wrong node identity"); return;
        }
        let rtver = jstr(root, "runtimeVersion");
        let arch = jstr(root, "arch");
        let ready, ready_ok = json::as_bool(json::member(root,"ready"));
        let lease_ms = jint(root, "leaseMs", 30000);
        let corr = kboot_ddd::correlation_new("agent", id.subject[..], "cluster");
        var nd = cluster_ctx::NodeAggregate { .. };
        let err = apiserver_service::cmd_register_or_renew_node(
            db, hub, nm, ip,
            rtver,
            arch, lease_ms, kboot_ddd::now_ms(), corr, nd, ready_ok && ready, id.worker_grant[..],
        );
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_node(nd, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/nodes/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        let name = kboot_http::req_param(req, "name");
        var node = cluster_ctx::NodeAggregate { .. };
        let found, err = apiserver_service::qry_get_node(db, name, node);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("node", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_node(node, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("PATCH", "/api/v1/nodes/{name}", req) ||
       kboot_http::match_route("PUT", "/api/v1/nodes/{name}", req) ||
       kboot_http::match_route("DELETE", "/api/v1/nodes/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        let name = kboot_http::req_param(req, "name");
        var nd = cluster_ctx::NodeAggregate { .. };
        let found, qerr = apiserver_service::qry_get_node(db,name,nd);
        if kboot_ddd::is_err(qerr) { reply_err(resp,qerr); return; }
        if !found { reply_err(resp,kboot_ddd::err_not_found("node",name)); return; }
        let remove = req.method[..] == "DELETE";
        if remove {
            var uid: u8[>..] = []; var version: u8[>..] = [];
            if !delete_options(req.body[..],uid,version) {
                reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
            }
            if (uid.len > 0 && uid[..] != nd.meta.id[..]) ||
               (version.len > 0 && version[..] != str(nd.meta.version)[..]) {
                reply_err(resp,kboot_ddd::err_conflict("preconditions","stale node")); return;
            }
        } else {
            let patch = api_write::edit_node(req,nd);
            if kboot_ddd::is_err(patch) { reply_err(resp,patch); return; }
        }
        let corr = kboot_ddd::correlation_new("user",id.subject[..],"cluster");
        let err = apiserver_service::cmd_write_node(db,hub,nd,remove,corr);
        if kboot_ddd::is_err(err) { reply_err(resp,err); return; }
        if remove {
            kboot_http::resp_json(resp,200,"{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        } else {
            var out: u8[>..] = [];
            k8s_format::format_node(nd,out);
            kboot_http::resp_json(resp,200,out[..]);
        }
        return;
    }

    // 4b. StorageClasses, PersistentVolumes, SelfSubjectAccessReview
    if kboot_http::match_route("GET", "/apis/storage.k8s.io/v1/storageclasses", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "storageclasses", id) { return; }
        var items: enterprise_service::StorageClassRecord[>..] = [];
        let _ = enterprise_service::qry_list_storage_classes(db, items);
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_storage_classes_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_storage_class_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/storage.k8s.io/v1/storageclasses/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "storageclasses", id) { return; }
        let name = kboot_http::req_param(req, "name");
        var items: enterprise_service::StorageClassRecord[>..] = [];
        let _ = enterprise_service::qry_list_storage_classes(db, items);
        for i in items.len {
            if items[i].name[..] == name {
                var out: u8[>..] = [];
                k8s_format::format_storage_class(items[i], out);
                kboot_http::resp_json(resp, 200, out[..]);
                return;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("storageclass", name));
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/persistentvolumes", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "persistentvolumes", id) { return; }
        var pvcs: enterprise_ctx::PvcAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_pvcs(db, "", pvcs);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_pvs_table(pvcs[..], schema::current_rv(db), out); }
        else { k8s_format::format_pv_list_from_pvcs(pvcs[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/persistentvolumes/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "persistentvolumes", id) { return; }
        let name = kboot_http::req_param(req, "name");
        var pvcs: enterprise_ctx::PvcAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_pvcs(db, "", pvcs);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return; }
        for i in pvcs.len {
            if pvcs[i].phase[..] == "Bound" && pvcs[i].volume_name[..] == name {
                var out: u8[>..] = [];
                k8s_format::format_pv_from_pvc(pvcs[i], out);
                kboot_http::resp_json(resp, 200, out[..]);
                return;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("persistentvolume", name));
        return;
    }
    if kboot_http::match_route("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", req) {
        let id = auth_middleware::authenticate_full(db, req, ctx.admin_token[..], ctx.jwt_secret[..], ctx.tls_internal_secret[..], kboot_ddd::now_sec());
        if !id.authenticated { reply_auth_err(resp, 401, "missing or invalid credentials"); return; }
        var verb: u8[>..] = []; var resc: u8[>..] = []; var rns: u8[>..] = []; var sub: u8[>..] = [];
        let body = req.body[..];
        if body.len >= 4 && body[0..3] == "k8s" && body[3] == 0 {
            if !pb_review(body[4..],rns,verb,resc,sub) {
                reply_err(resp,kboot_ddd::err_validation("body","invalid protobuf access review")); return;
            }
        } else {
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let root, perr = json::parse(body, nodes, buf);
            if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
            let ra = json::member(json::member(root, "spec"), "resourceAttributes");
            verb.append(jstr(ra,"verb")); resc.append(jstr(ra,"resource"));
            rns.append(jstr(ra,"namespace")); sub.append(jstr(ra,"subresource"));
        }
        if verb.len == 0 || resc.len == 0 {
            reply_err(resp,kboot_ddd::err_validation("resourceAttributes","verb and resource required")); return;
        }
        if sub.len > 0 { resc.push('/'); resc.append(sub[..]); }
        let http_m: const u8[:] = if verb[..] == "create" { "POST" } else if verb[..] == "delete" { "DELETE" } else if verb[..] == "update" || verb[..] == "patch" { "PUT" } else { "GET" };
        let allowed = auth_middleware::authorize_full(db, id, http_m, resc[..], rns[..]);
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectAccessReview\",\"status\":{\"allowed\":");
        out.append(if allowed { "true" } else { "false" });
        out.append("}}");
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }

    // 5. Pods (list all / list ns / create / get / delete / log / exec / watch)
    let watch_path = kboot_http::match_route("GET", "/api/v1/watch/namespaces/{ns}/pods", req);
    if watch_path || kboot_http::match_route("GET", "/api/v1/pods", req) ||
       kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var lsel: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        var fields: PodField[>..] = [];
        if !parse_pod_fields(fsel[..],fields) {
            reply_err(resp,kboot_ddd::err_validation("fieldSelector","invalid or unsupported Pod field selector"));
            return;
        }
        let stream = watch_path || watch_requested(req);
        if stream && follow { frame.kind = "Pod"; }
        var items: workload_ctx::PodAggregate[>..] = [];
        let err = apiserver_service::qry_list_pods(db,ns,items,id.node_uid[..]);
        if kboot_ddd::is_err(err) { reply_err(resp,err); return; }
        var out: u8[>..] = [];
        var kept: i64 = 0;
        for i in items.len {
            if !matches_pod_fields(items[i],fields[..]) || !matches_label_selector(items[i].labels_json[..],lsel[..]) { continue; }
            if stream && follow {
                let start = frame.data.len;
                k8s_format::format_pod(items[i],frame.data);
                frame.rows.push(WatchRow { items[i].ns,items[i].name,items[i].meta.id,
                                           items[i].meta.created_at_ms,start,frame.data.len });
            } else if stream {
                let ev_type = if items[i].deletion_timestamp_ms > 0 { "DELETED" } else { "ADDED" };
                out.append("{\"type\":");
                json::format_string(out,ev_type);
                out.append(",\"object\":");
                k8s_format::format_pod(items[i],out);
                out.append("}\n");
            } else {
                if kept != i { items[kept] = items[i]; }
                kept += 1;
            }
        }
        if stream { kboot_http::resp_bytes(resp,200,"application/json",out[..]); return; }
        if wants_table(req) { k8s_format::format_pods_table(items[..kept],schema::current_rv(db),out); }
        else { k8s_format::format_pod_list(items[..kept],schema::current_rv(db),out); }
        kboot_http::resp_json(resp,200,out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let qerr = enterprise_service::check_namespace_quota(db, ns, "pods");
        if kboot_ddd::is_err(qerr) { reply_err(resp, qerr); return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let proot, perr = json::parse(req.body[..],nodes,buf);
        let spec = json::member(proot,"spec");
        var c = pod_wire::Container { .. };
        if perr.len > 0 || !pod_wire::container(spec,c) {
            reply_err(resp,kboot_ddd::err_validation("spec.containers","invalid or unsupported Pod container")); return;
        }
        let nm = jstr(json::member(proot,"metadata"),"name");
        let rp = jstr(spec,"restartPolicy");
        let ctrs = json::member(spec,"containers");
        assert(ctrs);
        var c0 = ctrs.first;
        var pvc_nm: u8[..63] = ""; var mnt_p: u8[..127] = "";
        let vols = json::member(spec,"volumes");
        if vols && vols.first {
            let cn = jstr(json::member(vols.first,"persistentVolumeClaim"),"claimName");
            if cn.len > 63 { reply_err(resp,kboot_ddd::err_validation("claimName","too long")); return; }
            pvc_nm = cn;
        }
        let mounts = json::member(c0,"volumeMounts");
        if mounts && mounts.first {
            let mp = jstr(mounts.first,"mountPath");
            if mp.len > 127 { reply_err(resp,kboot_ddd::err_validation("mountPath","too long")); return; }
            mnt_p = mp;
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var created = workload_ctx::PodAggregate { .. };
        var meta_labels: u8[>..] = []; var annotations: u8[>..] = [];
        if !api_write::metadata_maps(proot,false,"{}","{}",meta_labels,annotations) {
            reply_err(resp,kboot_ddd::err_validation("metadata","invalid or oversized labels or annotations")); return;
        }
        let err = apiserver_service::cmd_create_pod_ext(
            db, hub, ns, nm, c.image[..], c.command[..], c.args[..], c.env[..], meta_labels[..],
            c.cm[..], c.secret[..], c.port, c.host, rp, "", pvc_nm[..], mnt_p[..], "", "", "", c.security, corr, created, annotations[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_pod(created, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/log", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var pod = workload_ctx::PodAggregate { .. };
        let found, err = apiserver_service::qry_get_pod(db, ns, name, pod);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return; }
        if pod.runtime_container_id.len == 0 {
            reply_err(resp, kboot_ddd::err_validation("pod", "container not yet started in krun"));
            return;
        }
        var logs: u8[>..] = [];
        let lerr = cri_runtime::container_logs(ctx.krun, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..], logs, pod.node_uid[..]);
        if kboot_ddd::is_err(lerr) { reply_err(resp, lerr); return; }
        kboot_http::resp_text(resp, 200, logs[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/exec", req) ||
       kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/exec", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods/exec", id) { return; }
        reply_err(resp,kboot_ddd::err_validation("upgrade","exec requires a WebSocket upgrade"));
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}", req) || kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/pods/{name}", req) || kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/pods/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var pod = workload_ctx::PodAggregate { .. };
        let found, err = apiserver_service::qry_get_pod(db, ns, name, pod);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_pod(pod, out);
        if req.method[..] != "GET" {
            let we = api_write::metadata_update(req,db,hub,apiserver_service::MetaResource.Pods,ns,name,id.subject[..],out[..],
                                                pod.meta,pod.labels_json,pod.annotations_json);
            if kboot_ddd::is_err(we) { reply_err(resp,we); return; }
            out.clear();
            k8s_format::format_pod(pod, out);
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/pods/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var pod = workload_ctx::PodAggregate { .. };
        var uid: u8[>..] = []; var version: u8[>..] = [];
        if !delete_options(req.body[..],uid,version) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
        }
        let err = apiserver_service::cmd_delete_pod(db, hub, ns, name, kboot_ddd::now_ms(), corr, pod, uid[..], version[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_pod(pod, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }

    // 6. Deployments & ReplicaSets (apps/v1)
    if kboot_http::match_route("GET", "/apis/apps/v1/deployments", req) ||
       kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/deployments", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var all_items: workload_ctx::DeploymentAggregate[>..] = [];
        let err = apiserver_service::qry_list_deployments(db, ns, all_items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        var fields: PodField[>..] = [];
        var valid = parse_pod_fields(fsel[..],fields);
        for field in fields {
            if field.key[..] != "metadata.name" && field.key[..] != "metadata.namespace" { valid = false; }
        }
        if !valid {
            reply_err(resp,kboot_ddd::err_validation("fieldSelector","invalid Deployment field selector"));
            return;
        }
        var items: workload_ctx::DeploymentAggregate[>..] = [];
        for i in all_items.len {
            var keep = true;
            for field in fields {
                let actual = if field.key[..] == "metadata.name" { all_items[i].name[..] } else { all_items[i].ns[..] };
                if (actual == field.value[..]) == field.negate { keep = false; }
            }
            if keep { items.push(all_items[i]); }
        }
        var out: u8[>..] = [];
        if watch_requested(req) {
            if follow { frame.kind = "Deployment"; }
            for i in items.len {
                if follow {
                    let start = frame.data.len;
                    k8s_format::format_deployment(items[i],frame.data);
                    frame.rows.push(WatchRow { items[i].ns,items[i].name,items[i].meta.id,0,start,frame.data.len });
                    continue;
                }
                out.append("{\"type\":\"ADDED\",\"object\":");
                k8s_format::format_deployment(items[i], out);
                out.append("}\n");
            }
            kboot_http::resp_bytes(resp, 200, "application/json", out[..]);
            return;
        }
        if wants_table(req) { k8s_format::format_deployments_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_deployment_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/replicasets", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var deps: workload_ctx::DeploymentAggregate[>..] = [];
        let err = apiserver_service::qry_list_deployments(db, ns, deps);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"apps/v1\",\"kind\":\"ReplicaSetList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        for i in deps.len {
            if i > 0 { out.push(','); }
            let d = deps[i];
            out.append("{\"apiVersion\":\"apps/v1\",\"kind\":\"ReplicaSet\",\"metadata\":{\"name\":");
            json::format_string(out, str(d.name[..], "-rs")[..]);
            out.append(",\"namespace\":"); json::format_string(out, d.ns[..]);
            format(out, ",\"ownerReferences\":[{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"name\":");
            json::format_string(out, d.name[..]);
            out.append(",\"uid\":"); json::format_string(out, d.meta.id[..]);
            format(out, "}]},\"spec\":{\"replicas\":", d.replicas, "},\"status\":{\"replicas\":", d.ready_replicas, ",\"readyReplicas\":", d.ready_replicas, ",\"availableReplicas\":", d.ready_replicas, "}}");
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/apis/apps/v1/namespaces/{ns}/deployments", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let meta = json::member(root, "metadata");
        let spec = json::member(root, "spec");
        let nm = jstr(meta,"name");
        let reps = jint(spec,"replicas",1);
        var c = pod_wire::Container { .. };
        if !pod_wire::container(json::member(json::member(spec,"template"),"spec"),c) || c.host > 0 {
            reply_err(resp,kboot_ddd::err_validation("spec.template","invalid or unsupported Deployment container")); return;
        }
        var sk: u8[..63] = "app";
        var sv: u8[..63] = kboot_ddd::clip(nm, 63);

        let ml = json::member(json::member(spec, "selector"), "matchLabels");
        if ml {
            var mf .= ml.first;
            if mf {
                let v, ok = json::as_string(mf);
                if ok && mf.key.len > 0 { sk = kboot_ddd::clip(mf.key, 63); sv = kboot_ddd::clip(v, 63); }
            }
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var created = workload_ctx::DeploymentAggregate { .. };
        let err = apiserver_service::cmd_create_deployment(
            db, hub, ns, nm, reps, c.image[..], c.command[..], c.args[..], c.env[..], c.cm[..], c.secret[..], c.port, sk[..], sv[..], c.security, corr, created,
        );
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_deployment(created, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/scale", req) || kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/scale", req) || kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/deployments/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        var updated = workload_ctx::DeploymentAggregate { .. };
        let found, lookup = apiserver_service::qry_get_deployment(db,ns,name,updated);
        if kboot_ddd::is_err(lookup) { reply_err(resp,lookup); return; }
        if !found { reply_err(resp,kboot_ddd::err_not_found("deployment",name)); return; }
        let identity = api_write::check_identity(req,root,ns,name,updated.meta);
        if kboot_ddd::is_err(identity) { reply_err(resp,identity); return; }
        let spec = json::member(root,"spec");
        if !spec || !api_write::object(spec) || !root {
            reply_err(resp,kboot_ddd::err_validation("spec","expected Deployment spec")); return;
        }
        var top = root.first;
        while top {
            if top.key != "spec" && top.key != "metadata" && top.key != "kind" && top.key != "apiVersion" {
                reply_err(resp,kboot_ddd::err_validation("body","unsupported Deployment field")); return;
            }
            top .= top.next;
        }
        let scale = ends_with(req.path[..],"/scale");
        var entry = spec.first;
        while entry {
            if entry.key != "replicas" && (scale || entry.key != "template") {
                reply_err(resp,kboot_ddd::err_validation("spec","unsupported deployment change")); return;
            }
            entry .= entry.next;
        }
        var reps = updated.replicas;
        let count = json::member(spec,"replicas");
        if count {
            let v, ok = json::as_i64(count);
            if !ok { reply_err(resp,kboot_ddd::err_validation("replicas","integer required")); return; }
            reps = v;
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        // Check if PATCH carries a rolling-update container image change
        var new_img: u8[>..] = [];
        var new_args: u8[>..] = [];
        let tmpl = json::member(spec,"template");
        let inner = json::member(tmpl,"spec");
        let tmpl_ctrs = json::member(inner,"containers");
        if tmpl && (!single_key(tmpl,"spec") || !single_key(inner,"containers")) {
            reply_err(resp,kboot_ddd::err_validation("template","only container image and arguments can change")); return;
        }
        if tmpl_ctrs {
            match tmpl_ctrs.val {
                Arr => {},
                _ => { reply_err(resp,kboot_ddd::err_validation("containers","array required")); return; },
            }
            var tc0 = tmpl_ctrs.first;
            let ci = jstr(tc0,"image");
            var ab: u8[>..] = [];
            if !tc0 || tc0.next || ci.len == 0 ||
               !pod_wire::serialize_str_array(json::member(tc0,"args"),ab) {
                reply_err(resp,kboot_ddd::err_validation("containers","invalid image update")); return;
            }
            var key = tc0.first;
            while key {
                if key.key != "name" && key.key != "image" && key.key != "args" {
                    reply_err(resp,kboot_ddd::err_validation("container","unsupported rollout field")); return;
                }
                key .= key.next;
            }
            new_img.append(ci);
            new_args.append(ab[..]);
        }
        if new_img.len == 0 && (!count || json::member(spec,"template")) {
            reply_err(resp,kboot_ddd::err_validation("spec","replicas or container image required")); return;
        }
        let err = apiserver_service::cmd_change_deployment(db,hub,updated,reps,new_img[..],new_args[..],corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_deployment(updated, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/deployments/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var dep = workload_ctx::DeploymentAggregate { .. };
        let found, err = apiserver_service::qry_get_deployment(db, ns, name, dep);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("deployment", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_deployment(dep, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/apis/apps/v1/namespaces/{ns}/deployments/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var uid: u8[>..] = []; var version: u8[>..] = [];
        if !delete_options(req.body[..],uid,version) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
        }
        let err = apiserver_service::cmd_delete_deployment(db,hub,ns,name,kboot_ddd::now_ms(),corr,uid[..],version[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    // 7. ConfigMaps
    if kboot_http::match_route("GET", "/api/v1/configmaps", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        var items: config_ctx::ConfigMapAggregate[>..] = [];
        let err = apiserver_service::qry_list_configmaps(db, "", items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_configmap_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/configmaps", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var items: config_ctx::ConfigMapAggregate[>..] = [];
        let err = apiserver_service::qry_list_configmaps(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_configmap_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/configmaps", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let qerr = enterprise_service::check_namespace_quota(db, ns, "configmaps");
        if kboot_ddd::is_err(qerr) { reply_err(resp, qerr); return; }
        var pb_json: u8[>..] = [];
        let body_slice = if decode_k8s_pb_to_json(req.body[..], "ConfigMap", pb_json) { pb_json[..] } else { req.body[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(body_slice, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        var nm = jstr(json::member(root, "metadata"), "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        var data_s: u8[>..] = [];
        if !api_write::data_map(root,"",false,false,data_s) {
            reply_err(resp,kboot_ddd::err_validation("data","invalid ConfigMap data")); return;
        }
        let imm = jbool(root,"immutable",false);
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var cm = config_ctx::ConfigMapAggregate { .. };
        let err = apiserver_service::cmd_write_configmap(db, hub, ns, nm, data_s[..], imm, corr, cm);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_configmap(cm, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/configmaps/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var cm = config_ctx::ConfigMapAggregate { .. };
        let found, err = apiserver_service::qry_get_configmap(db, ns, name, cm);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("configmap", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_configmap(cm, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/configmaps/{name}", req) || kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/configmaps/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        var cm = config_ctx::ConfigMapAggregate { .. };
        let found, qe = apiserver_service::qry_get_configmap(db,ns,name,cm);
        if kboot_ddd::is_err(qe) { reply_err(resp,qe); return; }
        if !found { reply_err(resp,kboot_ddd::err_not_found("configmap",name)); return; }
        let pre = api_write::check_identity(req,root,ns,name,cm.meta);
        if kboot_ddd::is_err(pre) { reply_err(resp,pre); return; }
        let merge = req.method[..] == "PATCH";
        var data_s: u8[>..] = [];
        if !api_write::data_map(root,cm.data_json[..],false,merge,data_s) {
            reply_err(resp,kboot_ddd::err_validation("data","invalid ConfigMap data")); return;
        }
        let imm = jbool(root,"immutable",merge && cm.immutable);
        let corr = kboot_ddd::correlation_new("user",id.subject[..],ns);
        let err = apiserver_service::cmd_write_configmap(db,hub,ns,name,data_s[..],imm,corr,cm,true);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_configmap(cm, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/configmaps/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var uid: u8[>..] = []; var version: u8[>..] = [];
        if !delete_options(req.body[..],uid,version) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
        }
        let corr = kboot_ddd::correlation_new("user",id.subject[..],ns);
        let err = apiserver_service::cmd_delete_core(db,hub,apiserver_service::CoreResource.ConfigMaps,ns,name,uid[..],version[..],corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    // 8. Secrets (Encrypted-at-Rest in SQLite!)
    if kboot_http::match_route("GET", "/api/v1/secrets", req) ||
       kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/secrets", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "secrets", id) { return; }
        let ns: const u8[:] = if req.path[..] == "/api/v1/secrets" { "" } else { kboot_http::req_param(req,"ns") };
        var items: apiserver_service::SecretView[>..] = [];
        let err = apiserver_service::qry_list_secrets(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"v1\",\"kind\":\"SecretList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        for i in items.len {
            if i > 0 { out.push(','); }
            k8s_format::format_secret(items[i].secret,items[i].data[..],out);
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/secrets", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "secrets", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let qerr = enterprise_service::check_namespace_quota(db, ns, "secrets");
        if kboot_ddd::is_err(qerr) { reply_err(resp, qerr); return; }
        var pb_json: u8[>..] = [];
        let body_slice = if decode_k8s_pb_to_json(req.body[..], "Secret", pb_json) { pb_json[..] } else { req.body[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(body_slice, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        var nm = jstr(json::member(root, "metadata"), "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        let stype = jstr(root, "type");
        var data_s: u8[>..] = [];
        if !api_write::data_map(root,"",true,false,data_s) {
            reply_err(resp,kboot_ddd::err_validation("data","invalid Secret data")); return;
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var sec = config_ctx::SecretAggregate { .. };
        let err = apiserver_service::cmd_write_secret(db, hub, ns, nm, stype, data_s[..], corr, sec);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_secret(sec, data_s[..], out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/secrets/{name}", req) || kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/secrets/{name}", req) || kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/secrets/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "secrets", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var sec = config_ctx::SecretAggregate { .. };
        var pt: u8[>..] = [];
        let found, err = apiserver_service::qry_get_secret_decrypted(db, ns, name, sec, pt);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("secret", name)); return; }
        if req.method[..] != "GET" {
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let root, perr = json::parse(req.body[..],nodes,buf);
            if perr.len > 0 { reply_err(resp,kboot_ddd::err_validation("body",perr)); return; }
            let pre = api_write::check_identity(req,root,ns,name,sec.meta);
            if kboot_ddd::is_err(pre) { reply_err(resp,pre); return; }
            var data: u8[>..] = [];
            let kind = jstr(root,"type");
            if !api_write::data_map(root,pt[..],true,req.method[..]=="PATCH",data) {
                reply_err(resp,kboot_ddd::err_validation("data","invalid Secret data or unsupported immutable field")); return;
            }
            let corr = kboot_ddd::correlation_new("user",id.subject[..],ns);
            let we = apiserver_service::cmd_write_secret(db,hub,ns,name,if kind.len > 0 { kind } else { sec.secret_type[..] },data[..],corr,sec,true);
            if kboot_ddd::is_err(we) { reply_err(resp,we); return; }
            pt.clear(); pt.append(data[..]);
        }
        var out: u8[>..] = [];
        k8s_format::format_secret(sec, pt[..], out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/secrets/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "secrets", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var uid: u8[>..] = []; var version: u8[>..] = [];
        if !delete_options(req.body[..],uid,version) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
        }
        let corr = kboot_ddd::correlation_new("user",id.subject[..],ns);
        let err = apiserver_service::cmd_delete_core(db,hub,apiserver_service::CoreResource.Secrets,ns,name,uid[..],version[..],corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    // 9. Services & Endpoints
    if kboot_http::match_route("GET", "/api/v1/services", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services", id) { return; }
        var items: config_ctx::ServiceAggregate[>..] = [];
        let err = apiserver_service::qry_list_services(db, "", items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_services_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_service_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/services", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var items: config_ctx::ServiceAggregate[>..] = [];
        let err = apiserver_service::qry_list_services(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_services_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_service_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/services/{name}/proxy", req) || kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/services/{name}/proxy/{subpath}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let raw_name = kboot_http::req_param(req, "name");
        let sub = kboot_http::req_param(req, "subpath");
        let col = find(raw_name, ":");
        let svc_name = if col > 0 { raw_name[..col] } else { raw_name };
        var pod_ip: u8[>..] = [];
        var pod_port: i32 = 80;
        let ufd = net_services::connect_service(ctx.krun,db,ns,svc_name,kboot_ddd::now_ms(),pod_ip,pod_port);
        if ufd == -2 {
            reply_err(resp, kboot_ddd::err_not_found("endpoints", svc_name));
            return;
        }
        if ufd <= 0 {
            reply_err(resp, kboot_ddd::err_infra("service_proxy", "backend pod connection failed"));
            return;
        }
        defer net::close(ufd);
        let _ = net::set_timeout(ufd, 3000, 3000);
        var ureq: u8[>..] = [];
        format(ureq, "GET /", sub, " HTTP/1.1\r\nHost: ", pod_ip[..], ":", pod_port, "\r\nConnection: close\r\n\r\n");
        let _ = net::write_all(ufd, ureq[..]);
        var uraw: u8[>..] = [];
        for _ in 32 {
            let n = net::read(ufd, uraw, 16384);
            if n <= 0 { break; }
        }
        let sep = find(uraw[..], "\r\n\r\n");
        if sep >= 0 {
            kboot_http::resp_bytes(resp, 200, "text/plain", uraw[sep + 4..]);
        } else {
            kboot_http::resp_bytes(resp, 200, "text/plain", uraw[..]);
        }
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/services/{name}", req) || kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/services/{name}", req) || kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/services/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var svc = config_ctx::ServiceAggregate { .. };
        let found, err = apiserver_service::qry_get_service(db, ns, name, svc);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("service", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_service(svc, out);
        if req.method[..] != "GET" {
            let we = api_write::metadata_update(req,db,hub,apiserver_service::MetaResource.Services,ns,name,id.subject[..],out[..],
                                                svc.meta,svc.labels_json,svc.annotations_json);
            if kboot_ddd::is_err(we) { reply_err(resp,we); return; }
            out.clear();
            k8s_format::format_service(svc, out);
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/services/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var uid: u8[>..] = []; var version: u8[>..] = [];
        if !delete_options(req.body[..],uid,version) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
        }
        let corr = kboot_ddd::correlation_new("user",id.subject[..],ns);
        let err = apiserver_service::cmd_delete_core(db,hub,apiserver_service::CoreResource.Services,ns,name,uid[..],version[..],corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/services", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let nm = jstr(json::member(root,"metadata"),"name");
        let spec = json::member(root,"spec");
        let stype = jstr(spec,"type");
        if (json::member(spec,"type") && stype.len == 0) || json::member(spec,"clusterIP") {
            reply_err(resp,kboot_ddd::err_validation("spec","expected a Service type and automatic ClusterIP allocation")); return;
        }
        let ports = json::member(spec,"ports");
        guard ports else { reply_err(resp,kboot_ddd::err_validation("ports","one TCP port required")); return; }
        match ports.val { Arr => {}, _ => { reply_err(resp,kboot_ddd::err_validation("ports","expected an array")); return; }, }
        let pf = ports.first;
        guard pf else { reply_err(resp,kboot_ddd::err_validation("ports","one TCP port required")); return; }
        if pf.next || (json::member(pf,"protocol") && jstr(pf,"protocol") != "TCP") {
            reply_err(resp,kboot_ddd::err_validation("ports","only one TCP port supported")); return;
        }
        let port = jint(pf,"port",0);
        let nport = jint(pf,"nodePort",if json::member(pf,"nodePort") { -1 } else { 0 });
        let pn = jstr(pf,"name");
        if pn.len > 31 { reply_err(resp,kboot_ddd::err_validation("name","port name too long")); return; }
        var pname: u8[..31] = kboot_ddd::clip(pn,31);
        var named_tp = false;
        var tport = port;
        let tp_node = json::member(pf,"targetPort");
        if tp_node {
            let numeric, valid = json::as_i64(tp_node);
            if valid { tport = numeric; } else {
                let target, ok = json::as_string(tp_node);
                if !ok || target.len == 0 || target.len > 31 {
                    reply_err(resp,kboot_ddd::err_validation("targetPort","expected port number or name")); return;
                }
                named_tp = true;
                if pname.len == 0 { pname = kboot_ddd::clip(target,31); }
            }
        }
        var sk: u8[..63] = "app";
        var sv: u8[..63] = kboot_ddd::clip(nm, 63);
        let sel = json::member(spec, "selector");
        if sel {
            var sf .= sel.first;
            if sf {
                let v, ok = json::as_string(sf);
                if ok && sf.key.len > 0 { sk = kboot_ddd::clip(sf.key, 63); sv = kboot_ddd::clip(v, 63); }
            }
        }
        // Resolve named targetPort (e.g. `targetPort: http`) against matching DaemonSet/Deployment containerPort
        if named_tp {
            var dss: enterprise_ctx::DaemonSetAggregate[>..] = [];
            let read_err = enterprise_service::qry_list_daemonsets(db, ns, dss);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return; }
            for i in dss.len {
                if dss[i].selector_key[..] == sk[..] && dss[i].selector_val[..] == sv[..] && dss[i].container_port > 0 {
                    tport = dss[i].container_port; break;
                }
            }
            var deps: workload_ctx::DeploymentAggregate[>..] = [];
            let _ = apiserver_service::qry_list_deployments(db, ns, deps);
            for i in deps.len {
                if deps[i].selector_key[..] == sk[..] && deps[i].selector_val[..] == sv[..] && deps[i].container_port > 0 {
                    tport = deps[i].container_port; break;
                }
            }
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var created = config_ctx::ServiceAggregate { .. };
        var meta_labels: u8[>..] = []; var annotations: u8[>..] = [];
        if !api_write::metadata_maps(root,false,"{}","{}",meta_labels,annotations) {
            reply_err(resp,kboot_ddd::err_validation("metadata","invalid or oversized labels or annotations")); return;
        }
        let err = apiserver_service::cmd_create_service_ext(db, hub, ns, nm, stype, port, tport, nport, pname[..], sk[..], sv[..], corr, created,meta_labels[..],annotations[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_service(created, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/endpoints", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "endpoints", id) { return; }
        var addresses: u8[>..] = [];
        var items: apiserver_service::EndpointRecord[>..] = [];
        let err = apiserver_service::qry_list_endpoints(db, "", items, addresses);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        endpoint_view::format_endpoints_list(items[..], addresses[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/endpoints", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "endpoints", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var addresses: u8[>..] = [];
        var items: apiserver_service::EndpointRecord[>..] = [];
        let err = apiserver_service::qry_list_endpoints(db, ns, items, addresses);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        endpoint_view::format_endpoints_list(items[..], addresses[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/endpoints/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "endpoints", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var addresses: u8[>..] = [];
        var items: apiserver_service::EndpointRecord[>..] = [];
        let err = apiserver_service::qry_list_endpoints(db, ns, items, addresses);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        for i in items.len {
            if items[i].name[..] == name {
                var out: u8[>..] = [];
                endpoint_view::format_endpoints(items[i], addresses[..], out);
                kboot_http::resp_json(resp, 200, out[..]);
                return;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("endpoints", name));
        return;
    }

    // 10. Enterprise routes (DaemonSet, Job, CronJob, PVC, Ingress, SA/TokenRequest, RBAC, Quota, Events, CRDs, Agent Status)
    if kboot_http::match_route("POST","/api/v1/namespaces/{ns}/pods/{name}/environment",req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx,db,req,resp,"pods/environment",id) { return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, err = json::parse(req.body[..],nodes,buf);
        var cm: u8[>..] = []; var sec: u8[>..] = [];
        let allowed = tls && err.len == 0 && id.node_name[..] == jstr(root,"nodeName") &&
            apiserver_service::qry_pod_environment(db,kboot_http::req_param(req,"ns"),
                kboot_http::req_param(req,"name"),jstr(root,"uid"),id.node_name[..],
                jint(root,"expectedVersion",0),cm,sec,id.node_uid[..]);
        auth_middleware::write_audit_event(ctx.audit_log_path[..],id,req.method[..],req.path[..],
            "pods/environment",if allowed { 200 } else { 403 });
        if !allowed { reply_auth_err(resp,403,"environment unavailable"); return; }
        var out: u8[>..] = [];
        format(out,"{\"configMap\":",cm[..],",\"secret\":",sec[..],"}");
        kboot_http::resp_json(resp,200,out[..]);
        kboot_http::resp_set_header(resp,"Cache-Control","no-store");
        return;
    }
    if enterprise_router::dispatch_enterprise(db, hub, ctx.admin_token[..], ctx.jwt_secret[..], ctx.tls_internal_secret[..], ctx.audit_log_path[..], req, resp) {
        return;
    }

    var nf: u8[>..] = [];
    k8s_format::format_k8s_status(404, "NotFound", req.path[..], nf);
    kboot_http::resp_json(resp, 404, nf[..]);
}
