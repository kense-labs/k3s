// Interfaces Layer: Kubernetes API Server HTTP/1.1 Router powered by KBoot HTTP

namespace k8s_router;

import std;
import src.application.endpoint_view;
import net;
import json;
import base64;
import src.infrastructure.pod_wire;
import src.infrastructure.tls_pki;
import src.infrastructure.yaml_parser;
import kboot_auth;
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
import src.infrastructure.raft_cluster;
import src.infrastructure.node_relay;
import src.application.apiserver_service;
import src.application.enterprise_service;
import src.application.scheduler_service;
import src.application.controller_service;
import src.domain.runtime_ctx;
import src.application.kubelet_service;
import src.application.agent_service;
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
    cluster_cidr6: u8[..63] = "",
    service_cidr6: u8[..63] = "",
    disable_controller_manager: bool = false,
    disable_scheduler: bool = false,
    disable_agent: bool = false,
    disable_apiserver: bool = false,
    disabled_components: u8[..255] = "",
    data_dir: u8[..255] = "",
    ca_cert_path: u8[..255] = "",
    relay_secret: u8[..63] = "",
    local_kubelet_port: i32 = 0,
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

fn selector_set_contains(list: const u8[:], val: const u8[:]) -> bool {
    var p: i64 = 0;
    while p < list.len {
        var e = p;
        while e < list.len && list[e] != ',' { e += 1; }
        if trim(list[p..e]) == val { return true; }
        p = e + 1;
    }
    return false;
}

fn matches_label_selector(labels_json: const u8[:], sel: const u8[:]) -> bool {
    if sel.len == 0 { return true; }
    var pos: i64 = 0;
    while pos < sel.len {
        var comma = pos;
        var depth: i64 = 0;
        while comma < sel.len {
            if sel[comma] == '(' { depth += 1; }
            else if sel[comma] == ')' && depth > 0 { depth -= 1; }
            else if sel[comma] == ',' && depth == 0 { break; }
            comma += 1;
        }
        let term = trim(sel[pos..comma]);
        pos = comma + 1;
        if term.len == 0 { continue; }
        var neg = false;
        var is_set = false;
        var is_not_exists = false;
        var k = term[..0];
        var v = term[..0];
        var has_val = false;
        let notin_i = find(term, " notin ");
        let in_i = find(term, " in ");
        let neq = find(term, "!=");
        if notin_i > 0 {
            neg = true; is_set = true; has_val = true;
            k = trim(term[..notin_i]);
            let rest = trim(term[notin_i + 7..]);
            v = if rest.len >= 2 && rest[0] == '(' && rest[rest.len - 1] == ')' { rest[1..rest.len - 1] } else { rest };
        } else if in_i > 0 {
            is_set = true; has_val = true;
            k = trim(term[..in_i]);
            let rest = trim(term[in_i + 4..]);
            v = if rest.len >= 2 && rest[0] == '(' && rest[rest.len - 1] == ')' { rest[1..rest.len - 1] } else { rest };
        } else if neq > 0 {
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
            } else if term[0] == '!' {
                is_not_exists = true;
                k = trim(term[1..]);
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
                    if !has_val || (if is_set { selector_set_contains(v, mv) } else { mv == v }) {
                        matched_val = true;
                    }
                }
            }
        }
        if is_not_exists {
            if found_key { return false; }
        } else if neg {
            if found_key && matched_val { return false; }
        } else {
            if !found_key || !matched_val { return false; }
        }
    }
    return true;
}

fn paginate_bounds(query: const u8[:], total: i64, start_out: i64&, end_out: i64&, next_cont: u8[>..]&) -> bool {
    start_out = 0; end_out = total; next_cont.clear();
    var c_s: u8[>..] = []; var l_s: u8[>..] = [];
    if query_param(query, "continue", c_s) && c_s.len > 0 {
        let off, ok = parse_int(c_s[..]);
        if !ok || off < 0 { return false; }
        start_out = if off < total { off } else { total };
    }
    if query_param(query, "limit", l_s) && l_s.len > 0 {
        let lim, ok = parse_int(l_s[..]);
        if !ok || lim <= 0 { return false; }
        if start_out + lim < total {
            end_out = start_out + lim;
            format(next_cont, end_out);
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

fn single_key(obj: json::Node?, key: const u8[:]) -> bool {
    if !obj { return false; }
    var entry = obj.first;
    return entry && !entry.next && entry.key == key;
}

fn pb_review(raw: const u8[:], ns: u8[>..]&, verb: u8[>..]&, resource: u8[>..]&, sub: u8[>..]&) -> bool {
    var review: u8[>..] = []; var spec: u8[>..] = []; var attrs: u8[>..] = [];
    return api_write::pb_part(raw,2,review) && api_write::pb_part(review[..],2,spec) && api_write::pb_part(spec[..],1,attrs) &&
           api_write::pb_part(attrs[..],1,ns) && api_write::pb_part(attrs[..],2,verb) &&
           api_write::pb_part(attrs[..],5,resource) && api_write::pb_part(attrs[..],6,sub);
}

// Objects are published only after the entire message and all selected map
// entries have passed the same bounded wire checks as the CRI client.
fn pb_map_entry(entry: const u8[:], encoded: bool, out: u8[>..]&) -> bool {
    var key: u8[>..] = []; var value: u8[>..] = [];
    if !api_write::pb_part(entry,1,key) || key.len == 0 || !api_write::pb_part(entry,2,value) { return false; }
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
    if !api_write::pb_part(raw[4..],1,header) || !api_write::pb_part(header[..],1,version) || version[..] != "v1" ||
       !api_write::pb_part(header[..],2,actual) || actual[..] != kind || !api_write::pb_part(raw[4..],2,payload) ||
       !api_write::pb_part(payload[..],1,meta) || !api_write::pb_part(meta[..],1,name) || name.len == 0 { return false; }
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
        if !api_write::pb_part(payload[..],3,stype) { return false; }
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
    let is_leader = raft_cluster::is_leader_or_standalone(ctx.data_dir[..]);
    let c_ops = if !is_leader || ctx.disable_controller_manager { 0 } else { controller_service::reconcile_controllers_ext(db, hub, ctx.storage_dir[..], now_ms) };
    let s_ops = if !is_leader || ctx.disable_scheduler { 0 } else { scheduler_service::schedule_pending_pods_local(db, hub, ctx.node_name[..], now_ms) };
    var live: runtime_ctx::RuntimeIdentity[>..] = [];
    var k_ops: i64 = 0;
    if !ctx.disable_agent && is_leader {
        k_ops = kubelet_service::sync_observed(db, ctx.krun, hub, ctx.node_name[..], ctx.node_ip[..], now_ms, live, ctx.local_kubelet_port);
    }
    if is_leader && ctx.cluster_cidr6.len > 0 {
        var pods: workload_ctx::PodAggregate[>..] = [];
        if !kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "", pods)) {
            for i in pods.len {
                if pods[i].pod_ip.len > 0 && pods[i].pod_ip6.len == 0 {
                    var oct: u8[4] = [0; 4];
                    if tls_pki::parse_ipv4(pods[i].pod_ip[..], oct[..]) {
                        let hid: i64 = (((oct[2] as i64) << 8) | oct[3]);
                        var ip6: u8[>..] = [];
                        if net_services::derive_ipv6_from_cidr(ctx.cluster_cidr6[..], if hid > 0 { hid } else { i + 1 }, ip6) {
                            apiserver_service::cmd_set_pod_ip6(db, pods[i].meta.id[..], ip6[..]);
                        }
                    }
                }
            }
        }
    }
    let e_ops = if !is_leader || ctx.disable_controller_manager { 0 } else { controller_service::reconcile_endpoints(db, now_ms) };
    if is_leader && !ctx.disable_controller_manager {
        controller_service::project_runtime(db, ctx.storage_dir[..], now_ms, live[..]);
    }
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
    if ctx.data_dir.len > 0 && raft_cluster::handle_raft_rpc(db, ctx.data_dir[..], ctx.ca_cert_path[..], req, resp) {
        return false;
    }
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
    if kboot_http::match_route("GET", "/apis/metrics.k8s.io/v1beta1", req) {
        var out: u8[>..] = [];
        k8s_format::format_metrics_v1beta1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/autoscaling/v2", req) {
        var out: u8[>..] = [];
        k8s_format::format_autoscaling_v2_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/policy/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_policy_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/discovery.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_discovery_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/coordination.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_coordination_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/scheduling.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_scheduling_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/apiregistration.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_apiregistration_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/node.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_node_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/admissionregistration.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_admissionreg_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/_k3s/images/gc", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        var pods: workload_ctx::PodAggregate[>..] = [];
        let _ = apiserver_service::qry_list_pods(db, "", pods, "");
        var in_use: u8[>..] = [];
        in_use.push('|');
        for i in pods.len {
            if pods[i].image.len > 0 { format(in_use, pods[i].image[..], "|"); }
        }
        var removed: i64 = 0;
        let gerr = cri_runtime::gc_unused_images(ctx.krun, in_use[..], removed);
        if kboot_ddd::is_err(gerr) { reply_err(resp, gerr); return; }
        var out: u8[>..] = [];
        format(out, "{\"ok\":true,\"removed\":", removed, "}");
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/db/info", req) {
        var authed = false;
        let ah = kboot_http::req_header(req, "Authorization");
        if starts_with(ah, "Basic ") && ctx.admin_token.len > 0 {
            var dec: u8[>..] = [];
            if base64::decode(dec, trim(ah[6..])) {
                let expect = str("server:", ctx.admin_token[..]);
                if dec[..] == expect[..] { authed = true; }
            }
        }
        if !authed {
            var id = auth_middleware::AuthIdentity { .. };
            if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        }
        var members: enterprise_service::ClusterMemberRecord[>..] = [];
        let _ = enterprise_service::qry_list_cluster_members(db, members);
        var out: u8[>..] = [];
        k8s_format::format_cluster_members_info(members[..], out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if ctx.disable_apiserver {
        var st: u8[>..] = [];
        k8s_format::format_k8s_status(503, "ServiceUnavailable", "apiserver disabled on this datastore-only server", st);
        kboot_http::resp_json(resp, 503, st[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/metrics.k8s.io/v1beta1/nodes", req) ||
       kboot_http::match_route("GET", "/apis/metrics.k8s.io/v1beta1/nodes/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        let single_name = kboot_http::req_param(req, "name");
        var nodes: cluster_ctx::NodeAggregate[>..] = [];
        let nerr = apiserver_service::qry_list_nodes(db, nodes);
        if kboot_ddd::is_err(nerr) { reply_err(resp, nerr); return; }
        var pods: workload_ctx::PodAggregate[>..] = [];
        let _ = apiserver_service::qry_list_pods(db, "", pods);
        let ts = kboot_ddd::now_ms();
        if single_name.len > 0 {
            for i in nodes.len {
                if nodes[i].name[..] == single_name {
                    var total_cpu: i64 = 0; var total_mem: i64 = 0;
                    for j in pods.len {
                        if pods[j].node_name[..] == single_name && pods[j].phase[..] == "Running" && pods[j].runtime_container_id.len > 0 {
                            var c_ns: i64 = 0; var m_b: i64 = 0;
                            if cri_runtime::container_stats(ctx.krun, pods[j].runtime_container_id[..], c_ns, m_b) {
                                total_cpu += c_ns; total_mem += m_b;
                            }
                        }
                    }
                    var out: u8[>..] = [];
                    k8s_format::format_node_metrics(nodes[i], total_cpu, total_mem, ts, out);
                    kboot_http::resp_json(resp, 200, out[..]);
                    return;
                }
            }
            reply_err(resp, kboot_ddd::err_not_found("nodemetrics", single_name));
            return;
        }
        var out: u8[>..] = [];
        out.append("{\"kind\":\"NodeMetricsList\",\"apiVersion\":\"metrics.k8s.io/v1beta1\",\"metadata\":{},\"items\":[");
        for i in nodes.len {
            if i > 0 { out.push(','); }
            var total_cpu: i64 = 0; var total_mem: i64 = 0;
            for j in pods.len {
                if pods[j].node_name[..] == nodes[i].name[..] && pods[j].phase[..] == "Running" && pods[j].runtime_container_id.len > 0 {
                    var c_ns: i64 = 0; var m_b: i64 = 0;
                    if cri_runtime::container_stats(ctx.krun, pods[j].runtime_container_id[..], c_ns, m_b) {
                        total_cpu += c_ns; total_mem += m_b;
                    }
                }
            }
            k8s_format::format_node_metrics(nodes[i], total_cpu, total_mem, ts, out);
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/metrics.k8s.io/v1beta1/pods", req) ||
       kboot_http::match_route("GET", "/apis/metrics.k8s.io/v1beta1/namespaces/{ns}/pods", req) ||
       kboot_http::match_route("GET", "/apis/metrics.k8s.io/v1beta1/namespaces/{ns}/pods/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ts = kboot_ddd::now_ms();
        if name.len > 0 {
            var pod = workload_ctx::PodAggregate { .. };
            let found, perr = apiserver_service::qry_get_pod(db, ns, name, pod);
            if kboot_ddd::is_err(perr) { reply_err(resp, perr); return; }
            if !found || pod.phase[..] != "Running" {
                reply_err(resp, kboot_ddd::err_not_found("podmetrics", name));
                return;
            }
            var c_ns: i64 = 0; var m_b: i64 = 0;
            let _ = cri_runtime::container_stats(ctx.krun, pod.runtime_container_id[..], c_ns, m_b);
            var out: u8[>..] = [];
            k8s_format::format_pod_metrics(pod, c_ns, m_b, ts, out);
            kboot_http::resp_json(resp, 200, out[..]);
            return;
        }
        var pods: workload_ctx::PodAggregate[>..] = [];
        let perr = apiserver_service::qry_list_pods(db, ns, pods);
        if kboot_ddd::is_err(perr) { reply_err(resp, perr); return; }
        var out: u8[>..] = [];
        out.append("{\"kind\":\"PodMetricsList\",\"apiVersion\":\"metrics.k8s.io/v1beta1\",\"metadata\":{},\"items\":[");
        var first = true;
        for i in pods.len {
            if pods[i].phase[..] != "Running" { continue; }
            if !first { out.push(','); }
            first = false;
            var c_ns: i64 = 0; var m_b: i64 = 0;
            let _ = cri_runtime::container_stats(ctx.krun, pods[i].runtime_container_id[..], c_ns, m_b);
            k8s_format::format_pod_metrics(pods[i], c_ns, m_b, ts, out);
        }
        out.append("]}");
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
        out.append(",\"pvc_delete_preconditions\":true,\"krun_alive\":");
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
        if !api_write::delete_options(req.body[..],uid,version) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
        }
        let err = apiserver_service::cmd_delete_namespace(db, hub, name, corr, uid[..], version[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    if kboot_http::match_route("GET", "/_k3s/overlay/topology", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let now = kboot_ddd::now_ms();
        var out: u8[>..] = [];
        out.append("{\"pods\":[");
        let pst, perr = kboot_orm::db_prepare(db, "SELECT p.id,p.pod_ip,p.container_port,p.runtime_container_id,p.node_name,p.node_uid,n.internal_ip,n.kubelet_port FROM k3s_pods p JOIN k3s_nodes n ON n.id=p.node_uid AND n.name=p.node_name WHERE p.phase='Running' AND p.deletion_timestamp_ms=0 AND p.pod_ip!='' AND n.ready=1 AND n.lease_expires_at_ms>=? ORDER BY p.pod_ip");
        if !kboot_ddd::is_err(perr) {
            let _ = kboot_orm::sqlite_bind_int(pst, 1, now);
            var first_p = true;
            var uid: u8[>..] = []; var pip: u8[>..] = []; var cid: u8[>..] = [];
            var nd: u8[>..] = []; var nuid: u8[>..] = []; var nip: u8[>..] = [];
            while kboot_orm::sqlite_step(pst) == kboot_orm::SQLITE_ROW {
                uid.clear(); pip.clear(); cid.clear(); nd.clear(); nuid.clear(); nip.clear();
                let _ = kboot_orm::sqlite_col_text(pst, 0, uid);
                let _ = kboot_orm::sqlite_col_text(pst, 1, pip);
                let cport = kboot_orm::sqlite_col_int(pst, 2);
                let _ = kboot_orm::sqlite_col_text(pst, 3, cid);
                let _ = kboot_orm::sqlite_col_text(pst, 4, nd);
                let _ = kboot_orm::sqlite_col_text(pst, 5, nuid);
                let _ = kboot_orm::sqlite_col_text(pst, 6, nip);
                let kport = kboot_orm::sqlite_col_int(pst, 7);
                if !first_p { out.push(','); }
                first_p = false;
                out.append("{\"uid\":"); json::format_string(out, uid[..]);
                out.append(",\"ip\":"); json::format_string(out, pip[..]);
                format(out, ",\"port\":", if cport > 0 { cport } else { 80 }, ",\"cid\":");
                json::format_string(out, cid[..]);
                out.append(",\"node\":"); json::format_string(out, nd[..]);
                out.append(",\"nodeUid\":"); json::format_string(out, nuid[..]);
                out.append(",\"nodeIp\":"); json::format_string(out, nip[..]);
                format(out, ",\"kubeletPort\":", kport, "}");
            }
            kboot_orm::sqlite_finalize(pst);
        }
        out.append("],\"services\":[");
        let sst, serr = kboot_orm::db_prepare(db, "SELECT s.namespace,s.name,s.cluster_slot,s.port,e.port,e.addresses_json FROM k3s_services s JOIN k3s_endpoints e ON e.namespace=s.namespace AND e.name=s.name WHERE s.service_type!='ExternalName' AND s.cluster_slot>0 ORDER BY s.cluster_slot");
        if !kboot_ddd::is_err(serr) {
            var first_s = true;
            var sns: u8[>..] = []; var snm: u8[>..] = []; var cip: u8[>..] = []; var addrs: u8[>..] = [];
            while kboot_orm::sqlite_step(sst) == kboot_orm::SQLITE_ROW {
                sns.clear(); snm.clear(); cip.clear(); addrs.clear();
                let _ = kboot_orm::sqlite_col_text(sst, 0, sns);
                let _ = kboot_orm::sqlite_col_text(sst, 1, snm);
                let cslot = kboot_orm::sqlite_col_int(sst, 2);
                let sport = kboot_orm::sqlite_col_int(sst, 3);
                let tport = kboot_orm::sqlite_col_int(sst, 4);
                let _ = kboot_orm::sqlite_col_text(sst, 5, addrs);
                if (sns[..] == "kube-system" && snm[..] == "kube-dns") || !config_ctx::cluster_ip_for_slot(cslot, cip) { continue; }
                if addrs.len < 4 { continue; }
                if !first_s { out.push(','); }
                first_s = false;
                out.append("{\"clusterIP\":"); json::format_string(out, cip[..]);
                format(out, ",\"port\":", sport, ",\"targetPort\":", tport, ",\"endpoints\":", addrs[..], "}");
            }
            kboot_orm::sqlite_finalize(sst);
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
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
        let kport = jint(root, "kubeletPort", 0);
        let ip6 = jstr(root, "ip6");
        let req_cidr = jstr(root, "podCIDR");
        let corr = kboot_ddd::correlation_new("agent", id.subject[..], "cluster");
        var nd = cluster_ctx::NodeAggregate { .. };
        let err = apiserver_service::cmd_register_or_renew_node(
            db, hub, nm, ip,
            rtver,
            arch, lease_ms, kboot_ddd::now_ms(), corr, nd, ready_ok && ready, id.worker_grant[..], kport, ip6, req_cidr,
        );
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_node(nd, out);
        if ctx.relay_secret.len > 0 && kboot_http::req_header(req, "X-Agent-Relay") == "1" && out.len > 1 && out[out.len - 1] == '}' {
            out.pop();
            out.append(",\"relaySecret\":");
            json::format_string(out, ctx.relay_secret[..]);
            out.push('}');
        }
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
            if !api_write::delete_options(req.body[..],uid,version) {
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
    if kboot_http::match_route("POST", "/apis/storage.k8s.io/v1/storageclasses", req) ||
       kboot_http::match_route("PUT", "/apis/storage.k8s.io/v1/storageclasses/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/storage.k8s.io/v1/storageclasses/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "storageclasses", id) { return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let meta = json::member(root, "metadata");
        let p_nm = kboot_http::req_param(req, "name");
        let nm: const u8[:] = if p_nm.len > 0 { p_nm } else { jstr(meta, "name") };
        let prov = jstr(root, "provisioner");
        let rp = jstr(root, "reclaimPolicy");
        let bm = jstr(root, "volumeBindingMode");
        let anns = json::member(meta, "annotations");
        let is_def = jstr(anns, "storageclass.kubernetes.io/is-default-class") == "true";
        var item = enterprise_service::StorageClassRecord { .. };
        let err = enterprise_service::cmd_upsert_storage_class(db, nm, prov, rp, bm, is_def, item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_storage_class(item, out);
        kboot_http::resp_json(resp, if req.method[..] == "POST" { 201 } else { 200 }, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/apis/storage.k8s.io/v1/storageclasses/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "storageclasses", id) { return; }
        let name = kboot_http::req_param(req, "name");
        let err = enterprise_service::cmd_delete_storage_class(db, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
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
        if stream {
            var sie: u8[>..] = []; var bmk: u8[>..] = [];
            if !follow && query_param(req.query[..], "sendInitialEvents", sie) && sie[..] == "true" &&
               query_param(req.query[..], "allowWatchBookmarks", bmk) && bmk[..] == "true" {
                format(out, "{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"resourceVersion\":\"",
                       schema::current_rv(db), "\",\"annotations\":{\"k8s.io/initial-events-end\":\"true\"}}}}\n");
            }
            kboot_http::resp_bytes(resp,200,"application/json",out[..]); return;
        }
        var p_start: i64 = 0; var p_end: i64 = kept; var next_cont: u8[>..] = [];
        if !paginate_bounds(req.query[..], kept, p_start, p_end, next_cont) {
            reply_err(resp, kboot_ddd::err_validation("limit", "invalid limit or continue token")); return;
        }
        if wants_table(req) { k8s_format::format_pods_table(items[p_start..p_end],schema::current_rv(db),out); }
        else { k8s_format::format_pod_list(items[p_start..p_end],schema::current_rv(db),out,next_cont[..]); }
        kboot_http::resp_json(resp,200,out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let qerr = enterprise_service::check_namespace_quota(db, ns, "pods");
        if kboot_ddd::is_err(qerr) { reply_err(resp, qerr); return; }
        var adm_body: u8[>..] = [];
        let aerr = enterprise_router::evaluate_admission_webhooks(db, ctx.ca_cert_path[..], "pods", ns, req.body[..], adm_body);
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let proot, perr = json::parse(adm_body[..],nodes,buf);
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
        let cname = if json::member(c0,"name") { jstr(c0,"name") } else { "main" };
        if !cluster_ctx::dns_label_valid(cname) {
            reply_err(resp,kboot_ddd::err_validation("spec.containers.name","invalid container name")); return;
        }
        var pvc_nm: u8[..63] = ""; var mnt_p: u8[..127] = "";
        let vols = json::member(spec,"volumes");
        if vols && vols.first {
            let cn = jstr(json::member(vols.first,"persistentVolumeClaim"),"claimName");
            if cn.len > 63 { reply_err(resp,kboot_ddd::err_validation("claimName","too long")); return; }
            pvc_nm = cn;
        }
        let mounts = json::member(c0,"volumeMounts");
        if pvc_nm.len > 0 && mounts && mounts.first {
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
        let req_node = jstr(spec, "nodeName");
        var req_node_uid: u8[..63] = "";
        if req_node.len > 0 {
            var target_nd = cluster_ctx::NodeAggregate { .. };
            let f_nd, nd_err = apiserver_service::qry_get_node(db, req_node, target_nd);
            if kboot_ddd::is_err(nd_err) { reply_err(resp, nd_err); return; }
            if !f_nd { reply_err(resp, kboot_ddd::err_not_found("node", req_node)); return; }
            req_node_uid = target_nd.meta.id;
        }
        let err = apiserver_service::cmd_create_pod_ext(
            db, hub, ns, nm, c.image[..], c.command[..], c.args[..], c.env[..], meta_labels[..],
            c.cm[..], c.secret[..], c.port, c.host, rp, "", pvc_nm[..], mnt_p[..], "", "", req_node, c.security, corr, created, c.extra[..], annotations[..], req_node_uid[..], 0, cname);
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
        var target_cid: u8[>..] = [];
        var cname_q: u8[>..] = [];
        if query_param(req.query[..], "container", cname_q) && cname_q.len > 0 && cname_q[..] != pod.container_name[..] {
            if !cri_runtime::find_pod_container_id(ctx.krun, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], cname_q[..], target_cid) {
                reply_err(resp, kboot_ddd::err_not_found("container", cname_q[..]));
                return;
            }
        } else {
            target_cid.append(pod.runtime_container_id[..]);
        }
        var logs: u8[>..] = [];
        var lerr = kboot_ddd::ok_err();
        var follow_q: u8[>..] = [];
        let want_follow = query_param(req.query[..], "follow", follow_q) && follow_q[..] == "true";
        let max_polls: i64 = if want_follow { 4 } else { 1 };
        for poll_i in max_polls {
            logs.clear();
            if pod.node_name.len > 0 && pod.node_name[..] != ctx.node_name[..] && ctx.relay_secret.len > 0 {
                var rnode = cluster_ctx::NodeAggregate { .. };
                let nf, nerr = apiserver_service::qry_get_node(db, pod.node_name[..], rnode);
                if !kboot_ddd::is_err(nerr) && nf && rnode.kubelet_port > 0 {
                    lerr = node_relay::remote_container_logs(
                        rnode.internal_ip[..], rnode.kubelet_port as! i32, ctx.relay_secret[..],
                        target_cid[..], pod.meta.id[..], pod.node_name[..], pod.node_uid[..], logs,
                    );
                    if kboot_ddd::is_err(lerr) {
                        write_stderr(str("k3s remote_logs ", pod.name[..], " on ", pod.node_name[..], " (", rnode.internal_ip[..], ":", rnode.kubelet_port, ") failed: ", lerr.message[..], "\n"));
                    }
                } else if !kboot_ddd::is_err(nerr) && nf && (rnode.internal_ip[..] == "127.0.0.1" || rnode.internal_ip[..] == ctx.node_ip[..]) {
                    lerr = cri_runtime::container_logs(ctx.krun, target_cid[..], pod.meta.id[..], pod.node_name[..], logs, pod.node_uid[..]);
                } else {
                    lerr = kboot_ddd::err_infra("remote_logs", "remote node relay unavailable");
                }
            } else {
                lerr = cri_runtime::container_logs(ctx.krun, target_cid[..], pod.meta.id[..], pod.node_name[..], logs, pod.node_uid[..]);
            }
            if kboot_ddd::is_err(lerr) { break; }
            if !want_follow || poll_i + 1 >= max_polls { break; }
            sleep_ms(50);
        }
        if kboot_ddd::is_err(lerr) { reply_err(resp, lerr); return; }
        var tail_q: u8[>..] = [];
        var out_start: i64 = 0;
        var out_end: i64 = logs.len;
        if query_param(req.query[..], "tailLines", tail_q) && tail_q.len > 0 {
            let tn, tok = parse_int(tail_q[..]);
            if !tok || tn < 0 { reply_err(resp, kboot_ddd::err_validation("tailLines", "invalid tailLines")); return; }
            if tn == 0 {
                out_end = 0;
            } else {
                var lines: i64 = 0;
                var idx: i64 = logs.len;
                if idx > 0 && logs[idx - 1] == '\n' { idx -= 1; }
                while idx > 0 {
                    idx -= 1;
                    if logs[idx] == '\n' {
                        lines += 1;
                        if lines >= tn { out_start = idx + 1; break; }
                    }
                }
            }
        }
        kboot_http::resp_text(resp, 200, logs[out_start..out_end]);
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/exec", req) ||
       kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/exec", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods/exec", id) { return; }
        reply_err(resp,kboot_ddd::err_validation("upgrade","exec requires a WebSocket upgrade"));
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/portforward", req) ||
       kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/portforward", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods/portforward", id) { return; }
        reply_err(resp,kboot_ddd::err_validation("upgrade","portforward requires a WebSocket upgrade"));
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
            var adm_upd: u8[>..] = [];
            let aerr = enterprise_router::evaluate_admission_webhooks(db, ctx.ca_cert_path[..], "pods", ns, req.body[..], adm_upd, "UPDATE");
            if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return; }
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
        if !api_write::delete_options(req.body[..],uid,version) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
        }
        var adm_del: u8[>..] = [];
        let aderr = enterprise_router::evaluate_admission_webhooks(db, ctx.ca_cert_path[..], "pods", ns, str("{\"metadata\":{\"name\":\"", name, "\"}}")[..], adm_del, "DELETE");
        if kboot_ddd::is_err(aderr) { reply_err(resp, aderr); return; }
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
        if !pod_wire::container(json::member(json::member(spec,"template"),"spec"),c,true) || c.host > 0 {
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
        var dep_extra: u8[>..] = [];
        let strat_type = jstr(json::member(spec, "strategy"), "type");
        if strat_type == "Recreate" {
            if c.extra.len > 2 && c.extra[c.extra.len - 1] == '}' {
                dep_extra.append(c.extra[..c.extra.len - 1]);
                dep_extra.append(",\"strategy\":{\"type\":\"Recreate\"}}");
            } else {
                dep_extra.append("{\"strategy\":{\"type\":\"Recreate\"}}");
            }
        } else {
            dep_extra.append(c.extra[..]);
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var created = workload_ctx::DeploymentAggregate { .. };
        let err = apiserver_service::cmd_create_deployment(
            db, hub, ns, nm, reps, c.image[..], c.command[..], c.args[..], c.env[..], c.cm[..], c.secret[..], c.port, sk[..], sv[..], c.security, corr, created, dep_extra[..],
        );
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_deployment(created, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/revisions", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        var out: u8[>..] = [];
        let err = apiserver_service::qry_deployment_revisions_json(db, kboot_http::req_param(req, "ns"), kboot_http::req_param(req, "name"), out);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/rollback", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var target_rev: i64 = 0;
        if req.body.len > 2 {
            var rn: json::Node[>..] = []; var rb: u8[>..] = [];
            let rroot, rerr = json::parse(req.body[..], rn, rb);
            if rerr.len == 0 && rroot { target_rev = jint(rroot, "revision", 0); }
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var dep = workload_ctx::DeploymentAggregate { .. };
        let err = apiserver_service::cmd_rollback_deployment(db, hub, ns, name, target_rev, corr, dep);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_deployment(dep, out);
        kboot_http::resp_json(resp, 200, out[..]);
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
        let scale = ends_with(req.path[..],"/scale");
        var top = root.first;
        while top {
            if top.key != "spec" && top.key != "metadata" && top.key != "kind" && top.key != "apiVersion" && (!scale || top.key != "status") {
                reply_err(resp,kboot_ddd::err_validation("body","unsupported Deployment field")); return;
            }
            top .= top.next;
        }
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
        if scale {
            out.append("{\"apiVersion\":\"autoscaling/v1\",\"kind\":\"Scale\",\"metadata\":{\"name\":");
            json::format_string(out, updated.name[..]); out.append(",\"namespace\":"); json::format_string(out, updated.ns[..]);
            out.append(",\"uid\":"); json::format_string(out, updated.meta.id[..]);
            format(out, ",\"resourceVersion\":\"", updated.meta.version, "\"},\"spec\":{\"replicas\":", updated.replicas, "},\"status\":{\"replicas\":", updated.ready_replicas, "}}");
        } else {
            k8s_format::format_deployment(updated, out);
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/scale", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var dep = workload_ctx::DeploymentAggregate { .. };
        let found, err = apiserver_service::qry_get_deployment(db, ns, name, dep);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("deployment", name)); return; }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"autoscaling/v1\",\"kind\":\"Scale\",\"metadata\":{\"name\":");
        json::format_string(out, dep.name[..]); out.append(",\"namespace\":"); json::format_string(out, dep.ns[..]);
        out.append(",\"uid\":"); json::format_string(out, dep.meta.id[..]);
        format(out, ",\"resourceVersion\":\"", dep.meta.version, "\"},\"spec\":{\"replicas\":", dep.replicas, "},\"status\":{\"replicas\":", dep.ready_replicas, "}}");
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
        if !api_write::delete_options(req.body[..],uid,version) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
        }
        let err = apiserver_service::cmd_delete_deployment(db,hub,ns,name,kboot_ddd::now_ms(),corr,uid[..],version[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    // 7. ConfigMaps
    if kboot_http::match_route("GET", "/api/v1/configmaps", req) ||
       kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/configmaps", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        let ns: const u8[:] = if req.path[..] == "/api/v1/configmaps" { "" } else { kboot_http::req_param(req, "ns") };
        var items: config_ctx::ConfigMapAggregate[>..] = [];
        let err = apiserver_service::qry_list_configmaps(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var p_start: i64 = 0; var p_end: i64 = items.len; var next_cont: u8[>..] = [];
        if !paginate_bounds(req.query[..], items.len, p_start, p_end, next_cont) {
            reply_err(resp, kboot_ddd::err_validation("limit", "invalid limit or continue token")); return;
        }
        var out: u8[>..] = [];
        k8s_format::format_configmap_list(items[p_start..p_end], schema::current_rv(db), out, next_cont[..]);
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
        let raw_slice = if decode_k8s_pb_to_json(req.body[..], "ConfigMap", pb_json) { pb_json[..] } else { req.body[..] };
        var adm_body: u8[>..] = [];
        let aerr = enterprise_router::evaluate_admission_webhooks(db, ctx.ca_cert_path[..], "configmaps", ns, raw_slice, adm_body);
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(adm_body[..], nodes, buf);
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
        var cm = config_ctx::ConfigMapAggregate { .. };
        let found, qe = apiserver_service::qry_get_configmap(db,ns,name,cm);
        if kboot_ddd::is_err(qe) { reply_err(resp,qe); return; }
        if !found { reply_err(resp,kboot_ddd::err_not_found("configmap",name)); return; }
        var cur_cm: u8[>..] = [];
        k8s_format::format_configmap(cm, cur_cm);
        var eff_body: u8[>..] = [];
        var is_jp = false;
        let p_err = api_write::prepare_patch_body(req, cur_cm[..], eff_body, is_jp);
        if kboot_ddd::is_err(p_err) { reply_err(resp, p_err); return; }
        var adm_cm: u8[>..] = [];
        let acm_err = enterprise_router::evaluate_admission_webhooks(db, ctx.ca_cert_path[..], "configmaps", ns, eff_body[..], adm_cm, "UPDATE");
        if kboot_ddd::is_err(acm_err) { reply_err(resp, acm_err); return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(adm_cm[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let pre = api_write::check_identity(req,root,ns,name,cm.meta);
        if kboot_ddd::is_err(pre) { reply_err(resp,pre); return; }
        let merge = req.method[..] == "PATCH" && !is_jp;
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
        if !api_write::delete_options(req.body[..],uid,version) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
        }
        var adm_cmd: u8[>..] = [];
        let acmd_err = enterprise_router::evaluate_admission_webhooks(db, ctx.ca_cert_path[..], "configmaps", ns, str("{\"metadata\":{\"name\":\"", name, "\"}}")[..], adm_cmd, "DELETE");
        if kboot_ddd::is_err(acmd_err) { reply_err(resp, acmd_err); return; }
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
            var jp_body: u8[>..] = [];
            let is_jp = req.method[..] == "PATCH" && api_write::is_json_patch_ct(kboot_http::req_header(req, "Content-Type"));
            if is_jp {
                var cur_s: u8[>..] = [];
                k8s_format::format_secret(sec, pt[..], cur_s);
                if !api_write::apply_json_patch(cur_s[..], req.body[..], jp_body) {
                    reply_err(resp, kboot_ddd::err_validation("patch", "invalid RFC 6902 json-patch")); return;
                }
            }
            let eff_body = if is_jp { jp_body[..] } else { req.body[..] };
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let root, perr = json::parse(eff_body,nodes,buf);
            if perr.len > 0 { reply_err(resp,kboot_ddd::err_validation("body",perr)); return; }
            let pre = api_write::check_identity(req,root,ns,name,sec.meta);
            if kboot_ddd::is_err(pre) { reply_err(resp,pre); return; }
            var data: u8[>..] = [];
            let kind = jstr(root,"type");
            if !api_write::data_map(root,pt[..],true,req.method[..]=="PATCH" && !is_jp,data) {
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
        if !api_write::delete_options(req.body[..],uid,version) {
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
        else {
            format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
            for i in items.len {
                if i > 0 { out.push(','); }
                var lb_ips: u8[..63][>..] = [];
                apiserver_service::qry_service_lb_ips(db, items[i], lb_ips);
                k8s_format::format_service_ex(items[i], lb_ips[..], true, out);
            }
            out.append("]}");
        }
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
        else {
            format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
            for i in items.len {
                if i > 0 { out.push(','); }
                var lb_ips: u8[..63][>..] = [];
                apiserver_service::qry_service_lb_ips(db, items[i], lb_ips);
                k8s_format::format_service_ex(items[i], lb_ips[..], true, out);
            }
            out.append("]}");
        }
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
        let ufd = net_services::connect_service(ctx.krun,db,ns,svc_name,kboot_ddd::now_ms(),pod_ip,pod_port,"",if col > 0 { raw_name[col+1..] } else { "" },ctx.node_name[..],ctx.relay_secret[..]);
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
        var lb_ips: u8[..63][>..] = [];
        apiserver_service::qry_service_lb_ips(db, svc, lb_ips);
        var out: u8[>..] = [];
        k8s_format::format_service_ex(svc, lb_ips[..], true, out);
        if req.method[..] != "GET" {
            let we = api_write::metadata_update(req,db,hub,apiserver_service::MetaResource.Services,ns,name,id.subject[..],out[..],
                                                svc.meta,svc.labels_json,svc.annotations_json);
            if kboot_ddd::is_err(we) { reply_err(resp,we); return; }
            out.clear();
            k8s_format::format_service_ex(svc, lb_ips[..], true, out);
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
        if !api_write::delete_options(req.body[..],uid,version) {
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
        if json::member(spec,"type") && stype.len == 0 {
            reply_err(resp,kboot_ddd::err_validation("type","expected a Service type")); return;
        }
        var requested_slot: i64 = 0;
        let ip = jstr(spec,"clusterIP");
        if json::member(spec,"clusterIP") {
            var octets: u8[4] = [0; 4];
            if tls_pki::parse_ipv4(ip,octets[..]) { requested_slot = config_ctx::service_slot(ip,octets[..]); }
            if requested_slot <= 0 {
                reply_err(resp,kboot_ddd::err_validation("clusterIP","expected an allocatable Service IPv4 address")); return;
            }
        }
        let ips = json::member(spec,"clusterIPs");
        if ips {
            match ips.val { Arr => {}, _ => { reply_err(resp,kboot_ddd::err_validation("clusterIPs","expected an array")); return; }, }
            let first = ips.first;
            let listed, valid = json::as_string(first);
            if !first || first.next || !valid || requested_slot == 0 || listed != ip {
                reply_err(resp,kboot_ddd::err_validation("clusterIPs","expected only the specified clusterIP")); return;
            }
        }
        let ports = json::member(spec,"ports");
        guard ports else { reply_err(resp,kboot_ddd::err_validation("ports","at least one port required")); return; }
        match ports.val { Arr => {}, _ => { reply_err(resp,kboot_ddd::err_validation("ports","expected an array")); return; }, }
        let pf = ports.first;
        guard pf else { reply_err(resp,kboot_ddd::err_validation("ports","at least one port required")); return; }
        var extended: u8[>..] = [];
        if pf.next || (json::member(pf,"protocol") && jstr(pf,"protocol") != "TCP") {
            if (stype.len > 0 && stype != "ClusterIP") || !config_ctx::normalize_ports(ports,extended) {
                reply_err(resp,kboot_ddd::err_validation("ports","expected unique named TCP/UDP ClusterIP ports with numeric targets")); return;
            }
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
        let etp_raw = jstr(spec, "externalTrafficPolicy");
        if etp_raw.len > 0 && etp_raw != "Cluster" && etp_raw != "Local" {
            reply_err(resp, kboot_ddd::err_validation("externalTrafficPolicy", "must be Cluster or Local")); return;
        }
        let etp: const u8[:] = if etp_raw == "Local" { "Local" } else { "Cluster" };
        var ext_ips_csv: u8[>..] = [];
        let ext_ips_node = json::member(spec, "externalIPs");
        if ext_ips_node {
            var ei .= ext_ips_node.first;
            while ei {
                let ip_s, ok_ip = json::as_string(ei);
                var oct: u8[4] = [0; 4];
                if !ok_ip || !tls_pki::parse_ipv4(ip_s, oct[..]) {
                    reply_err(resp, kboot_ddd::err_validation("externalIPs", "expected valid IPv4 addresses")); return;
                }
                if ext_ips_csv.len > 0 { ext_ips_csv.push(','); }
                if ext_ips_csv.len + ip_s.len > 255 {
                    reply_err(resp, kboot_ddd::err_validation("externalIPs", "externalIPs exceed 255 byte limit")); return;
                }
                ext_ips_csv.append(ip_s);
                ei .= ei.next;
            }
        }
        let itp_raw = jstr(spec, "internalTrafficPolicy");
        if itp_raw.len > 0 && itp_raw != "Cluster" && itp_raw != "Local" {
            reply_err(resp, kboot_ddd::err_validation("internalTrafficPolicy", "must be Cluster or Local")); return;
        }
        let itp: const u8[:] = if itp_raw == "Local" { "Local" } else { "Cluster" };

        var lbsr_json: u8[>..] = [];
        let lbsr_node = json::member(spec, "loadBalancerSourceRanges");
        if lbsr_node {
            lbsr_json.push('[');
            var sr .= lbsr_node.first; var sr_cnt: i64 = 0;
            while sr {
                let cs, ok_cs = json::as_string(sr);
                if !ok_cs || !net_services::ipv4_in_cidr("0.0.0.0", cs) && find(cs, "/") <= 0 {
                    reply_err(resp, kboot_ddd::err_validation("loadBalancerSourceRanges", "expected valid IPv4 CIDRs")); return;
                }
                // Validate CIDR network address + prefix length strictly
                let sl = find(cs, "/");
                var net_u: u32 = 0;
                let plen, pok = parse_int(if sl > 0 && sl + 1 < cs.len { cs[sl + 1..] } else { "" });
                if sl <= 0 || !net_services::parse_ipv4_u32(cs[..sl], net_u) || !pok || plen < 0 || plen > 32 {
                    reply_err(resp, kboot_ddd::err_validation("loadBalancerSourceRanges", "invalid IPv4 CIDR")); return;
                }
                if sr_cnt > 0 { lbsr_json.push(','); }
                json::format_string(lbsr_json, cs);
                sr_cnt += 1;
                sr .= sr.next;
            }
            lbsr_json.push(']');
        } else {
            lbsr_json.append("[]");
        }

        let ifp_raw = jstr(spec, "ipFamilyPolicy");
        if ifp_raw.len > 0 && ifp_raw != "SingleStack" && ifp_raw != "PreferDualStack" && ifp_raw != "RequireDualStack" {
            reply_err(resp, kboot_ddd::err_validation("ipFamilyPolicy", "must be SingleStack, PreferDualStack, or RequireDualStack")); return;
        }
        let ifp: const u8[:] = if ifp_raw.len > 0 { ifp_raw } else { "SingleStack" };
        var wants_v6 = (ifp == "PreferDualStack" || ifp == "RequireDualStack");
        var ifam_json: u8[>..] = [];
        let ifam_node = json::member(spec, "ipFamilies");
        if ifam_node && ifam_node.first {
            ifam_json.push('[');
            var fm .= ifam_node.first; var fm_cnt: i64 = 0;
            while fm {
                let fs, ok_f = json::as_string(fm);
                if !ok_f || (fs != "IPv4" && fs != "IPv6") {
                    reply_err(resp, kboot_ddd::err_validation("ipFamilies", "must contain IPv4 or IPv6")); return;
                }
                if fs == "IPv6" { wants_v6 = true; }
                if fm_cnt > 0 { ifam_json.push(','); }
                json::format_string(ifam_json, fs);
                fm_cnt += 1;
                fm .= fm.next;
            }
            ifam_json.push(']');
        }
        if ifp == "RequireDualStack" && ctx.service_cidr6.len == 0 {
            reply_err(resp, kboot_ddd::err_validation("ipFamilyPolicy", "cluster is not configured with an IPv6 service-cidr")); return;
        }
        var svc_ip6: u8[>..] = [];
        if wants_v6 && ctx.service_cidr6.len > 0 {
            let slot_hint = if requested_slot > 0 { requested_slot } else { schema::current_rv(db) + 2 };
            let _ = net_services::derive_ipv6_from_cidr(ctx.service_cidr6[..], slot_hint, svc_ip6);
            if ifam_json.len == 0 { ifam_json.append("[\"IPv4\",\"IPv6\"]"); }
        }
        if ifam_json.len == 0 { ifam_json.append("[\"IPv4\"]"); }

        let err = apiserver_service::cmd_create_service_ext(db, hub, ns, nm, stype, port, tport, nport, pname[..], sk[..], sv[..], corr, created,meta_labels[..],annotations[..],requested_slot,extended[..],etp,ext_ips_csv[..],itp,lbsr_json[..],ifp,ifam_json[..],svc_ip6[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var lb_ips: u8[..63][>..] = [];
        apiserver_service::qry_service_lb_ips(db, created, lb_ips);
        var out: u8[>..] = [];
        k8s_format::format_service_ex(created, lb_ips[..], true, out);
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

// Auto-deploy `<data-dir>/server/manifests/*.yaml|*.yml|*.json` (Go K3s deploy controller parity).
fn manifest_collection_path(db: const kboot_orm::Db&, api_ver: const u8[:], kind: const u8[:],
                            ns: const u8[:], out: u8[>..]&) -> bool {
    let eff_ns: const u8[:] = if ns.len > 0 { ns } else { "default" };
    if api_ver == "v1" {
        if kind == "Namespace" { out.append("/api/v1/namespaces"); return true; }
        if kind == "ConfigMap" { format(out, "/api/v1/namespaces/", eff_ns, "/configmaps"); return true; }
        if kind == "Secret" { format(out, "/api/v1/namespaces/", eff_ns, "/secrets"); return true; }
        if kind == "ServiceAccount" { format(out, "/api/v1/namespaces/", eff_ns, "/serviceaccounts"); return true; }
        if kind == "Service" { format(out, "/api/v1/namespaces/", eff_ns, "/services"); return true; }
        if kind == "Pod" { format(out, "/api/v1/namespaces/", eff_ns, "/pods"); return true; }
        if kind == "PersistentVolumeClaim" { format(out, "/api/v1/namespaces/", eff_ns, "/persistentvolumeclaims"); return true; }
        if kind == "ResourceQuota" { format(out, "/api/v1/namespaces/", eff_ns, "/resourcequotas"); return true; }
        if kind == "LimitRange" { format(out, "/api/v1/namespaces/", eff_ns, "/limitranges"); return true; }
        return false;
    }
    if api_ver == "apps/v1" {
        if kind == "Deployment" { format(out, "/apis/apps/v1/namespaces/", eff_ns, "/deployments"); return true; }
        if kind == "DaemonSet" { format(out, "/apis/apps/v1/namespaces/", eff_ns, "/daemonsets"); return true; }
        if kind == "StatefulSet" { format(out, "/apis/apps/v1/namespaces/", eff_ns, "/statefulsets"); return true; }
        return false;
    }
    if api_ver == "batch/v1" {
        if kind == "Job" { format(out, "/apis/batch/v1/namespaces/", eff_ns, "/jobs"); return true; }
        if kind == "CronJob" { format(out, "/apis/batch/v1/namespaces/", eff_ns, "/cronjobs"); return true; }
        return false;
    }
    if api_ver == "networking.k8s.io/v1" {
        if kind == "Ingress" { format(out, "/apis/networking.k8s.io/v1/namespaces/", eff_ns, "/ingresses"); return true; }
        if kind == "IngressClass" { out.append("/apis/networking.k8s.io/v1/ingressclasses"); return true; }
        if kind == "NetworkPolicy" { format(out, "/apis/networking.k8s.io/v1/namespaces/", eff_ns, "/networkpolicies"); return true; }
        return false;
    }
    if api_ver == "storage.k8s.io/v1" && kind == "StorageClass" {
        out.append("/apis/storage.k8s.io/v1/storageclasses"); return true;
    }
    if api_ver == "coordination.k8s.io/v1" && kind == "Lease" {
        format(out, "/apis/coordination.k8s.io/v1/namespaces/", eff_ns, "/leases"); return true;
    }
    if api_ver == "scheduling.k8s.io/v1" && kind == "PriorityClass" {
        out.append("/apis/scheduling.k8s.io/v1/priorityclasses"); return true;
    }
    if api_ver == "apiregistration.k8s.io/v1" && kind == "APIService" {
        out.append("/apis/apiregistration.k8s.io/v1/apiservices"); return true;
    }
    if api_ver == "node.k8s.io/v1" && kind == "RuntimeClass" {
        out.append("/apis/node.k8s.io/v1/runtimeclasses"); return true;
    }
    if api_ver == "rbac.authorization.k8s.io/v1" {
        if kind == "Role" { format(out, "/apis/rbac.authorization.k8s.io/v1/namespaces/", eff_ns, "/roles"); return true; }
        if kind == "RoleBinding" { format(out, "/apis/rbac.authorization.k8s.io/v1/namespaces/", eff_ns, "/rolebindings"); return true; }
        if kind == "ClusterRole" { out.append("/apis/rbac.authorization.k8s.io/v1/clusterroles"); return true; }
        if kind == "ClusterRoleBinding" { out.append("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"); return true; }
        return false;
    }
    if api_ver == "autoscaling/v2" && kind == "HorizontalPodAutoscaler" {
        format(out, "/apis/autoscaling/v2/namespaces/", eff_ns, "/horizontalpodautoscalers"); return true;
    }
    if api_ver == "policy/v1" && kind == "PodDisruptionBudget" {
        format(out, "/apis/policy/v1/namespaces/", eff_ns, "/poddisruptionbudgets"); return true;
    }
    if api_ver == "apiextensions.k8s.io/v1" && kind == "CustomResourceDefinition" {
        out.append("/apis/apiextensions.k8s.io/v1/customresourcedefinitions"); return true;
    }
    // Dynamic CRD lookup (e.g. `helm.cattle.io/v1/HelmChart`, `gateway.networking.k8s.io/v1/HTTPRoute`)
    var slash: i64 = -1;
    for i in api_ver.len { if api_ver[i] == '/' { slash = i; break; } }
    if slash > 0 && slash + 1 < api_ver.len {
        let grp = api_ver[..slash];
        let ver = api_ver[slash + 1..];
        var crds: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, crds);
        for i in crds.len {
            if crds[i].group_name[..] == grp && crds[i].api_version[..] == ver && crds[i].kind[..] == kind {
                if crds[i].scope[..] == "Cluster" {
                    format(out, "/apis/", grp, "/", ver, "/", crds[i].plural[..]);
                } else {
                    format(out, "/apis/", grp, "/", ver, "/namespaces/", eff_ns, "/", crds[i].plural[..]);
                }
                return true;
            }
        }
    }
    return false;
}

fn apply_manifest_json(ctx: const ServerCtx&, db: const kboot_orm::Db&,
                       hub: kboot_realtime::WakeHub&, doc_json: const u8[:]) -> bool {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(doc_json, nodes, buf);
    if perr.len > 0 || !root { return false; }
    let api_ver = jstr(root, "apiVersion");
    let kind = jstr(root, "kind");
    let meta = json::member(root, "metadata");
    let name_raw = jstr(meta, "name");
    let ns = jstr(meta, "namespace");
    if api_ver.len == 0 || kind.len == 0 || name_raw.len == 0 { return false; }
    let nm_copy: u8[..63] = kboot_ddd::clip(name_raw, 63);
    var col_path: u8[>..] = [];
    if !manifest_collection_path(db, api_ver, kind, ns, col_path) { return false; }

    var req = kboot_http::Request { .. };
    req.method = "POST";
    req.path = kboot_ddd::clip(col_path[..], 255);
    req.body.append(doc_json);
    var auth_v: u8[>..] = [];
    format(auth_v, "Bearer ", ctx.admin_token[..]);
    req.headers.push(kboot_http::HeaderKV { name: "Authorization", value: kboot_ddd::clip(auth_v[..], 511) });
    req.headers.push(kboot_http::HeaderKV { name: "Content-Type", value: "application/json" });
    var resp = kboot_http::Response { .. };
    var metrics = kboot_config::Metrics { .. };
    var frame = WatchFrame { .. };
    route(ctx, db, hub, metrics, req, resp, true, false, frame);
    if resp.status == 409 {
        // Already exists -> idempotent PUT update if supported
        var put_path: u8[>..] = [];
        format(put_path, col_path[..], "/", nm_copy[..]);
        req.method = "PUT";
        req.path = kboot_ddd::clip(put_path[..], 255);
        var resp2 = kboot_http::Response { .. };
        route(ctx, db, hub, metrics, req, resp2, true, false, frame);
        return resp2.status >= 200 && resp2.status < 300;
    }
    return resp.status >= 200 && resp.status < 300;
}

fn sync_server_manifests(data_dir: const u8[:], ctx: const ServerCtx&, db: const kboot_orm::Db&,
                         hub: kboot_realtime::WakeHub&, applied: u8[..255][>..]&) {
    if data_dir.len == 0 { return; }
    let mdir = str(data_dir, "/server/manifests");
    if stat_kind(mdir[..], false) != 2 { return; }
    var raw_names: u8[>..] = [];
    if !list_dir(mdir[..], raw_names) { return; }
    var pos: i64 = 0;
    while pos < raw_names.len {
        var end = pos;
        while end < raw_names.len && raw_names[end] != 10 { end += 1; }
        let name = raw_names[pos..end];
        pos = end + 1;
        if name.len == 0 || name[0] == '.' { continue; }
        if !(ends_with(name, ".yaml") || ends_with(name, ".yml") || ends_with(name, ".json")) { continue; }
        // Respect `--disable <components>` when auto-deploying manifests (e.g. `--disable traefik`)
        if ctx.disabled_components.len > 0 {
            let dot = find(name, ".");
            let stem = if dot > 0 { name[..dot] } else { name };
            var skip_comp = false;
            var dp: i64 = 0;
            let dlist = ctx.disabled_components[..];
            while dp < dlist.len {
                var de = dp;
                while de < dlist.len && dlist[de] != ',' { de += 1; }
                if trim(dlist[dp..de]) == stem { skip_comp = true; break; }
                dp = de + 1;
            }
            if skip_comp { continue; }
        }
        let fpath = str(mdir[..], "/", name);
        if stat_kind(fpath[..], false) != 1 { continue; }
        var content: u8[>..] = [];
        if !read_file(fpath[..], content) || content.len == 0 { continue; }
        let dig = kboot_auth::sha256(content[..]);
        var hex: u8[>..] = [];
        kboot_auth::hex_encode(dig[..], hex);
        let key_s = str(name, ":", hex[..]);
        let key: u8[..255] = kboot_ddd::clip(key_s[..], 255);
        var seen = false;
        for i in applied.len { if applied[i][..] == key[..] { seen = true; break; } }
        if seen { continue; }

        var ds: i64[>..] = []; var de: i64[>..] = [];
        yaml_parser::split_yaml_docs(content[..], ds, de);
        var any_ok = false;
        var doc_json: u8[>..] = [];
        for i in ds.len {
            if yaml_parser::yaml_doc_to_json(content[ds[i]..de[i]], doc_json) {
                if apply_manifest_json(ctx, db, hub, doc_json[..]) { any_ok = true; }
            }
        }
        if any_ok || ds.len == 0 { applied.push(key); }
    }
}
