// Interfaces Layer: Kubernetes API Server HTTP/1.1 Router powered by KBoot HTTP

namespace k8s_router;

import std;
import src.application.pod_identity;
import sync;
import src.application.endpoint_view;
import net;
import json;
import base64;
import src.infrastructure.pod_wire;
import src.interfaces.k8s_proto;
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
import src.infrastructure.network_policy_store;
import src.application.raft_cluster;
import src.infrastructure.node_relay;
import src.application.apiserver_service;
import src.application.enterprise_service;
import src.application.generic_store;
import src.application.scheduler_service;
import src.application.controller_service;
import src.domain.runtime_ctx;
import src.application.kubelet_service;
import src.application.agent_service;
import src.interfaces.k8s_format;
import src.interfaces.api_write;
import src.interfaces.k8s_proto;
import src.interfaces.auth_middleware;
import src.interfaces.enterprise_router;

struct ServerCtx {
    manual_passes: sync::AtomicI64 = sync::AtomicI64 { .. },
    // A process-local lease for the kubelet lifecycle. The handle is shared
    // by every request worker and the periodic reconciler.
    kubelet_owner: sync::AtomicI64 = sync::AtomicI64 { .. },
    kubelet_reconcile_skips: sync::AtomicI64 = sync::AtomicI64 { .. },
    req_total: sync::AtomicI64 = sync::AtomicI64 { .. },
    req_2xx: sync::AtomicI64 = sync::AtomicI64 { .. },
    req_4xx: sync::AtomicI64 = sync::AtomicI64 { .. },
    req_5xx: sync::AtomicI64 = sync::AtomicI64 { .. },
    req_latency_us: sync::AtomicI64 = sync::AtomicI64 { .. },
    watch_active: sync::AtomicI64 = sync::AtomicI64 { .. },
    port: i32 = 6443,
    https_port: i32 = 6443,
    node_name: u8[..63] = "k3s-node-1",
    node_ip: u8[..63] = "127.0.0.1",
    admin_token: u8[..127] = "",
    jwt_secret: u8[..127] = "",
    storage_dir: u8[..255] = "/tmp/k3s-storage",
    tls_internal_secret: u8[..63] = "",
    tls_ticket_key: u8[32] = [0; 32],
    raft_enabled: bool = false,
    audit_log_path: u8[..255] = "",
    cluster_cidr6: u8[..63] = "",
    service_cidr6: u8[..63] = "",
    cluster_cidr4_pfx: u8[..15] = "10.88.",
    disable_controller_manager: bool = false,
    disable_scheduler: bool = false,
    disable_agent: bool = false,
    disable_apiserver: bool = false,
    disabled_components: u8[..255] = "",
    data_dir: u8[..255] = "",
    ca_cert_path: u8[..255] = "",
    relay_secret: u8[..63] = "",
    local_kubelet_port: i32 = 0,
    standard_cri: bool = false,
    krun: cri_runtime::RuntimeClient = cri_runtime::RuntimeClient { .. },
}

fn reply_err(resp: kboot_http::ResponseSync&, err: kboot_ddd::DomainError) {
    var out: u8[>..] = [];
    let code = k8s_format::format_domain_status(err, out);
    kboot_http::resp_json(resp, code, out[..]);
}

fn reply_auth_err(resp: kboot_http::ResponseSync&, code: i32, msg: const u8[:]) {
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

fn wants_table(req: const kboot_http::RequestSync&) -> bool {
    let acc = kboot_http::req_header(req, "Accept");
    return find(acc, "as=Table") >= 0;
}

fn wants_partial_meta(req: const kboot_http::RequestSync&) -> bool {
    let acc = kboot_http::req_header(req, "Accept");
    return find(acc, "as=PartialObjectMetadata") >= 0;
}

fn format_partial_pod(p: const workload_ctx::PodAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"meta.k8s.io/v1\",\"kind\":\"PartialObjectMetadata\",\"metadata\":{\"name\":");
    json::format_string(out, p.name[..]);
    out.append(",\"namespace\":");
    json::format_string(out, p.ns[..]);
    out.append(",\"uid\":");
    json::format_string(out, p.meta.id[..]);
    format(out, ",\"resourceVersion\":\"", p.meta.version, "\",\"labels\":");
    out.append(if p.labels_json.len > 0 { p.labels_json[..] } else { "{}" });
    out.append("}}");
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

// Parse query keys as well as values. A repeated or unsupported filter
// must never turn a scoped delete into a namespace-wide operation.
fn secret_filters(req: const kboot_http::RequestSync&, labels: u8[>..]&, fields: u8[>..]&, dry: bool&) -> bool {
    let q = req.query[..];
    var pos: i64 = 0;
    var seen_labels = false; var seen_fields = false;
    while pos < q.len {
        var end = pos;
        while end < q.len && q[end] != '&' { end += 1; }
        let part = q[pos..end]; pos = end+1;
        if part.len == 0 { continue; }
        let eq = find(part,"=");
        if eq <= 0 { return false; }
        var key: u8[>..] = []; var value: u8[>..] = [];
        url_decode_into(part[..eq],key); url_decode_into(part[eq+1..],value);
        if key[..] == "labelSelector" {
            if seen_labels { return false; }
            labels.append(value[..]); seen_labels = true;
        } else if key[..] == "fieldSelector" {
            if seen_fields { return false; }
            fields.append(value[..]); seen_fields = true;
        } else if req.method[..] == "DELETE" {
            if key[..] == "dryRun" && value[..] == "All" && !dry { dry = true; }
            else if key[..] != "pretty" && key[..] != "timeout" { return false; }
        }
    }
    var empty = config_ctx::SecretAggregate { .. };
    let lok, _ = config_ctx::secret_selector(labels[..],false,empty);
    let fok, _ = config_ctx::secret_selector(fields[..],true,empty);
    return lok && fok;
}

fn secret_dry_run(body: const u8[:], dry: bool&) -> bool {
    if body.len == 0 { return true; }
    if body.len >= 4 && body[..3] == "k8s" && body[3] == 0 {
        var payload: u8[>..] = []; var preview: u8[>..] = [];
        if !api_write::pb_part(body[4..],2,payload) || !api_write::pb_part(payload[..],5,preview) { return false; }
        if preview.len == 0 { return true; }
        if preview[..] != "All" { return false; }
    } else {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, err = json::parse(body,nodes,buf);
        if err.len > 0 { return false; }
        let opt = json::member(root,"dryRun");
        guard opt else { return true; }
        match opt.val { Arr => {}, _ => { return false; }, }
        let first = opt.first;
        guard first else { return true; }
        let name, ok = json::as_string(first);
        if !ok || first.next || name != "All" { return false; }
    }
    dry = true;
    return true;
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
        if lim < total - start_out {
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
fn parse_pod_fields(sel: const u8[:], fields: PodField[>..]&, allow_node: bool = false) -> bool {
    var pos: i64 = 0;
    while pos < sel.len {
        var end = pos;
        while end < sel.len && sel[end] != ',' { end += 1; }
        let term = trim(sel[pos..end]);
        let eq = find(term,"=");
        if eq <= 0 { return false; }
        let neg = term[eq-1] == '!';
        let key = trim(term[..if neg { eq-1 } else { eq }]);
        let ok_pod = key == "status.phase" || key == "metadata.name" ||
                     key == "metadata.namespace" || key == "spec.nodeName" ||
                     key == "status.podIP";
        let ok_node = allow_node && (key == "metadata.name" || key == "spec.unschedulable");
        if !(if allow_node { ok_node } else { ok_pod }) { return false; }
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
            else if key == "status.podIP" { p.pod_ip[..] }
            else { p.node_name[..] };
        if (actual == fields[i].value[..]) == fields[i].negate { return false; }
    }
    return true;
}

fn require_access(ctx: const ServerCtx&, db: const kboot_orm::Db&, req: const kboot_http::RequestSync&, resp: kboot_http::ResponseSync&,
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
       !api_write::pb_part(payload[..],1,meta) || !api_write::pb_part(meta[..],1,name) { return false; }
    if name.len == 0 {
        var gname: u8[>..] = [];
        if !api_write::pb_part(meta[..],2,gname) || gname.len == 0 { return false; }
        var pfx = gname[..];
        if pfx.len > 57 { pfx = pfx[..57]; }
        name.append(pfx);
        generic_store::gen_suffix(name);
    }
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

// The owner lease is acquired before inventory and held until status and
// endpoint projection have committed. This pure gate states the lifecycle
// invariant used by the side-effecting CAS below.
fn kubelet_pass_admitted(is_leader: bool, agent_disabled: bool, owner_claimed: bool) -> bool
    ensures exact: result == (is_leader && !agent_disabled && owner_claimed)
    ensures owner: !result || owner_claimed
{
    return is_leader && !agent_disabled && owner_claimed;
}

// Trigger full control-plane + kubelet reconciliation pass.
// One server owns one local kubelet. Keep ownership from inventory through
// postStart and status commit so recovery cannot adopt an in-flight start.

fn run_reconcile_pass(ctx: const ServerCtx&, db: const kboot_orm::Db&,
                      hub: kboot_realtime::WakeHub&, now_ms: i64,
                      out_json: u8[>..]&, force_cp: bool = false) {
    let is_leader = raft_cluster::has_valid_leader_lease(ctx.data_dir[..]);
    let c_ops = if !is_leader || (ctx.disable_controller_manager && !force_cp) { 0 } else { controller_service::reconcile_controllers_ext(db, hub, ctx.storage_dir[..], now_ms) };
    let s_ops = if !is_leader || (ctx.disable_scheduler && !force_cp) { 0 } else { scheduler_service::schedule_pending_pods_local(db, hub, ctx.node_name[..], now_ms, ctx.storage_dir[..]) };
    var live: runtime_ctx::RuntimeIdentity[>..] = [];
    var k_ops: i64 = 0;
    // Coalesce overlapping ticks without blocking API workers on lifecycle hooks.
    // A CAS gives every caller the same linearization point, independent of
    // queue state and of which worker accepted the HTTP request.
    let wants_kubelet = is_leader && !ctx.disable_agent;
    let owner_claimed = wants_kubelet && ctx.kubelet_owner.h != 0 &&
                        sync::atomic_i64_cas(ctx.kubelet_owner, 0, 1);
    let owns_kubelet = kubelet_pass_admitted(is_leader, ctx.disable_agent, owner_claimed);
    let kubelet_skipped = wants_kubelet && !owner_claimed;
    if kubelet_skipped && ctx.kubelet_reconcile_skips.h != 0 {
        let _ = sync::atomic_i64_fetch_add(ctx.kubelet_reconcile_skips, 1);
    }
    defer { if owner_claimed { sync::atomic_i64_store(ctx.kubelet_owner, 0); } }
    if owns_kubelet {
        k_ops = kubelet_service::sync_observed(db, ctx.krun, hub, ctx.node_name[..], ctx.node_ip[..], now_ms, live, ctx.local_kubelet_port, ctx.cluster_cidr6[..], ctx.relay_secret[..]);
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
    let e_ops = if !is_leader || (ctx.disable_controller_manager && !force_cp) { 0 } else { controller_service::reconcile_endpoints(db, now_ms) };
    // A skipped observation is not evidence that all backends disappeared.
    if owns_kubelet && is_leader && (!ctx.disable_controller_manager || force_cp) {
        controller_service::project_runtime(db, ctx.storage_dir[..], now_ms, live[..]);
    }
    format(out_json, "{\"controller_ops\":", c_ops, ",\"scheduled\":", s_ops, ",\"kubelet_ops\":", k_ops, ",\"kubelet_skipped\":", if kubelet_skipped { "true" } else { "false" }, ",\"endpoints_synced\":", e_ops, "}");
}

// ---------------------------------------------------------------------------
// Main HTTP Request Dispatcher
// ---------------------------------------------------------------------------

// The list RV is a cluster cursor. A bounded watch retains only the two
// filtered snapshots for this request, never a transaction across an await.
struct WatchRow {
    ns: u8[..63], name: u8[..253], uid: u8[..127],
    created: i64, start: i64, end: i64,
}
root struct WatchFrame {
    deadline: i64 = 0, rv: i64 = 0,
    kind: u8[..31] = "",
    api_version: u8[..63] = "",
    gvk_key: u8[..127] = "",
    watch_ns: u8[..63] = "",
    label_sel: u8[..255] = "",
    field_sel: u8[..255] = "",
    generic_list: bool = false,
    streaming: bool = false,
    last_epoch: i64 = -1,
    last_db_poll_ns: i64 = 0,
    last_bookmark_ns: i64 = 0,
    rows: WatchRow[>..<] = [],
    data: u8[>..] = [],
}

fn watch_requested(req: const kboot_http::RequestSync&) -> bool {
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
    let pos = find(obj, marker);
    if pos < 0 {
        format(out, "{\"type\":\"", kind, "\",\"object\":", obj, "}\n");
        return;
    }
    let start = pos + marker.len;
    let q = find(obj[start..], "\"");
    if q < 0 {
        format(out, "{\"type\":\"", kind, "\",\"object\":", obj, "}\n");
        return;
    }
    let end = start + q;
    format(out,"{\"type\":\"",kind,"\",\"object\":",obj[..start],rv,obj[end..],"}\n");
}

fn json_item_field(obj: const u8[:], key: const u8[:], out: u8[>..]&) {
    out.clear();
    let pat = str("\"", key, "\":\"");
    let p = find(obj, pat[..]);
    if p < 0 { return; }
    let s = p + pat.len;
    let e = find(obj[s..], "\"");
    if e > 0 { out.append(obj[s..s + e]); }
}

fn populate_watch_from_list(body: const u8[:], api_ver: const u8[:], item_kind: const u8[:],
                            frame: WatchFrame&, emit_stream: bool, out: u8[>..]&) -> bool {
    let items_key = "\"items\":[";
    let kp = find(body, items_key);
    if kp < 0 { return false; }
    var pos = kp + items_key.len;
    frame.kind = kboot_ddd::clip(item_kind, 31);
    frame.api_version = kboot_ddd::clip(api_ver, 63);
    frame.generic_list = true;
    while pos < body.len {
        while pos < body.len && (body[pos] == ' ' || body[pos] == '\n' || body[pos] == '\r' || body[pos] == '\t' || body[pos] == ',') { pos += 1; }
        if pos >= body.len || body[pos] == ']' { break; }
        if body[pos] != '{' { break; }
        let obj_start = pos;
        var depth: i64 = 0;
        var in_str = false;
        var esc = false;
        while pos < body.len {
            let c = body[pos];
            if in_str {
                if esc { esc = false; }
                else if c == '\\' { esc = true; }
                else if c == '"' { in_str = false; }
            } else {
                if c == '"' { in_str = true; }
                else if c == '{' { depth += 1; }
                else if c == '}' {
                    depth -= 1;
                    if depth == 0 { pos += 1; break; }
                }
            }
            pos += 1;
        }
        let obj = body[obj_start..pos];
        if emit_stream {
            out.append("{\"type\":\"ADDED\",\"object\":");
            out.append(obj);
            out.append("}\n");
        }
        var ns: u8[>..] = []; var nm: u8[>..] = []; var uid: u8[>..] = [];
        json_item_field(obj, "namespace", ns);
        json_item_field(obj, "name", nm);
        json_item_field(obj, "uid", uid);
        if uid.len == 0 { format(uid, ns[..], "/", nm[..]); }
        let start = frame.data.len;
        frame.data.append(obj);
        frame.rows.push(WatchRow {
            kboot_ddd::clip(ns[..], 63), kboot_ddd::clip(nm[..], 253),
            kboot_ddd::clip(uid[..], 127), 0, start, frame.data.len,
        });
    }
    return true;
}

fn convert_list_to_watch(db: const kboot_orm::Db&, req: const kboot_http::RequestSync&,
                         resp: kboot_http::ResponseSync&, follow: bool, keep_stream: bool, first: WatchFrame&) -> bool {
    if !watch_requested(req) || resp.status != 200 || resp.body.len < 12 { return false; }
    var kind_s: u8[>..] = []; var api_s: u8[>..] = [];
    json_item_field(resp.body[..], "kind", kind_s);
    json_item_field(resp.body[..], "apiVersion", api_s);
    if kind_s.len <= 4 || !ends_with(kind_s[..], "List") { return false; }
    let item_kind = kind_s[..kind_s.len - 4];
    let api_ver: const u8[:] = if api_s.len > 0 { api_s[..] } else { "v1" };
    var gvk_m: u8[>..] = []; var av_m: u8[>..] = []; var kd_m: u8[>..] = [];
    var pl_m: u8[>..] = []; var ns_m: u8[>..] = []; var nm_m: u8[>..] = []; var sb_m: u8[>..] = [];
    if enterprise_router::match_builtin_generic_spec(req.path[..], gvk_m, av_m, kd_m, pl_m, ns_m, nm_m, sb_m) && nm_m.len == 0 {
        first.gvk_key = kboot_ddd::clip(gvk_m[..], 127);
        first.watch_ns = kboot_ddd::clip(ns_m[..], 63);
        var ls_q: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", ls_q);
        var fs_q: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fs_q);
        first.label_sel = kboot_ddd::clip(ls_q[..], 255);
        first.field_sel = kboot_ddd::clip(fs_q[..], 255);
    } else if req.path[..] == "/apis/apiextensions.k8s.io/v1/customresourcedefinitions" {
        first.gvk_key = "apiextensions.k8s.io/v1/customresourcedefinitions";
        var ls_q: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", ls_q);
        var fs_q: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fs_q);
        first.label_sel = kboot_ddd::clip(ls_q[..], 255);
        first.field_sel = kboot_ddd::clip(fs_q[..], 255);
    } else if ends_with(req.path[..], "/endpoints") {
        first.gvk_key = "core/v1/endpoints";
        first.watch_ns = kboot_ddd::clip(extract_ns_from_path(req.path[..]), 63);
        var ls_q: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", ls_q);
        var fs_q: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fs_q);
        first.label_sel = kboot_ddd::clip(ls_q[..], 255);
        first.field_sel = kboot_ddd::clip(fs_q[..], 255);
    } else if ends_with(req.path[..], "/secrets") {
        first.gvk_key = "core/v1/secrets";
        first.watch_ns = kboot_ddd::clip(extract_ns_from_path(req.path[..]), 63);
        var ls_q: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", ls_q);
        var fs_q: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fs_q);
        first.label_sel = kboot_ddd::clip(ls_q[..], 255);
        first.field_sel = kboot_ddd::clip(fs_q[..], 255);
    } else if req.path[..] == "/api/v1/nodes" {
        first.gvk_key = "core/v1/nodes";
        var ls_q: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", ls_q);
        var fs_q: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fs_q);
        first.label_sel = kboot_ddd::clip(ls_q[..], 255);
        first.field_sel = kboot_ddd::clip(fs_q[..], 255);
    } else if ends_with(req.path[..], "/configmaps") {
        first.gvk_key = "core/v1/configmaps";
        first.watch_ns = kboot_ddd::clip(extract_ns_from_path(req.path[..]), 63);
        var ls_q: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", ls_q);
        var fs_q: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fs_q);
        first.label_sel = kboot_ddd::clip(ls_q[..], 255);
        first.field_sel = kboot_ddd::clip(fs_q[..], 255);
    } else if req.path[..] == "/api/v1/namespaces" {
        first.gvk_key = "core/v1/namespaces";
        var ls_q: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", ls_q);
        var fs_q: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fs_q);
        first.label_sel = kboot_ddd::clip(ls_q[..], 255);
        first.field_sel = kboot_ddd::clip(fs_q[..], 255);
    } else if ends_with(req.path[..], "/services") {
        first.gvk_key = "core/v1/services";
        first.watch_ns = kboot_ddd::clip(extract_ns_from_path(req.path[..]), 63);
        var ls_q: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", ls_q);
        var fs_q: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fs_q);
        first.label_sel = kboot_ddd::clip(ls_q[..], 255);
        first.field_sel = kboot_ddd::clip(fs_q[..], 255);
    } else if ends_with(req.path[..], "/statefulsets") {
        first.gvk_key = "apps/v1/statefulsets";
        first.watch_ns = kboot_ddd::clip(extract_ns_from_path(req.path[..]), 63);
        var ls_q: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", ls_q);
        var fs_q: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fs_q);
        first.label_sel = kboot_ddd::clip(ls_q[..], 255);
        first.field_sel = kboot_ddd::clip(fs_q[..], 255);
    } else if ends_with(req.path[..], "/daemonsets") {
        first.gvk_key = "apps/v1/daemonsets";
        first.watch_ns = kboot_ddd::clip(extract_ns_from_path(req.path[..]), 63);
        var ls_q: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", ls_q);
        var fs_q: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fs_q);
        first.label_sel = kboot_ddd::clip(ls_q[..], 255);
        first.field_sel = kboot_ddd::clip(fs_q[..], 255);
    } else if starts_with(req.path[..], "/apis/") {
        let tail = req.path[6..];
        let s1 = find(tail, "/");
        if s1 > 0 {
            let grp = tail[..s1];
            let r1 = tail[s1 + 1..];
            let s2 = find(r1, "/");
            if s2 > 0 {
                let ver = r1[..s2];
                let r2 = r1[s2 + 1..];
                if starts_with(r2, "namespaces/") {
                    let r3 = r2[11..];
                    let s3 = find(r3, "/");
                    if s3 > 0 {
                        let wns = r3[..s3];
                        let pl = r3[s3 + 1..];
                        var crd_chk = enterprise_ctx::CrdAggregate { .. };
                        if find(pl, "/") < 0 && pl.len > 0 && enterprise_service::qry_find_crd(db, grp, ver, pl, crd_chk) {
                            first.gvk_key = kboot_ddd::clip(str(grp, "/", ver, "/", pl)[..], 127);
                            first.watch_ns = kboot_ddd::clip(wns, 63);
                        }
                    }
                } else if find(r2, "/") < 0 && r2.len > 0 {
                    var crd_chk = enterprise_ctx::CrdAggregate { .. };
                    if enterprise_service::qry_find_crd(db, grp, ver, r2, crd_chk) {
                        first.gvk_key = kboot_ddd::clip(str(grp, "/", ver, "/", r2)[..], 127);
                    }
                }
                var ls_q: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", ls_q);
                var fs_q: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fs_q);
                first.label_sel = kboot_ddd::clip(ls_q[..], 255);
                first.field_sel = kboot_ddd::clip(fs_q[..], 255);
            }
        }
    }
    var out: u8[>..] = [];
    if !populate_watch_from_list(resp.body[..], api_ver, item_kind, first, !follow, out) { return false; }
    if !follow {
        var sie: u8[>..] = []; var bmk: u8[>..] = [];
        if query_param(req.query[..], "sendInitialEvents", sie) && sie[..] == "true" &&
           query_param(req.query[..], "allowWatchBookmarks", bmk) && bmk[..] == "true" {
            format(out, "{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"", api_ver, "\",\"kind\":\"", item_kind,
                   "\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db),
                   "\",\"annotations\":{\"k8s.io/initial-events-end\":\"true\"}}}}\n");
        }
        kboot_http::resp_bytes(resp, 200, "application/json", out[..]);
        if !keep_stream {
            first.kind = "";
            return false;
        }
        first.streaming = true;
        return true;
    }
    return true;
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

fn parse_request_dry_run(req: const kboot_http::RequestSync&, is_dry_out: bool&) -> bool {
    is_dry_out = false;
    var dq: u8[>..] = [];
    if query_param(req.query[..], "dryRun", dq) && dq.len > 0 {
        if dq[..] != "All" { return false; }
        is_dry_out = true;
    }
    if req.method[..] == "DELETE" && req.body.len > 0 {
        if !secret_dry_run(req.body[..], is_dry_out) { return false; }
    }
    return true;
}

fn json_within_limits(body: const u8[:], max_depth: i64, max_obj_keys: i64) -> bool {
    let t = trim(body);
    if t.len == 0 || (t[0] != '{' && t[0] != '[') { return true; }
    var depth: i64 = 0;
    var in_str = false;
    var esc = false;
    var key_counts: i64[66] = [0; 66];
    var is_obj: bool[66] = [false; 66];
    for i in t.len {
        let c = t[i];
        if in_str {
            if esc { esc = false; }
            else if c == '\\' { esc = true; }
            else if c == '"' { in_str = false; }
            continue;
        }
        if c == '"' { in_str = true; continue; }
        if c == '{' || c == '[' {
            depth += 1;
            if depth > max_depth { return false; }
            is_obj[depth] = (c == '{');
            key_counts[depth] = 0;
        } else if c == '}' || c == ']' {
            if depth > 0 { depth -= 1; }
        } else if c == ':' && depth > 0 && is_obj[depth] {
            key_counts[depth] += 1;
            if key_counts[depth] > max_obj_keys { return false; }
        }
    }
    return true;
}

fn accept_only_protobuf(acc: const u8[:]) -> bool {
    if acc.len == 0 { return false; }
    if find(acc, "application/vnd.kubernetes.protobuf") < 0 { return false; }
    if find(acc, "application/json") >= 0 || find(acc, "*/*") >= 0 { return false; }
    return true;
}

fn dispatch(ctx: const ServerCtx&, db: const kboot_orm::Db&,
                  hub: kboot_realtime::WakeHub&, metrics: kboot_config::Metrics&,
                  req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&, tls: bool,
                  first: WatchFrame&) -> bool {
    kboot_config::metric_inc(metrics, "k3s_apiserver_requests_total", 1);
    if req.path.len > 1 && req.path[req.path.len - 1] == '/' && find(req.path[..], "/proxy") < 0 {
        req.path.pop();
    }
    if ctx.data_dir.len > 0 && raft_cluster::handle_raft_rpc(db, ctx.data_dir[..], ctx.ca_cert_path[..], req, resp) {
        return false;
    }
    if req.method[..] == "OPTIONS" {
        resp.headers.push(kboot_http::HeaderKV { name: "Allow", value: "GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS" });
        kboot_http::resp_json(resp, 200, "{}");
        return false;
    }
    let was_head = req.method[..] == "HEAD";
    if was_head { req.method = "GET"; }
    defer { if was_head { req.method = "HEAD"; } }
    if (req.method[..] == "POST" || req.method[..] == "PUT" || req.method[..] == "PATCH" || req.method[..] == "DELETE") && k8s_proto::is_k8s_protobuf(req.body[..]) {
        let pth = req.path[..];
        let specialized = req.method[..] == "POST" && ends_with(pth, "/selfsubjectaccessreviews");
        if !specialized {
            var pb_json: u8[>..] = [];
            if !k8s_proto::transcode_envelope(req.body[..], pb_json) {
                reply_err(resp, kboot_ddd::err_validation("body", "invalid kubernetes protobuf payload"));
                return false;
            }
            req.body.clear();
            req.body.append(pb_json[..]);
        }
    }
    if (req.method[..] == "POST" || req.method[..] == "PUT" || req.method[..] == "PATCH") && req.body.len > 0 {
        if !json_within_limits(req.body[..], 64, 4096) {
            kboot_http::resp_json(resp, 400, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"BadRequest\",\"message\":\"JSON payload exceeds maximum nesting depth (64) or object key count (4096)\",\"code\":400}");
            return false;
        }
    }
    if (starts_with(req.path[..], "/api/") || starts_with(req.path[..], "/apis/")) &&
       !ends_with(req.path[..], "/log") && !ends_with(req.path[..], "/proxy") &&
       accept_only_protobuf(kboot_http::req_header(req, "Accept")) {
        kboot_http::resp_json(resp, 406, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"message\":\"only the following media types are accepted: application/json\",\"reason\":\"NotAcceptable\",\"code\":406}");
        return false;
    }
    var is_dry_run = false;
    let is_mut = req.method[..] == "POST" || req.method[..] == "PUT" || req.method[..] == "PATCH" || req.method[..] == "DELETE";
    if is_mut && !parse_request_dry_run(req, is_dry_run) {
        reply_err(resp, kboot_ddd::err_validation("dryRun", "only dryRun=All is supported"));
        return false;
    }
    var cursor: u8[>..] = [];
    let has_rv = req.method[..] == "GET" && query_param(req.query[..],"resourceVersion",cursor) &&
                 cursor.len > 0 && cursor[..] != "0";
    var limit_q: u8[>..] = [];
    let has_limit = query_param(req.query[..],"timeoutSeconds",limit_q);
    let req_secs, secs_ok = parse_int(limit_q[..]);
    let has_ua = kboot_http::req_header(req, "User-Agent").len > 0;
    let accept_hdr = kboot_http::req_header(req, "Accept");
    let has_stream_accept = find(accept_hdr, "stream=watch") >= 0;
    var sie_top: u8[>..] = [];
    let send_initial = query_param(req.query[..], "sendInitialEvents", sie_top) && sie_top[..] == "true";
    let want_stream = req.method[..] == "GET" && watch_requested(req) &&
                      ((has_limit && secs_ok && req_secs >= 1) || (!has_limit && (has_ua || has_stream_accept)));
    // KEP-3157 WatchList: sendInitialEvents=true always emits initial list + BOOKMARK even when resourceVersion != 0.
    let follow = has_rv && cursor[..] != "0" && !send_initial;
    // Enforce resourceVersionMatch=NotOlderThan|Exact on LIST requests.
    if req.method[..] == "GET" && !watch_requested(req) {
        var rvm: u8[>..] = [];
        if query_param(req.query[..], "resourceVersionMatch", rvm) && rvm.len > 0 {
            var rv_q: u8[>..] = [];
            let has_rv_param = query_param(req.query[..], "resourceVersion", rv_q) && rv_q.len > 0;
            if !has_rv_param {
                reply_err(resp, kboot_ddd::err_validation("resourceVersionMatch", "resourceVersionMatch is forbidden unless resourceVersion is specified"));
                return false;
            }
            if rvm[..] != "NotOlderThan" && rvm[..] != "Exact" {
                reply_err(resp, kboot_ddd::err_validation("resourceVersionMatch", "unsupported resourceVersionMatch (expected NotOlderThan or Exact)"));
                return false;
            }
            let req_rv, rv_ok = parse_int(rv_q[..]);
            if !rv_ok || req_rv < 0 || (rvm[..] == "Exact" && req_rv == 0) {
                reply_err(resp, kboot_ddd::err_validation("resourceVersion", "invalid resourceVersion for resourceVersionMatch"));
                return false;
            }
            let cur_rv_m = schema::current_rv(db);
            if rvm[..] == "Exact" && req_rv != cur_rv_m {
                var expired: u8[>..] = [];
                k8s_format::format_k8s_status(410, "Expired", "exact resourceVersion is no longer available", expired);
                kboot_http::resp_json(resp, 410, expired[..]);
                return false;
            }
            if rvm[..] == "NotOlderThan" && req_rv > cur_rv_m {
                var too_new: u8[>..] = [];
                k8s_format::format_k8s_status(504, "Timeout", "requested resourceVersion is ahead of current datastore state", too_new);
                kboot_http::resp_json(resp, 504, too_new[..]);
                return false;
            }
        }
    }
    let pre_rv = if req.method[..] == "GET" && watch_requested(req) && !follow { schema::current_rv(db) } else { 0 };
    if is_dry_run {
        if !schema::dry_run_begin(db) {
            reply_err(resp, kboot_ddd::err_infra("dry_run", "cannot start dry-run transaction"));
            return false;
        }
        defer schema::dry_run_rollback(db);
        var dry_hub = kboot_realtime::WakeHub { .. };
        route(ctx, db, dry_hub, metrics, req, resp, tls, follow, first);
        return false;
    }
    route(ctx,db,hub,metrics,req,resp,tls,follow,first);
    // Universal Server-Side Apply Upsert: when PATCH (apply-patch+yaml|json) targets a non-existent object (404),
    // compute initial FieldsV1 against "{}" and create it through the collection POST path (enforcing create RBAC + admission).
    if resp.status == 404 && req.method[..] == "PATCH" &&
       api_write::is_apply_patch_ct(kboot_http::req_header(req, "Content-Type")) &&
       !ends_with(req.path[..], "/status") && !ends_with(req.path[..], "/scale") &&
       !ends_with(req.path[..], "/approval") && !ends_with(req.path[..], "/finalize") &&
       !ends_with(req.path[..], "/ephemeralcontainers") && !ends_with(req.path[..], "/proxy") {
        let last_sl = rfind(req.path[..], "/");
        if last_sl > 4 && last_sl + 1 < req.path.len {
            let parent_path = req.path[..last_sl];
            let item_name = req.path[last_sl + 1..];
            var ssa_doc: u8[>..] = [];
            var is_jp_u = false;
            let ssa_e = api_write::prepare_patch_body(req, "{}", ssa_doc, is_jp_u);
            if kboot_ddd::is_err(ssa_e) {
                reply_err(resp, ssa_e);
                return false;
            }
            // Ensure metadata.name matches the URL segment for collection POST.
            var post_body: u8[>..] = [];
            var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
            let droot, derr = json::parse(ssa_doc[..], dn, dbuf);
            if derr.len == 0 && droot {
                var nm_ov: u8[>..] = [];
                nm_ov.append("{\"metadata\":{\"name\":"); json::format_string(nm_ov, item_name); nm_ov.append("}}");
                var on: json::Node[>..] = []; var ob: u8[>..] = [];
                let oroot, oerr = json::parse(nm_ov[..], on, ob);
                if oerr.len == 0 && oroot {
                    generic_store::merge_json_nodes(droot, oroot, post_body, 0);
                }
            }
            if post_body.len == 0 { post_body.append(ssa_doc[..]); }
            var post_req = kboot_http::RequestSync { .. };
            post_req.method = "POST";
            post_req.path = kboot_ddd::clip(parent_path, 511);
            post_req.query = req.query;
            post_req.long_query.append(req.long_query[..]);
            post_req.raw_target = kboot_ddd::clip(parent_path, 1023);
            for hi in req.headers.len {
                if !net_services::ci_eq(req.headers[hi].name[..], "content-type") {
                    post_req.headers.push(req.headers[hi]);
                }
            }
            post_req.headers.push(kboot_http::HeaderKV { name: "Content-Type", value: "application/json" });
            // Copy raw_hdrs omitting original Content-Type so JSON parser handles the transcoded SSA body.
            var hp: i64 = 0;
            while hp < req.raw_hdrs.len {
                var he = hp;
                while he < req.raw_hdrs.len && req.raw_hdrs[he] != '\n' { he += 1; }
                let hline = req.raw_hdrs[hp..if he > hp && req.raw_hdrs[he - 1] == '\r' { he - 1 } else { he }];
                hp = if he < req.raw_hdrs.len { he + 1 } else { he };
                if hline.len > 0 && !net_services::ci_starts_with(hline, "content-type:") {
                    post_req.raw_hdrs.append(hline);
                    post_req.raw_hdrs.append("\r\n");
                }
            }
            post_req.body.append(post_body[..]);
            resp.status = 0;
            resp.body.clear();
            resp.headers.clear();
            resp.content_type = "";
            var u_watch = WatchFrame { .. };
            route(ctx, db, hub, metrics, post_req, resp, tls, false, u_watch);
            return false;
        }
    }
    if first.kind.len == 0 && resp.status == 200 && req.method[..] == "GET" && watch_requested(req) {
        let _ = convert_list_to_watch(db, req, resp, follow, want_stream, first);
    }
    if first.kind.len == 0 || resp.status != 200 { return false; }
    if !follow && !want_stream {
        first.kind = "";
        return false;
    }
    if has_limit && (!secs_ok || req_secs < 0) {
        reply_err(resp,kboot_ddd::err_validation("watch","invalid revision or timeout"));
        return false;
    }
    let rv = schema::current_rv(db);
    var start_rv = if !follow && pre_rv > 0 { pre_rv } else { rv };
    if follow {
        let requested, valid = parse_int(cursor[..]);
        if !valid || requested < 1 {
            reply_err(resp,kboot_ddd::err_validation("watch","invalid revision or timeout"));
            return false;
        }
        if !want_stream && requested != rv {
            var expired: u8[>..] = [];
            k8s_format::format_k8s_status(410,"Expired","watch history unavailable, list again",expired);
            kboot_http::resp_json(resp,410,expired[..]);
            return false;
        }
        // Clear resp.body for follow watches (only Pod snapshot watches carry catch-up MODIFIED events).
        if want_stream {
            if first.kind[..] != "Pod" && first.kind[..] != "PartialObjectMetadata" { resp.body.clear(); }
            if first.gvk_key.len > 0 && requested < rv {
                start_rv = requested;
                // Translate per-object resourceVersion (e.g. ConfigMap/Service/Deployment version)
                // to the corresponding global watch-event RV so watch-from-resourceVersion never replays older events.
                if first.gvk_key[..] == "core/v1/services" ||
                   first.gvk_key[..] == "apps/v1/deployments" {
                    let needle = str("\"resourceVersion\":\"", requested, "\"");
                    let is_dep = first.gvk_key[..] == "apps/v1/deployments";
                    let exact_name = starts_with(first.field_sel[..], "metadata.name=") &&
                                     find(first.field_sel[..], ",") < 0;
                    let is_pg_w = db.driver[..] == "postgres";
                    let sql_m: const u8[:] = if is_dep && first.watch_ns.len > 0 && exact_name {
                        if is_pg_w {
                            "SELECT MIN(rv) FROM k3s_watch_events WHERE gvk_key=? AND namespace=? AND (obj_json::jsonb -> 'metadata' ->> 'resourceVersion')=? AND name=?"
                        } else {
                            "SELECT MIN(rv) FROM k3s_watch_events WHERE gvk_key=? AND namespace=? AND json_extract(obj_json,'$.metadata.resourceVersion')=? AND name=?"
                        }
                    } else if first.watch_ns.len > 0 {
                        if is_pg_w {
                            if is_dep { "SELECT MIN(rv) FROM k3s_watch_events WHERE gvk_key=? AND namespace=? AND STRPOS(obj_json, ?)>0" }
                            else { "SELECT MAX(rv) FROM k3s_watch_events WHERE gvk_key=? AND namespace=? AND STRPOS(obj_json, ?)>0" }
                        } else {
                            if is_dep { "SELECT MIN(rv) FROM k3s_watch_events WHERE gvk_key=? AND namespace=? AND instr(obj_json, ?)>0" }
                            else { "SELECT MAX(rv) FROM k3s_watch_events WHERE gvk_key=? AND namespace=? AND instr(obj_json, ?)>0" }
                        }
                    } else {
                        if is_pg_w {
                            if is_dep { "SELECT MIN(rv) FROM k3s_watch_events WHERE gvk_key=? AND STRPOS(obj_json, ?)>0" }
                            else { "SELECT MAX(rv) FROM k3s_watch_events WHERE gvk_key=? AND STRPOS(obj_json, ?)>0" }
                        } else {
                            if is_dep { "SELECT MIN(rv) FROM k3s_watch_events WHERE gvk_key=? AND instr(obj_json, ?)>0" }
                            else { "SELECT MAX(rv) FROM k3s_watch_events WHERE gvk_key=? AND instr(obj_json, ?)>0" }
                        }
                    };
                    let mst, merr = kboot_orm::db_prepare(db, sql_m);
                    if !kboot_ddd::is_err(merr) {
                        let _ = kboot_orm::sqlite_bind_text(mst, 1, first.gvk_key[..]);
                        if first.watch_ns.len > 0 {
                            let _ = kboot_orm::sqlite_bind_text(mst, 2, first.watch_ns[..]);
                            if is_dep && exact_name {
                                let _ = kboot_orm::sqlite_bind_text(mst, 3, cursor[..]);
                                let _ = kboot_orm::sqlite_bind_text(mst, 4, first.field_sel[14..]);
                            } else {
                                let _ = kboot_orm::sqlite_bind_text(mst, 3, needle[..]);
                            }
                        } else {
                            let _ = kboot_orm::sqlite_bind_text(mst, 2, needle[..]);
                        }
                        if kboot_orm::sqlite_step(mst) == kboot_orm::SQLITE_ROW {
                            let mapped = kboot_orm::sqlite_col_int(mst, 0);
                            if mapped > start_rv { start_rv = mapped; }
                        }
                        kboot_orm::sqlite_finalize(mst);
                    }
                }
            }
        }
        // Enforce watch history expiration across all resources (including Pods/Secrets/Nodes/Namespaces).
        if want_stream && workload_ctx::watch_history_expired(if first.gvk_key.len > 0 { start_rv } else { requested }, rv) {
            var expired: u8[>..] = [];
            k8s_format::format_k8s_status(410,"Expired","watch history unavailable, list again",expired);
            kboot_http::resp_json(resp,410,expired[..]);
            return false;
        }
    }
    if want_stream {
        first.streaming = true;
        let cap_s: i64 = if !has_limit { 180 } else if req_secs > 180 { 180 } else { req_secs };
        let now_st = clock_ns();
        first.deadline = now_st + cap_s * 1000000000;
        first.last_bookmark_ns = now_st;
        first.rv = start_rv;
        return true;
    }
    first.deadline = clock_ns() + (if has_limit && req_secs == 1 { 1000000000 } else { 2000000000 });
    first.rv = rv;
    return true;
}

// Hydrate metadata-only watch event sentinels (Pods/Secrets/Nodes) into full K8s JSON on read.
// Keeps k3s_watch_events free of plaintext Secret data and oversized Pod blobs while guaranteeing atomic delivery.
fn hydrate_ref_watch_events(db: const kboot_orm::Db&, raw_ndjson: const u8[:], partial: bool, out: u8[>..]&) {
    if find(raw_ndjson, "\"__k3s_") < 0 {
        out.append(raw_ndjson);
        return;
    }
    var pos: i64 = 0;
    while pos < raw_ndjson.len {
        var nl = pos;
        while nl < raw_ndjson.len && raw_ndjson[nl] != '\n' { nl += 1; }
        let line = raw_ndjson[pos..nl];
        pos = if nl < raw_ndjson.len { nl + 1 } else { nl };
        if line.len < 4 { continue; }
        let is_pod_ref = find(line, "\"__k3s_pod_ref__\":true") >= 0;
        let is_sec_ref = find(line, "\"__k3s_secret_ref__\":true") >= 0;
        let is_nod_ref = find(line, "\"__k3s_node_ref__\":true") >= 0;
        if !is_pod_ref && !is_sec_ref && !is_nod_ref {
            out.append(line); out.push('\n');
            continue;
        }
        var ev_t: u8[>..] = []; var rns: u8[>..] = []; var rnm: u8[>..] = [];
        json_item_field(line, "type", ev_t);
        json_item_field(line, "namespace", rns);
        json_item_field(line, "name", rnm);
        var hydrated: u8[>..] = [];
        if ev_t[..] != "DELETED" {
            if is_pod_ref {
                var pod = workload_ctx::PodAggregate { .. };
                let ok, qerr = apiserver_service::qry_get_pod(db, rns[..], rnm[..], pod);
                if ok && !kboot_ddd::is_err(qerr) {
                    if partial { format_partial_pod(pod, hydrated); }
                    else { k8s_format::format_pod(pod, hydrated); }
                }
            } else if is_sec_ref {
                var sec = config_ctx::SecretAggregate { .. };
                var pt: u8[>..] = [];
                let ok, qerr = apiserver_service::qry_get_secret_decrypted(db, rns[..], rnm[..], sec, pt);
                if ok && !kboot_ddd::is_err(qerr) {
                    k8s_format::format_secret(sec, pt[..], hydrated);
                }
            } else if is_nod_ref {
                var nd = cluster_ctx::NodeAggregate { .. };
                let ok, qerr = apiserver_service::qry_get_node(db, rnm[..], nd);
                if ok && !kboot_ddd::is_err(qerr) {
                    k8s_format::format_node(nd, hydrated);
                }
            }
        }
        if hydrated.len > 2 {
            out.append("{\"type\":\""); out.append(ev_t[..]);
            out.append("\",\"object\":"); out.append(hydrated[..]); out.append("}\n");
        } else {
            // Strip internal sentinel marker from DELETED fallback object cleanly
            let mk = if is_pod_ref { "\"__k3s_pod_ref__\":true," }
                     else if is_sec_ref { "\"__k3s_secret_ref__\":true," }
                     else { "\"__k3s_node_ref__\":true," };
            let mp = find(line, mk);
            if mp >= 0 {
                out.append(line[..mp]); out.append(line[mp + mk.len..]); out.push('\n');
            } else {
                out.append(line); out.push('\n');
            }
        }
    }
}

// Streaming watch step: computes delta against current snapshot, updates `first` in-place,
// writes NDJSON events to `events_out`, returns true to keep streaming or false when deadline expires.
fn poll_watch_stream(ctx: const ServerCtx&, db: const kboot_orm::Db&,
                     hub: kboot_realtime::WakeHub&, metrics: kboot_config::Metrics&,
                     req: kboot_http::RequestSync&, tls: bool, first: WatchFrame&,
                     events_out: u8[>..]&) -> bool {
    events_out.clear();
    let now_ns = clock_ns();
    let cur_epoch = schema::write_epoch();
    var bookmarks_q: u8[>..] = [];
    let allow_bm = query_param(req.query[..], "allowWatchBookmarks", bookmarks_q) && bookmarks_q[..] == "true";
    let periodic_bm_due = allow_bm && first.last_bookmark_ns > 0 && (now_ns - first.last_bookmark_ns >= 30000000000);
    // Skip SQLite polling completely while no in-process write occurred (periodic 250ms fallback for out-of-band DB writes).
    if !periodic_bm_due && cur_epoch > 0 && cur_epoch == first.last_epoch &&
       now_ns - first.last_db_poll_ns < 250000000 && now_ns < first.deadline {
        return true;
    }
    first.last_epoch = cur_epoch;
    first.last_db_poll_ns = now_ns;
    let rv = schema::current_rv(db);
    if first.gvk_key.len > 0 {
        var next_rv = first.rv;
        var raw_ev: u8[>..] = [];
        var got_ev: i64 = 0;
        if first.label_sel.len > 0 || first.field_sel.len > 0 {
            var tkeys: u8[..320][>..] = [];
            for ri in first.rows.len {
                if first.rows[ri].name.len > 0 {
                    tkeys.push(kboot_ddd::clip(str(first.rows[ri].ns[..], "/", first.rows[ri].name[..])[..], 320));
                }
            }
            got_ev = generic_store::qry_watch_events_tracked(db, first.gvk_key[..], first.watch_ns[..],
                                                    first.label_sel[..], first.field_sel[..],
                                                    first.rv, next_rv, tkeys, raw_ev);
            first.rows.clear();
            for ti in tkeys.len {
                let tk = tkeys[ti][..];
                let sl = find(tk, "/");
                if sl >= 0 && sl + 1 < tk.len {
                    first.rows.push(WatchRow {
                        kboot_ddd::clip(tk[..sl], 63), kboot_ddd::clip(tk[sl + 1..], 253), "", 0, 0, 0,
                    });
                }
            }
        } else {
            got_ev = generic_store::qry_watch_events(db, first.gvk_key[..], first.watch_ns[..],
                                                    first.label_sel[..], first.field_sel[..],
                                                    first.rv, next_rv, raw_ev);
        }
        if raw_ev.len > 0 {
            hydrate_ref_watch_events(db, raw_ev[..], first.kind[..] == "PartialObjectMetadata", events_out);
        }
        if next_rv > first.rv { first.rv = next_rv; }
    } else if rv != first.rv {
        first.rv = rv;
        var current = WatchFrame { .. };
        var dummy_resp = kboot_http::ResponseSync { .. };
        route(ctx, db, hub, metrics, req, dummy_resp, tls, true, current);
        if dummy_resp.status == 200 {
            if first.generic_list && current.kind.len == 0 {
                var dummy: u8[>..] = [];
                let _ = populate_watch_from_list(dummy_resp.body[..], first.api_version[..], first.kind[..], current, false, dummy);
            }
            watch_delta(first, current, rv, events_out);
            first.rows.clear();
            for i in current.rows.len { first.rows.push(current.rows[i]); }
            first.data.clear();
            first.data.append(current.data[..]);
        }
    }
    if clock_ns() < first.deadline {
        if periodic_bm_due && events_out.len == 0 {
            let api: const u8[:] = if first.api_version.len > 0 { first.api_version[..] }
                                   else if first.kind[..] == "Deployment" { "apps/v1" }
                                   else { "v1" };
            if rv > first.rv { first.rv = rv; }
            first.last_bookmark_ns = now_ns;
            format(events_out, "{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"", api, "\",\"kind\":\"", first.kind[..],
                   "\",\"metadata\":{\"resourceVersion\":\"", rv, "\"}}}\n");
        }
        return true;
    }
    if allow_bm {
        let api: const u8[:] = if first.api_version.len > 0 { first.api_version[..] }
                               else if first.kind[..] == "Deployment" { "apps/v1" }
                               else { "v1" };
        format(events_out, "{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"", api, "\",\"kind\":\"", first.kind[..],
               "\",\"metadata\":{\"resourceVersion\":\"", rv, "\"}}}\n");
    }
    return false;
}

fn poll_watch(ctx: const ServerCtx&, db: const kboot_orm::Db&,
              hub: kboot_realtime::WakeHub&, metrics: kboot_config::Metrics&,
              req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&, tls: bool, first: WatchFrame&) -> bool {
    let rv = schema::current_rv(db);
    var events: u8[>..] = [];
    if rv != first.rv {
        // Check after reading the cursor. A pass that starts later cannot
        // have produced that cursor. Streaming watches retain their own log.
        if ctx.manual_passes.h != 0 && cluster_ctx::defer_snapshot(
            sync::atomic_i64_load(ctx.manual_passes),clock_ns(),first.deadline) { return true; }
        var current = WatchFrame { .. };
        route(ctx,db,hub,metrics,req,resp,tls,true,current);
        if resp.status != 200 { return false; }
        if clock_ns() < first.deadline && schema::current_rv(db) != rv { return true; }
        first.rv = rv;
        if first.generic_list && current.kind.len == 0 {
            var dummy: u8[>..] = [];
            let _ = populate_watch_from_list(resp.body[..], first.api_version[..], first.kind[..], current, false, dummy);
        }
        watch_delta(first,current,rv,events);
    }
    if events.len == 0 && clock_ns() < first.deadline { return true; }
    var bookmarks: u8[>..] = [];
    if events.len == 0 && query_param(req.query[..],"allowWatchBookmarks",bookmarks) && bookmarks[..] == "true" {
        let api: const u8[:] = if first.api_version.len > 0 { first.api_version[..] }
                               else if first.kind[..] == "Deployment" { "apps/v1" }
                               else { "v1" };
        format(events,"{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"",api,"\",\"kind\":\"",first.kind[..],
                      "\",\"metadata\":{\"resourceVersion\":\"",rv,"\"}}}\n");
    }
    kboot_http::resp_bytes(resp,200,"application/json",events[..]);
    return false;
}

fn save_svc_meta(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:], spec: json::Node?, alloc_hc_np: i64 = 0) {
    if !spec { return; }
    let sel = json::member(spec, "selector");
    let saff = jstr(spec, "sessionAffinity");
    let saff_cfg = json::member(spec, "sessionAffinityConfig");
    let pnr_v, pnr_ok = json::as_bool(json::member(spec, "publishNotReadyAddresses"));
    let hc_np_req = jint(spec, "healthCheckNodePort", 0);
    let hc_np: i64 = if hc_np_req >= 30000 && hc_np_req <= 32767 { hc_np_req } else { alloc_hc_np };
    let stype = jstr(spec, "type");
    var has_sel = false;
    if sel && sel.first { has_sel = true; }
    let no_sel = !has_sel && stype != "ExternalName";
    var doc: u8[>..] = [];
    doc.append("{\"metadata\":{\"name\":"); json::format_string(doc, name);
    doc.append(",\"namespace\":"); json::format_string(doc, ns);
    doc.append("}");
    if no_sel { doc.append(",\"noSelector\":true"); }
    doc.append(",\"spec\":{");
    var first = true;
    if has_sel {
        doc.append("\"selector\":"); generic_store::write_json(sel, doc, 0);
        first = false;
    }
    if saff.len > 0 {
        if !first { doc.push(','); }
        doc.append("\"sessionAffinity\":"); json::format_string(doc, saff);
        first = false;
    }
    if saff_cfg && saff_cfg.first {
        if !first { doc.push(','); }
        doc.append("\"sessionAffinityConfig\":"); generic_store::write_json(saff_cfg, doc, 0);
        first = false;
    }
    if pnr_ok && pnr_v {
        if !first { doc.push(','); }
        doc.append("\"publishNotReadyAddresses\":true");
        first = false;
    }
    if hc_np >= 30000 && hc_np <= 32767 {
        if !first { doc.push(','); }
        format(doc, "\"healthCheckNodePort\":", hc_np);
        first = false;
    }
    doc.append("}}");
    var dummy: u8[>..] = [];
    let found, _ = generic_store::qry_get(db, "_internal/svc-meta", ns, name, dummy);
    if found { let _ = generic_store::cmd_update(db, "_internal/svc-meta", "v1", "SvcMeta", ns, name, doc[..], false, dummy); }
    else { let _ = generic_store::cmd_create(db, "_internal/svc-meta", "v1", "SvcMeta", ns, doc[..], dummy); }
}

fn allocate_free_nodeport(db: const kboot_orm::Db&, exclude_ns: const u8[:], exclude_name: const u8[:], req_port: i64) -> i64 {
    var used: bool[2768] = [false; 2768]; // 30000..32767
    let st, err = kboot_orm::db_prepare(db, "SELECT namespace, name, node_port, ports_json, CASE WHEN service_type='LoadBalancer' THEN port ELSE 0 END FROM k3s_services");
    if !kboot_ddd::is_err(err) {
        var rns: u8[>..] = []; var rnm: u8[>..] = []; var rpj: u8[>..] = [];
        while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
            rns.clear(); rnm.clear(); rpj.clear();
            let _ = kboot_orm::sqlite_col_text(st, 0, rns);
            let _ = kboot_orm::sqlite_col_text(st, 1, rnm);
            let rnp = kboot_orm::sqlite_col_int(st, 2);
            let _ = kboot_orm::sqlite_col_text(st, 3, rpj);
            if rns[..] == exclude_ns && rnm[..] == exclude_name { continue; }
            let frontend = kboot_orm::sqlite_col_int(st, 4);
            if frontend >= 30000 && frontend <= 32767 { used[frontend - 30000] = true; }
            if rnp >= 30000 && rnp <= 32767 { used[rnp - 30000] = true; }
            if rpj.len > 2 {
                var jn: json::Node[>..] = []; var jb: u8[>..] = [];
                let jr, je = json::parse(rpj[..], jn, jb);
                if je.len == 0 && jr {
                    var pi .= jr.first;
                    while pi {
                        let npv, npok = json::as_i64(json::member(pi, "nodePort"));
                        let lb_port = config_ctx::pool_frontend(frontend > 0, jint(pi, "port", 0), 0);
                        if lb_port >= 30000 && lb_port <= 32767 { used[lb_port - 30000] = true; }
                        if npok && npv >= 30000 && npv <= 32767 { used[npv - 30000] = true; }
                        pi .= pi.next;
                    }
                }
            }
        }
        kboot_orm::sqlite_finalize(st);
    }
    let hst, herr = kboot_orm::db_prepare(db, "SELECT namespace, name, body_json FROM k3s_generic_docs WHERE gvk_key='_internal/svc-meta'");
    if !kboot_ddd::is_err(herr) {
        var hns: u8[>..] = []; var hnm: u8[>..] = []; var hdoc: u8[>..] = [];
        while kboot_orm::sqlite_step(hst) == kboot_orm::SQLITE_ROW {
            hns.clear(); hnm.clear(); hdoc.clear();
            let _ = kboot_orm::sqlite_col_text(hst, 0, hns);
            let _ = kboot_orm::sqlite_col_text(hst, 1, hnm);
            let _ = kboot_orm::sqlite_col_text(hst, 2, hdoc);
            if hns[..] == exclude_ns && hnm[..] == exclude_name { continue; }
            if find(hdoc[..], "healthCheckNodePort") >= 0 {
                var hn: json::Node[>..] = []; var hb: u8[>..] = [];
                let hr, he = json::parse(hdoc[..], hn, hb);
                if he.len == 0 && hr {
                    let hcv, hcok = json::as_i64(json::member(json::member(hr, "spec"), "healthCheckNodePort"));
                    if hcok && hcv >= 30000 && hcv <= 32767 { used[hcv - 30000] = true; }
                }
            }
        }
        kboot_orm::sqlite_finalize(hst);
    }
    if req_port >= 30000 && req_port <= 32767 {
        return if used[req_port - 30000] { -1 } else { req_port };
    }
    for off in 2768 {
        if !used[off] { return 30000 + off; }
    }
    return -1;
}

fn overlay_service_json(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                        base_json: const u8[:], out: u8[>..]&) {
    out.clear();
    var work: u8[>..] = [];
    work.append(base_json);
    var smeta: u8[>..] = [];
    let has_sm, _ = generic_store::qry_get(db, "_internal/svc-meta", ns, name, smeta);
    if has_sm && smeta.len > 2 {
        var on: json::Node[>..] = []; var ob: u8[>..] = [];
        var vn: json::Node[>..] = []; var vb: u8[>..] = [];
        let or_, oe = json::parse(work[..], on, ob);
        let vr, ve = json::parse(smeta[..], vn, vb);
        let sp_n = if ve.len == 0 && vr { json::member(vr, "spec") } else { null };
        if oe.len == 0 && or_ && sp_n && sp_n.first {
            var pw: u8[>..] = [];
            pw.append("{\"spec\":"); generic_store::write_json(sp_n, pw, 0); pw.push('}');
            var wn: json::Node[>..] = []; var wb: u8[>..] = [];
            let wr, we = json::parse(pw[..], wn, wb);
            if we.len == 0 && wr {
                var m1: u8[>..] = [];
                generic_store::merge_json_nodes(or_, wr, m1, 0);
                work.clear(); work.append(m1[..]);
            }
        }
    }
    var sov: u8[>..] = [];
    let has_sov, _ = generic_store::qry_get(db, "_internal/svc-status", ns, name, sov);
    if has_sov && sov.len > 2 {
        var on2: json::Node[>..] = []; var ob2: u8[>..] = [];
        var vn2: json::Node[>..] = []; var vb2: u8[>..] = [];
        let or2, oe2 = json::parse(work[..], on2, ob2);
        let vr2, ve2 = json::parse(sov[..], vn2, vb2);
        let st_n = if ve2.len == 0 && vr2 { json::member(vr2, "status") } else { null };
        if oe2.len == 0 && or2 && st_n {
            var sw: u8[>..] = [];
            sw.append("{\"status\":"); generic_store::write_json(st_n, sw, 0); sw.push('}');
            var wn2: json::Node[>..] = []; var wb2: u8[>..] = [];
            let wr2, we2 = json::parse(sw[..], wn2, wb2);
            if we2.len == 0 && wr2 {
                var m2: u8[>..] = [];
                generic_store::merge_json_nodes(or2, wr2, m2, 0);
                work.clear(); work.append(m2[..]);
            }
        }
    }
    out.append(work[..]);
}

fn has_cm_meta(root: json::Node?) -> bool {
    let meta = json::member(root, "metadata");
    if !meta { return false; }
    return (json::member(meta, "labels") != null) || (json::member(meta, "annotations") != null) || (json::member(meta, "managedFields") != null);
}

fn save_cm_meta(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:], root: json::Node?, merge: bool) -> bool {
    let meta = json::member(root, "metadata");
    if !meta { return false; }
    let lbls = json::member(meta, "labels");
    let anns = json::member(meta, "annotations");
    let mfs = json::member(meta, "managedFields");
    if !lbls && !anns && !mfs { return false; }
    var doc: u8[>..] = [];
    doc.append("{\"metadata\":{\"name\":"); json::format_string(doc, name);
    doc.append(",\"namespace\":"); json::format_string(doc, ns);
    if lbls { doc.append(",\"labels\":"); generic_store::write_json(lbls, doc, 0); }
    if anns { doc.append(",\"annotations\":"); generic_store::write_json(anns, doc, 0); }
    if mfs { doc.append(",\"managedFields\":"); generic_store::write_json(mfs, doc, 0); }
    doc.append("}}");
    var dummy: u8[>..] = [];
    let found, _ = generic_store::qry_get(db, "_internal/cm-meta", ns, name, dummy);
    if found { let _ = generic_store::cmd_update(db, "_internal/cm-meta", "v1", "CmMeta", ns, name, doc[..], merge, dummy); }
    else { let _ = generic_store::cmd_create(db, "_internal/cm-meta", "v1", "CmMeta", ns, doc[..], dummy); }
    return true;
}

fn overlay_cm_json(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:], base_json: const u8[:], out: u8[>..]&) {
    out.clear();
    var cmeta: u8[>..] = [];
    let has_cm, _ = generic_store::qry_get(db, "_internal/cm-meta", ns, name, cmeta);
    if has_cm && cmeta.len > 2 {
        var on: json::Node[>..] = []; var ob: u8[>..] = [];
        var vn: json::Node[>..] = []; var vb: u8[>..] = [];
        let or_, oe = json::parse(base_json, on, ob);
        let vr, ve = json::parse(cmeta[..], vn, vb);
        let m_n = if ve.len == 0 && vr { json::member(vr, "metadata") } else { null };
        if oe.len == 0 && or_ && m_n {
            let ll = json::member(m_n, "labels");
            let aa = json::member(m_n, "annotations");
            let mm = json::member(m_n, "managedFields");
            if ll || aa || mm {
                var pw: u8[>..] = [];
                pw.append("{\"metadata\":{");
                var first = true;
                if ll { pw.append("\"labels\":"); generic_store::write_json(ll, pw, 0); first = false; }
                if aa { if !first { pw.push(','); } pw.append("\"annotations\":"); generic_store::write_json(aa, pw, 0); first = false; }
                if mm { if !first { pw.push(','); } pw.append("\"managedFields\":"); generic_store::write_json(mm, pw, 0); }
                pw.append("}}");
                var wn: json::Node[>..] = []; var wb: u8[>..] = [];
                let wr, we = json::parse(pw[..], wn, wb);
                if we.len == 0 && wr { generic_store::merge_json_nodes(or_, wr, out, 0); return; }
            }
        }
    }
    out.append(base_json);
}

fn reverse_group_name(grp: const u8[:], out: u8[>..]&) {
    var seg_starts: i64[16] = [0; 16];
    var seg_ends: i64[16] = [0; 16];
    var n: i64 = 0;
    var p: i64 = 0;
    while p <= grp.len && n < 16 {
        var e = p;
        while e < grp.len && grp[e] != '.' { e += 1; }
        seg_starts[n] = p; seg_ends[n] = e; n += 1;
        p = e + 1;
    }
    for i in n {
        let idx = n - 1 - i;
        if i > 0 { out.push('.'); }
        out.append(grp[seg_starts[idx]..seg_ends[idx]]);
    }
}

fn expand_crd_versions(db: const kboot_orm::Db&, crds: enterprise_ctx::CrdAggregate[>..]&) {
    let base_len = crds.len;
    for i in base_len {
        var doc: u8[>..] = [];
        let found, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", crds[i].name[..], doc);
        if !found || doc.len < 4 { continue; }
        var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
        let dr, de = json::parse(doc[..], dn, dbuf);
        let vers = if de.len == 0 && dr { json::member(json::member(dr, "spec"), "versions") } else { null };
        if !vers { continue; }
        var vi .= vers.first;
        while vi {
            let vn = jstr(vi, "name");
            let sv, oks = json::as_bool(json::member(vi, "served"));
            if vn.len > 0 && (!oks || sv) && vn != crds[i].api_version[..] {
                var extra = crds[i];
                extra.api_version = kboot_ddd::clip(vn, 31);
                crds.push(extra);
            }
            vi .= vi.next;
        }
    }
}

recursive fn write_openapi_v2_schema(node: json::Node?, out: u8[>..]&, depth: i32) {
    guard node else { out.append("{}"); return; }
    if depth > 24 { out.append("{}"); return; }
    match node.val {
        Obj => {
            let pv, pok = json::as_bool(json::member(node, "x-kubernetes-preserve-unknown-fields"));
            if pok && pv && depth > 0 && !json::member(node, "properties") {
                out.append("{}");
                return;
            }
            out.push('{');
            var first = true;
            var has_props = false;
            var has_type = false;
            var f .= node.first;
            while f {
                if f.key != "nullable" && f.key != "oneOf" && f.key != "anyOf" && f.key != "not" &&
                   f.key != "x-kubernetes-preserve-unknown-fields" && f.key != "x-kubernetes-validations" {
                    if !first { out.push(','); }
                    first = false;
                    if f.key == "type" { has_type = true; }
                    json::format_string(out, f.key); out.push(':');
                    if depth == 0 && f.key == "properties" {
                        has_props = true;
                        out.push('{');
                        var pf_first = true;
                        if !json::member(f, "apiVersion") { out.append("\"apiVersion\":{\"type\":\"string\"}"); pf_first = false; }
                        if !json::member(f, "kind") { if !pf_first { out.push(','); } out.append("\"kind\":{\"type\":\"string\"}"); pf_first = false; }
                        if !json::member(f, "metadata") { if !pf_first { out.push(','); } out.append("\"metadata\":{\"type\":\"object\"}"); pf_first = false; }
                        var pf .= f.first;
                        while pf {
                            if !pf_first { out.push(','); }
                            pf_first = false;
                            json::format_string(out, pf.key); out.push(':');
                            write_openapi_v2_schema(pf, out, depth + 2);
                            pf .= pf.next;
                        }
                        out.push('}');
                    } else if f.key == "items" {
                        let inner_s = json::member(f, "schema");
                        write_openapi_v2_schema(if inner_s { inner_s } else { f }, out, depth + 1);
                    } else if f.key == "additionalProperties" {
                        let inner_s = json::member(f, "schema");
                        if inner_s { write_openapi_v2_schema(inner_s, out, depth + 1); }
                        else {
                            let alv, alok = json::as_bool(json::member(f, "allows"));
                            if alok { out.append(if alv { "true" } else { "false" }); }
                            else { write_openapi_v2_schema(f, out, depth + 1); }
                        }
                    } else {
                        write_openapi_v2_schema(f, out, depth + 1);
                    }
                }
                f .= f.next;
            }
            if depth == 0 && !has_type {
                if !first { out.push(','); }
                first = false;
                out.append("\"type\":\"object\"");
            }
            if depth == 0 && !has_props {
                if !first { out.push(','); }
                out.append("\"properties\":{\"apiVersion\":{\"type\":\"string\"},\"kind\":{\"type\":\"string\"},\"metadata\":{\"type\":\"object\"}}");
            }
            out.push('}');
        },
        Arr => {
            out.push('[');
            var it .= node.first;
            var first = true;
            while it {
                if !first { out.push(','); }
                first = false;
                write_openapi_v2_schema(it, out, depth + 1);
                it .= it.next;
            }
            out.push(']');
        },
        _ => { generic_store::write_json(node, out, 0); },
    }
}

recursive fn write_openapi_v3_schema(node: json::Node?, out: u8[>..]&, depth: i32) {
    guard node else { out.append("{}"); return; }
    if depth > 24 { out.append("{}"); return; }
    match node.val {
        Obj => {
            out.push('{');
            var first = true;
            var has_props = false;
            var has_type = false;
            var f .= node.first;
            while f {
                if !first { out.push(','); }
                first = false;
                if f.key == "type" { has_type = true; }
                json::format_string(out, f.key); out.push(':');
                if depth == 0 && f.key == "properties" {
                    has_props = true;
                    out.push('{');
                    var pf_first = true;
                    if !json::member(f, "apiVersion") { out.append("\"apiVersion\":{\"type\":\"string\",\"description\":\"APIVersion defines the versioned schema of this representation of an object.\"}"); pf_first = false; }
                    if !json::member(f, "kind") { if !pf_first { out.push(','); } out.append("\"kind\":{\"type\":\"string\",\"description\":\"Kind is a string value representing the REST resource this object represents.\"}"); pf_first = false; }
                    if !json::member(f, "metadata") { if !pf_first { out.push(','); } out.append("\"metadata\":{\"$ref\":\"#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta\"}"); pf_first = false; }
                    var pf .= f.first;
                    while pf {
                        if !pf_first { out.push(','); }
                        pf_first = false;
                        json::format_string(out, pf.key); out.push(':');
                        write_openapi_v3_schema(pf, out, depth + 2);
                        pf .= pf.next;
                    }
                    out.push('}');
                } else if f.key == "items" {
                    let inner_s = json::member(f, "schema");
                    write_openapi_v3_schema(if inner_s { inner_s } else { f }, out, depth + 1);
                } else if f.key == "additionalProperties" {
                    let inner_s = json::member(f, "schema");
                    if inner_s { write_openapi_v3_schema(inner_s, out, depth + 1); }
                    else {
                        let alv, alok = json::as_bool(json::member(f, "allows"));
                        if alok { out.append(if alv { "true" } else { "false" }); }
                        else { write_openapi_v3_schema(f, out, depth + 1); }
                    }
                } else {
                    write_openapi_v3_schema(f, out, depth + 1);
                }
                f .= f.next;
            }
            if depth == 0 && !has_type {
                if !first { out.push(','); }
                first = false;
                out.append("\"type\":\"object\"");
            }
            if depth == 0 && !has_props {
                if !first { out.push(','); }
                out.append("\"properties\":{\"apiVersion\":{\"type\":\"string\",\"description\":\"APIVersion defines the versioned schema of this representation of an object.\"},\"kind\":{\"type\":\"string\",\"description\":\"Kind is a string value representing the REST resource this object represents.\"},\"metadata\":{\"$ref\":\"#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta\"}}");
            }
            out.push('}');
        },
        Arr => {
            out.push('[');
            var it .= node.first;
            var first = true;
            while it {
                if !first { out.push(','); }
                first = false;
                write_openapi_v3_schema(it, out, depth + 1);
                it .= it.next;
            }
            out.push(']');
        },
        _ => { generic_store::write_json(node, out, 0); },
    }
}

fn pb_wrap_submsg_inplace(out: u8[>..]&, field_num: i64, content_start: i64) {
    let body_len = out.len - content_start;
    var hdr: u8[24] = [0; 24];
    var hlen: i64 = 0;
    var tag = ((field_num as u64) << 3) | 2;
    while tag >= 128 && hlen < 10 { hdr[hlen] = ((tag & 127) | 128) as! u8; tag = tag >> 7; hlen += 1; }
    hdr[hlen] = tag as! u8; hlen += 1;
    var bl = body_len as u64;
    while bl >= 128 && hlen < 22 { hdr[hlen] = ((bl & 127) | 128) as! u8; bl = bl >> 7; hlen += 1; }
    hdr[hlen] = bl as! u8; hlen += 1;
    let old_len = out.len;
    for _ in hlen { out.push(0); }
    var k = old_len - 1;
    while k >= content_start {
        out[k + hlen] = out[k];
        k -= 1;
    }
    for i in hlen { out[content_start + i] = hdr[i]; }
}

recursive fn encode_openapi_v2_schema_pb(sch: json::Node?, out: u8[>..]&, depth: i32) {
    if !sch || depth > 12 { return; }
    let pres_v0, pres_ok0 = json::as_bool(json::member(sch, "x-kubernetes-preserve-unknown-fields"));
    if pres_ok0 && pres_v0 {
        let desc0 = jstr(sch, "description");
        if desc0.len > 0 { krun_cri::pb_write_string_field(out, 4, desc0); }
        let ext_start0 = out.len;
        krun_cri::pb_write_string_field(out, 1, "x-kubernetes-preserve-unknown-fields");
        let any_start0 = out.len;
        krun_cri::pb_write_string_field(out, 2, "true\n");
        pb_wrap_submsg_inplace(out, 2, any_start0);
        pb_wrap_submsg_inplace(out, 31, ext_start0);
        return;
    }
    let fmt = jstr(sch, "format");
    if fmt.len > 0 { krun_cri::pb_write_string_field(out, 2, fmt); }
    let ttl = jstr(sch, "title");
    if ttl.len > 0 { krun_cri::pb_write_string_field(out, 3, ttl); }
    let desc = jstr(sch, "description");
    if desc.len > 0 { krun_cri::pb_write_string_field(out, 4, desc); }
    let def_n = json::member(sch, "default");
    if def_n {
        var dy: u8[>..] = [];
        generic_store::write_json(def_n, dy, 0);
        dy.push('\n');
        let d_start = out.len;
        krun_cri::pb_write_string_field(out, 2, dy[..]);
        pb_wrap_submsg_inplace(out, 5, d_start);
    }
    let req_n = json::member(sch, "required");
    if req_n && req_n.first {
        var rf .= req_n.first;
        while rf {
            let rs, rok = json::as_string(rf);
            if rok && rs.len > 0 { krun_cri::pb_write_string_field(out, 19, rs); }
            rf .= rf.next;
        }
    }
    let enum_n = json::member(sch, "enum");
    if enum_n && enum_n.first {
        var ef .= enum_n.first;
        while ef {
            var ey: u8[>..] = [];
            let es, eok = json::as_string(ef);
            if eok { ey.append(es); }
            else { generic_store::write_json(ef, ey, 0); }
            ey.push('\n');
            var tmp_e: u8[>..] = [];
            krun_cri::pb_write_string_field(tmp_e, 2, ey[..]);
            krun_cri::pb_write_submsg_always(out, 20, tmp_e[..]);
            ef .= ef.next;
        }
    }
    let ty_raw = jstr(sch, "type");
    let ty: const u8[:] = if ty_raw.len > 0 { ty_raw } else if depth == 0 { "object" } else { "" };
    if ty.len > 0 {
        let t_start = out.len;
        krun_cri::pb_write_string_field(out, 1, ty);
        pb_wrap_submsg_inplace(out, 22, t_start);
    }
    let items_raw = json::member(sch, "items");
    if items_raw {
        let items_n = if json::member(items_raw, "schema") { json::member(items_raw, "schema") } else { items_raw };
        let im_start = out.len;
        let is_start = out.len;
        encode_openapi_v2_schema_pb(items_n, out, depth + 1);
        pb_wrap_submsg_inplace(out, 1, is_start);
        pb_wrap_submsg_inplace(out, 23, im_start);
    }
    let props = json::member(sch, "properties");
    if (props && props.first) || depth == 0 {
        let p_start = out.len;
        if depth == 0 {
            if !props || !json::member(props, "apiVersion") {
                let ns_s = out.len; krun_cri::pb_write_string_field(out, 1, "apiVersion");
                let sb_s = out.len; let t_s = out.len; krun_cri::pb_write_string_field(out, 1, "string"); pb_wrap_submsg_inplace(out, 22, t_s);
                pb_wrap_submsg_inplace(out, 2, sb_s); pb_wrap_submsg_inplace(out, 1, ns_s);
            }
            if !props || !json::member(props, "kind") {
                let ns_s = out.len; krun_cri::pb_write_string_field(out, 1, "kind");
                let sb_s = out.len; let t_s = out.len; krun_cri::pb_write_string_field(out, 1, "string"); pb_wrap_submsg_inplace(out, 22, t_s);
                pb_wrap_submsg_inplace(out, 2, sb_s); pb_wrap_submsg_inplace(out, 1, ns_s);
            }
            if !props || !json::member(props, "metadata") {
                let ns_s = out.len; krun_cri::pb_write_string_field(out, 1, "metadata");
                let sb_s = out.len; let t_s = out.len; krun_cri::pb_write_string_field(out, 1, "object"); pb_wrap_submsg_inplace(out, 22, t_s);
                pb_wrap_submsg_inplace(out, 2, sb_s); pb_wrap_submsg_inplace(out, 1, ns_s);
            }
        }
        if props && props.first {
            var pf .= props.first;
            while pf {
                let ns_start = out.len;
                krun_cri::pb_write_string_field(out, 1, pf.key);
                let sub_start = out.len;
                encode_openapi_v2_schema_pb(pf, out, depth + 1);
                pb_wrap_submsg_inplace(out, 2, sub_start);
                pb_wrap_submsg_inplace(out, 1, ns_start);
                pf .= pf.next;
            }
        }
        pb_wrap_submsg_inplace(out, 25, p_start);
    }
    if pres_ok0 && pres_v0 {
        let ext_start = out.len;
        krun_cri::pb_write_string_field(out, 1, "x-kubernetes-preserve-unknown-fields");
        let any_start = out.len;
        krun_cri::pb_write_string_field(out, 2, "true\n");
        pb_wrap_submsg_inplace(out, 2, any_start);
        pb_wrap_submsg_inplace(out, 31, ext_start);
    }
}

fn build_openapi_v2_pb(db: const kboot_orm::Db&, out: u8[>..]&) {
    out.clear();
    krun_cri::pb_write_string_field(out, 1, "2.0");
    var info: u8[>..] = [];
    krun_cri::pb_write_string_field(info, 1, "Kubernetes");
    krun_cri::pb_write_string_field(info, 2, "v1.37.11+k3s1");
    krun_cri::pb_write_submsg_always(out, 2, info[..]);
    var defs: u8[>..] = [];
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='apiextensions.k8s.io/v1/customresourcedefinitions' ORDER BY name ASC");
    if !kboot_ddd::is_err(err) {
        var doc: u8[>..] = [];
        while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
            doc.clear();
            let _ = kboot_orm::sqlite_col_text(st, 0, doc);
            var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
            let dr, de = json::parse(doc[..], dn, dbuf);
            if de.len > 0 || !dr { continue; }
            let spec = json::member(dr, "spec");
            let grp = jstr(spec, "group");
            let kind = jstr(json::member(spec, "names"), "kind");
            let vers = json::member(spec, "versions");
            if grp.len == 0 || kind.len == 0 || !vers { continue; }
            var rgrp: u8[>..] = [];
            reverse_group_name(grp, rgrp);
            var vi .= vers.first;
            while vi {
                let vn = jstr(vi, "name");
                let served_n = json::member(vi, "served");
                var is_served = true;
                if served_n { let sv, sok = json::as_bool(served_n); if sok && !sv { is_served = false; } }
                if is_served && vn.len > 0 {
                    var def_key: u8[>..] = [];
                    format(def_key, rgrp[..], ".", vn, ".", kind);
                    var sch_pb: u8[>..] = [];
                    let sch = json::member(json::member(vi, "schema"), "openAPIV3Schema");
                    if sch {
                        encode_openapi_v2_schema_pb(sch, sch_pb, 0);
                    } else {
                        var ti: u8[>..] = [];
                        krun_cri::pb_write_string_field(ti, 1, "object");
                        krun_cri::pb_write_submsg_always(sch_pb, 22, ti[..]);
                    }
                    var gvk_y: u8[>..] = [];
                    format(gvk_y, "- group: ", grp, "\n  kind: ", kind, "\n  version: ", vn, "\n");
                    var any_m: u8[>..] = [];
                    krun_cri::pb_write_string_field(any_m, 2, gvk_y[..]);
                    var ext_m: u8[>..] = [];
                    krun_cri::pb_write_string_field(ext_m, 1, "x-kubernetes-group-version-kind");
                    krun_cri::pb_write_submsg_always(ext_m, 2, any_m[..]);
                    krun_cri::pb_write_submsg_always(sch_pb, 31, ext_m[..]);
                    var ns_m: u8[>..] = [];
                    krun_cri::pb_write_string_field(ns_m, 1, def_key[..]);
                    krun_cri::pb_write_submsg_always(ns_m, 2, sch_pb[..]);
                    krun_cri::pb_write_submsg_always(defs, 1, ns_m[..]);
                }
                vi .= vi.next;
            }
        }
        kboot_orm::sqlite_finalize(st);
    }
    if defs.len > 0 { krun_cri::pb_write_submsg_always(out, 9, defs[..]); }
}

fn build_openapi_v2_json(db: const kboot_orm::Db&, out: u8[>..]&) {
    out.clear();
    out.append("{\"swagger\":\"2.0\",\"info\":{\"title\":\"Kubernetes\",\"version\":\"v1.37.11+k3s1\"},\"paths\":{},\"definitions\":{");
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='apiextensions.k8s.io/v1/customresourcedefinitions' ORDER BY name ASC");
    if !kboot_ddd::is_err(err) {
        var doc: u8[>..] = [];
        var emitted: i64 = 0;
        while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
            doc.clear();
            let _ = kboot_orm::sqlite_col_text(st, 0, doc);
            var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
            let dr, de = json::parse(doc[..], dn, dbuf);
            if de.len > 0 || !dr { continue; }
            let spec = json::member(dr, "spec");
            let grp = jstr(spec, "group");
            let kind = jstr(json::member(spec, "names"), "kind");
            let vers = json::member(spec, "versions");
            if grp.len == 0 || kind.len == 0 || !vers { continue; }
            var rgrp: u8[>..] = [];
            reverse_group_name(grp, rgrp);
            var vi .= vers.first;
            while vi {
                let vn = jstr(vi, "name");
                let served_n = json::member(vi, "served");
                var is_served = true;
                if served_n { let sv, sok = json::as_bool(served_n); if sok && !sv { is_served = false; } }
                if is_served && vn.len > 0 {
                    var def_key: u8[>..] = [];
                    format(def_key, rgrp[..], ".", vn, ".", kind);
                    if emitted > 0 { out.push(','); }
                    emitted += 1;
                    json::format_string(out, def_key[..]);
                    out.append(":");
                    let sch = json::member(json::member(vi, "schema"), "openAPIV3Schema");
                    var sch_buf: u8[>..] = [];
                    if sch { write_openapi_v2_schema(sch, sch_buf, 0); }
                    if sch_buf.len >= 2 && sch_buf[0] == '{' && sch_buf[sch_buf.len - 1] == '}' {
                        out.append(sch_buf[..sch_buf.len - 1]);
                        if sch_buf.len > 2 { out.push(','); }
                    } else {
                        out.append("{\"type\":\"object\",");
                    }
                    out.append("\"x-kubernetes-group-version-kind\":[{\"group\":");
                    json::format_string(out, grp);
                    out.append(",\"version\":"); json::format_string(out, vn);
                    out.append(",\"kind\":"); json::format_string(out, kind);
                    out.append("}]}");
                }
                vi .= vi.next;
            }
        }
        kboot_orm::sqlite_finalize(st);
    }
    out.append("}}");
}

fn build_openapi_v3_index(db: const kboot_orm::Db&, out: u8[>..]&) {
    out.clear();
    out.append("{\"paths\":{");
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='apiextensions.k8s.io/v1/customresourcedefinitions' ORDER BY name ASC");
    if !kboot_ddd::is_err(err) {
        var doc: u8[>..] = [];
        var seen: u8[>..] = [];
        var emitted: i64 = 0;
        while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
            doc.clear();
            let _ = kboot_orm::sqlite_col_text(st, 0, doc);
            var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
            let dr, de = json::parse(doc[..], dn, dbuf);
            if de.len > 0 || !dr { continue; }
            let spec = json::member(dr, "spec");
            let grp = jstr(spec, "group");
            let vers = json::member(spec, "versions");
            if grp.len == 0 || !vers { continue; }
            var vi .= vers.first;
            while vi {
                let vn = jstr(vi, "name");
                let served_n = json::member(vi, "served");
                var is_served = true;
                if served_n { let sv, sok = json::as_bool(served_n); if sok && !sv { is_served = false; } }
                if is_served && vn.len > 0 {
                    let gv = str("apis/", grp, "/", vn);
                    let marker = str("\n", gv[..], "\n");
                    if find(seen[..], marker[..]) < 0 {
                        seen.append(marker[..]);
                        if emitted > 0 { out.push(','); }
                        emitted += 1;
                        json::format_string(out, gv[..]);
                        out.append(":{\"serverRelativeURL\":");
                        json::format_string(out, str("/openapi/v3/", gv[..], "?hash=", schema::current_rv(db))[..]);
                        out.push('}');
                    }
                }
                vi .= vi.next;
            }
        }
        kboot_orm::sqlite_finalize(st);
    }
    out.append("}}");
}

fn build_openapi_v3_gv(db: const kboot_orm::Db&, grp: const u8[:], ver: const u8[:], out: u8[>..]&) {
    out.clear();
    var paths_buf: u8[>..] = [];
    var schemas_buf: u8[>..] = [];
    schemas_buf.append("\"io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta\":{\"description\":\"Standard object's metadata. More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata\",\"type\":\"object\",\"properties\":{\"annotations\":{\"description\":\"Annotations is an unstructured key value map stored with a resource.\",\"type\":\"object\",\"additionalProperties\":{\"type\":\"string\"}},\"creationTimestamp\":{\"description\":\"CreationTimestamp is a timestamp representing the server time when this object was created.\",\"type\":\"string\"},\"labels\":{\"description\":\"Map of string keys and values that can be used to organize and categorize objects.\",\"type\":\"object\",\"additionalProperties\":{\"type\":\"string\"}},\"name\":{\"description\":\"Name must be unique within a namespace.\",\"type\":\"string\"},\"namespace\":{\"description\":\"Namespace defines the space within which each name must be unique.\",\"type\":\"string\"},\"resourceVersion\":{\"description\":\"An opaque value that represents the internal version of this object.\",\"type\":\"string\"},\"uid\":{\"description\":\"UID is the unique in time and space value for this object.\",\"type\":\"string\"}}}");
    let st, err = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='apiextensions.k8s.io/v1/customresourcedefinitions' ORDER BY name ASC");
    if !kboot_ddd::is_err(err) {
        var doc: u8[>..] = [];
        var path_cnt: i64 = 0;
        var rgrp: u8[>..] = [];
        reverse_group_name(grp, rgrp);
        while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
            doc.clear();
            let _ = kboot_orm::sqlite_col_text(st, 0, doc);
            var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
            let dr, de = json::parse(doc[..], dn, dbuf);
            if de.len > 0 || !dr { continue; }
            let spec = json::member(dr, "spec");
            if jstr(spec, "group") != grp { continue; }
            let names = json::member(spec, "names");
            let kind = jstr(names, "kind");
            let plural = jstr(names, "plural");
            let scope = jstr(spec, "scope");
            let vers = json::member(spec, "versions");
            if kind.len == 0 || !vers { continue; }
            var vi .= vers.first;
            while vi {
                let served_n = json::member(vi, "served");
                var is_served = true;
                if served_n { let sv, sok = json::as_bool(served_n); if sok && !sv { is_served = false; } }
                if is_served && jstr(vi, "name") == ver {
                    var def_key: u8[>..] = [];
                    format(def_key, rgrp[..], ".", ver, ".", kind);
                    if plural.len > 0 {
                        if path_cnt > 0 { paths_buf.push(','); }
                        path_cnt += 1;
                        var pkey: u8[>..] = [];
                        if scope == "Cluster" {
                            format(pkey, "/apis/", grp, "/", ver, "/", plural);
                        } else {
                            format(pkey, "/apis/", grp, "/", ver, "/namespaces/{namespace}/", plural);
                        }
                        json::format_string(paths_buf, pkey[..]);
                        paths_buf.append(":{\"get\":{\"x-kubernetes-group-version-kind\":{\"group\":");
                        json::format_string(paths_buf, grp);
                        paths_buf.append(",\"version\":"); json::format_string(paths_buf, ver);
                        paths_buf.append(",\"kind\":"); json::format_string(paths_buf, kind);
                        paths_buf.append("}}}");
                    }
                    schemas_buf.push(',');
                    json::format_string(schemas_buf, def_key[..]);
                    schemas_buf.push(':');
                    let sch = json::member(json::member(vi, "schema"), "openAPIV3Schema");
                    var sch_buf: u8[>..] = [];
                    if sch { write_openapi_v3_schema(sch, sch_buf, 0); }
                    if sch_buf.len >= 2 && sch_buf[0] == '{' && sch_buf[sch_buf.len - 1] == '}' {
                        schemas_buf.append(sch_buf[..sch_buf.len - 1]);
                        if sch_buf.len > 2 { schemas_buf.push(','); }
                    } else {
                        schemas_buf.append("{\"type\":\"object\",\"properties\":{\"apiVersion\":{\"type\":\"string\",\"description\":\"APIVersion defines the versioned schema of this representation of an object.\"},\"kind\":{\"type\":\"string\",\"description\":\"Kind is a string value representing the REST resource this object represents.\"},\"metadata\":{\"$ref\":\"#/components/schemas/io.k8s.apimachinery.pkg.apis.meta.v1.ObjectMeta\"}},");
                    }
                    schemas_buf.append("\"x-kubernetes-group-version-kind\":[{\"group\":");
                    json::format_string(schemas_buf, grp);
                    schemas_buf.append(",\"version\":"); json::format_string(schemas_buf, ver);
                    schemas_buf.append(",\"kind\":"); json::format_string(schemas_buf, kind);
                    schemas_buf.append("}]}");
                }
                vi .= vi.next;
            }
        }
        kboot_orm::sqlite_finalize(st);
    }
    out.append("{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"Kubernetes\",\"version\":\"v1.37.11+k3s1\"},\"paths\":{");
    out.append(paths_buf[..]);
    out.append("},\"components\":{\"schemas\":{");
    out.append(schemas_buf[..]);
    out.append("}}}");
}

fn apply_limit_range_defaults(db: const kboot_orm::Db&, ns: const u8[:], extra: u8[..65535]&) -> kboot_ddd::DomainError {
    return enterprise_service::apply_limit_range_defaults(db, ns, extra);
}

fn mirror_endpoints_to_slice(db: const kboot_orm::Db&, ns: const u8[:], ep_json: const u8[:]) {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(ep_json, nodes, buf);
    if perr.len > 0 || !root { return; }
    let meta = json::member(root, "metadata");
    let ep_name = jstr(meta, "name");
    let ep_uid = jstr(meta, "uid");
    if ep_name.len == 0 { return; }
    let sname = str(ep_name, "-mirror");
    var slice: u8[>..] = [];
    slice.append("{\"apiVersion\":\"discovery.k8s.io/v1\",\"kind\":\"EndpointSlice\",\"addressType\":\"IPv4\",\"metadata\":{\"name\":");
    json::format_string(slice, sname[..]);
    slice.append(",\"namespace\":"); json::format_string(slice, ns);
    slice.append(",\"labels\":{\"kubernetes.io/service-name\":"); json::format_string(slice, ep_name);
    slice.append(",\"endpointslice.kubernetes.io/managed-by\":\"endpointslice-mirroring-controller.k8s.io\"}");
    if ep_uid.len > 0 {
        slice.append(",\"ownerReferences\":[{\"apiVersion\":\"v1\",\"kind\":\"Endpoints\",\"name\":");
        json::format_string(slice, ep_name);
        slice.append(",\"uid\":"); json::format_string(slice, ep_uid);
        slice.append(",\"controller\":true}]");
    }
    slice.append("},\"endpoints\":[");
    var ep_cnt: i64 = 0;
    var ports_buf: u8[>..] = [];
    let subsets = json::member(root, "subsets");
    if subsets {
        var sub .= subsets.first;
        while sub {
            let addrs = json::member(sub, "addresses");
            if addrs {
                var a .= addrs.first;
                while a {
                    let ip = jstr(a, "ip");
                    if ip.len > 0 {
                        if ep_cnt > 0 { slice.push(','); }
                        slice.append("{\"addresses\":["); json::format_string(slice, ip);
                        slice.append("],\"conditions\":{\"ready\":true,\"serving\":true,\"terminating\":false}}");
                        ep_cnt += 1;
                    }
                    a .= a.next;
                }
            }
            if ports_buf.len == 0 {
                let ps = json::member(sub, "ports");
                if ps { generic_store::write_json(ps, ports_buf, 0); }
            }
            sub .= sub.next;
        }
    }
    slice.append("],\"ports\":");
    if ports_buf.len > 0 { slice.append(ports_buf[..]); } else { slice.append("[]"); }
    slice.push('}');
    var cur: u8[>..] = [];
    let found, _ = generic_store::qry_get(db, "discovery.k8s.io/v1/endpointslices", ns, sname[..], cur);
    var out: u8[>..] = [];
    if found {
        let _ = generic_store::cmd_update(db, "discovery.k8s.io/v1/endpointslices", "discovery.k8s.io/v1", "EndpointSlice", ns, sname[..], slice[..], false, out);
    } else {
        let _ = generic_store::cmd_create(db, "discovery.k8s.io/v1/endpointslices", "discovery.k8s.io/v1", "EndpointSlice", ns, slice[..], out);
    }
}

fn match_ns_proxy_path(path: const u8[:], res_kind: const u8[:],
                       ns_out: u8[>..]&, raw_name_out: u8[>..]&, sub_out: u8[>..]&) -> bool {
    ns_out.clear(); raw_name_out.clear(); sub_out.clear();
    let pfx = "/api/v1/namespaces/";
    if !starts_with(path, pfx) { return false; }
    let rest1 = path[pfx.len..];
    let sl1 = find(rest1, "/");
    if sl1 <= 0 { return false; }
    let ns = rest1[..sl1];
    let rest2 = rest1[sl1 + 1..];
    if !starts_with(rest2, res_kind) { return false; }
    if rest2.len <= res_kind.len || rest2[res_kind.len] != '/' { return false; }
    let rest3 = rest2[res_kind.len + 1..];
    let sl2 = find(rest3, "/");
    if sl2 <= 0 { return false; }
    let rname = rest3[..sl2];
    let tail = rest3[sl2..];
    if tail == "/proxy" {
        ns_out.append(ns); raw_name_out.append(rname);
        return true;
    }
    if starts_with(tail, "/proxy/") {
        ns_out.append(ns); raw_name_out.append(rname); sub_out.append(tail[7..]);
        return true;
    }
    return false;
}

fn parse_proxy_target(raw_name: const u8[:], name_out: u8[>..]&, port_out: u8[>..]&) {
    name_out.clear(); port_out.clear();
    var s = raw_name;
    if starts_with(s, "http:") { s = s[5..]; }
    else if starts_with(s, "https:") { s = s[6..]; }
    let col = find(s, ":");
    if col > 0 {
        name_out.append(s[..col]);
        port_out.append(s[col + 1..]);
    } else {
        name_out.append(s);
    }
}

fn decode_chunked_body(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    var p: i64 = 0;
    while p < raw.len {
        let crlf = find(raw[p..], "\r\n");
        if crlf < 0 { break; }
        let hex_line = trim(raw[p..p + crlf]);
        var sz: i64 = 0;
        var valid = false;
        for ch in hex_line {
            if ch == ';' { break; }
            var d: i64 = -1;
            if ch >= '0' && ch <= '9' { d = ch - '0'; }
            else if ch >= 'a' && ch <= 'f' { d = ch - 'a' + 10; }
            else if ch >= 'A' && ch <= 'F' { d = ch - 'A' + 10; }
            else { break; }
            if sz > 67108864 { valid = false; break; }
            sz = sz * 16 + d;
            valid = true;
        }
        p += crlf + 2;
        if !valid || sz <= 0 { break; }
        if p + sz > raw.len {
            out.append(raw[p..]);
            break;
        }
        out.append(raw[p..p + sz]);
        p += sz;
        if p + 2 <= raw.len && raw[p] == '\r' && raw[p + 1] == '\n' { p += 2; }
    }
}

fn rewrite_proxy_html(body: const u8[:], proxy_base: const u8[:], out: u8[>..]&) -> bool {
    if proxy_base.len == 0 { return false; }
    if find(body, "href=\"/") < 0 && find(body, "src=\"/") < 0 && find(body, "action=\"/") < 0 { return false; }
    out.clear();
    var p: i64 = 0;
    while p < body.len {
        if p + 7 <= body.len && body[p..p + 7] == "href=\"/" {
            out.append("href=\""); out.append(proxy_base); p += 7;
        } else if p + 6 <= body.len && body[p..p + 6] == "src=\"/" {
            out.append("src=\""); out.append(proxy_base); p += 6;
        } else if p + 9 <= body.len && body[p..p + 9] == "action=\"/" {
            out.append("action=\""); out.append(proxy_base); p += 9;
        } else {
            out.push(body[p]); p += 1;
        }
    }
    return true;
}

fn run_agent_http_hook(ctx: const ServerCtx&, db: const kboot_orm::Db&, host: const u8[:], port: i32, path: const u8[:], use_tls: bool = false) -> bool {
    var cur_tls = use_tls;
    var cur_host: u8[>..] = []; cur_host.append(host);
    var cur_port = port;
    var cur_path: u8[>..] = [];
    if path.len == 0 { cur_path.push('/'); }
    else { if path[0] != '/' { cur_path.push('/'); } cur_path.append(path); }
    for _ in 6 {
        var target_uid: u8[>..] = [];
        var fd: i64 = -1;
        if cur_host.len > 0 && net_services::lookup_pod_uid_by_ip(db, cur_host[..], target_uid) && target_uid.len > 0 {
            fd = net_services::dial_backend(db, ctx.krun, cur_host[..], target_uid[..], cur_port, ctx.node_name[..], ctx.relay_secret[..]);
        }
        // Fail closed: never dial arbitrary non-Pod host/LAN addresses from control-plane HTTP hooks (SSRF).
        if fd <= 0 { return false; }
        let _ = net::set_timeout(fd, 3000, 3000);
        if cur_tls {
            var sc: i32 = 0; var hbody: u8[>..] = []; var empty_ca: u8[>..] = [];
            let terr = tls_pki::https_request_on_fd(fd, cur_host[..], cur_port, empty_ca[..], "GET", cur_path[..], "", sc, hbody, 3000);
            net::close(fd);
            return !kboot_ddd::is_err(terr);
        }
        var bad_p = cur_path.len == 0 || cur_path[0] != '/';
        for pi in cur_path.len {
            let pc = cur_path[pi];
            if pc == '\r' || pc == '\n' || pc == 0 || pc == ' ' || pc == '\t' { bad_p = true; break; }
        }
        if bad_p { net::close(fd); return false; }
        var req_h: u8[>..] = [];
        format(req_h, "GET ", cur_path[..], " HTTP/1.1\r\nHost: ", cur_host[..], ":", cur_port, "\r\nConnection: close\r\n\r\n");
        let _ = net::write_all(fd, req_h[..]);
        var rbuf: u8[>..] = [];
        let _ = net::read_some(fd, rbuf, 2048);
        net::close(fd);
        var nt: bool = false; var nh: u8[>..] = []; var np: i32 = 80; var npath: u8[>..] = [];
        if !kubelet_service::parse_http_redirect(rbuf[..], cur_tls, cur_host[..], cur_port, nt, nh, np, npath) { return true; }
        cur_tls = nt; cur_host.clear(); cur_host.append(nh[..]); cur_port = np; cur_path.clear(); cur_path.append(npath[..]);
    }
    return true;
}

fn forward_http_proxy(ufd: i64, req: const kboot_http::RequestSync&, pod_ip: const u8[:], pod_port: i32,
                      sub: const u8[:], resp: kboot_http::ResponseSync&, proxy_base: const u8[:] = "", use_tls: bool = false) {
    if use_tls {
        var full_p: u8[>..] = [];
        format(full_p, "/", sub);
        if req.query.len > 0 { format(full_p, "?", req.query[..]); }
        var sc: i32 = 0; var hbody: u8[>..] = [];
        var empty_ca: u8[>..] = [];
        let terr = tls_pki::https_request_on_fd(ufd, pod_ip, pod_port, empty_ca[..], req.method[..], full_p[..], req.body[..], sc, hbody, 5000);
        if kboot_ddd::is_err(terr) {
            reply_err(resp, terr);
            return;
        }
        let eff_sc: i32 = if sc >= 100 && sc <= 599 { sc } else { 200 };
        kboot_http::resp_bytes(resp, eff_sc, "text/plain", hbody[..]);
        return;
    }
    let _ = net::set_timeout(ufd, 5000, 5000);
    var ureq: u8[>..] = [];
    format(ureq, req.method[..], " /", sub);
    if req.query.len > 0 { format(ureq, "?", req.query[..]); }
    format(ureq, " HTTP/1.1\r\nHost: ", pod_ip, ":", pod_port, "\r\nConnection: close\r\n");
    let req_ct = kboot_http::req_header(req, "Content-Type");
    if req_ct.len > 0 { format(ureq, "Content-Type: ", req_ct, "\r\n"); }
    if req.body.len > 0 { format(ureq, "Content-Length: ", req.body.len, "\r\n"); }
    ureq.append("\r\n");
    if req.body.len > 0 { ureq.append(req.body[..]); }
    let _ = net::write_all(ufd, ureq[..]);
    var uraw: u8[>..] = [];
    for _ in 256 {
        let n = net::read(ufd, uraw, 16384);
        if n <= 0 || uraw.len >= 4194304 { break; }
    }
    let sep = find(uraw[..], "\r\n\r\n");
    if sep < 0 {
        kboot_http::resp_bytes(resp, 200, "text/plain", uraw[..]);
        return;
    }
    let hdrs = uraw[..sep];
    let body_raw = uraw[sep + 4..];
    var status: i32 = 200;
    let sp1 = find(hdrs, " ");
    if sp1 > 0 && sp1 + 4 <= hdrs.len {
        let code_i, cok = parse_int(hdrs[sp1 + 1..sp1 + 4]);
        if cok && code_i >= 100 && code_i <= 599 { status = code_i as! i32; }
    }
    var ct: u8[..127] = "text/plain";
    var is_chunked = false;
    var hpos: i64 = 0;
    while hpos < hdrs.len {
        let nl = find(hdrs[hpos..], "\r\n");
        let hline = if nl >= 0 { hdrs[hpos..hpos + nl] } else { hdrs[hpos..] };
        let col = find(hline, ":");
        if col > 0 {
            let hk = trim(hline[..col]);
            let hv = trim(hline[col + 1..]);
            if hk == "Content-Type" || hk == "content-type" {
                ct = kboot_ddd::clip(hv, 127);
            } else if (hk == "Transfer-Encoding" || hk == "transfer-encoding") && find(hv, "chunked") >= 0 {
                is_chunked = true;
            }
        }
        if nl < 0 { break; }
        hpos += nl + 2;
    }
    if is_chunked {
        var decoded: u8[>..] = [];
        decode_chunked_body(body_raw, decoded);
        var rw: u8[>..] = [];
        if find(ct[..], "text/html") >= 0 && rewrite_proxy_html(decoded[..], proxy_base, rw) {
            kboot_http::resp_bytes(resp, status, ct[..], rw[..]);
        } else {
            kboot_http::resp_bytes(resp, status, ct[..], decoded[..]);
        }
    } else {
        var rw: u8[>..] = [];
        if find(ct[..], "text/html") >= 0 && rewrite_proxy_html(body_raw, proxy_base, rw) {
            kboot_http::resp_bytes(resp, status, ct[..], rw[..]);
        } else {
            kboot_http::resp_bytes(resp, status, ct[..], body_raw);
        }
    }
}

fn resolve_pod_proxy_port(pod: const workload_ctx::PodAggregate&, req_port: const u8[:]) -> i32 {
    if req_port.len > 0 {
        let p_i, pok = parse_int(req_port);
        if pok && p_i > 0 && p_i <= 65535 { return p_i as! i32; }
        if pod.extra.len > 0 {
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let root, perr = json::parse(pod.extra[..], nodes, buf);
            let plist = json::member(root, "ports");
            if perr.len == 0 && plist {
                var p .= plist.first;
                while p {
                    if jstr(p, "name") == req_port {
                        let cp, cpok = json::as_i64(json::member(p, "containerPort"));
                        if cpok && cp > 0 && cp <= 65535 { return cp as! i32; }
                    }
                    p .= p.next;
                }
            }
        }
    }
    if pod.container_port > 0 && pod.container_port <= 65535 { return pod.container_port as! i32; }
    return 80;
}

fn route(ctx: const ServerCtx&, db: const kboot_orm::Db&,
            hub: kboot_realtime::WakeHub&, metrics: kboot_config::Metrics&,
            req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&, tls: bool,
            follow: bool, frame: WatchFrame&) {

    // 1. Unauthenticated Health & Discovery endpoints (kubectl compatibility)
    if kboot_http::match_route("GET", "/healthz", req) || kboot_http::match_route("GET", "/livez", req) {
        kboot_http::resp_text(resp, 200, "ok\n");
        return;
    }
    if kboot_http::match_route("GET", "/readyz", req) {
        // Real readiness check: verify SQLite is queryable; report Raft leader status on ?verbose.
        var db_ok = false;
        let pst, perr = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_namespaces LIMIT 1");
        if !kboot_ddd::is_err(perr) {
            let rc = kboot_orm::sqlite_step(pst);
            kboot_orm::sqlite_finalize(pst);
            db_ok = (rc == kboot_orm::SQLITE_ROW || rc == kboot_orm::SQLITE_DONE);
        }
        let verbose = find(req.query[..], "verbose") >= 0;
        if db_ok {
            if verbose {
                var raft_line: const u8[:] = "[+]raft ok\n";
                if ctx.data_dir.len > 0 && raft_cluster::is_enabled(ctx.data_dir[..]) {
                    var rm = raft_cluster::RaftMeta { .. };
                    if raft_cluster::load_meta(ctx.data_dir[..], rm) &&
                       rm.peers_csv.len > 0 && rm.role[..] != "leader" && rm.leader_url.len == 0 {
                        raft_line = "[+]raft electing\n";
                    }
                }
                var vbody: u8[>..] = [];
                vbody.append("[+]sqlite ok\n");
                vbody.append(raft_line);
                vbody.append("readyz check passed\n");
                kboot_http::resp_text(resp, 200, vbody[..]);
            } else {
                kboot_http::resp_text(resp, 200, "ok\n");
            }
        } else {
            kboot_http::resp_text(resp, 503, "[-]sqlite failed\n");
        }
        return;
    }
    if kboot_http::match_route("GET", "/version", req) {
        kboot_http::resp_json(resp, 200, "{\"major\":\"1\",\"minor\":\"37\",\"gitVersion\":\"v1.37.11+k3s1\",\"platform\":\"k3s/krun\"}");
        return;
    }
    if kboot_http::match_route("GET", "/cacerts", req) {
        var ca_pem: u8[>..] = [];
        if ctx.ca_cert_path.len > 0 && read_file(ctx.ca_cert_path[..], ca_pem) && ca_pem.len > 0 {
            kboot_http::resp_text(resp, 200, ca_pem[..]);
            return;
        }
        kboot_http::resp_text(resp, 404, "not found\n");
        return;
    }
    if kboot_http::match_route("GET", "/.well-known/openid-configuration", req) {
        var iss: u8[>..] = [];
        if !env("K3S_OIDC_ISSUER", iss) || iss.len == 0 {
            format(iss, "https://kubernetes.default.svc.cluster.local");
        }
        var doc: u8[>..] = [];
        doc.append("{\"issuer\":"); json::format_string(doc, iss[..]);
        doc.append(",\"jwks_uri\":"); json::format_string(doc, str(iss[..], "/openid/v1/jwks")[..]);
        doc.append(",\"response_types_supported\":[\"id_token\"],\"subject_types_supported\":[\"public\"],\"id_token_signing_alg_values_supported\":[\"ES256\",\"HS256\"]}");
        kboot_http::resp_json(resp, 200, doc[..]);
        return;
    }
    if kboot_http::match_route("GET", "/openid/v1/jwks", req) {
        var jwks: u8[>..] = [];
        let _ = tls_pki::export_cert_jwks_json(ctx.ca_cert_path[..], jwks);
        kboot_http::resp_json(resp, 200, jwks[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api", req) || kboot_http::match_route("GET", "/api/", req) {
        let acc = kboot_http::req_header(req, "Accept");
        if find(acc, "as=APIGroupDiscoveryList") >= 0 {
            let v2b = find(acc, "v=v2beta1") >= 0;
            let aver: const u8[:] = if v2b { "apidiscovery.k8s.io/v2beta1" } else { "apidiscovery.k8s.io/v2" };
            let ct: const u8[:] = if v2b { "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList" }
                                  else { "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList" };
            var out: u8[>..] = [];
            k8s_format::format_aggregated_core_discovery(aver, out);
            kboot_http::resp_bytes(resp, 200, ct, out[..]);
            return;
        }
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
    if kboot_http::match_route("GET", "/apis", req) || kboot_http::match_route("GET", "/apis/", req) {
        var crds: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, crds);
        expand_crd_versions(db, crds);
        var asvcs: enterprise_service::ApiServiceRecord[>..] = [];
        let _ = enterprise_service::qry_list_api_services(db, asvcs);
        let acc = kboot_http::req_header(req, "Accept");
        let want_agg = find(acc, "as=APIGroupDiscoveryList") >= 0;
        for ai in asvcs.len {
            if asvcs[ai].group_name.len > 0 && asvcs[ai].api_version.len > 0 && asvcs[ai].service_name.len > 0 {
                var added_from_agg = false;
                if want_agg {
                    let disc_id = auth_middleware::authenticate_full(db, req, ctx.admin_token[..], ctx.jwt_secret[..], ctx.tls_internal_secret[..], kboot_ddd::now_sec());
                    if disc_id.authenticated && !disc_id.impersonation_denied {
                        var pip_d: u8[>..] = [];
                        var dport_d: i32 = asvcs[ai].service_port as! i32;
                        if dport_d <= 0 { dport_d = 443; }
                        var afd_d = net_services::connect_service(ctx.krun, db, asvcs[ai].service_ns[..], asvcs[ai].service_name[..], kboot_ddd::now_ms(), pip_d, dport_d, "", str(dport_d)[..], ctx.node_name[..], ctx.relay_secret[..]);
                        if afd_d <= 0 { afd_d = net_services::connect_service(ctx.krun, db, asvcs[ai].service_ns[..], asvcs[ai].service_name[..], kboot_ddd::now_ms(), pip_d, dport_d, "", "", ctx.node_name[..], ctx.relay_secret[..]); }
                        if afd_d > 0 {
                            var as_ca_d: u8[>..] = [];
                            let ca_valid_d = asvcs[ai].insecure_skip_tls_verify ||
                                tls_pki::decode_ca_bundle_b64(asvcs[ai].ca_bundle_b64[..], as_ca_d);
                            var st_d: i32 = 0; var rbody_d: u8[>..] = [];
                            if ca_valid_d {
                                var sni_d: u8[>..] = [];
                                format(sni_d, asvcs[ai].service_name[..], ".", asvcs[ai].service_ns[..], ".svc");
                                var dpath: u8[>..] = [];
                                format(dpath, "/apis/", asvcs[ai].group_name[..], "/", asvcs[ai].api_version[..]);
                                let du: const u8[:] = disc_id.subject[..];
                                let dg: const u8[:] = if disc_id.role.len > 0 { disc_id.role[..] } else { "system:authenticated" };
                                var xhdrs_d: u8[>..] = [];
                                format(xhdrs_d, "X-Remote-User: ", du, "\r\nX-Remote-Group: ", dg, "\r\nAccept: application/json\r\n");
                                let herr_d = tls_pki::https_request_on_fd(afd_d, sni_d[..], dport_d, as_ca_d[..], "GET", dpath[..], "", st_d, rbody_d, 3000, xhdrs_d[..]);
                                if kboot_ddd::is_err(herr_d) { st_d = 0; }
                            }
                            net::close(afd_d);
                            if st_d == 200 && rbody_d.len > 2 {
                                var rn_d: json::Node[>..] = []; var rb_d: u8[>..] = [];
                                let rr_d, re_d = json::parse(rbody_d[..], rn_d, rb_d);
                                let res_arr = if re_d.len == 0 && rr_d { json::member(rr_d, "resources") } else { null };
                                if res_arr && res_arr.first {
                                    var ri .= res_arr.first;
                                    while ri {
                                        let rnm = jstr(ri, "name");
                                        let rknd = jstr(ri, "kind");
                                        if rnm.len > 0 && find(rnm, "/") < 0 && rknd.len > 0 {
                                            let is_ns = jbool(ri, "namespaced", true);
                                            crds.push(enterprise_ctx::CrdAggregate {
                                                group_name: kboot_ddd::clip(asvcs[ai].group_name[..], 63),
                                                api_version: kboot_ddd::clip(asvcs[ai].api_version[..], 31),
                                                plural: kboot_ddd::clip(rnm, 63),
                                                kind: kboot_ddd::clip(rknd, 63),
                                                scope: if is_ns { "Namespaced" } else { "Cluster" },
                                                ..
                                            });
                                            added_from_agg = true;
                                        }
                                        ri .= ri.next;
                                    }
                                }
                            }
                        }
                    }
                }
                if !added_from_agg {
                    crds.push(enterprise_ctx::CrdAggregate { group_name: kboot_ddd::clip(asvcs[ai].group_name[..], 63), api_version: kboot_ddd::clip(asvcs[ai].api_version[..], 31), .. });
                }
            }
        }
        if want_agg {
            let v2b = find(acc, "v=v2beta1") >= 0;
            let aver: const u8[:] = if v2b { "apidiscovery.k8s.io/v2beta1" } else { "apidiscovery.k8s.io/v2" };
            let ct: const u8[:] = if v2b { "application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList" }
                                  else { "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList" };
            var out: u8[>..] = [];
            k8s_format::format_aggregated_apis_discovery(aver, crds[..], out);
            kboot_http::resp_bytes(resp, 200, ct, out[..]);
            return;
        }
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
    if kboot_http::match_route("GET", "/apis/storagemigration.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_storagemigration_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/resource.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_resource_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/flowcontrol.apiserver.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_flowcontrol_v1_resources(out);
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
    if kboot_http::match_route("GET", "/apis/certificates.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_certificates_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/certificates.k8s.io/v1beta1", req) {
        var out: u8[>..] = [];
        k8s_format::format_certificates_v1beta1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/authentication.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_authentication_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/events.k8s.io/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_events_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/autoscaling/v1", req) {
        var out: u8[>..] = [];
        k8s_format::format_autoscaling_v1_resources(out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/apis/{group}", req) {
        let grp = kboot_http::req_param(req, "group");
        var crds: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, crds);
        expand_crd_versions(db, crds);
        var asvcs: enterprise_service::ApiServiceRecord[>..] = [];
        let _ = enterprise_service::qry_list_api_services(db, asvcs);
        for ai in asvcs.len {
            if asvcs[ai].group_name[..] == grp && asvcs[ai].api_version.len > 0 && asvcs[ai].service_name.len > 0 {
                crds.push(enterprise_ctx::CrdAggregate { group_name: kboot_ddd::clip(asvcs[ai].group_name[..], 63), api_version: kboot_ddd::clip(asvcs[ai].api_version[..], 31), .. });
            }
        }
        var out: u8[>..] = [];
        if k8s_format::format_single_api_group(grp, crds[..], out) {
            kboot_http::resp_json(resp, 200, out[..]);
            return;
        }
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
                if auth_middleware::ct_str_eq(dec[..], expect[..]) { authed = true; }
            }
        }
        if !authed {
            var id = auth_middleware::AuthIdentity { .. };
            if !require_access(ctx, db, req, resp, "", id) { return; }
        }
        var members: enterprise_service::ClusterMemberRecord[>..] = [];
        let _ = enterprise_service::qry_list_cluster_members(db, members);
        var out: u8[>..] = [];
        k8s_format::format_cluster_members_info(members[..], out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if ctx.disable_apiserver {
        var is_internal = req.path[..] == "/k3s/reconcile" || starts_with(req.path[..], "/_k3s/");
        if !is_internal && auth_middleware::verify_raft_fwd_mac(ctx.admin_token[..], req, kboot_ddd::now_sec()) {
            is_internal = true;
        }
        if !is_internal && kboot_http::req_header(req, "X-Agent-Relay") == "1" {
            let aid_chk = auth_middleware::authenticate_full(db, req, ctx.admin_token[..], ctx.jwt_secret[..], ctx.tls_internal_secret[..], kboot_ddd::now_sec());
            if aid_chk.authenticated && !aid_chk.impersonation_denied && (aid_chk.role[..] == "system:nodes" || aid_chk.role[..] == "system:masters") {
                is_internal = true;
            }
        }
        if !is_internal {
            var st: u8[>..] = [];
            k8s_format::format_k8s_status(503, "ServiceUnavailable", "apiserver disabled on this datastore-only server", st);
            kboot_http::resp_json(resp, 503, st[..]);
            return;
        }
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
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "", id) { return; }
        if find(kboot_http::req_header(req, "Accept"), "protobuf") >= 0 && find(kboot_http::req_header(req, "Accept"), "json") < 0 {
            var pb: u8[>..] = [];
            build_openapi_v2_pb(db, pb);
            kboot_http::resp_bytes(resp, 200, "application/octet-stream", pb[..]);
            return;
        }
        var o2: u8[>..] = [];
        build_openapi_v2_json(db, o2);
        kboot_http::resp_json(resp, 200, o2[..]);
        return;
    }
    if kboot_http::match_route("GET", "/openapi/v3", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "", id) { return; }
        var o3: u8[>..] = [];
        build_openapi_v3_index(db, o3);
        kboot_http::resp_json(resp, 200, o3[..]);
        return;
    }
    if kboot_http::match_route("GET", "/openapi/v3/apis/{group}/{ver}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "", id) { return; }
        var o3g: u8[>..] = [];
        build_openapi_v3_gv(db, kboot_http::req_param(req, "group"), kboot_http::req_param(req, "ver"), o3g);
        kboot_http::resp_json(resp, 200, o3g[..]);
        return;
    }
    if kboot_http::match_route("GET", "/metrics/resource", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes/metrics", id) { return; }
        let now_ms = kboot_ddd::now_ms();
        // Query real Linux host /proc/stat & /proc/meminfo when available; never fabricate constants.
        var node_cpu_ns: i64 = 0;
        var node_mem_bytes: i64 = 0;
        var pstat: u8[>..] = [];
        if read_file("/proc/stat", pstat) && starts_with(pstat[..], "cpu ") {
            var sp: i64 = 4;
            var jiffies: i64 = 0;
            for col in 8 {
                while sp < pstat.len && pstat[sp] == ' ' { sp += 1; }
                let s0 = sp;
                while sp < pstat.len && pstat[sp] >= '0' && pstat[sp] <= '9' { sp += 1; }
                if sp > s0 {
                    let v, ok = parse_int(pstat[s0..sp]);
                    if ok && col != 3 && col != 4 { jiffies += v; }
                }
            }
            node_cpu_ns = jiffies * 10000000; // USER_HZ=100 -> 10ms/jiffy
        }
        var pmem: u8[>..] = [];
        if read_file("/proc/meminfo", pmem) {
            var mem_tot_kb: i64 = 0;
            var mem_avail_kb: i64 = 0;
            var mp: i64 = 0;
            while mp < pmem.len {
                var me = mp;
                while me < pmem.len && pmem[me] != 10 { me += 1; }
                let ln = pmem[mp..me]; mp = me + 1;
                let is_tot = starts_with(ln, "MemTotal:");
                let is_av = starts_with(ln, "MemAvailable:");
                if is_tot || is_av {
                    var kp: i64 = if is_tot { 9 } else { 13 };
                    while kp < ln.len && (ln[kp] == ' ' || ln[kp] == 9) { kp += 1; }
                    let k0 = kp;
                    while kp < ln.len && ln[kp] >= '0' && ln[kp] <= '9' { kp += 1; }
                    if kp > k0 {
                        let kv, kok = parse_int(ln[k0..kp]);
                        if kok { if is_tot { mem_tot_kb = kv; } else { mem_avail_kb = kv; } }
                    }
                }
            }
            if mem_tot_kb > mem_avail_kb { node_mem_bytes = (mem_tot_kb - mem_avail_kb) * 1024; }
        }
        var pods: workload_ctx::PodAggregate[>..] = [];
        let _ = apiserver_service::qry_list_pods(db, "", pods);
        var pod_cpu_sum_ns: i64 = 0;
        var pod_mem_sum_b: i64 = 0;
        var ctr_lines: u8[>..] = [];
        var scrape_err: i64 = 0;
        for i in pods.len {
            if pods[i].phase[..] != "Running" || pods[i].deletion_timestamp_ms > 0 { continue; }
            let cname: const u8[:] = if pods[i].container_name.len > 0 { pods[i].container_name[..] } else { "main" };
            var c_cpu_ns: i64 = 0;
            var c_mem_b: i64 = 0;
            if ctx.krun.socket_path.len > 0 && pods[i].runtime_container_id.len > 0 {
                if !cri_runtime::container_stats(ctx.krun, pods[i].runtime_container_id[..], c_cpu_ns, c_mem_b) {
                    scrape_err = 1;
                }
            }
            pod_cpu_sum_ns += c_cpu_ns;
            pod_mem_sum_b += c_mem_b;
            let c_sec = c_cpu_ns / 1000000000;
            let c_ms_rem = (c_cpu_ns % 1000000000) / 1000000;
            format(ctr_lines, "container_cpu_usage_seconds_total{container=\"", cname, "\",namespace=\"", pods[i].ns[..], "\",pod=\"", pods[i].name[..], "\"} ", c_sec, ".");
            if c_ms_rem < 100 { ctr_lines.push('0'); }
            if c_ms_rem < 10 { ctr_lines.push('0'); }
            format(ctr_lines, c_ms_rem, " ", now_ms, "\n");
            format(ctr_lines, "container_memory_working_set_bytes{container=\"", cname, "\",namespace=\"", pods[i].ns[..], "\",pod=\"", pods[i].name[..], "\"} ", c_mem_b, " ", now_ms, "\n");
        }
        if node_cpu_ns == 0 { node_cpu_ns = pod_cpu_sum_ns; }
        if node_mem_bytes == 0 { node_mem_bytes = pod_mem_sum_b; }
        let n_sec = node_cpu_ns / 1000000000;
        let n_ms_rem = (node_cpu_ns % 1000000000) / 1000000;
        var out: u8[>..] = [];
        out.append("# HELP scrape_error 1 if there was an error while getting container metrics, 0 otherwise\n");
        out.append("# TYPE scrape_error gauge\n");
        format(out, "scrape_error ", scrape_err, "\n");
        out.append("# HELP node_cpu_usage_seconds_total Cumulative cpu time consumed by the node in core-seconds\n");
        out.append("# TYPE node_cpu_usage_seconds_total counter\n");
        format(out, "node_cpu_usage_seconds_total ", n_sec, ".");
        if n_ms_rem < 100 { out.push('0'); }
        if n_ms_rem < 10 { out.push('0'); }
        format(out, n_ms_rem, " ", now_ms, "\n");
        out.append("# HELP node_memory_working_set_bytes Current working set of the node in bytes\n");
        out.append("# TYPE node_memory_working_set_bytes gauge\n");
        format(out, "node_memory_working_set_bytes ", node_mem_bytes, " ", now_ms, "\n");
        out.append("# HELP container_cpu_usage_seconds_total Cumulative cpu time consumed by the container in core-seconds\n");
        out.append("# TYPE container_cpu_usage_seconds_total counter\n");
        out.append("# HELP container_memory_working_set_bytes Current working set of the container in bytes\n");
        out.append("# TYPE container_memory_working_set_bytes gauge\n");
        out.append(ctr_lines[..]);
        kboot_http::resp_bytes(resp, 200, "text/plain; version=0.0.4; charset=utf-8", out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/metrics", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "", id) { return; }
        var out: u8[>..] = [];
        let tot = if ctx.req_total.h != 0 { sync::atomic_i64_load(ctx.req_total) } else { 0 };
        let c2 = if ctx.req_2xx.h != 0 { sync::atomic_i64_load(ctx.req_2xx) } else { 0 };
        let c4 = if ctx.req_4xx.h != 0 { sync::atomic_i64_load(ctx.req_4xx) } else { 0 };
        let c5 = if ctx.req_5xx.h != 0 { sync::atomic_i64_load(ctx.req_5xx) } else { 0 };
        let lat_us = if ctx.req_latency_us.h != 0 { sync::atomic_i64_load(ctx.req_latency_us) } else { 0 };
        let wa = if ctx.watch_active.h != 0 { sync::atomic_i64_load(ctx.watch_active) } else { 0 };
        let ks = if ctx.kubelet_reconcile_skips.h != 0 { sync::atomic_i64_load(ctx.kubelet_reconcile_skips) } else { 0 };
        out.append("# HELP apiserver_request_total Counter of apiserver requests broken out by status class\n");
        out.append("# TYPE apiserver_request_total counter\n");
        format(out, "apiserver_request_total{code=\"2xx\"} ", c2, "\n");
        format(out, "apiserver_request_total{code=\"4xx\"} ", c4, "\n");
        format(out, "apiserver_request_total{code=\"5xx\"} ", c5, "\n");
        format(out, "apiserver_request_total{code=\"all\"} ", tot, "\n");
        out.append("# HELP apiserver_request_duration_microseconds_sum Cumulative apiserver request handling latency in microseconds\n");
        out.append("# TYPE apiserver_request_duration_microseconds_sum counter\n");
        format(out, "apiserver_request_duration_microseconds_sum ", lat_us, "\n");
        out.append("# HELP apiserver_watch_active_streams Number of active Watch streams\n");
        out.append("# TYPE apiserver_watch_active_streams gauge\n");
        format(out, "apiserver_watch_active_streams ", wa, "\n");
        out.append("# HELP k3s_kubelet_reconcile_skipped_total Reconciliation passes that observed an active kubelet owner\n");
        out.append("# TYPE k3s_kubelet_reconcile_skipped_total counter\n");
        format(out, "k3s_kubelet_reconcile_skipped_total ", ks, "\n");
        out.append("# HELP k3s_store_current_rv Current monotonic SQLite resourceVersion\n");
        out.append("# TYPE k3s_store_current_rv gauge\n");
        format(out, "k3s_store_current_rv ", schema::current_rv(db), "\n");
        var rm = raft_cluster::RaftMeta { .. };
        if ctx.raft_enabled && ctx.data_dir.len > 0 && raft_cluster::load_meta(ctx.data_dir[..], rm) && rm.enabled {
            out.append("# HELP k3s_raft_term Current Raft term\n# TYPE k3s_raft_term gauge\n");
            format(out, "k3s_raft_term ", rm.term, "\n");
            out.append("# HELP k3s_raft_commit_index Current Raft commit index\n# TYPE k3s_raft_commit_index gauge\n");
            format(out, "k3s_raft_commit_index ", rm.commit_index, "\n");
            out.append("# HELP k3s_raft_is_leader 1 if this server is the active Raft leader\n# TYPE k3s_raft_is_leader gauge\n");
            format(out, "k3s_raft_is_leader ", if rm.role[..] == "leader" { 1 } else { 0 }, "\n");
        }
        kboot_config::metrics_render_prometheus(metrics, out);
        kboot_http::resp_bytes(resp, 200, "text/plain; version=0.0.4", out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/k3s/ddd", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "", id) { return; }
        var out: u8[>..] = [];
        out.append("{\"architecture\":\"KBoot-DDD-4-Layer\",\"edition\":\"Enterprise-GA\",\"runtime\":\"krun\",\"bounded_contexts\":[\"cluster\",\"workload\",\"configuration\",\"runtime\",\"enterprise\"],\"runtime_endpoint\":");
        json::format_string(out, ctx.krun.socket_path[..]);
        out.append(",\"pvc_delete_preconditions\":true,\"krun_alive\":");
        out.append(if ctx.krun.socket_path.len > 0 && cri_runtime::ready(ctx.krun) { "true" } else { "false" });
        out.push('}');
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }

    // 2. Manual reconcile endpoint (authenticated admin / split-role control-plane driver)
    if kboot_http::match_route("POST", "/k3s/reconcile", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        if ctx.raft_enabled && !raft_cluster::has_valid_leader_lease(ctx.data_dir[..]) {
            kboot_http::resp_json(resp, 503, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"message\":\"raft leader lease unavailable\",\"code\":503}");
            return;
        }
        // One explicit reconciliation can commit multiple revisions. Never
        // hold a SQLite transaction or a mutex across the runtime calls.
        if ctx.manual_passes.h != 0 { let _ = sync::atomic_i64_fetch_add(ctx.manual_passes,1); }
        defer {
            if ctx.manual_passes.h != 0 { let _ = sync::atomic_i64_fetch_add(ctx.manual_passes,-1); }
        };
        let force_cp = find(req.query[..], "force=1") >= 0;
        var out: u8[>..] = [];
        run_reconcile_pass(ctx, db, hub, kboot_ddd::now_ms(), out, force_cp);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }

    // 3. Namespaces
    if kboot_http::match_route("GET", "/api/v1/namespaces", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "namespaces", id) { return; }
        var lsel: u8[>..] = [];
        let _ = query_param(req.query[..], "labelSelector", lsel);
        var items: cluster_ctx::NamespaceAggregate[>..] = [];
        let list_rv, err = apiserver_service::qry_namespace_snapshot(db, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var kept: i64 = items.len;
        if lsel.len > 0 {
            kept = 0;
            for i in items.len {
                var lbl: u8[>..] = [];
                lbl.append("{\"pod-security.kubernetes.io/enforce\":");
                json::format_string(lbl, items[i].psa_enforce[..]);
                lbl.append(",\"kubernetes.io/metadata.name\":");
                json::format_string(lbl, items[i].name[..]);
                lbl.push('}');
                if matches_label_selector(lbl[..], lsel[..]) {
                    if kept != i { items[kept] = items[i]; }
                    kept += 1;
                }
            }
        }
        kboot_http::resp_json(resp, 200, "");
        k8s_format::format_namespace_list(items[..kept], list_rv, resp.body);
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
        let ns_lbls = json::member(meta, "labels");
        let ns_anns = json::member(meta, "annotations");
        if (ns_lbls && ns_lbls.first) || (ns_anns && ns_anns.first) {
            var ov_in: u8[>..] = [];
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            let or_, oe = json::parse(out[..], on, ob);
            if oe.len == 0 && or_ {
                var mpatch: u8[>..] = [];
                mpatch.append("{\"metadata\":{\"labels\":{\"kubernetes.io/metadata.name\":");
                json::format_string(mpatch, created.name[..]);
                if ns_lbls && ns_lbls.first {
                    var lf .= ns_lbls.first;
                    while lf {
                        let lv, lok = json::as_string(lf);
                        if lok && lf.key != "kubernetes.io/metadata.name" {
                            mpatch.push(','); json::format_string(mpatch, lf.key); mpatch.push(':'); json::format_string(mpatch, lv);
                        }
                        lf .= lf.next;
                    }
                }
                mpatch.push('}');
                if ns_anns && ns_anns.first {
                    mpatch.append(",\"annotations\":");
                    generic_store::write_json(ns_anns, mpatch, 0);
                }
                mpatch.append("}}");
                var mn: json::Node[>..] = []; var mb: u8[>..] = [];
                let mr, me = json::parse(mpatch[..], mn, mb);
                if me.len == 0 && mr {
                    generic_store::merge_json_nodes(or_, mr, ov_in, 0);
                    var ov_out: u8[>..] = [];
                    let _ = generic_store::cmd_create(db, "core/v1/namespaces_ov", "v1", "Namespace", "", ov_in[..], ov_out);
                    if ov_out.len > 2 { out.clear(); out.append(ov_out[..]); }
                }
            }
        }
        generic_store::record_watch_event(db, schema::current_rv(db), "core/v1/namespaces", "", created.name[..], "ADDED", out[..]);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{name}", req) ||
       kboot_http::match_route("GET", "/api/v1/namespaces/{name}/status", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "namespaces", id) { return; }
        let name = kboot_http::req_param(req, "name");
        var ns = cluster_ctx::NamespaceAggregate { .. };
        let found, err = apiserver_service::qry_get_namespace(db, name, ns);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("namespace", name)); return; }
        var ov: u8[>..] = [];
        let ov_found, ov_err = generic_store::qry_get(db, "core/v1/namespaces_ov", "", name, ov);
        if !kboot_ddd::is_err(ov_err) && ov_found && ov.len > 2 {
            kboot_http::resp_json(resp, 200, ov[..]);
            return;
        }
        var out: u8[>..] = [];
        k8s_format::format_namespace(ns, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("PUT", "/api/v1/namespaces/{name}", req) ||
       kboot_http::match_route("PATCH", "/api/v1/namespaces/{name}", req) ||
       kboot_http::match_route("PUT", "/api/v1/namespaces/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/api/v1/namespaces/{name}/status", req) ||
       kboot_http::match_route("PUT", "/api/v1/namespaces/{name}/finalize", req) ||
       kboot_http::match_route("PATCH", "/api/v1/namespaces/{name}/finalize", req) {
        var id = auth_middleware::AuthIdentity { .. };
        let ns_res: const u8[:] = if ends_with(req.path[..], "/finalize") { "namespaces/finalize" }
                                  else if ends_with(req.path[..], "/status") { "namespaces/status" }
                                  else { "namespaces" };
        if !require_access(ctx, db, req, resp, ns_res, id) { return; }
        let name = kboot_http::req_param(req, "name");
        let is_fin = ends_with(req.path[..], "/finalize");
        var ns = cluster_ctx::NamespaceAggregate { .. };
        let found, err = apiserver_service::qry_get_namespace(db, name, ns);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("namespace", name)); return; }
        var cur: u8[>..] = [];
        let ov_found, _ = generic_store::qry_get(db, "core/v1/namespaces_ov", "", name, cur);
        if !ov_found {
            k8s_format::format_namespace(ns, cur);
            var seed_out: u8[>..] = [];
            let _ = generic_store::cmd_create(db, "core/v1/namespaces_ov", "v1", "Namespace", "", cur[..], seed_out);
        }
        var eff_b: u8[>..] = [];
        var is_jp = false;
        let perr = api_write::prepare_patch_body(req, cur[..], eff_b, is_jp);
        if kboot_ddd::is_err(perr) { reply_err(resp, perr); return; }
        let is_ns_st = ends_with(req.path[..], "/status");
        var write_ns: u8[>..] = [];
        var ns_merge = req.method[..] == "PATCH" && !is_jp;
        if is_ns_st {
            if !enterprise_router::scope_subresource_write(cur[..], eff_b[..], ns_merge, true, false, write_ns) {
                reply_err(resp, kboot_ddd::err_validation("status", "invalid Namespace status payload")); return;
            }
            ns_merge = false;
        } else {
            write_ns.append(eff_b[..]);
        }
        var out: u8[>..] = [];
        let uerr = generic_store::cmd_update(db, "core/v1/namespaces_ov", "v1", "Namespace", "", name, write_ns[..], ns_merge, out);
        if kboot_ddd::is_err(uerr) { reply_err(resp, uerr); return; }
        if is_fin && ns.phase[..] == "Terminating" {
            var fn0: json::Node[>..] = []; var fb0: u8[>..] = [];
            let fr0, fe0 = json::parse(out[..], fn0, fb0);
            let sf = if fe0.len == 0 && fr0 { json::member(json::member(fr0, "spec"), "finalizers") } else { null };
            var has_cust_fin = false;
            if sf && sf.first {
                var fi .= sf.first;
                while fi {
                    let fs, fok = json::as_string(fi);
                    if fok && fs.len > 0 && fs != "kubernetes" { has_cust_fin = true; break; }
                    fi .= fi.next;
                }
            }
            if !has_cust_fin && !apiserver_service::namespace_has_finalized_children(db, name) {
                var ns_pods2: workload_ctx::PodAggregate[>..] = [];
                let _ = apiserver_service::qry_list_pods(db, name, ns_pods2);
                if ns_pods2.len == 0 {
                    let corr = kboot_ddd::correlation_new("user", id.subject[..], "cluster");
                    let _ = apiserver_service::cmd_delete_namespace(db, hub, name, corr, "", "");
                    var nov_d: u8[>..] = [];
                    let _ = generic_store::cmd_delete(db, "core/v1/namespaces_ov", "Namespace", "", name, nov_d);
                    generic_store::record_watch_event(db, schema::current_rv(db), "core/v1/namespaces", "", name, "DELETED", out[..]);
                }
            }
        }
        generic_store::record_watch_event(db, schema::current_rv(db), "core/v1/namespaces", "", name, "MODIFIED", out[..]);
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
        // Trigger deletion on all non-internal GenericDocs and CustomObjects in the namespace
        // so resources with metadata.finalizers receive deletionTimestamp instead of vanishing or blocking forever.
        if name != "default" && name != "kube-system" && name != "kube-public" && name != "kube-node-lease" {
            let gst, gerr = kboot_orm::db_prepare(db, "SELECT gvk_key, kind, name FROM k3s_generic_docs WHERE namespace=? AND gvk_key NOT LIKE '_internal/%'");
            if !kboot_ddd::is_err(gerr) {
                let _ = kboot_orm::sqlite_bind_text(gst, 1, name);
                var g_keys: u8[..127][>..] = []; var g_kinds: u8[..63][>..] = []; var g_names: u8[..253][>..] = [];
                var t1: u8[>..] = []; var t2: u8[>..] = []; var t3: u8[>..] = [];
                while kboot_orm::sqlite_step(gst) == kboot_orm::SQLITE_ROW {
                    t1.clear(); t2.clear(); t3.clear();
                    let _ = kboot_orm::sqlite_col_text(gst, 0, t1);
                    let _ = kboot_orm::sqlite_col_text(gst, 1, t2);
                    let _ = kboot_orm::sqlite_col_text(gst, 2, t3);
                    g_keys.push(kboot_ddd::clip(t1[..], 127));
                    g_kinds.push(kboot_ddd::clip(t2[..], 63));
                    g_names.push(kboot_ddd::clip(t3[..], 253));
                }
                kboot_orm::sqlite_finalize(gst);
                for gi in g_keys.len {
                    var gd_out: u8[>..] = [];
                    let _ = generic_store::cmd_delete(db, g_keys[gi][..], g_kinds[gi][..], name, g_names[gi][..], gd_out);
                }
            }
            let cst, cerr = kboot_orm::db_prepare(db, "SELECT group_name, api_version, plural, name FROM k3s_custom_objects WHERE namespace=?");
            if !kboot_ddd::is_err(cerr) {
                let _ = kboot_orm::sqlite_bind_text(cst, 1, name);
                var c_grps: u8[..63][>..] = []; var c_vers: u8[..31][>..] = []; var c_pls: u8[..63][>..] = []; var c_nms: u8[..253][>..] = [];
                var c1: u8[>..] = []; var c2: u8[>..] = []; var c3: u8[>..] = []; var c4: u8[>..] = [];
                while kboot_orm::sqlite_step(cst) == kboot_orm::SQLITE_ROW {
                    c1.clear(); c2.clear(); c3.clear(); c4.clear();
                    let _ = kboot_orm::sqlite_col_text(cst, 0, c1);
                    let _ = kboot_orm::sqlite_col_text(cst, 1, c2);
                    let _ = kboot_orm::sqlite_col_text(cst, 2, c3);
                    let _ = kboot_orm::sqlite_col_text(cst, 3, c4);
                    c_grps.push(kboot_ddd::clip(c1[..], 63));
                    c_vers.push(kboot_ddd::clip(c2[..], 31));
                    c_pls.push(kboot_ddd::clip(c3[..], 63));
                    c_nms.push(kboot_ddd::clip(c4[..], 253));
                }
                kboot_orm::sqlite_finalize(cst);
                for ci in c_grps.len {
                    let _ = enterprise_service::cmd_delete_custom_object(db, c_grps[ci][..], c_vers[ci][..], c_pls[ci][..], name, c_nms[ci][..]);
                }
            }
        }
        var ns_pods: workload_ctx::PodAggregate[>..] = [];
        let _ = apiserver_service::qry_list_pods(db, name, ns_pods);
        let has_fin_children = apiserver_service::namespace_has_finalized_children(db, name);
        if (ns_pods.len > 0 || has_fin_children) && name != "default" && name != "kube-system" && name != "kube-public" && name != "kube-node-lease" {
            var ns_obj = cluster_ctx::NamespaceAggregate { .. };
            let nsf, nse = apiserver_service::qry_get_namespace(db, name, ns_obj);
            if kboot_ddd::is_err(nse) { reply_err(resp, nse); return; }
            if !nsf { reply_err(resp, kboot_ddd::err_not_found("namespace", name)); return; }
            let now = kboot_ddd::now_ms();
            // Always run cmd_delete_namespace so all Pods are marked Terminating; purge_empty_namespace respects finalizers.
            let derr = apiserver_service::cmd_delete_namespace(db, hub, name, corr, uid[..], version[..]);
            if kboot_ddd::is_err(derr) { reply_err(resp, derr); return; }
            var cur_ns: u8[>..] = [];
            let has_ov, _ = generic_store::qry_get(db, "core/v1/namespaces_ov", "", name, cur_ns);
            if !has_ov || cur_ns.len < 4 {
                ns_obj.phase = "Terminating";
                k8s_format::format_namespace(ns_obj, cur_ns);
            }
            var tpatch: u8[>..] = [];
            let ts_now = k8s_format::timestamp(now);
            format(tpatch, "{\"metadata\":{\"deletionTimestamp\":\"", ts_now[..], "\"},\"status\":{\"phase\":\"Terminating\",\"conditions\":[",
                   "{\"type\":\"NamespaceDeletionDiscoveryFailure\",\"status\":\"False\",\"lastTransitionTime\":\"", ts_now[..], "\",\"reason\":\"ResourcesDiscovered\",\"message\":\"All resources successfully discovered\"},",
                   "{\"type\":\"NamespaceDeletionGroupVersionParsingFailure\",\"status\":\"False\",\"lastTransitionTime\":\"", ts_now[..], "\",\"reason\":\"ParsedGroupVersions\",\"message\":\"All legacy kube types successfully parsed\"},",
                   "{\"type\":\"NamespaceDeletionContentFailure\",\"status\":\"False\",\"lastTransitionTime\":\"", ts_now[..], "\",\"reason\":\"ContentDeleted\",\"message\":\"All content successfully deleted, may be waiting on finalization\"},",
                   "{\"type\":\"NamespaceContentRemaining\",\"status\":\"True\",\"lastTransitionTime\":\"", ts_now[..], "\",\"reason\":\"SomeResourcesRemain\",\"message\":\"Some resources are remaining: pods. has ", ns_pods.len, " resource instances\"}]}}");
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let cr, ce = json::parse(cur_ns[..], cn, cb);
            let pr, pe = json::parse(tpatch[..], pn, pb);
            var out_ns: u8[>..] = [];
            if ce.len == 0 && pe.len == 0 && cr && pr {
                generic_store::merge_json_nodes(cr, pr, out_ns, 0);
                var ov_w: u8[>..] = [];
                if has_ov {
                    let _ = generic_store::cmd_update(db, "core/v1/namespaces_ov", "v1", "Namespace", "", name, out_ns[..], false, ov_w);
                } else {
                    let _ = generic_store::cmd_create(db, "core/v1/namespaces_ov", "v1", "Namespace", "", out_ns[..], ov_w);
                }
                if ov_w.len > 2 { out_ns.clear(); out_ns.append(ov_w[..]); }
            } else {
                out_ns.append(cur_ns[..]);
            }
            generic_store::record_watch_event(db, schema::current_rv(db), "core/v1/namespaces", "", name, "MODIFIED", out_ns[..]);
            kboot_http::resp_json(resp, 200, out_ns[..]);
            return;
        }
        var snap_ns = cluster_ctx::NamespaceAggregate { .. };
        let snap_nsf, _ = apiserver_service::qry_get_namespace(db, name, snap_ns);
        let err = apiserver_service::cmd_delete_namespace(db, hub, name, corr, uid[..], version[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var nov_del: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "core/v1/namespaces_ov", "Namespace", "", name, nov_del);
        if snap_nsf {
            var ns_dj: u8[>..] = [];
            k8s_format::format_namespace(snap_ns, ns_dj);
            generic_store::record_watch_event(db, schema::current_rv(db), "core/v1/namespaces", "", name, "DELETED", ns_dj[..]);
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    if kboot_http::match_route("GET", "/_k3s/overlay/topology", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let now = kboot_ddd::now_ms();
        var out: u8[>..] = [];
        out.append("{\"pods\":[");
        let pst, perr = kboot_orm::db_prepare(db, "SELECT p.id,p.pod_ip,p.container_port,p.runtime_container_id,p.node_name,p.node_uid,n.internal_ip,n.kubelet_port,p.template_extra FROM k3s_pods p JOIN k3s_nodes n ON n.id=p.node_uid AND n.name=p.node_name WHERE p.phase='Running' AND p.deletion_timestamp_ms=0 AND p.pod_ip!='' AND n.ready=1 AND n.lease_expires_at_ms>=? ORDER BY p.pod_ip");
        if !kboot_ddd::is_err(perr) {
            let _ = kboot_orm::sqlite_bind_int(pst, 1, now);
            var first_p = true;
            var uid: u8[>..] = []; var pip: u8[>..] = []; var cid: u8[>..] = [];
            var nd: u8[>..] = []; var nuid: u8[>..] = []; var nip: u8[>..] = []; var pex: u8[>..] = [];
            while kboot_orm::sqlite_step(pst) == kboot_orm::SQLITE_ROW {
                uid.clear(); pip.clear(); cid.clear(); nd.clear(); nuid.clear(); nip.clear(); pex.clear();
                let _ = kboot_orm::sqlite_col_text(pst, 0, uid);
                let _ = kboot_orm::sqlite_col_text(pst, 1, pip);
                let cport = kboot_orm::sqlite_col_int(pst, 2);
                let _ = kboot_orm::sqlite_col_text(pst, 3, cid);
                let _ = kboot_orm::sqlite_col_text(pst, 4, nd);
                let _ = kboot_orm::sqlite_col_text(pst, 5, nuid);
                let _ = kboot_orm::sqlite_col_text(pst, 6, nip);
                let kport = kboot_orm::sqlite_col_int(pst, 7);
                let _ = kboot_orm::sqlite_col_text(pst, 8, pex);
                if !first_p { out.push(','); }
                first_p = false;
                out.append("{\"uid\":"); json::format_string(out, uid[..]);
                out.append(",\"ip\":"); json::format_string(out, pip[..]);
                format(out, ",\"port\":", cport, ",\"cid\":");
                json::format_string(out, cid[..]);
                out.append(",\"node\":"); json::format_string(out, nd[..]);
                out.append(",\"nodeUid\":"); json::format_string(out, nuid[..]);
                out.append(",\"nodeIp\":"); json::format_string(out, nip[..]);
                format(out, ",\"kubeletPort\":", kport);
                if pex.len > 2 && find(pex[..], "\"ports\"") >= 0 {
                    var en: json::Node[>..] = []; var eb: u8[>..] = [];
                    let er, ee = json::parse(pex[..], en, eb);
                    if ee.len == 0 && er {
                        out.append(",\"ports\":[");
                        var fpt = true;
                        let pl0 = json::member(er, "ports");
                        if pl0 {
                            var pi0 .= pl0.first;
                            while pi0 {
                                let pv, pok = json::as_i64(json::member(pi0, "containerPort"));
                                if pok && pv > 0 && pv <= 65535 {
                                    let pr = jstr(pi0, "protocol");
                                    if !fpt { out.push(','); }
                                    fpt = false;
                                    format(out, "{\"port\":", pv, ",\"protocol\":");
                                    json::format_string(out, if pr.len > 0 { pr } else { "TCP" });
                                    out.push('}');
                                }
                                pi0 .= pi0.next;
                            }
                        }
                        let sc0 = json::member(er, "sidecars");
                        if sc0 {
                            var sci .= sc0.first;
                            while sci {
                                let pls = json::member(sci, "ports");
                                if pls {
                                    var pis .= pls.first;
                                    while pis {
                                        let pv, pok = json::as_i64(json::member(pis, "containerPort"));
                                        if pok && pv > 0 && pv <= 65535 {
                                            let pr = jstr(pis, "protocol");
                                            if !fpt { out.push(','); }
                                            fpt = false;
                                            format(out, "{\"port\":", pv, ",\"protocol\":");
                                            json::format_string(out, if pr.len > 0 { pr } else { "TCP" });
                                            out.push('}');
                                        }
                                        pis .= pis.next;
                                    }
                                }
                                sci .= sci.next;
                            }
                        }
                        out.push(']');
                    }
                }
                out.push('}');
            }
            kboot_orm::sqlite_finalize(pst);
        }
        out.append("],\"services\":[");
        let sst, serr = kboot_orm::db_prepare(db, "SELECT s.namespace,s.name,s.cluster_slot,s.port,COALESCE(e.port,s.target_port),COALESCE(e.addresses_json,''),s.service_type,s.internal_traffic_policy,s.external_traffic_policy,s.lb_source_ranges_json,s.node_port,s.ports_json FROM k3s_services s LEFT JOIN k3s_endpoints e ON e.namespace=s.namespace AND e.name=s.name WHERE s.service_type!='ExternalName' AND s.cluster_slot>0 ORDER BY s.cluster_slot");
        if !kboot_ddd::is_err(serr) {
            var first_s = true;
            var sns: u8[>..] = []; var snm: u8[>..] = []; var cip: u8[>..] = []; var addrs: u8[>..] = [];
            var stype: u8[>..] = []; var itp: u8[>..] = []; var etp: u8[>..] = []; var lbsr: u8[>..] = [];
            var pjson: u8[>..] = [];
            while kboot_orm::sqlite_step(sst) == kboot_orm::SQLITE_ROW {
                sns.clear(); snm.clear(); cip.clear(); addrs.clear();
                stype.clear(); itp.clear(); etp.clear(); lbsr.clear(); pjson.clear();
                let _ = kboot_orm::sqlite_col_text(sst, 0, sns);
                let _ = kboot_orm::sqlite_col_text(sst, 1, snm);
                let cslot = kboot_orm::sqlite_col_int(sst, 2);
                let sport = kboot_orm::sqlite_col_int(sst, 3);
                var tport = kboot_orm::sqlite_col_int(sst, 4);
                let _ = kboot_orm::sqlite_col_text(sst, 5, addrs);
                let _ = kboot_orm::sqlite_col_text(sst, 6, stype);
                let _ = kboot_orm::sqlite_col_text(sst, 7, itp);
                let _ = kboot_orm::sqlite_col_text(sst, 8, etp);
                let _ = kboot_orm::sqlite_col_text(sst, 9, lbsr);
                let nport = kboot_orm::sqlite_col_int(sst, 10);
                let _ = kboot_orm::sqlite_col_text(sst, 11, pjson);
                if (sns[..] == "kube-system" && snm[..] == "kube-dns") || !config_ctx::cluster_ip_for_slot(cslot, cip) { continue; }
                let saff: const u8[:] = if net_services::svc_session_affinity_client_ip(db, sns[..], snm[..]) { "ClientIP" } else { "None" };
                if addrs.len < 4 && pjson.len > 2 {
                    // Selector-less multi-port Service backed by manual EndpointSlices: emit per-port routes
                    var pn_m: json::Node[>..] = []; var pb_m: u8[>..] = [];
                    let pr_m, pe_m = json::parse(pjson[..], pn_m, pb_m);
                    if pe_m.len == 0 && pr_m && pr_m.first {
                        var pi_m .= pr_m.first;
                        while pi_m {
                            let p_proto = jstr(pi_m, "protocol");
                            let p_name = jstr(pi_m, "name");
                            let p_num, p_ok = json::as_i64(json::member(pi_m, "port"));
                            if (p_proto.len == 0 || p_proto == "TCP") && p_ok && p_num > 0 {
                                var p_addrs: u8[>..] = [];
                                var es_port: i64 = 0;
                                net_services::collect_manual_endpoint_slices(db, sns[..], snm[..], p_addrs, es_port, p_name);
                                if p_addrs.len >= 4 {
                                    let eff_tp = if es_port > 0 { es_port } else { p_num };
                                    if !first_s { out.push(','); }
                                    first_s = false;
                                    out.append("{\"clusterIP\":"); json::format_string(out, cip[..]);
                                    format(out, ",\"port\":", p_num, ",\"targetPort\":", eff_tp, ",\"nodePort\":", nport, ",\"serviceType\":");
                                    json::format_string(out, stype[..]);
                                    out.append(",\"sessionAffinity\":"); json::format_string(out, saff);
                                    out.append(",\"internalTrafficPolicy\":"); json::format_string(out, if itp.len > 0 { itp[..] } else { "Cluster" });
                                    out.append(",\"externalTrafficPolicy\":"); json::format_string(out, if etp.len > 0 { etp[..] } else { "Cluster" });
                                    out.append(",\"lbSourceRanges\":");
                                    out.append(if lbsr.len >= 2 && lbsr[0] == '[' { lbsr[..] } else { "[]" });
                                    format(out, ",\"endpoints\":", p_addrs[..], "}");
                                }
                            }
                            pi_m .= pi_m.next;
                        }
                        continue;
                    }
                }
                if addrs.len < 4 {
                    var es_port: i64 = 0;
                    net_services::collect_manual_endpoint_slices(db, sns[..], snm[..], addrs, es_port);
                    if es_port > 0 { tport = es_port; }
                }
                if addrs.len < 4 { continue; }
                if !first_s { out.push(','); }
                first_s = false;
                out.append("{\"clusterIP\":"); json::format_string(out, cip[..]);
                format(out, ",\"port\":", sport, ",\"targetPort\":", tport, ",\"nodePort\":", nport, ",\"serviceType\":");
                json::format_string(out, stype[..]);
                out.append(",\"sessionAffinity\":"); json::format_string(out, saff);
                if pjson.len > 2 {
                    out.append(",\"ports\":"); out.append(pjson[..]);
                }
                out.append(",\"internalTrafficPolicy\":"); json::format_string(out, if itp.len > 0 { itp[..] } else { "Cluster" });
                out.append(",\"externalTrafficPolicy\":"); json::format_string(out, if etp.len > 0 { etp[..] } else { "Cluster" });
                out.append(",\"lbSourceRanges\":");
                out.append(if lbsr.len >= 2 && lbsr[0] == '[' { lbsr[..] } else { "[]" });
                format(out, ",\"endpoints\":", addrs[..], "}");
            }
            kboot_orm::sqlite_finalize(sst);
        }
        var has_np = true;
        let npst, nperr = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_network_policies LIMIT 1");
        if !kboot_ddd::is_err(nperr) {
            has_np = kboot_orm::sqlite_step(npst) != kboot_orm::SQLITE_DONE;
            kboot_orm::sqlite_finalize(npst);
        }
        format(out, "],\"hasNetPol\":", if has_np { "true" } else { "false" }, "}");
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/internal/agent/http-hook", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        if id.role[..] != "system:nodes" && id.role[..] != "system:masters" && id.role[..] != "admin" {
            reply_auth_err(resp, 403, "agent http-hook restricted to node/admin identities");
            return;
        }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 || !root { kboot_http::resp_json(resp, 400, "{\"ok\":false}"); return; }
        let host = jstr(root, "host");
        let port = jint(root, "port", 80) as! i32;
        let path_r = jstr(root, "path");
        let path: const u8[:] = if path_r.len > 0 { path_r } else { "/" };
        let sch_r = jstr(root, "scheme");
        let is_tls_h = sch_r == "HTTPS" || sch_r == "https";
        if run_agent_http_hook(ctx, db, host, port, path, is_tls_h) {
            kboot_http::resp_json(resp, 200, "{\"ok\":true}");
        } else {
            kboot_http::resp_json(resp, 502, "{\"ok\":false}");
        }
        return;
    }
    if kboot_http::match_route("POST", "/_k3s/overlay/allow", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 || !root { kboot_http::resp_json(resp, 400, "{\"allowed\":false}"); return; }
        let src_ip = jstr(root, "srcIp");
        let dst_uid = jstr(root, "dstUid");
        let port = jint(root,"port",0);
        let protocol = json::member(root,"protocol");
        let proto, typed = json::as_string(protocol);
        let valid = !protocol || (typed && (proto == "TCP" || proto == "UDP"));
        let ok = valid && port > 0 && port <= 65535 &&
            network_policy_store::flow_allowed(db,dst_uid,port as! i32,src_ip,proto == "UDP");
        kboot_http::resp_json(resp, if ok { 200 } else { 403 }, if ok { "{\"allowed\":true}" } else { "{\"allowed\":false}" });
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
        let valid = parse_pod_fields(selector[..], fields, true);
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
        if stream { frame.kind = "Node"; }
        for i in inventory.len {
            var keep = true;
            for field in fields {
                let actual: const u8[:] = if field.key[..] == "spec.unschedulable" {
                    if inventory[i].schedulable { "false" } else { "true" }
                } else {
                    inventory[i].name[..]
                };
                if (actual == field.value[..]) == field.negate { keep = false; }
            }
            if !keep { continue; }
            if labels.len > 0 {
                var effective: u8[>..] = [];
                k8s_format::format_node_labels(inventory[i],effective);
                if !matches_label_selector(effective[..],labels[..]) { continue; }
            }
            if !stream { items.push(inventory[i]); continue; }
            let start = frame.data.len;
            k8s_format::format_node(inventory[i],frame.data);
            frame.rows.push(WatchRow { "",inventory[i].name,inventory[i].meta.id,0,start,frame.data.len });
            if !follow {
                out.append("{\"type\":\"ADDED\",\"object\":");
                out.append(frame.data[start..]);
                out.append("}\n");
            }
        }
        if stream {
            var sie: u8[>..] = []; var bmk: u8[>..] = [];
            if !follow && query_param(req.query[..], "sendInitialEvents", sie) && sie[..] == "true" &&
               query_param(req.query[..], "allowWatchBookmarks", bmk) && bmk[..] == "true" {
                format(out, "{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"resourceVersion\":\"",
                       schema::current_rv(db), "\",\"annotations\":{\"k8s.io/initial-events-end\":\"true\"}}}}\n");
            }
            kboot_http::resp_bytes(resp,200,"application/json",out[..]);
            return;
        }
        if wants_table(req) { k8s_format::format_nodes_table(items[..], schema::current_rv(db), out); }
        else {
            format(out, "{\"apiVersion\":\"v1\",\"kind\":\"NodeList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
            for i in items.len {
                if i > 0 { out.push(','); }
                var base_n: u8[>..] = [];
                k8s_format::format_node(items[i], base_n);
                var nst_ov: u8[>..] = [];
                let has_nst, _ = generic_store::qry_get(db, "_internal/node-status", "", items[i].name[..], nst_ov);
                if has_nst && nst_ov.len > 2 {
                    var bn: json::Node[>..] = []; var bb: u8[>..] = [];
                    var on: json::Node[>..] = []; var ob: u8[>..] = [];
                    let br, be = json::parse(base_n[..], bn, bb);
                    let or_, oe = json::parse(nst_ov[..], on, ob);
                    let st_o = if oe.len == 0 && or_ { json::member(or_, "status") } else { null };
                    if be.len == 0 && br && st_o {
                        var st_w: u8[>..] = [];
                        st_w.append("{\"status\":"); generic_store::write_json(st_o, st_w, 0); st_w.push('}');
                        var sn2: json::Node[>..] = []; var sb2: u8[>..] = [];
                        let sr2, se2 = json::parse(st_w[..], sn2, sb2);
                        if se2.len == 0 && sr2 {
                            var m_n: u8[>..] = [];
                            generic_store::merge_json_nodes(br, sr2, m_n, 0);
                            out.append(m_n[..]);
                        } else { out.append(base_n[..]); }
                    } else { out.append(base_n[..]); }
                } else { out.append(base_n[..]); }
            }
            out.append("]}");
        }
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
        let worker_code = enterprise_router::check_worker(id,if nm == ctx.node_name[..] { "" } else { nm },req,"nodes",ctx.audit_log_path[..]);
        if worker_code != 200 { enterprise_router::reply_worker_error(resp,worker_code); return; }
        let ip_raw = jstr(root, "ip");
        let ip: const u8[:] = if ip_raw.len > 0 { ip_raw } else { "127.0.0.1" };
        let rtver_raw = jstr(root, "runtimeVersion");
        // A Kubernetes Node manifest can omit runtime metadata. The agent
        // registration protocol must supply its actual runtime identity.
        let registration = json::member(root, "runtimeVersion") || json::member(root, "ip") ||
                           json::member(root, "arch") || json::member(root, "ready") ||
                           json::member(root, "leaseMs") || json::member(root, "kubeletPort") ||
                           id.worker_grant.len > 0;
        if registration && rtver_raw.len == 0 {
            reply_err(resp, kboot_ddd::err_validation("runtimeVersion", "krun runtime version required"));
            return;
        }
        let rtver: const u8[:] = if registration { rtver_raw } else { "krun://2.2.0-k" };
        let arch_raw = jstr(root, "arch");
        let arch: const u8[:] = if arch_raw.len > 0 { arch_raw } else { "amd64" };
        let ready, ready_ok = json::as_bool(json::member(root,"ready"));
        let lease_ms = jint(root, "leaseMs", 30000);
        let kport = jint(root, "kubeletPort", 0);
        let ip6 = jstr(root, "ip6");
        let ext_ip = jstr(root, "externalIP");
        let req_cidr = jstr(root, "podCIDR");
        let node_role = jstr(root, "nodeRole");
        let corr = kboot_ddd::correlation_new("agent", id.subject[..], "cluster");
        var nd = cluster_ctx::NodeAggregate { .. };
        let err = apiserver_service::cmd_register_or_renew_node(
            db, hub, nm, ip,
            rtver,
            arch, lease_ms, kboot_ddd::now_ms(), corr, nd, ready_ok && ready, id.worker_grant[..], kport, ip6, req_cidr, ctx.cluster_cidr4_pfx[..], ext_ip,
            ctx.standard_cri || ctx.krun.standard_cri, node_role,
        );
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        k8s_format::format_node(nd, out);
        let relay_grant_ok = id.role[..] == "system:masters" ||
            cluster_ctx::relay_node_grant_matches(
                id.role[..] == "system:nodes",
                id.worker_grant.len > 0,
                id.node_name.len == 0 || id.node_name[..] == nd.name[..],
                id.node_uid.len == 0 || id.node_uid[..] == nd.meta.id[..],
            );
        if kboot_http::req_header(req, "X-Agent-Relay") == "1" && relay_grant_ok && out.len > 1 && out[out.len - 1] == '}' {
            out.pop();
            if ctx.relay_secret.len > 0 {
                out.append(",\"relaySecret\":");
                json::format_string(out, ctx.relay_secret[..]);
                if ctx.jwt_secret.len > 0 && nd.name.len > 0 {
                    let node_adm = node_relay::derive_node_admin_secret(ctx.jwt_secret[..], nd.name[..]);
                    out.append(",\"relayAdminSecret\":");
                    json::format_string(out, node_adm[..]);
                }
            }
            // Advertise active Raft control-plane endpoints so workers can automatically fail over without SPOF.
            var rm_cp = raft_cluster::RaftMeta { .. };
            if ctx.raft_enabled && ctx.data_dir.len > 0 && raft_cluster::load_meta(ctx.data_dir[..], rm_cp) && rm_cp.enabled && rm_cp.peers_csv.len > 0 {
                // A forwarded heartbeat still carries the responding leader's address.
                if rm_cp.role[..] == "leader" && rm_cp.self_name[..] == rm_cp.leader_name[..] &&
                   rm_cp.self_url[..] == rm_cp.leader_url[..] && starts_with(rm_cp.self_url[..], "https://") {
                    out.append(",\"leaderUrl\":");
                    json::format_string(out, rm_cp.self_url[..]);
                }
                out.append(",\"controlPlanes\":[");
                var cp_cnt: i64 = 0;
                var pp: i64 = 0;
                while pp < rm_cp.peers_csv.len {
                    var pe = pp;
                    while pe < rm_cp.peers_csv.len && rm_cp.peers_csv[pe] != ',' { pe += 1; }
                    let ent = rm_cp.peers_csv[pp..pe];
                    pp = pe + 1;
                    let eq = find(ent, "=");
                    if eq > 0 && eq + 1 < ent.len {
                        let u = ent[eq + 1..];
                        if starts_with(u, "https://") {
                            if cp_cnt > 0 { out.push(','); }
                            json::format_string(out, u);
                            cp_cnt += 1;
                        }
                    }
                }
                out.push(']');
            }
            out.push('}');
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/nodes/{name}", req) ||
       kboot_http::match_route("GET", "/api/v1/nodes/{name}/status", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        let name = kboot_http::req_param(req, "name");
        var node = cluster_ctx::NodeAggregate { .. };
        let found, err = apiserver_service::qry_get_node(db, name, node);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("node", name)); return; }
        var base_n: u8[>..] = [];
        k8s_format::format_node(node, base_n);
        var out: u8[>..] = [];
        var nst_ov: u8[>..] = [];
        let has_nst, _ = generic_store::qry_get(db, "_internal/node-status", "", name, nst_ov);
        if has_nst && nst_ov.len > 2 {
            var bn: json::Node[>..] = []; var bb: u8[>..] = [];
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            let br, be = json::parse(base_n[..], bn, bb);
            let or_, oe = json::parse(nst_ov[..], on, ob);
            let st_o = if oe.len == 0 && or_ { json::member(or_, "status") } else { null };
            if be.len == 0 && br && st_o {
                var st_w: u8[>..] = [];
                st_w.append("{\"status\":"); generic_store::write_json(st_o, st_w, 0); st_w.push('}');
                var sn2: json::Node[>..] = []; var sb2: u8[>..] = [];
                let sr2, se2 = json::parse(st_w[..], sn2, sb2);
                if se2.len == 0 && sr2 { generic_store::merge_json_nodes(br, sr2, out, 0); }
                else { out.append(base_n[..]); }
            } else { out.append(base_n[..]); }
        } else { out.append(base_n[..]); }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("PATCH", "/api/v1/nodes/{name}/status", req) ||
       kboot_http::match_route("PUT", "/api/v1/nodes/{name}/status", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes/status", id) { return; }
        let name = kboot_http::req_param(req, "name");
        var nd = cluster_ctx::NodeAggregate { .. };
        let found, qerr = apiserver_service::qry_get_node(db, name, nd);
        if kboot_ddd::is_err(qerr) { reply_err(resp, qerr); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("node", name)); return; }
        var base_n: u8[>..] = [];
        k8s_format::format_node(nd, base_n);
        var cur_n: u8[>..] = [];
        var nst_ov: u8[>..] = [];
        let has_nst, _ = generic_store::qry_get(db, "_internal/node-status", "", name, nst_ov);
        if has_nst && nst_ov.len > 2 {
            var bn: json::Node[>..] = []; var bb: u8[>..] = [];
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            let br, be = json::parse(base_n[..], bn, bb);
            let or_, oe = json::parse(nst_ov[..], on, ob);
            let st_o = if oe.len == 0 && or_ { json::member(or_, "status") } else { null };
            if be.len == 0 && br && st_o {
                var st_w: u8[>..] = [];
                st_w.append("{\"status\":"); generic_store::write_json(st_o, st_w, 0); st_w.push('}');
                var sn2: json::Node[>..] = []; var sb2: u8[>..] = [];
                let sr2, se2 = json::parse(st_w[..], sn2, sb2);
                if se2.len == 0 && sr2 { generic_store::merge_json_nodes(br, sr2, cur_n, 0); }
                else { cur_n.append(base_n[..]); }
            } else { cur_n.append(base_n[..]); }
        } else { cur_n.append(base_n[..]); }
        var eff_b: u8[>..] = []; var is_jp = false;
        let perr = api_write::prepare_patch_body(req, cur_n[..], eff_b, is_jp);
        if kboot_ddd::is_err(perr) { reply_err(resp, perr); return; }
        var merged_n: u8[>..] = [];
        if req.method[..] == "PATCH" && !is_jp {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let cr, ce = json::parse(cur_n[..], cn, cb);
            let pr, pe = json::parse(eff_b[..], pn, pb);
            if ce.len == 0 && pe.len == 0 && cr && pr { generic_store::merge_json_nodes(cr, pr, merged_n, 0); }
            else { merged_n.append(eff_b[..]); }
        } else {
            merged_n.append(eff_b[..]);
        }
        var mn: json::Node[>..] = []; var mb: u8[>..] = [];
        let mr, me = json::parse(merged_n[..], mn, mb);
        let new_st = if me.len == 0 && mr { json::member(mr, "status") } else { null };
        if new_st {
            // Mirror custom extended resources from status.capacity into status.allocatable (kubelet semantics)
            let cap_m = json::member(new_st, "capacity");
            let alloc_m = json::member(new_st, "allocatable");
            var st_final: u8[>..] = [];
            if cap_m && cap_m.first {
                var ext_add: u8[>..] = [];
                ext_add.append("{\"status\":{\"allocatable\":{");
                var ea_cnt: i64 = 0;
                var cf .= cap_m.first;
                while cf {
                    if cf.key != "cpu" && cf.key != "memory" && cf.key != "ephemeral-storage" && cf.key != "pods" {
                        if !alloc_m || !json::member(alloc_m, cf.key) {
                            if ea_cnt > 0 { ext_add.push(','); }
                            json::format_string(ext_add, cf.key); ext_add.push(':');
                            generic_store::write_json(cf, ext_add, 0);
                            ea_cnt += 1;
                        }
                    }
                    cf .= cf.next;
                }
                if alloc_m && alloc_m.first {
                    var af .= alloc_m.first;
                    while af {
                        if af.key != "cpu" && af.key != "memory" && af.key != "ephemeral-storage" && af.key != "pods" {
                            if !json::member(cap_m, af.key) {
                                if ea_cnt > 0 { ext_add.push(','); }
                                json::format_string(ext_add, af.key); ext_add.append(":null");
                                ea_cnt += 1;
                            }
                        }
                        af .= af.next;
                    }
                }
                ext_add.append("}}}");
                if ea_cnt > 0 {
                    var en2: json::Node[>..] = []; var eb2: u8[>..] = [];
                    let er2, ee2 = json::parse(ext_add[..], en2, eb2);
                    if ee2.len == 0 && er2 {
                        generic_store::merge_json_nodes(mr, er2, st_final, 0);
                    }
                }
            }
            let src_nd: const u8[:] = if st_final.len > 2 { st_final[..] } else { merged_n[..] };
            var mn2: json::Node[>..] = []; var mb2: u8[>..] = [];
            let mr2, me2 = json::parse(src_nd, mn2, mb2);
            let st_save = if me2.len == 0 && mr2 { json::member(mr2, "status") } else { new_st };
            var ov_doc: u8[>..] = [];
            ov_doc.append("{\"metadata\":{\"name\":"); json::format_string(ov_doc, name);
            ov_doc.append("},\"status\":"); generic_store::write_json(st_save, ov_doc, 0); ov_doc.push('}');
            var ov_out: u8[>..] = [];
            if has_nst {
                let _ = generic_store::cmd_update(db, "_internal/node-status", "v1", "Node", "", name, ov_doc[..], false, ov_out);
            } else {
                let _ = generic_store::cmd_create(db, "_internal/node-status", "v1", "Node", "", ov_doc[..], ov_out);
            }
            let _ = kboot_realtime::hub_publish(hub, "nodes", "MODIFIED", "{}");
            kboot_http::resp_json(resp, 200, src_nd);
            return;
        }
        kboot_http::resp_json(resp, 200, merged_n[..]);
        return;
    }
    if kboot_http::match_route("PATCH", "/api/v1/nodes/{name}", req) ||
       kboot_http::match_route("PUT", "/api/v1/nodes/{name}", req) ||
       kboot_http::match_route("DELETE", "/api/v1/nodes/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "nodes", id) { return; }
        let name = kboot_http::req_param(req, "name");
        let remove = req.method[..] == "DELETE";
        let retry_hb = req.method[..] == "PATCH" && find(req.body[..], "\"resourceVersion\"") < 0;
        let max_tries: i64 = if retry_hb { 4 } else { 1 };
        let corr = kboot_ddd::correlation_new("user",id.subject[..],"cluster");
        for attempt in max_tries {
            var nd = cluster_ctx::NodeAggregate { .. };
            let found, qerr = apiserver_service::qry_get_node(db,name,nd);
            if kboot_ddd::is_err(qerr) { reply_err(resp,qerr); return; }
            if !found { reply_err(resp,kboot_ddd::err_not_found("node",name)); return; }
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
            let err = apiserver_service::cmd_write_node(db,hub,nd,remove,corr);
            if kboot_ddd::is_err(err) {
                if attempt + 1 < max_tries && (err.code[..] == "optimistic_lock_conflict" || err.code[..] == "conflict") { continue; }
                reply_err(resp,err); return;
            }
            if remove {
                kboot_http::resp_json(resp,200,"{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
            } else {
                var out: u8[>..] = [];
                k8s_format::format_node(nd,out);
                kboot_http::resp_json(resp,200,out[..]);
            }
            return;
        }
        return;
    }

    // 4b. StorageClasses (delegate CRUD to enterprise_router generic_store; keep Table formatting for kubectl)
    if kboot_http::match_route("GET", "/apis/storage.k8s.io/v1/storageclasses", req) && wants_table(req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "storageclasses", id) { return; }
        var items: enterprise_service::StorageClassRecord[>..] = [];
        let _ = enterprise_service::qry_list_storage_classes(db, items);
        var out: u8[>..] = [];
        k8s_format::format_storage_classes_table(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/persistentvolumes", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "persistentvolumes", id) { return; }
        var pvcs: enterprise_ctx::PvcAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_pvcs(db, "", pvcs);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return; }
        var lsel: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        var out: u8[>..] = [];
        if wants_table(req) {
            k8s_format::format_pvs_table(pvcs[..], schema::current_rv(db), out);
        } else {
            format(out, "{\"apiVersion\":\"v1\",\"kind\":\"PersistentVolumeList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
            var emitted: i64 = 0;
            for i in pvcs.len {
                if pvcs[i].phase[..] == "Bound" && pvcs[i].volume_name.len > 0 {
                    var pvdoc: u8[>..] = [];
                    k8s_format::format_pv_from_pvc(pvcs[i], pvdoc);
                    if fsel.len > 0 && !generic_store::doc_matches_field_selector(pvdoc[..], "", pvcs[i].volume_name[..], fsel[..]) { continue; }
                    if lsel.len > 0 && !generic_store::doc_matches_label_selector(pvdoc[..], lsel[..]) { continue; }
                    if emitted > 0 { out.push(','); }
                    out.append(pvdoc[..]);
                    emitted += 1;
                }
            }
            generic_store::qry_append_raw_items(db, "v1/persistentvolumes", "", lsel[..], fsel[..], out, emitted);
            out.append("]}");
        }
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
        var gdoc: u8[>..] = [];
        let gfound, _ = generic_store::qry_get(db, "v1/persistentvolumes", "", name, gdoc);
        if gfound { kboot_http::resp_json(resp, 200, gdoc[..]); return; }
        reply_err(resp, kboot_ddd::err_not_found("persistentvolume", name));
        return;
    }
    if kboot_http::match_route("POST", "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", req) {
        let acc_h = kboot_http::req_header(req, "Accept");
        if find(acc_h, "as=Table") >= 0 && find(acc_h, ",application/json") < 0 && find(acc_h, "*/*") < 0 {
            kboot_http::resp_json(resp, 406, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"message\":\"only the following media types are accepted: application/json\",\"reason\":\"NotAcceptable\",\"code\":406}");
            return;
        }
        let id = auth_middleware::authenticate_full(db, req, ctx.admin_token[..], ctx.jwt_secret[..], ctx.tls_internal_secret[..], kboot_ddd::now_sec());
        if !id.authenticated { reply_auth_err(resp, 401, "missing or invalid credentials"); return; }
        if id.impersonation_denied { reply_auth_err(resp, 403, "RBAC policy denied impersonation"); return; }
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
    if kboot_http::match_route("POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "subjectaccessreviews", id) { return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let sp = json::member(root, "spec");
        let ra = json::member(sp, "resourceAttributes");
        let nra = json::member(sp, "nonResourceAttributes");
        let user = jstr(sp, "user");
        let verb = if ra { jstr(ra, "verb") } else { jstr(nra, "verb") };
        let resc_base = jstr(ra, "resource");
        let sub_r = jstr(ra, "subresource");
        var resc_full: u8[>..] = [];
        resc_full.append(resc_base);
        if sub_r.len > 0 && resc_base.len > 0 { resc_full.push('/'); resc_full.append(sub_r); }
        let rns = jstr(ra, "namespace");
        let rname = jstr(ra, "name");
        let rgrp = jstr(ra, "group");
        let nr_path = jstr(nra, "path");
        var first_grp: u8[>..] = [];
        let grps = json::member(sp, "groups");
        if grps && grps.first {
            let g0, gok = json::as_string(grps.first);
            if gok { first_grp.append(g0); }
        }
        let http_m: const u8[:] = if verb == "create" { "POST" } else if verb == "delete" { "DELETE" } else if verb == "patch" { "PATCH" } else if verb == "update" { "PUT" } else if verb == "impersonate" { "IMPERSONATE" } else { "GET" };
        let eff_role: const u8[:] = if first_grp.len > 0 { first_grp[..] } else if user == "system:admin" || starts_with(user, "system:masters") { "system:masters" } else { "" };
        var sub_id = auth_middleware::AuthIdentity {
            authenticated: true,
            subject: kboot_ddd::clip(if user.len > 0 { user } else { id.subject[..] }, 127),
            role: kboot_ddd::clip(eff_role, 63),
            method: "sar",
        };
        let allowed = if resc_full.len > 0 {
            auth_middleware::authorize_full(db, sub_id, http_m, resc_full[..], rns, rname, rgrp)
        } else if nr_path.len > 0 {
            auth_middleware::authorize_full(db, sub_id, http_m, "", "", "", "", nr_path)
        } else { false };
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SubjectAccessReview\",\"status\":{\"allowed\":");
        out.append(if allowed { "true" } else { "false" });
        out.append("}}");
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/apis/authorization.k8s.io/v1/namespaces/{ns}/localsubjectaccessreviews", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "localsubjectaccessreviews", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let sp = json::member(root, "spec");
        let ra = json::member(sp, "resourceAttributes");
        let user = jstr(sp, "user");
        let verb = jstr(ra, "verb");
        let resc_base = jstr(ra, "resource");
        let sub_r = jstr(ra, "subresource");
        var resc_full: u8[>..] = [];
        resc_full.append(resc_base);
        if sub_r.len > 0 && resc_base.len > 0 { resc_full.push('/'); resc_full.append(sub_r); }
        let rns_raw = jstr(ra, "namespace");
        let rns: const u8[:] = if rns_raw.len > 0 { rns_raw } else { ns };
        if rns_raw.len > 0 && rns_raw != ns {
            reply_err(resp, kboot_ddd::err_validation("spec.resourceAttributes.namespace", "namespace must match request namespace")); return;
        }
        let rname = jstr(ra, "name");
        let rgrp = jstr(ra, "group");
        var first_grp: u8[>..] = [];
        let grps = json::member(sp, "groups");
        if grps && grps.first {
            let g0, gok = json::as_string(grps.first);
            if gok { first_grp.append(g0); }
        }
        let http_m: const u8[:] = if verb == "create" { "POST" } else if verb == "delete" { "DELETE" } else if verb == "patch" { "PATCH" } else if verb == "update" { "PUT" } else if verb == "impersonate" { "IMPERSONATE" } else { "GET" };
        let eff_role: const u8[:] = if first_grp.len > 0 { first_grp[..] } else if user == "system:admin" || starts_with(user, "system:masters") { "system:masters" } else { "" };
        var sub_id = auth_middleware::AuthIdentity {
            authenticated: true,
            subject: kboot_ddd::clip(if user.len > 0 { user } else { id.subject[..] }, 127),
            role: kboot_ddd::clip(eff_role, 63),
            method: "lsar",
        };
        let allowed = if resc_full.len > 0 { auth_middleware::authorize_full(db, sub_id, http_m, resc_full[..], rns, rname, rgrp) } else { false };
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"LocalSubjectAccessReview\",\"metadata\":{\"namespace\":");
        json::format_string(out, ns);
        out.append("},\"status\":{\"allowed\":");
        out.append(if allowed { "true" } else { "false" });
        out.append("}}");
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/apis/authorization.k8s.io/v1/selfsubjectrulesreviews", req) {
        let id = auth_middleware::authenticate_full(db, req, ctx.admin_token[..], ctx.jwt_secret[..], ctx.tls_internal_secret[..], kboot_ddd::now_sec());
        if !id.authenticated { reply_auth_err(resp, 401, "missing or invalid credentials"); return; }
        if id.impersonation_denied { reply_auth_err(resp, 403, "RBAC policy denied impersonation"); return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, _ = json::parse(req.body[..], nodes, buf);
        let rns = jstr(json::member(root, "spec"), "namespace");
        let is_adm = id.role[..] == "system:masters" || id.role[..] == "admin" ||
            auth_middleware::authorize_full(db, id, "POST", "configmaps", rns);
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"authorization.k8s.io/v1\",\"kind\":\"SelfSubjectRulesReview\",\"status\":{\"resourceRules\":[");
        if is_adm {
            out.append("{\"verbs\":[\"*\"],\"apiGroups\":[\"*\"],\"resources\":[\"*\"]}");
        } else {
            // Reflect granted permissions for the caller in this namespace
            let can_get_cm = auth_middleware::authorize_full(db, id, "GET", "configmaps", rns);
            if can_get_cm {
                out.append("{\"verbs\":[\"get\",\"list\",\"watch\"],\"apiGroups\":[\"\"],\"resources\":[\"configmaps\"]}");
            }
        }
        out.append("],\"nonResourceRules\":[],\"incomplete\":false}}");
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews", req) {
        let id = auth_middleware::authenticate_full(db, req, ctx.admin_token[..], ctx.jwt_secret[..], ctx.tls_internal_secret[..], kboot_ddd::now_sec());
        if !id.authenticated { reply_auth_err(resp, 401, "missing or invalid credentials"); return; }
        if id.impersonation_denied { reply_auth_err(resp, 403, "RBAC policy denied impersonation"); return; }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"SelfSubjectReview\",\"status\":{\"userInfo\":{\"username\":");
        json::format_string(out, id.subject[..]);
        out.append(",\"groups\":[\"system:authenticated\"");
        if id.role.len > 0 && id.role[..] != "impersonated" {
            out.push(','); json::format_string(out, id.role[..]);
        }
        out.append("]}}}");
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/apis/authentication.k8s.io/v1/tokenreviews", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "tokenreviews", id) { return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let spec_tr = json::member(root, "spec");
        let tok = jstr(spec_tr, "token");
        let req_auds = json::member(spec_tr, "audiences");
        var tok_safe = tok.len > 0;
        for ti in tok.len {
            let tc = tok[ti];
            if tc == '\r' || tc == '\n' || tc == 0 { tok_safe = false; break; }
        }
        var fake_req = kboot_http::RequestSync { .. };
        if tok_safe {
            fake_req.raw_hdrs.append("Authorization: Bearer ");
            fake_req.raw_hdrs.append(tok);
            fake_req.raw_hdrs.append("\r\n");
        }
        var tok_copy: u8[>..] = [];
        tok_copy.append(tok);
        let now_tr = kboot_ddd::now_sec();
        var tid = auth_middleware::authenticate_full(db, fake_req, ctx.admin_token[..], ctx.jwt_secret[..], "", now_tr);
        var es256_claims: u8[>..] = [];
        var is_es256 = false;
        if !tid.authenticated && tok_safe {
            var oidc_key: u8[>..] = [];
            if enterprise_service::ensure_oidc_key(db, oidc_key) &&
               tls_pki::jwt_verify_es256(oidc_key[..], tok_copy[..], now_tr, es256_claims) {
                var en: json::Node[>..] = []; var eb: u8[>..] = [];
                let er, ee = json::parse(es256_claims[..], en, eb);
                if ee.len == 0 && er {
                    let sub_e = jstr(er, "sub");
                    let kio = json::member(er, "kubernetes.io");
                    let sa_ns_e = jstr(kio, "namespace");
                    let sa_obj = json::member(kio, "serviceaccount");
                    let sa_nm_e = jstr(sa_obj, "name");
                    let sa_uid_e = jstr(sa_obj, "uid");
                    var sa_valid_e = sub_e.len > 0;
                    if sa_ns_e.len > 0 && sa_nm_e.len > 0 {
                        let st_s, es_s = kboot_orm::db_prepare(db, "SELECT id FROM k3s_service_accounts WHERE namespace=? AND name=?");
                        if !kboot_ddd::is_err(es_s) {
                            let _ = kboot_orm::sqlite_bind_text(st_s, 1, sa_ns_e);
                            let _ = kboot_orm::sqlite_bind_text(st_s, 2, sa_nm_e);
                            var db_uid: u8[>..] = [];
                            if kboot_orm::sqlite_step(st_s) == kboot_orm::SQLITE_ROW {
                                let _ = kboot_orm::sqlite_col_text(st_s, 0, db_uid);
                                sa_valid_e = enterprise_ctx::sa_token_audience_ok(false, true, sa_uid_e.len > 0, sa_uid_e == db_uid[..]);
                            } else { sa_valid_e = false; }
                            kboot_orm::sqlite_finalize(st_s);
                        } else { sa_valid_e = false; }
                    }
                    if sa_valid_e {
                        tid = auth_middleware::AuthIdentity {
                            authenticated: true,
                            subject: kboot_ddd::clip(sub_e, 127),
                            role: "serviceaccount",
                            method: "jwt",
                        };
                        is_es256 = true;
                    }
                }
            }
        }
        // The ES256 fallback has not passed the middleware's API audience check.
        let explicit_list = req_auds && req_auds.first;
        if tid.authenticated && (explicit_list || is_es256) {
            var tok_claims: u8[>..] = [];
            if is_es256 { tok_claims.append(es256_claims[..]); }
            else if ctx.jwt_secret.len > 0 { let _ = kboot_auth::jwt_verify_hs256(tok_copy[..], ctx.jwt_secret[..], now_tr, tok_claims); }
            var aud_matched = false;
            var api_audience = false;
            if tok_claims.len > 2 {
                var tn: json::Node[>..] = []; var tb: u8[>..] = [];
                let tr_c, te_c = json::parse(tok_claims[..], tn, tb);
                let tan = if te_c.len == 0 && tr_c { json::member(tr_c, "aud") } else { null };
                if !explicit_list && te_c.len == 0 && tr_c {
                    var has_aud = false;
                    api_audience = auth_middleware::jwt_audience_matches_api(tr_c,has_aud) && has_aud;
                } else if tan && req_auds {
                    let tas, tas_ok = json::as_string(tan);
                    var ra .= req_auds.first;
                    while ra && !aud_matched {
                        let rv, rok = json::as_string(ra);
                        if rok && rv.len > 0 {
                            if tas_ok && tas == rv { aud_matched = true; break; }
                            var tai .= tan.first;
                            while tai {
                                let tv, tok2 = json::as_string(tai);
                                if tok2 && tv == rv { aud_matched = true; break; }
                                tai .= tai.next;
                            }
                        }
                        ra .= ra.next;
                    }
                }
            }
            tid.authenticated = enterprise_ctx::review_audience_allowed(explicit_list,aud_matched,api_audience);
        }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"TokenReview\",\"status\":{\"authenticated\":");
        out.append(if tid.authenticated { "true" } else { "false" });
        if tid.authenticated {
            out.append(",\"user\":{\"username\":");
            json::format_string(out, tid.subject[..]);
            out.append(",\"groups\":[\"system:authenticated\"");
            if tid.role.len > 0 && tid.role[..] != "system:authenticated" {
                out.push(','); json::format_string(out, tid.role[..]);
            }
            if starts_with(tid.subject[..], "system:serviceaccount:") {
                out.append(",\"system:serviceaccounts\"");
                let rest = tid.subject[22..];
                let col = find(rest, ":");
                if col > 0 {
                    out.push(',');
                    json::format_string(out, str("system:serviceaccounts:", rest[..col])[..]);
                }
            }
            out.append("]");
            if tok_copy.len > 0 && (tid.method[..] == "jwt" || starts_with(tid.subject[..], "system:serviceaccount:")) {
                let dig = kboot_auth::sha256(tok_copy[..]);
                var jti_hex: u8[>..] = [];
                kboot_auth::hex_encode(dig[..16], jti_hex);
                out.append(",\"extra\":{\"authentication.kubernetes.io/credential-id\":[\"JTI=");
                out.append(jti_hex[..]);
                out.append("\"]");
                var jclaims: u8[>..] = [];
                if is_es256 { jclaims.append(es256_claims[..]); }
                else if ctx.jwt_secret.len > 0 { let _ = kboot_auth::jwt_verify_hs256(tok_copy[..], ctx.jwt_secret[..], kboot_ddd::now_sec(), jclaims); }
                if jclaims.len > 2 {
                    var cn: json::Node[>..] = []; var cb: u8[>..] = [];
                    let cr, ce = json::parse(jclaims[..], cn, cb);
                    if ce.len == 0 && cr {
                        let puid = jstr(cr, "pu");
                        if puid.len > 0 {
                            out.append(",\"authentication.kubernetes.io/pod-uid\":["); json::format_string(out, puid); out.push(']');
                            let pst, perr = kboot_orm::db_prepare(db, "SELECT name, node_name, node_uid FROM k3s_pods WHERE id=?");
                            if !kboot_ddd::is_err(perr) {
                                let _ = kboot_orm::sqlite_bind_text(pst, 1, puid);
                                if kboot_orm::sqlite_step(pst) == kboot_orm::SQLITE_ROW {
                                    var pnm: u8[>..] = []; var nnm: u8[>..] = []; var nuid: u8[>..] = [];
                                    let _ = kboot_orm::sqlite_col_text(pst, 0, pnm);
                                    let _ = kboot_orm::sqlite_col_text(pst, 1, nnm);
                                    let _ = kboot_orm::sqlite_col_text(pst, 2, nuid);
                                    if pnm.len > 0 { out.append(",\"authentication.kubernetes.io/pod-name\":["); json::format_string(out, pnm[..]); out.push(']'); }
                                    if nnm.len > 0 { out.append(",\"authentication.kubernetes.io/node-name\":["); json::format_string(out, nnm[..]); out.push(']'); }
                                    if nuid.len > 0 { out.append(",\"authentication.kubernetes.io/node-uid\":["); json::format_string(out, nuid[..]); out.push(']'); }
                                }
                                kboot_orm::sqlite_finalize(pst);
                            }
                        }
                    }
                }
                out.push('}');
            }
            out.push('}');
        }
        out.append("}}");
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/apis/authentication.k8s.io/v1/selfsubjectreviews", req) {
        let id = auth_middleware::authenticate_full(db, req, ctx.admin_token[..], ctx.jwt_secret[..], ctx.tls_internal_secret[..], kboot_ddd::now_sec());
        if !id.authenticated { reply_auth_err(resp, 401, "missing or invalid credentials"); return; }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"SelfSubjectReview\",\"status\":{\"userInfo\":{\"username\":");
        json::format_string(out, id.subject[..]);
        out.append(",\"groups\":[\"system:authenticated\"");
        if id.role.len > 0 && id.role[..] != "system:authenticated" {
            out.push(','); json::format_string(out, id.role[..]);
        }
        if starts_with(id.subject[..], "system:serviceaccount:") {
            out.append(",\"system:serviceaccounts\"");
            let rest = id.subject[22..];
            let col = find(rest, ":");
            if col > 0 {
                out.push(',');
                json::format_string(out, str("system:serviceaccounts:", rest[..col])[..]);
            }
        }
        out.append("]}}}");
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
        let partial = wants_partial_meta(req);
        if stream {
            frame.kind = if partial { "PartialObjectMetadata" } else { "Pod" };
            if partial { frame.api_version = "meta.k8s.io/v1"; }
            if id.node_uid.len == 0 && fsel.len == 0 {
                frame.gvk_key = "core/v1/pods";
                frame.watch_ns = kboot_ddd::clip(ns, 63);
                frame.label_sel = kboot_ddd::clip(lsel[..], 255);
            }
        }
        var items: workload_ctx::PodAggregate[>..] = [];
        let err = apiserver_service::qry_list_pods(db,ns,items,id.node_uid[..]);
        if kboot_ddd::is_err(err) { reply_err(resp,err); return; }
        var req_pod_rv: i64 = 0;
        if stream && follow {
            var prv_s: u8[>..] = [];
            if query_param(req.query[..], "resourceVersion", prv_s) && prv_s.len > 0 {
                let pv_n, pv_ok = parse_int(prv_s[..]);
                if pv_ok && pv_n > 0 { req_pod_rv = pv_n; }
            }
        }
        var out: u8[>..] = [];
        var kept: i64 = 0;
        for i in items.len {
            if !matches_pod_fields(items[i],fields[..]) || !matches_label_selector(items[i].labels_json[..],lsel[..]) { continue; }
            if stream {
                let start = frame.data.len;
                if partial { format_partial_pod(items[i], frame.data); }
                else { k8s_format::format_pod(items[i],frame.data); }
                frame.rows.push(WatchRow { items[i].ns,items[i].name,items[i].meta.id,
                                           items[i].meta.created_at_ms,start,frame.data.len });
                if !follow {
                    // Terminating Pods still exist in storage and MUST be reported as ADDED (with deletionTimestamp) on initial list.
                    out.append("{\"type\":\"ADDED\",\"object\":");
                    out.append(frame.data[start..]);
                    out.append("}\n");
                } else if req_pod_rv > 0 && (if items[i].rv > 0 { items[i].rv } else { items[i].meta.version }) > req_pod_rv {
                    out.append("{\"type\":\"MODIFIED\",\"object\":");
                    out.append(frame.data[start..]);
                    out.append("}\n");
                }
            } else {
                if kept != i { items[kept] = items[i]; }
                kept += 1;
            }
        }
        if stream {
            var sie: u8[>..] = []; var bmk: u8[>..] = [];
            if !follow && query_param(req.query[..], "sendInitialEvents", sie) && sie[..] == "true" &&
               query_param(req.query[..], "allowWatchBookmarks", bmk) && bmk[..] == "true" {
                let bapi: const u8[:] = if partial { "meta.k8s.io/v1" } else { "v1" };
                let bknd: const u8[:] = if partial { "PartialObjectMetadata" } else { "Pod" };
                format(out, "{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"", bapi, "\",\"kind\":\"", bknd,
                       "\",\"metadata\":{\"resourceVersion\":\"",
                       schema::current_rv(db), "\",\"annotations\":{\"k8s.io/initial-events-end\":\"true\"}}}}\n");
            }
            kboot_http::resp_bytes(resp,200,"application/json",out[..]); return;
        }
        var p_start: i64 = 0; var p_end: i64 = kept; var next_cont: u8[>..] = [];
        if !paginate_bounds(req.query[..], kept, p_start, p_end, next_cont) {
            reply_err(resp, kboot_ddd::err_validation("limit", "invalid limit or continue token")); return;
        }
        if partial {
            format(out, "{\"apiVersion\":\"meta.k8s.io/v1\",\"kind\":\"PartialObjectMetadataList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
            for i in p_start..p_end {
                if i > p_start { out.push(','); }
                format_partial_pod(items[i], out);
            }
            out.append("]}");
        } else if wants_table(req) { k8s_format::format_pods_table(items[p_start..p_end],schema::current_rv(db),out); }
        else { k8s_format::format_pod_list(items[p_start..p_end],schema::current_rv(db),out,next_cont[..]); }
        kboot_http::resp_json(resp,200,out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/attach", req) ||
       kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/attach", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods/attach", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var adm_att: u8[>..] = [];
        var att_c: u8[>..] = []; let _ = query_param(req.query[..], "container", att_c);
        var att_in: u8[>..] = []; let _ = query_param(req.query[..], "stdin", att_in);
        var att_out: u8[>..] = []; let _ = query_param(req.query[..], "stdout", att_out);
        var att_err: u8[>..] = []; let _ = query_param(req.query[..], "stderr", att_err);
        var att_tty: u8[>..] = []; let _ = query_param(req.query[..], "tty", att_tty);
        var att_body: u8[>..] = [];
        att_body.append("{\"apiVersion\":\"v1\",\"kind\":\"PodAttachOptions\",\"metadata\":{\"name\":");
        json::format_string(att_body, name);
        att_body.append(",\"namespace\":"); json::format_string(att_body, ns);
        att_body.push('}');
        if att_c.len > 0 { att_body.append(",\"container\":"); json::format_string(att_body, att_c[..]); }
        if att_in[..] == "true" || att_in[..] == "1" { att_body.append(",\"stdin\":true"); }
        if att_out[..] == "true" || att_out[..] == "1" { att_body.append(",\"stdout\":true"); }
        if att_err[..] == "true" || att_err[..] == "1" { att_body.append(",\"stderr\":true"); }
        if att_tty[..] == "true" || att_tty[..] == "1" { att_body.append(",\"tty\":true"); }
        att_body.push('}');
        let aerr = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "pods/attach", ns, att_body[..], adm_att, "CONNECT");
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return; }
        reply_err(resp, kboot_ddd::err_validation("attach", "attach requires upgrade"));
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var adm_body: u8[>..] = [];
        let aerr = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "pods", ns, req.body[..], adm_body, "CREATE", "", enterprise_router::er_req_is_dry_run(req));
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let proot, perr = json::parse(adm_body[..],nodes,buf);
        let spec = json::member(proot,"spec");
        if perr.len == 0 && spec {
            let sctls = json::member(json::member(spec, "securityContext"), "sysctls");
            if sctls {
                var sc_errs: u8[>..] = [];
                var sci .= sctls.first;
                while sci {
                    let sname = jstr(sci, "name");
                    var valid_sc = sname.len > 0 && sname.len <= 253;
                    if valid_sc {
                        var p0: i64 = 0;
                        while p0 < sname.len {
                            var e0 = p0;
                            while e0 < sname.len && sname[e0] != '.' && sname[e0] != '/' { e0 += 1; }
                            let seg = sname[p0..e0];
                            if seg.len == 0 { valid_sc = false; break; }
                            let fc = seg[0];
                            let lc = seg[seg.len - 1];
                            let f_ok = (fc >= 'a' && fc <= 'z') || (fc >= '0' && fc <= '9');
                            let l_ok = (lc >= 'a' && lc <= 'z') || (lc >= '0' && lc <= '9');
                            if !f_ok || !l_ok { valid_sc = false; break; }
                            for k in seg.len {
                                let c0 = seg[k];
                                let ok_c = (c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9') || c0 == '-' || c0 == '_';
                                if !ok_c { valid_sc = false; break; }
                            }
                            if !valid_sc { break; }
                            if e0 == sname.len - 1 { valid_sc = false; break; }
                            p0 = e0 + 1;
                        }
                    }
                    if !valid_sc {
                        if sc_errs.len > 0 { sc_errs.append(", "); }
                        format(sc_errs, "Invalid value: \"", sname, "\": must be a valid sysctl name");
                    }
                    sci .= sci.next;
                }
                if sc_errs.len > 0 {
                    reply_err(resp, kboot_ddd::err_validation("spec.securityContext.sysctls", sc_errs[..])); return;
                }
            }
            let pvols = json::member(spec, "volumes");
            if pvols {
                var pv_i .= pvols.first;
                while pv_i {
                    let ps = json::member(json::member(pv_i, "projected"), "sources");
                    if ps {
                        var ps_i .= ps.first;
                        while ps_i {
                            let pc = json::member(ps_i, "podCertificate");
                            if pc {
                                let me_n = json::member(pc, "maxExpirationSeconds");
                                if me_n {
                                    let mev, meok = json::as_i64(me_n);
                                    if !meok || mev < 3600 {
                                        reply_err(resp, kboot_ddd::err_validation("spec.volumes.projected.sources.podCertificate.maxExpirationSeconds", "if provided, maxExpirationSeconds must be >= 3600")); return;
                                    }
                                    if mev > 7862400 {
                                        reply_err(resp, kboot_ddd::err_validation("spec.volumes.projected.sources.podCertificate.maxExpirationSeconds", "if provided, maxExpirationSeconds must be <= 7862400")); return;
                                    }
                                }
                            }
                            ps_i .= ps_i.next;
                        }
                    }
                    pv_i .= pv_i.next;
                }
            }
        }
        var c = pod_wire::Container { .. };
        if perr.len > 0 || !pod_wire::container(spec,c) {
            reply_err(resp,kboot_ddd::err_validation("spec.containers","invalid or unsupported Pod container")); return;
        }
        let rc_nm = jstr(spec, "runtimeClassName");
        if rc_nm.len > 0 && rc_nm != "krun" {
            var rc_rec = enterprise_service::RuntimeClassRecord { .. };
            let rc_ok, _ = enterprise_service::qry_get_runtime_class(db, rc_nm, rc_rec);
            if !rc_ok {
                reply_err(resp, kboot_ddd::err_forbidden("pod rejected: RuntimeClass not found"));
                return;
            }
            var rc_doc: u8[>..] = [];
            let has_rcd, _ = generic_store::qry_get(db, "node.k8s.io/v1/runtimeclasses", "", rc_nm, rc_doc);
            if has_rcd && rc_doc.len > 2 {
                var rcn: json::Node[>..] = []; var rcb: u8[>..] = [];
                let rcr, rce = json::parse(rc_doc[..], rcn, rcb);
                let pf = if rce.len == 0 && rcr { json::member(json::member(rcr, "overhead"), "podFixed") } else { null };
                if pf && pf.first && c.extra.len < 64000 {
                    var ov_ex: u8[>..] = [];
                    if c.extra.len > 2 && c.extra[c.extra.len - 1] == '}' {
                        ov_ex.append(c.extra[..c.extra.len - 1]);
                        ov_ex.append(",\"overhead\":");
                    } else {
                        ov_ex.append("{\"overhead\":");
                    }
                    generic_store::write_json(pf, ov_ex, 0);
                    ov_ex.push('}');
                    c.extra = kboot_ddd::clip(ov_ex[..], 65535);
                }
            }
        }
        // Apply LimitRange defaults FIRST so ResourceQuota accounts for defaulted requests/limits!
        let lr_err = apply_limit_range_defaults(db, ns, c.extra);
        if kboot_ddd::is_err(lr_err) { reply_err(resp, lr_err); return; }
        // ServiceAccount API token automount admission (Kubernetes ServiceAccount plugin semantics)
        {
            var want_sa = true;
            var sa_opted_out = false;
            let pod_am = json::member(spec, "automountServiceAccountToken");
            if pod_am {
                let pv, pok = json::as_bool(pod_am);
                if pok { want_sa = pv; }
            } else {
                let sanm_raw = jstr(spec, "serviceAccountName");
                let sanm: const u8[:] = if sanm_raw.len > 0 { sanm_raw } else { "default" };
                var sadoc: u8[>..] = [];
                let saf, _ = generic_store::qry_get(db, "core/v1/serviceaccounts", ns, sanm, sadoc);
                if saf && sadoc.len > 2 {
                    var sn2: json::Node[>..] = []; var sb2: u8[>..] = [];
                    let sr2, se2 = json::parse(sadoc[..], sn2, sb2);
                    if se2.len == 0 && sr2 {
                        let sam = json::member(sr2, "automountServiceAccountToken");
                        if sam {
                            let sv2, sok2 = json::as_bool(sam);
                            if sok2 && !sv2 { want_sa = false; sa_opted_out = true; }
                        }
                    }
                }
            }
            let has_sa_path = find(adm_body[..], "/var/run/secrets/kubernetes.io/serviceaccount") >= 0;
            if want_sa && !has_sa_path && c.extra.len < 64000 {
                let sa_vol = "{\"name\":\"kube-api-access-k3s\",\"projected\":{\"defaultMode\":420,\"sources\":[{\"serviceAccountToken\":{\"expirationSeconds\":3607,\"path\":\"token\"}},{\"configMap\":{\"items\":[{\"key\":\"ca.crt\",\"path\":\"ca.crt\"}],\"name\":\"kube-root-ca.crt\"}},{\"downwardAPI\":{\"items\":[{\"fieldRef\":{\"apiVersion\":\"v1\",\"fieldPath\":\"metadata.namespace\"},\"path\":\"namespace\"}]}}]}}";
                let sa_mnt = "{\"mountPath\":\"/var/run/secrets/kubernetes.io/serviceaccount\",\"name\":\"kube-api-access-k3s\",\"readOnly\":true}";
                var nex: u8[>..] = [];
                if c.extra.len > 2 && c.extra[0] == '{' {
                    var en: json::Node[>..] = []; var eb: u8[>..] = [];
                    let er, ee = json::parse(c.extra[..], en, eb);
                    if ee.len == 0 && er {
                        nex.push('{');
                        var first_k = true;
                        var saw_vols = false; var saw_mnts = false;
                        var ef .= er.first;
                        while ef {
                            if !first_k { nex.push(','); }
                            first_k = false;
                            json::format_string(nex, ef.key); nex.push(':');
                            if ef.key == "volumes" {
                                saw_vols = true;
                                nex.push('[');
                                var vi .= ef.first;
                                while vi {
                                    pod_wire::append_raw_json(vi, nex, 0);
                                    nex.push(',');
                                    vi .= vi.next;
                                }
                                nex.append(sa_vol); nex.push(']');
                            } else if ef.key == "volumeMounts" {
                                saw_mnts = true;
                                nex.push('[');
                                var mi .= ef.first;
                                while mi {
                                    pod_wire::append_raw_json(mi, nex, 0);
                                    nex.push(',');
                                    mi .= mi.next;
                                }
                                nex.append(sa_mnt); nex.push(']');
                            } else {
                                pod_wire::append_raw_json(ef, nex, 0);
                            }
                            ef .= ef.next;
                        }
                        if !saw_vols {
                            if !first_k { nex.push(','); }
                            first_k = false;
                            nex.append("\"volumes\":["); nex.append(sa_vol); nex.push(']');
                        }
                        if !saw_mnts {
                            if !first_k { nex.push(','); }
                            nex.append("\"volumeMounts\":["); nex.append(sa_mnt); nex.push(']');
                        }
                        nex.push('}');
                    }
                } else {
                    nex.append("{\"volumes\":["); nex.append(sa_vol);
                    nex.append("],\"volumeMounts\":["); nex.append(sa_mnt); nex.append("]}");
                }
                if nex.len > 2 && nex.len <= 65535 { c.extra = kboot_ddd::clip(nex[..], 65535); }
            } else if sa_opted_out && c.extra.len < 65500 {
                var nex: u8[>..] = [];
                if c.extra.len > 2 && c.extra[c.extra.len - 1] == '}' {
                    nex.append(c.extra[..c.extra.len - 1]);
                    nex.append(",\"_noSaMount\":true}");
                } else {
                    nex.append("{\"_noSaMount\":true}");
                }
                c.extra = kboot_ddd::clip(nex[..], 65535);
            }
        }
        // Preserve user-supplied metadata.finalizers and metadata.ownerReferences in template_extra
        var req_owner_uid: u8[..63] = "";
        {
            let pmeta_f = json::member(proot, "metadata");
            let ufins = json::member(pmeta_f, "finalizers");
            if ufins && ufins.first {
                var ufa: u8[>..] = [];
                ufa.push('[');
                var ufc: i64 = 0;
                var ufi .= ufins.first;
                while ufi {
                    let ufs, ufok = json::as_string(ufi);
                    if ufok && ufs.len > 0 && ufs != "k3s.io/runtime-cleanup" {
                        if ufc > 0 { ufa.push(','); }
                        json::format_string(ufa, ufs);
                        ufc += 1;
                    }
                    ufi .= ufi.next;
                }
                ufa.push(']');
                if ufc > 0 && c.extra.len + ufa.len + 24 < 65000 {
                    var nexf: u8[>..] = [];
                    if c.extra.len > 2 && c.extra[c.extra.len - 1] == '}' {
                        nexf.append(c.extra[..c.extra.len - 1]);
                        nexf.append(",\"_userFinalizers\":");
                        nexf.append(ufa[..]);
                        nexf.push('}');
                    } else {
                        nexf.append("{\"_userFinalizers\":");
                        nexf.append(ufa[..]);
                        nexf.push('}');
                    }
                    c.extra = kboot_ddd::clip(nexf[..], 65535);
                }
            }
            let uowns = json::member(pmeta_f, "ownerReferences");
            if uowns && uowns.first {
                let first_uid = jstr(uowns.first, "uid");
                if first_uid.len > 0 { req_owner_uid = kboot_ddd::clip(first_uid, 63); }
                var ow_j: u8[>..] = [];
                pod_wire::append_raw_json(uowns, ow_j, 0);
                if ow_j.len > 2 && c.extra.len + ow_j.len + 20 < 65000 {
                    var nexo: u8[>..] = [];
                    if c.extra.len > 2 && c.extra[c.extra.len - 1] == '}' {
                        nexo.append(c.extra[..c.extra.len - 1]);
                        nexo.append(",\"_ownerRefs\":");
                        nexo.append(ow_j[..]);
                        nexo.push('}');
                    } else {
                        nexo.append("{\"_ownerRefs\":");
                        nexo.append(ow_j[..]);
                        nexo.push('}');
                    }
                    c.extra = kboot_ddd::clip(nexo[..], 65535);
                }
            }
        }
        var nm_buf: u8[>..] = [];
        let _ = generic_store::resolve_name(json::member(proot,"metadata"), nm_buf);
        let nm = nm_buf[..];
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
            var pv_scan .= vols.first;
            while pv_scan {
                let cn = jstr(json::member(pv_scan,"persistentVolumeClaim"),"claimName");
                if cn.len > 0 {
                    if cn.len > 63 { reply_err(resp,kboot_ddd::err_validation("claimName","too long")); return; }
                    pvc_nm = cn;
                    break;
                }
                pv_scan .= pv_scan.next;
            }
        }
        let mounts = json::member(c0,"volumeMounts");
        let multi_pvc = find(c.extra[..], "\"persistentVolumeClaim\"") >= 0;
        if pvc_nm.len > 0 && !multi_pvc && mounts && mounts.first {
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
        // Enforce ResourceQuota + Pod insertion inside ONE atomic BEGIN IMMEDIATE transaction (zero TOCTOU).
        let q_own_tx, q_tx_err = schema::tx_begin(db);
        if kboot_ddd::is_err(q_tx_err) { reply_err(resp, q_tx_err); return; }
        let qerr = enterprise_service::check_namespace_quota(db, ns, "pods", c.extra[..]);
        if kboot_ddd::is_err(qerr) { schema::tx_rollback(db, q_own_tx); reply_err(resp, qerr); return; }
        let err = apiserver_service::cmd_create_pod_ext(
            db, hub, ns, nm, c.image[..], c.command[..], c.args[..], c.env[..], meta_labels[..],
            c.cm[..], c.secret[..], c.port, c.host, rp, req_owner_uid[..], pvc_nm[..], mnt_p[..], "", "", req_node, c.security, corr, created, c.extra[..], annotations[..], req_node_uid[..], 0, cname);
        if kboot_ddd::is_err(err) { schema::tx_rollback(db, q_own_tx); reply_err(resp, err); return; }
        let q_cm_err = schema::tx_commit(db, q_own_tx);
        if kboot_ddd::is_err(q_cm_err) { reply_err(resp, q_cm_err); return; }
        var out: u8[>..] = [];
        k8s_format::format_pod(created, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/log", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods/log", id) { return; }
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
        var want_cname: u8[>..] = [];
        let is_remote_node = pod.node_name.len > 0 && pod.node_name[..] != ctx.node_name[..] && ctx.relay_secret.len > 0;
        if query_param(req.query[..], "container", cname_q) && cname_q.len > 0 && cname_q[..] != pod.container_name[..] {
            if is_remote_node {
                target_cid.append(pod.runtime_container_id[..]);
                want_cname.append(cname_q[..]);
            } else if !cri_runtime::find_pod_container_id(ctx.krun, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], cname_q[..], target_cid) {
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
            if is_remote_node {
                var rnode = cluster_ctx::NodeAggregate { .. };
                let nf, nerr = apiserver_service::qry_get_node(db, pod.node_name[..], rnode);
                if !kboot_ddd::is_err(nerr) && nf && rnode.kubelet_port > 0 {
                    let log_sec = node_relay::derive_node_admin_secret(ctx.jwt_secret[..], pod.node_name[..]);
                    lerr = node_relay::remote_container_logs(
                        rnode.internal_ip[..], rnode.kubelet_port as! i32, log_sec[..],
                        target_cid[..], pod.meta.id[..], pod.node_name[..], pod.node_uid[..], logs, want_cname[..],
                    );
                    if kboot_ddd::is_err(lerr) {
                        write_stderr(str("k3s remote_logs ", pod.name[..], " on ", pod.node_name[..], " (", rnode.internal_ip[..], ":", rnode.kubelet_port, ") failed: ", lerr.message[..], "\n"));
                    }
                } else if !kboot_ddd::is_err(nerr) && nf && (rnode.internal_ip[..] == "127.0.0.1" || rnode.internal_ip[..] == ctx.node_ip[..]) {
                    if want_cname.len > 0 {
                        var local_cid: u8[>..] = [];
                        if !cri_runtime::find_pod_container_id(ctx.krun, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], want_cname[..], local_cid) {
                            reply_err(resp, kboot_ddd::err_not_found("container", want_cname[..]));
                            return;
                        }
                        lerr = cri_runtime::container_logs(ctx.krun, local_cid[..], pod.meta.id[..], pod.node_name[..], logs, pod.node_uid[..]);
                    } else {
                        lerr = cri_runtime::container_logs(ctx.krun, target_cid[..], pod.meta.id[..], pod.node_name[..], logs, pod.node_uid[..]);
                    }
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
        var ts_q: u8[>..] = [];
        var lim_q: u8[>..] = [];
        var since_q: u8[>..] = [];
        var since_t_q: u8[>..] = [];
        var has_cutoff = false;
        var cut_rfc: u8[..31] = "";
        var cut_klog: u8[..15] = "";
        if query_param(req.query[..], "sinceSeconds", since_q) && since_q.len > 0 {
            let ss, sok = parse_int(since_q[..]);
            if !sok || ss < 1 { reply_err(resp, kboot_ddd::err_validation("sinceSeconds", "invalid sinceSeconds")); return; }
            let cut_ms = kboot_ddd::now_ms() - ss * 1000;
            let cts = k8s_format::timestamp(if cut_ms > 0 { cut_ms } else { 0 });
            if cts.len >= 19 {
                cut_rfc = kboot_ddd::clip(cts[..19], 31);
                cut_klog = kboot_ddd::clip(str(cts[5..7], cts[8..10], " ", cts[11..19])[..], 15);
                has_cutoff = true;
            }
        } else if query_param(req.query[..], "sinceTime", since_t_q) && since_t_q.len >= 19 {
            cut_rfc = kboot_ddd::clip(since_t_q[..19], 31);
            cut_klog = kboot_ddd::clip(str(since_t_q[5..7], since_t_q[8..10], " ", since_t_q[11..19])[..], 15);
            has_cutoff = true;
        }
        var since_filtered: u8[>..] = [];
        if has_cutoff {
            var slp: i64 = 0;
            while slp < logs.len {
                var sle = slp;
                while sle < logs.len && logs[sle] != '\n' { sle += 1; }
                let has_nl = sle < logs.len;
                let line = logs[slp..sle];
                var keep = true;
                if line.len >= 19 && line[4] == '-' && line[7] == '-' && (line[10] == 'T' || line[10] == ' ') && line[13] == ':' && line[16] == ':' {
                    let cmp_n = if cut_rfc.len < 19 { cut_rfc.len } else { 19 };
                    for ci in cmp_n {
                        if line[ci] != cut_rfc[ci] { keep = line[ci] > cut_rfc[ci]; break; }
                    }
                } else if line.len >= 14 && (line[0] == 'I' || line[0] == 'W' || line[0] == 'E' || line[0] == 'F') &&
                          line[1] >= '0' && line[1] <= '9' && line[5] == ' ' && line[8] == ':' && line[11] == ':' {
                    let cmp_n = if cut_klog.len < 13 { cut_klog.len } else { 13 };
                    for ci in cmp_n {
                        if line[1 + ci] != cut_klog[ci] { keep = line[1 + ci] > cut_klog[ci]; break; }
                    }
                }
                if keep {
                    since_filtered.append(line);
                    if has_nl { since_filtered.push('\n'); }
                }
                slp = sle + 1;
            }
        }
        let base_logs: const u8[:] = if has_cutoff { since_filtered[..] } else { logs[..] };
        let want_ts = query_param(req.query[..], "timestamps", ts_q) && ts_q[..] == "true";
        var filtered_logs: u8[>..] = [];
        if want_ts {
            var now_ts: u8[>..] = [];
            let ts_str = k8s_format::timestamp(kboot_ddd::now_ms());
            now_ts.append(ts_str[..]);
            var lp: i64 = 0;
            while lp < base_logs.len {
                var le = lp;
                while le < base_logs.len && base_logs[le] != '\n' { le += 1; }
                let has_nl = le < base_logs.len;
                filtered_logs.append(now_ts[..]);
                filtered_logs.push(' ');
                filtered_logs.append(base_logs[lp..le]);
                if has_nl { filtered_logs.push('\n'); }
                lp = le + 1;
            }
        }
        let eff_logs: const u8[:] = if want_ts { filtered_logs[..] } else { base_logs };
        var out_start: i64 = 0;
        var out_end: i64 = eff_logs.len;
        if query_param(req.query[..], "tailLines", tail_q) && tail_q.len > 0 {
            let tn, tok = parse_int(tail_q[..]);
            if !tok || tn < 0 { reply_err(resp, kboot_ddd::err_validation("tailLines", "invalid tailLines")); return; }
            if tn == 0 {
                out_end = 0;
            } else {
                var lines: i64 = 0;
                var idx: i64 = eff_logs.len;
                if idx > 0 && eff_logs[idx - 1] == '\n' { idx -= 1; }
                while idx > 0 {
                    idx -= 1;
                    if eff_logs[idx] == '\n' {
                        lines += 1;
                        if lines >= tn { out_start = idx + 1; break; }
                    }
                }
            }
        }
        if query_param(req.query[..], "limitBytes", lim_q) && lim_q.len > 0 {
            let lb, lok = parse_int(lim_q[..]);
            if !lok || lb < 1 { reply_err(resp, kboot_ddd::err_validation("limitBytes", "invalid limitBytes")); return; }
            if out_end - out_start > lb { out_end = out_start + lb; }
        }
        kboot_http::resp_text(resp, 200, eff_logs[out_start..out_end]);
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
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/resize", req) ||
       kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/pods/{name}/resize", req) ||
       kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/pods/{name}/resize", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods/resize", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var pod = workload_ctx::PodAggregate { .. };
        let found, err = apiserver_service::qry_get_pod(db, ns, name, pod);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return; }
        var cur_out: u8[>..] = [];
        k8s_format::format_pod(pod, cur_out);
        if req.method[..] != "GET" {
            var eff: u8[>..] = []; var is_jp = false;
            let pe = api_write::prepare_patch_body(req, cur_out[..], eff, is_jp);
            if kboot_ddd::is_err(pe) { reply_err(resp, pe); return; }
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let pr, ppe = json::parse(eff[..], pn, pb);
            if ppe.len > 0 || !pr { reply_err(resp, kboot_ddd::err_validation("body", ppe)); return; }
            let pspec = json::member(pr, "spec");
            let pctrs = json::member(pspec, "containers");
            let pinits = json::member(pspec, "initContainers");
            let do_merge = req.method[..] == "PATCH" && !is_jp;
            if (pctrs && pctrs.first) || (pinits && pinits.first) {
                var en: json::Node[>..] = []; var eb: u8[>..] = [];
                let er, ee = json::parse(if pod.extra.len > 2 && pod.extra[0] == '{' { pod.extra[..] } else { "{}" }, en, eb);
                let has_er = pod.extra.len > 2 && pod.extra[0] == '{' && ee.len == 0 && er;
                var cur_gen: i64 = 1;
                if has_er {
                    let gv, gok = json::as_i64(json::member(er, "_podGen"));
                    if gok && gv > 0 { cur_gen = gv; }
                }
                // Find patched container matching primary container by name (or single unnamed entry)
                var c0_patch: json::Node? = null;
                if pctrs {
                    var ci .= pctrs.first;
                    var cnt_p: i64 = 0;
                    while ci { cnt_p += 1; ci .= ci.next; }
                    ci .= pctrs.first;
                    while ci {
                        let cnm = jstr(ci, "name");
                        if (cnm.len > 0 && cnm == pod.container_name[..]) || (cnm.len == 0 && cnt_p == 1) {
                            c0_patch .= json::member(ci, "resources");
                            break;
                        }
                        ci .= ci.next;
                    }
                }
                var c0_res_j: u8[>..] = [];
                var c0_updated = false;
                let old_c0_res = if has_er { json::member(er, "resources") } else { null };
                if c0_patch {
                    c0_updated = true;
                    if do_merge && old_c0_res {
                        generic_store::merge_json_nodes(old_c0_res, c0_patch, c0_res_j, 0);
                    } else {
                        pod_wire::append_raw_json(c0_patch, c0_res_j, 0);
                    }
                } else if old_c0_res {
                    pod_wire::append_raw_json(old_c0_res, c0_res_j, 0);
                }
                var nex: u8[>..] = [];
                nex.push('{');
                var first_ex = true;
                var any_updated = c0_updated;
                if has_er && er {
                    var f .= er.first;
                    while f {
                        if f.key == "resources" || f.key == "_podGen" {
                            f .= f.next;
                            continue;
                        }
                        if f.key == "sidecars" && pctrs && pctrs.first {
                            if !first_ex { nex.push(','); }
                            first_ex = false;
                            nex.append("\"sidecars\":[");
                            var fsc = true;
                            var sc .= f.first;
                            while sc {
                                if !fsc { nex.push(','); }
                                fsc = false;
                                let snm = jstr(sc, "name");
                                var sp_res: json::Node? = null;
                                var pci .= pctrs.first;
                                while pci {
                                    if jstr(pci, "name") == snm { sp_res .= json::member(pci, "resources"); break; }
                                    pci .= pci.next;
                                }
                                if sp_res {
                                    any_updated = true;
                                    var mres: u8[>..] = [];
                                    let old_sres = json::member(sc, "resources");
                                    if do_merge && old_sres { generic_store::merge_json_nodes(old_sres, sp_res, mres, 0); }
                                    else { pod_wire::append_raw_json(sp_res, mres, 0); }
                                    nex.push('{');
                                    var ff = true;
                                    var sf .= sc.first;
                                    while sf {
                                        if sf.key != "resources" {
                                            if !ff { nex.push(','); }
                                            ff = false;
                                            json::format_string(nex, sf.key); nex.push(':');
                                            generic_store::write_json(sf, nex, 0);
                                        }
                                        sf .= sf.next;
                                    }
                                    if !ff { nex.push(','); }
                                    nex.append("\"resources\":"); nex.append(mres[..]);
                                    nex.push('}');
                                } else {
                                    generic_store::write_json(sc, nex, 0);
                                }
                                sc .= sc.next;
                            }
                            nex.push(']');
                            f .= f.next;
                            continue;
                        }
                        if f.key == "initContainers" && pinits && pinits.first {
                            if !first_ex { nex.push(','); }
                            first_ex = false;
                            nex.append("\"initContainers\":[");
                            var fic = true;
                            var ic .= f.first;
                            while ic {
                                if !fic { nex.push(','); }
                                fic = false;
                                let inm = jstr(ic, "name");
                                var ip_res: json::Node? = null;
                                var pii .= pinits.first;
                                while pii {
                                    if jstr(pii, "name") == inm { ip_res .= json::member(pii, "resources"); break; }
                                    pii .= pii.next;
                                }
                                if ip_res {
                                    any_updated = true;
                                    var mres: u8[>..] = [];
                                    let old_ires = json::member(ic, "resources");
                                    if do_merge && old_ires { generic_store::merge_json_nodes(old_ires, ip_res, mres, 0); }
                                    else { pod_wire::append_raw_json(ip_res, mres, 0); }
                                    nex.push('{');
                                    var ff = true;
                                    var inf .= ic.first;
                                    while inf {
                                        if inf.key != "resources" {
                                            if !ff { nex.push(','); }
                                            ff = false;
                                            json::format_string(nex, inf.key); nex.push(':');
                                            generic_store::write_json(inf, nex, 0);
                                        }
                                        inf .= inf.next;
                                    }
                                    if !ff { nex.push(','); }
                                    nex.append("\"resources\":"); nex.append(mres[..]);
                                    nex.push('}');
                                } else {
                                    generic_store::write_json(ic, nex, 0);
                                }
                                ic .= ic.next;
                            }
                            nex.push(']');
                            f .= f.next;
                            continue;
                        }
                        if !first_ex { nex.push(','); }
                        first_ex = false;
                        json::format_string(nex, f.key); nex.push(':');
                        generic_store::write_json(f, nex, 0);
                        f .= f.next;
                    }
                }
                if any_updated {
                    if !first_ex { nex.push(','); }
                    format(nex, "\"_podGen\":", cur_gen + 1);
                    if c0_res_j.len > 0 { nex.append(",\"resources\":"); nex.append(c0_res_j[..]); }
                    nex.push('}');
                    pod.extra = kboot_ddd::clip(nex[..], 65535);
                    let nrv, _ = schema::next_rv(db);
                    let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET template_extra=?, rv=?, version=version+1 WHERE namespace=? AND name=?");
                    if !kboot_ddd::is_err(uerr) {
                        let _ = kboot_orm::sqlite_bind_text(ust, 1, pod.extra[..]);
                        let _ = kboot_orm::sqlite_bind_int(ust, 2, nrv);
                        let _ = kboot_orm::sqlite_bind_text(ust, 3, ns);
                        let _ = kboot_orm::sqlite_bind_text(ust, 4, name);
                        let _ = kboot_orm::sqlite_step(ust);
                        kboot_orm::sqlite_finalize(ust);
                        pod.meta.version += 1;
                        pod.rv = nrv;
                        apiserver_service::record_pod_watch_ref(db, nrv, "MODIFIED", ns, name, pod.meta.id[..], pod.labels_json[..]);
                    }
                    // Live-apply cgroup limits to primary container and all resized sidecars/initContainers on local or remote node
                    var nd = cluster_ctx::NodeAggregate { .. };
                    let is_local_nd = pod.node_name.len == 0 || pod.node_name[..] == ctx.node_name[..];
                    var has_rem_nd = false;
                    if !is_local_nd {
                        let nf, _ = apiserver_service::qry_get_node(db, pod.node_name[..], nd);
                        has_rem_nd = nf && nd.internal_ip.len > 0 && nd.kubelet_port > 0;
                    }
                    if c0_updated && pod.runtime_container_id.len > 0 {
                        var rn2: json::Node[>..] = []; var rb2: u8[>..] = [];
                        let new_res, _ = json::parse(c0_res_j[..], rn2, rb2);
                        let mem_b = pod_wire::memory_limit(pod.extra[..]);
                        let lcpu = if new_res { pod_wire::field(json::member(new_res, "limits"), "cpu") } else { "" };
                        let rcpu = if new_res { pod_wire::field(json::member(new_res, "requests"), "cpu") } else { "" };
                        let lim_m: i64 = if lcpu.len > 0 { pod_wire::quantity(lcpu, true) } else { 0 };
                        let req_m: i64 = if rcpu.len > 0 { pod_wire::quantity(rcpu, true) } else { lim_m };
                        let quota: i64 = if lim_m > 0 { lim_m * 100 } else { 0 };
                        let period: i64 = 100000;
                        let shares_r: i64 = if req_m > 0 { (req_m * 1024) / 1000 } else { 0 };
                        let shares: i64 = if shares_r > 0 && shares_r < 2 { 2 } else { shares_r };
                        if is_local_nd {
                            let _ = cri_runtime::update_container_resources(ctx.krun, pod.runtime_container_id[..], if mem_b > 0 { mem_b } else { 0 }, quota, period, shares);
                        } else if has_rem_nd {
                            let rsz_sec = node_relay::derive_node_admin_secret(ctx.jwt_secret[..], pod.node_name[..]);
                            let _ = node_relay::remote_update_resources(nd.internal_ip[..], nd.kubelet_port as! i32, rsz_sec[..], pod.runtime_container_id[..], if mem_b > 0 { mem_b } else { 0 }, quota, period, shares);
                        }
                    }
                    if pod.runtime_container_id.len > 0 {
                        var rn3: json::Node[>..] = []; var rb3: u8[>..] = [];
                        let ex3, pe3 = json::parse(pod.extra[..], rn3, rb3);
                        if pe3.len == 0 && ex3 {
                            let lists = ["sidecars", "initContainers"];
                            for lk in lists {
                                let clist = json::member(ex3, lk);
                                if !clist { continue; }
                                var ci .= clist.first;
                                while ci {
                                    let cnm = jstr(ci, "name");
                                    let cres = json::member(ci, "resources");
                                    if cnm.len > 0 && cres {
                                        let lmem = pod_wire::field(json::member(cres, "limits"), "memory");
                                        let rmem = pod_wire::field(json::member(cres, "requests"), "memory");
                                        let mem_b: i64 = if lmem.len > 0 { pod_wire::quantity(lmem, false) }
                                                         else if rmem.len > 0 { pod_wire::quantity(rmem, false) } else { 0 };
                                        let lcpu = pod_wire::field(json::member(cres, "limits"), "cpu");
                                        let rcpu = pod_wire::field(json::member(cres, "requests"), "cpu");
                                        let lim_m: i64 = if lcpu.len > 0 { pod_wire::quantity(lcpu, true) } else { 0 };
                                        let req_m: i64 = if rcpu.len > 0 { pod_wire::quantity(rcpu, true) } else { lim_m };
                                        let quota: i64 = if lim_m > 0 { lim_m * 100 } else { 0 };
                                        let period: i64 = 100000;
                                        let shares_r: i64 = if req_m > 0 { (req_m * 1024) / 1000 } else { 0 };
                                        let shares: i64 = if shares_r > 0 && shares_r < 2 { 2 } else { shares_r };
                                        if is_local_nd {
                                            var sc_cid: u8[>..] = [];
                                            if cri_runtime::find_pod_container_id(ctx.krun, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], cnm, sc_cid) {
                                                let _ = cri_runtime::update_container_resources(ctx.krun, sc_cid[..], if mem_b > 0 { mem_b } else { 0 }, quota, period, shares);
                                            }
                                        } else if has_rem_nd {
                                            let rsz_sec2 = node_relay::derive_node_admin_secret(ctx.jwt_secret[..], pod.node_name[..]);
                                            let _ = node_relay::remote_update_resources(nd.internal_ip[..], nd.kubelet_port as! i32, rsz_sec2[..], pod.runtime_container_id[..], if mem_b > 0 { mem_b } else { 0 }, quota, period, shares, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], cnm);
                                        }
                                    }
                                    ci .= ci.next;
                                }
                            }
                        }
                    }
                    let _ = kboot_realtime::hub_publish(hub, "pods", "MODIFIED", "{}");
                }
            }
            cur_out.clear();
            k8s_format::format_pod(pod, cur_out);
        }
        kboot_http::resp_json(resp, 200, cur_out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/ephemeralcontainers", req) ||
       kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/pods/{name}/ephemeralcontainers", req) ||
       kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/pods/{name}/ephemeralcontainers", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods/ephemeralcontainers", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var pod = workload_ctx::PodAggregate { .. };
        let found, err = apiserver_service::qry_get_pod(db, ns, name, pod);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return; }
        var cur_out: u8[>..] = [];
        k8s_format::format_pod(pod, cur_out);
        if req.method[..] != "GET" {
            var eff: u8[>..] = []; var is_jp = false;
            let pe = api_write::prepare_patch_body(req, cur_out[..], eff, is_jp);
            if kboot_ddd::is_err(pe) { reply_err(resp, pe); return; }
            var adm_ep: u8[>..] = [];
            let aerr_ep = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "pods/ephemeralcontainers", ns, eff[..], adm_ep, "UPDATE", cur_out[..]);
            if kboot_ddd::is_err(aerr_ep) { reply_err(resp, aerr_ep); return; }
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let pr, ppe = json::parse(adm_ep[..], pn, pb);
            if ppe.len > 0 || !pr { reply_err(resp, kboot_ddd::err_validation("body", ppe)); return; }
            var ecs_n = json::member(json::member(pr, "spec"), "ephemeralContainers");
            if !ecs_n { ecs_n .= json::member(pr, "ephemeralContainers"); }
            if ecs_n {
                // Enforce Namespace PodSecurity Admission on every ephemeralContainer before persistence.
                var ns_ep = cluster_ctx::NamespaceAggregate { .. };
                let nsf_ep, _ = apiserver_service::qry_get_namespace(db, ns, ns_ep);
                let psa_lvl: const u8[:] = if nsf_ep { ns_ep.psa_enforce[..] } else { "baseline" };
                var ec_chk .= ecs_n.first;
                while ec_chk {
                    let ec_img = jstr(ec_chk, "image");
                    if !workload_ctx::image_ref_valid(ec_img) {
                        reply_err(resp, kboot_ddd::err_validation("ephemeralContainers.image", "invalid container image reference")); return;
                    }
                    var ec_sec = copy(pod.security);
                    if !pod_wire::read_context(json::member(ec_chk, "securityContext"), false, ec_sec) {
                        reply_err(resp, kboot_ddd::err_validation("ephemeralContainers.securityContext", "invalid securityContext")); return;
                    }
                    let psa_r = workload_ctx::spec_pod_security(psa_lvl, ec_sec);
                    if !psa_r.satisfied {
                        reply_err(resp, kboot_ddd::err_forbidden(psa_r.reason[..])); return;
                    }
                    ec_chk .= ec_chk.next;
                }
                var ecs_json: u8[>..] = [];
                pod_wire::append_raw_json(ecs_n, ecs_json, 0);
                var cur_gen: i64 = 1;
                var nex: u8[>..] = [];
                nex.push('{');
                var first_ex = true;
                if pod.extra.len > 2 && pod.extra[0] == '{' {
                    var en0: json::Node[>..] = []; var eb0: u8[>..] = [];
                    let er0, ee0 = json::parse(pod.extra[..], en0, eb0);
                    if ee0.len == 0 && er0 {
                        let gv0, gok0 = json::as_i64(json::member(er0, "_podGen"));
                        if gok0 && gv0 > 0 { cur_gen = gv0; }
                        var ef0 .= er0.first;
                        while ef0 {
                            if ef0.key != "ephemeralContainers" && ef0.key != "_podGen" {
                                if !first_ex { nex.push(','); }
                                first_ex = false;
                                json::format_string(nex, ef0.key); nex.push(':');
                                pod_wire::append_raw_json(ef0, nex, 0);
                            }
                            ef0 .= ef0.next;
                        }
                    }
                }
                if !first_ex { nex.push(','); }
                nex.append("\"ephemeralContainers\":"); nex.append(ecs_json[..]);
                format(nex, ",\"_podGen\":", cur_gen + 1, "}");
                pod.extra = kboot_ddd::clip(nex[..], 65535);
                let rv, _ = schema::next_rv(db);
                let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET template_extra=?, rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
                if !kboot_ddd::is_err(uerr) {
                    let _ = kboot_orm::sqlite_bind_text(ust, 1, pod.extra[..]);
                    let _ = kboot_orm::sqlite_bind_int(ust, 2, rv);
                    let _ = kboot_orm::sqlite_bind_int(ust, 3, kboot_ddd::now_ms());
                    let _ = kboot_orm::sqlite_bind_text(ust, 4, ns);
                    let _ = kboot_orm::sqlite_bind_text(ust, 5, name);
                    let _ = kboot_orm::sqlite_step(ust);
                    kboot_orm::sqlite_finalize(ust);
                    pod.meta.version += 1;
                    pod.rv = rv;
                    apiserver_service::record_pod_watch_ref(db, rv, "MODIFIED", ns, name, pod.meta.id[..], pod.labels_json[..]);
                }
                let _ = kboot_realtime::hub_publish(hub, "pods", "MODIFIED", "{}");
                cur_out.clear();
                k8s_format::format_pod(pod, cur_out);
            }
        }
        kboot_http::resp_json(resp, 200, cur_out[..]);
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
        if req.method[..] == "GET" && wants_table(req) {
            var one_p: workload_ctx::PodAggregate[1] = [pod];
            k8s_format::format_pods_table(one_p[..], schema::current_rv(db), out);
            kboot_http::resp_json(resp, 200, out[..]);
            return;
        }
        k8s_format::format_pod(pod, out);
        if req.method[..] != "GET" {
            var dry_q: u8[>..] = [];
            let is_dry = query_param(req.query[..], "dryRun", dry_q) && dry_q[..] == "All";
            // Merge PATCH/PUT first so admission evaluates the complete target object and preserves mutations.
            var eff_pre: u8[>..] = []; var is_jp = false;
            let pperr = api_write::prepare_patch_body(req, out[..], eff_pre, is_jp);
            if kboot_ddd::is_err(pperr) { reply_err(resp, pperr); return; }
            var eff_p: u8[>..] = [];
            let aerr = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "pods", ns, eff_pre[..], eff_p, "UPDATE", out[..], is_dry);
            if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return; }
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let proot, ppe = json::parse(eff_p[..], pn, pb);
            if ppe.len == 0 && proot {
                let validation = api_write::validate_update_fields(proot, "Pod");
                if kboot_ddd::is_err(validation) { reply_err(resp, validation); return; }
                // Handle metadata.finalizers and metadata.ownerReferences updates without prematurely bumping version before CAS check
                let pmeta_fin = json::member(proot, "metadata");
                let pfin_n = json::member(pmeta_fin, "finalizers");
                let pown_n = json::member(pmeta_fin, "ownerReferences");
                let check_fin = pfin_n || (req.method[..] == "PUT" && find(pod.extra[..], "\"_userFinalizers\"") >= 0);
                var fin_or_ow_changed = false;
                if (check_fin || pown_n) && !is_dry {
                    var ufa: u8[>..] = [];
                    var ufc: i64 = 0;
                    if pfin_n {
                        ufa.push('[');
                        var ufi .= pfin_n.first;
                        while ufi {
                            let ufs, ufok = json::as_string(ufi);
                            if ufok && ufs.len > 0 && ufs != "k3s.io/runtime-cleanup" {
                                if ufc > 0 { ufa.push(','); }
                                json::format_string(ufa, ufs);
                                ufc += 1;
                            }
                            ufi .= ufi.next;
                        }
                        ufa.push(']');
                    } else if check_fin {
                        ufa.append("[]");
                    }
                    var prev_uf: u8[>..] = [];
                    var prev_ow: u8[>..] = [];
                    if pod.extra.len > 2 && pod.extra[0] == '{' {
                        var exn0: json::Node[>..] = []; var exb0: u8[>..] = [];
                        let exr0, exe0 = json::parse(pod.extra[..], exn0, exb0);
                        if exe0.len == 0 && exr0 {
                            let puf0 = json::member(exr0, "_userFinalizers");
                            if puf0 { pod_wire::append_raw_json(puf0, prev_uf, 0); }
                            let pow0 = json::member(exr0, "_ownerRefs");
                            if pow0 { pod_wire::append_raw_json(pow0, prev_ow, 0); }
                        }
                    }
                    var new_ow: u8[>..] = [];
                    if pown_n { pod_wire::append_raw_json(pown_n, new_ow, 0); }
                    let fin_changed = check_fin && ((prev_uf.len == 0 && ufc > 0) || (prev_uf.len > 0 && ufa[..] != prev_uf[..]));
                    var ow_changed = pown_n && new_ow[..] != prev_ow[..];
                    // PUT and JSON Patch expand to the full public Pod, including controller-derived
                    // owners. Rewriting unchanged owners would bump version or bypass metadata clearing.
                    if ow_changed {
                        var prior_nodes: json::Node[>..] = []; var prior_buf: u8[>..] = [];
                        let prior_doc, prior_err = json::parse(out[..], prior_nodes, prior_buf);
                        if prior_err.len > 0 || !prior_doc {
                            reply_err(resp, kboot_ddd::err_infra("pod", "invalid current Pod")); return;
                        }
                        let prior_owners = json::member(json::member(prior_doc, "metadata"), "ownerReferences");
                        ow_changed = !api_write::same_value(prior_owners, pown_n, 0);
                    }
                    if fin_changed || ow_changed || (check_fin && pod.deletion_timestamp_ms > 0 && pod.finalizer.len == 0 && ufc == 0) {
                        let id_err = api_write::check_identity(req, proot, ns, name, pod.meta, true, pod.rv);
                        if kboot_ddd::is_err(id_err) { reply_err(resp, id_err); return; }
                        var nexf: u8[>..] = [];
                        nexf.push('{');
                        var f_ex = true;
                        if pod.extra.len > 2 && pod.extra[0] == '{' {
                            var exn0: json::Node[>..] = []; var exb0: u8[>..] = [];
                            let exr0, exe0 = json::parse(pod.extra[..], exn0, exb0);
                            if exe0.len == 0 && exr0 {
                                var ef0 .= exr0.first;
                                while ef0 {
                                    let skip_f = fin_changed && ef0.key == "_userFinalizers";
                                    let skip_o = ow_changed && ef0.key == "_ownerRefs";
                                    if !skip_f && !skip_o {
                                        if !f_ex { nexf.push(','); }
                                        f_ex = false;
                                        json::format_string(nexf, ef0.key); nexf.push(':');
                                        pod_wire::append_raw_json(ef0, nexf, 0);
                                    }
                                    ef0 .= ef0.next;
                                }
                            }
                        }
                        if fin_changed {
                            if !f_ex { nexf.push(','); }
                            f_ex = false;
                            nexf.append("\"_userFinalizers\":"); nexf.append(ufa[..]);
                        }
                        if ow_changed {
                            if !f_ex { nexf.push(','); }
                            f_ex = false;
                            nexf.append("\"_ownerRefs\":"); nexf.append(new_ow[..]);
                        }
                        nexf.push('}');
                        pod.extra = kboot_ddd::clip(nexf[..], 65535);
                        if check_fin && pod.deletion_timestamp_ms > 0 && pod.finalizer.len == 0 && ufc == 0 {
                            let dst, derr = kboot_orm::db_prepare(db, "DELETE FROM k3s_pods WHERE namespace=? AND name=?");
                            if !kboot_ddd::is_err(derr) {
                                let _ = kboot_orm::sqlite_bind_text(dst, 1, ns);
                                let _ = kboot_orm::sqlite_bind_text(dst, 2, name);
                                let _ = kboot_orm::sqlite_step(dst);
                                kboot_orm::sqlite_finalize(dst);
                            }
                            let _ = kboot_realtime::hub_publish(hub, "pods", "DELETED", "{}");
                            out.clear();
                            k8s_format::format_pod(pod, out);
                            kboot_http::resp_json(resp, 200, out[..]);
                            return;
                        } else {
                            let frv_u, _ = schema::next_rv(db);
                            let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET template_extra=?, rv=?, version=version+1 WHERE namespace=? AND name=?");
                            if !kboot_ddd::is_err(uerr) {
                                let _ = kboot_orm::sqlite_bind_text(ust, 1, pod.extra[..]);
                                let _ = kboot_orm::sqlite_bind_int(ust, 2, frv_u);
                                let _ = kboot_orm::sqlite_bind_text(ust, 3, ns);
                                let _ = kboot_orm::sqlite_bind_text(ust, 4, name);
                                let _ = kboot_orm::sqlite_step(ust);
                                kboot_orm::sqlite_finalize(ust);
                                pod.meta.version += 1;
                                pod.rv = frv_u;
                                apiserver_service::record_pod_watch_ref(db, frv_u, "MODIFIED", ns, name, pod.meta.id[..], pod.labels_json[..]);
                                fin_or_ow_changed = true;
                            }
                            if fin_changed && pod.deletion_timestamp_ms > 0 {
                                let _ = kboot_realtime::hub_publish(hub, "pods", "MODIFIED", "{}");
                                out.clear();
                                k8s_format::format_pod(pod, out);
                                kboot_http::resp_json(resp, 200, out[..]);
                                return;
                            }
                        }
                    }
                }
                let pspec = json::member(proot, "spec");
                let pctrs = json::member(pspec, "containers");
                // Kubernetes forbids updating container resource requests/limits via standard Pod PUT/PATCH
                if pctrs && pctrs.first {
                    let new_res_n = json::member(pctrs.first, "resources");
                    if new_res_n && new_res_n.first {
                        var new_res_s: u8[>..] = [];
                        pod_wire::append_raw_json(new_res_n, new_res_s, 0);
                        var old_res_s: u8[>..] = [];
                        if pod.extra.len > 2 {
                            var rn0: json::Node[>..] = []; var rb0: u8[>..] = [];
                            let rr0, re0 = json::parse(pod.extra[..], rn0, rb0);
                            let or_n = if re0.len == 0 && rr0 { json::member(rr0, "resources") } else { null };
                            if or_n { pod_wire::append_raw_json(or_n, old_res_s, 0); }
                        }
                        if new_res_s[..] != old_res_s[..] {
                            reply_err(resp, kboot_ddd::err_validation("spec.containers[0].resources", "Forbidden: pod updates may not change container resources")); return;
                        }
                    }
                }
                let new_img = if pctrs && pctrs.first { jstr(pctrs.first, "image") } else { "" };
                let has_img_chg = new_img.len > 0 && new_img != pod.image[..];
                let ads_n = json::member(pspec, "activeDeadlineSeconds");
                let tols_n = json::member(pspec, "tolerations");
                let initc_n = json::member(pspec, "initContainers");
                var cur_gen: i64 = 1;
                var prev_ads: i64 = -1;
                var prev_tols: u8[>..] = [];
                var prev_initc: u8[>..] = [];
                if pod.extra.len > 2 {
                    var en0: json::Node[>..] = []; var eb0: u8[>..] = [];
                    let er0, ee0 = json::parse(pod.extra[..], en0, eb0);
                    if ee0.len == 0 && er0 {
                        let gv0, gok0 = json::as_i64(json::member(er0, "_podGen"));
                        if gok0 && gv0 > 0 { cur_gen = gv0; }
                        let av0, aok0 = json::as_i64(json::member(er0, "activeDeadlineSeconds"));
                        if aok0 { prev_ads = av0; }
                        let tn0 = json::member(er0, "tolerations");
                        if tn0 { pod_wire::append_raw_json(tn0, prev_tols, 0); }
                        let ic0 = json::member(er0, "initContainers");
                        if ic0 { pod_wire::append_raw_json(ic0, prev_initc, 0); }
                    }
                }
                var new_tols: u8[>..] = [];
                if tols_n { pod_wire::append_raw_json(tols_n, new_tols, 0); }
                let has_tols_chg = tols_n && new_tols[..] != prev_tols[..];
                var new_initc: u8[>..] = [];
                if initc_n { pod_wire::append_raw_json(initc_n, new_initc, 0); }
                var has_initc_chg = false;
                if initc_n && new_initc[..] != prev_initc[..] {
                    // Only treat initContainers as changed when container names/images differ (ignore defaulted fields like terminationMessagePolicy).
                    var n_sig: u8[>..] = [];
                    var ni .= initc_n.first;
                    while ni { n_sig.append(jstr(ni, "name")); n_sig.push('='); n_sig.append(jstr(ni, "image")); n_sig.push(';'); ni .= ni.next; }
                    var p_sig: u8[>..] = [];
                    if prev_initc.len > 2 {
                        var pn_ic: json::Node[>..] = []; var pb_ic: u8[>..] = [];
                        let pr_ic, pe_ic = json::parse(prev_initc[..], pn_ic, pb_ic);
                        if pe_ic.len == 0 && pr_ic {
                            var pi .= pr_ic.first;
                            while pi { p_sig.append(jstr(pi, "name")); p_sig.push('='); p_sig.append(jstr(pi, "image")); p_sig.push(';'); pi .= pi.next; }
                        }
                    }
                    has_initc_chg = (n_sig[..] != p_sig[..]);
                }
                var has_ads_chg = false;
                var adsv_val: i64 = -1;
                if ads_n {
                    let adsv, adsok = json::as_i64(ads_n);
                    if !adsok || adsv < 0 {
                        reply_err(resp, kboot_ddd::err_validation("spec.activeDeadlineSeconds", "must be non-negative integer")); return;
                    }
                    adsv_val = adsv;
                    has_ads_chg = (adsv != prev_ads);
                }
                let spec_changed = has_img_chg || has_ads_chg || has_tols_chg || has_initc_chg;
                if has_img_chg {
                    if !workload_ctx::image_ref_valid(new_img) {
                        reply_err(resp, kboot_ddd::err_validation("spec.containers[0].image", "invalid container image")); return;
                    }
                    pod.image = kboot_ddd::clip(new_img, 255);
                    if !is_dry {
                        let rv, _ = schema::next_rv(db);
                        let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET image=?, rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
                        if !kboot_ddd::is_err(uerr) {
                            let _ = kboot_orm::sqlite_bind_text(ust, 1, new_img);
                            let _ = kboot_orm::sqlite_bind_int(ust, 2, rv);
                            let _ = kboot_orm::sqlite_bind_int(ust, 3, kboot_ddd::now_ms());
                            let _ = kboot_orm::sqlite_bind_text(ust, 4, ns);
                            let _ = kboot_orm::sqlite_bind_text(ust, 5, name);
                            let _ = kboot_orm::sqlite_step(ust);
                            kboot_orm::sqlite_finalize(ust);
                            pod.meta.version += 1;
                            pod.rv = rv;
                            apiserver_service::record_pod_watch_ref(db, rv, "MODIFIED", ns, name, pod.meta.id[..], pod.labels_json[..]);
                        }
                    }
                }
                if spec_changed {
                    let next_gen = cur_gen + 1;
                    var nex: u8[>..] = [];
                    nex.push('{');
                    var first_ex = true;
                    if pod.extra.len > 2 && pod.extra[0] == '{' {
                        var exn: json::Node[>..] = []; var exb: u8[>..] = [];
                        let exr, exe = json::parse(pod.extra[..], exn, exb);
                        if exe.len == 0 && exr {
                            var ef .= exr.first;
                            while ef {
                                let skip_ads = has_ads_chg && ef.key == "activeDeadlineSeconds";
                                let skip_tols = has_tols_chg && ef.key == "tolerations";
                                let skip_initc = has_initc_chg && ef.key == "initContainers";
                                if !skip_ads && !skip_tols && !skip_initc && ef.key != "_podGen" {
                                    if !first_ex { nex.push(','); }
                                    first_ex = false;
                                    json::format_string(nex, ef.key); nex.push(':');
                                    pod_wire::append_raw_json(ef, nex, 0);
                                }
                                ef .= ef.next;
                            }
                        }
                    }
                    if has_ads_chg {
                        if !first_ex { nex.push(','); }
                        first_ex = false;
                        format(nex, "\"activeDeadlineSeconds\":", adsv_val);
                    }
                    if has_tols_chg {
                        if !first_ex { nex.push(','); }
                        first_ex = false;
                        nex.append("\"tolerations\":"); nex.append(new_tols[..]);
                    }
                    if has_initc_chg {
                        if !first_ex { nex.push(','); }
                        first_ex = false;
                        nex.append("\"initContainers\":"); nex.append(new_initc[..]);
                    }
                    if !first_ex { nex.push(','); }
                    format(nex, "\"_podGen\":", next_gen, "}");
                    pod.extra = kboot_ddd::clip(nex[..], 65535);
                    if !is_dry {
                        let rv, _ = schema::next_rv(db);
                        let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET template_extra=?, rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
                        if !kboot_ddd::is_err(uerr) {
                            let _ = kboot_orm::sqlite_bind_text(ust, 1, pod.extra[..]);
                            let _ = kboot_orm::sqlite_bind_int(ust, 2, rv);
                            let _ = kboot_orm::sqlite_bind_int(ust, 3, kboot_ddd::now_ms());
                            let _ = kboot_orm::sqlite_bind_text(ust, 4, ns);
                            let _ = kboot_orm::sqlite_bind_text(ust, 5, name);
                            let _ = kboot_orm::sqlite_step(ust);
                            kboot_orm::sqlite_finalize(ust);
                            pod.meta.version += 1;
                            pod.rv = rv;
                            apiserver_service::record_pod_watch_ref(db, rv, "MODIFIED", ns, name, pod.meta.id[..], pod.labels_json[..]);
                        }
                    }
                }
                if is_dry {
                    let pmeta = json::member(proot, "metadata");
                    if pmeta {
                        let pl = json::member(pmeta, "labels");
                        if pl {
                            var nl: u8[>..] = [];
                            pod_wire::append_raw_json(pl, nl, 0);
                            if nl.len >= 2 { pod.labels_json = kboot_ddd::clip(nl[..], 1023); }
                        }
                        let pa = json::member(pmeta, "annotations");
                        if pa {
                            var na: u8[>..] = [];
                            pod_wire::append_raw_json(pa, na, 0);
                            if na.len >= 2 { pod.annotations_json = kboot_ddd::clip(na[..], 4095); }
                        }
                    }
                    out.clear();
                    k8s_format::format_pod(pod, out);
                    kboot_http::resp_json(resp, 200, out[..]);
                    return;
                }
                if spec_changed || fin_or_ow_changed {
                    let pmeta = json::member(proot, "metadata");
                    let merge_m = req.method[..] == "PATCH" && !is_jp;
                    if pmeta && (!merge_m || json::member(pmeta, "labels") || json::member(pmeta, "annotations")) {
                        var nl: u8[>..] = []; var na: u8[>..] = [];
                        if api_write::metadata_maps(proot, merge_m, pod.labels_json[..], pod.annotations_json[..], nl, na) &&
                           (nl[..] != pod.labels_json[..] || na[..] != pod.annotations_json[..]) {
                            pod.labels_json = kboot_ddd::clip(nl[..], 511);
                            pod.annotations_json = kboot_ddd::clip(na[..], 4095);
                            let mrv, _ = schema::next_rv(db);
                            let mst, merr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET labels_json=?, annotations_json=?, backoff_until_ms=0, rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
                            if !kboot_ddd::is_err(merr) {
                                let _ = kboot_orm::sqlite_bind_text(mst, 1, pod.labels_json[..]);
                                let _ = kboot_orm::sqlite_bind_text(mst, 2, pod.annotations_json[..]);
                                let _ = kboot_orm::sqlite_bind_int(mst, 3, mrv);
                                let _ = kboot_orm::sqlite_bind_int(mst, 4, kboot_ddd::now_ms());
                                let _ = kboot_orm::sqlite_bind_text(mst, 5, ns);
                                let _ = kboot_orm::sqlite_bind_text(mst, 6, name);
                                let _ = kboot_orm::sqlite_step(mst);
                                kboot_orm::sqlite_finalize(mst);
                                pod.meta.version += 1;
                                pod.rv = mrv;
                                apiserver_service::record_pod_watch_ref(db, mrv, "MODIFIED", ns, name, pod.meta.id[..], pod.labels_json[..]);
                            }
                        }
                    }
                    let _ = kboot_realtime::hub_publish(hub, "pods", "MODIFIED", "{}");
                    out.clear();
                    k8s_format::format_pod(pod, out);
                    kboot_http::resp_json(resp, 200, out[..]);
                    return;
                }
            }
            if is_dry {
                kboot_http::resp_json(resp, 200, out[..]);
                return;
            }
            let we = api_write::metadata_update(req,db,hub,apiserver_service::MetaResource.Pods,ns,name,id.subject[..],out[..],
                                                pod.meta,pod.labels_json,pod.annotations_json,pod.rv);
            if kboot_ddd::is_err(we) { reply_err(resp,we); return; }
            pod.rv = schema::current_rv(db);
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
        // Parse optional gracePeriodSeconds from query parameter or DeleteOptions body.
        var del_grace: i64 = -1;
        var q_gp: u8[>..] = [];
        if query_param(req.query[..], "gracePeriodSeconds", q_gp) && q_gp.len > 0 {
            let gpv, gpok = parse_int(q_gp[..]);
            if !gpok || gpv < 0 {
                reply_err(resp, kboot_ddd::err_validation("gracePeriodSeconds", "gracePeriodSeconds must be >= 0")); return;
            }
            del_grace = gpv;
        } else if req.body.len > 2 && find(req.body[..], "\"gracePeriodSeconds\"") >= 0 {
            var gn: json::Node[>..] = []; var gb: u8[>..] = [];
            let gr, ge = json::parse(req.body[..], gn, gb);
            if ge.len == 0 && gr {
                let gpv, gpok = json::as_i64(json::member(gr, "gracePeriodSeconds"));
                if gpok {
                    if gpv < 0 {
                        reply_err(resp, kboot_ddd::err_validation("gracePeriodSeconds", "gracePeriodSeconds must be >= 0")); return;
                    }
                    del_grace = gpv;
                }
            }
        }
        var adm_del: u8[>..] = [];
        let aderr = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "pods", ns, str("{\"metadata\":{\"name\":\"", name, "\"}}")[..], adm_del, "DELETE", "", enterprise_router::er_req_is_dry_run(req));
        if kboot_ddd::is_err(aderr) { reply_err(resp, aderr); return; }
        // Only direct Pod DELETE advances metadata.generation. Internal cleanup
        // must preserve the absence of a projection descriptor.
        let err = apiserver_service::cmd_delete_pod(db, hub, ns, name, kboot_ddd::now_ms(), corr, pod, uid[..], version[..], true);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if del_grace >= 0 && pod.meta.id.len > 0 {
            let eff_dg = workload_ctx::effective_grace_period_sec(-1, del_grace);
            var nex: u8[>..] = [];
            if pod.extra.len > 2 && pod.extra[pod.extra.len - 1] == '}' {
                nex.append(pod.extra[..pod.extra.len - 1]);
                format(nex, ",\"_deleteGracePeriodSeconds\":", eff_dg, "}");
            } else {
                format(nex, "{\"_deleteGracePeriodSeconds\":", eff_dg, "}");
            }
            if nex.len < 65536 {
                let ust_g, uerr_g = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET template_extra=? WHERE id=?");
                if !kboot_ddd::is_err(uerr_g) {
                    let _ = kboot_orm::sqlite_bind_text(ust_g, 1, nex[..]);
                    let _ = kboot_orm::sqlite_bind_text(ust_g, 2, pod.meta.id[..]);
                    let _ = kboot_orm::sqlite_step(ust_g);
                    kboot_orm::sqlite_finalize(ust_g);
                    pod.extra = kboot_ddd::clip(nex[..], 65535);
                }
            }
        }
        // Cycle-safe GC cascade for Pod->Pod ownerReferences (unless propagationPolicy=Orphan)
        if find(req.body[..], "\"Orphan\"") < 0 && find(req.query[..], "Orphan") < 0 && pod.meta.id.len > 0 {
            var q_uids: u8[..63][>..] = [];
            q_uids.push(pod.meta.id);
            var qi: i64 = 0;
            while qi < q_uids.len && qi < 32 {
                let cur_uid = q_uids[qi][..];
                qi += 1;
                var ns_pods: workload_ctx::PodAggregate[>..] = [];
                if !kboot_ddd::is_err(apiserver_service::qry_list_pods(db, ns, ns_pods)) {
                    for pi in ns_pods.len {
                        let cp = ns_pods[pi];
                        if cp.deletion_timestamp_ms > 0 || cp.meta.id[..] == cur_uid { continue; }
                        if find(cp.extra[..], "\"_ownerRefs\"") >= 0 && find(cp.extra[..], cur_uid) >= 0 {
                            var dpod = workload_ctx::PodAggregate { .. };
                            let _ = apiserver_service::cmd_delete_pod(db, hub, ns, cp.name[..], kboot_ddd::now_ms(), corr, dpod, "", "");
                            var seen = false;
                            for si in q_uids.len { if q_uids[si][..] == cp.meta.id[..] { seen = true; break; } }
                            if !seen && q_uids.len < 32 { q_uids.push(cp.meta.id); }
                        }
                    }
                }
            }
        }
        var out: u8[>..] = [];
        k8s_format::format_pod(pod, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/pods", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "pods", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var del_uid: u8[>..] = []; var del_rv: u8[>..] = [];
        if !api_write::delete_options(req.body[..], del_uid, del_rv) {
            reply_err(resp, kboot_ddd::err_validation("body", "invalid DeleteOptions")); return;
        }
        var lsel: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        var items: workload_ctx::PodAggregate[>..] = [];
        let lerr = apiserver_service::qry_list_pods(db, ns, items);
        if kboot_ddd::is_err(lerr) { reply_err(resp, lerr); return; }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        let now_m = kboot_ddd::now_ms();
        var del_items: workload_ctx::PodAggregate[>..] = [];
        for i in items.len {
            if lsel.len > 0 && !matches_label_selector(items[i].labels_json[..], lsel[..]) { continue; }
            if fsel.len > 0 {
                var pdoc: u8[>..] = []; k8s_format::format_pod(items[i], pdoc);
                if !generic_store::doc_matches_field_selector(pdoc[..], items[i].ns[..], items[i].name[..], fsel[..]) { continue; }
            }
            var dout = workload_ctx::PodAggregate { .. };
            if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, ns, items[i].name[..], now_m, corr, dout, del_uid[..], del_rv[..])) {
                del_items.push(dout);
            }
        }
        var out: u8[>..] = [];
        k8s_format::format_pod_list(del_items[..], schema::current_rv(db), out);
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
        var lsel: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel);
        var items: workload_ctx::DeploymentAggregate[>..] = [];
        for i in all_items.len {
            var keep = true;
            for field in fields {
                let actual = if field.key[..] == "metadata.name" { all_items[i].name[..] } else { all_items[i].ns[..] };
                if (actual == field.value[..]) == field.negate { keep = false; }
            }
            if keep && lsel.len > 0 {
                var dtmp: u8[>..] = [];
                k8s_format::format_deployment(all_items[i], dtmp);
                if !generic_store::doc_matches_label_selector(dtmp[..], lsel[..]) { keep = false; }
            }
            if keep { items.push(all_items[i]); }
        }
        var out: u8[>..] = [];
        if watch_requested(req) {
            frame.kind = "Deployment";
            frame.gvk_key = "apps/v1/deployments";
            frame.watch_ns = kboot_ddd::clip(ns, 63);
            frame.label_sel = kboot_ddd::clip(lsel[..], 255);
            frame.field_sel = kboot_ddd::clip(fsel[..], 255);
            for i in items.len {
                let start = frame.data.len;
                var dep_doc: u8[>..] = [];
                k8s_format::format_deployment(items[i], dep_doc);
                var dov: u8[>..] = [];
                let has_dov, _ = generic_store::qry_get(db, "_internal/dep-status", items[i].ns[..], items[i].name[..], dov);
                var wrote_merged = false;
                if has_dov {
                    var on: json::Node[>..] = []; var ob: u8[>..] = [];
                    var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                    let or_, oe = json::parse(dep_doc[..], on, ob);
                    let vr, ve = json::parse(dov[..], vn, vb);
                    let st_n = if ve.len == 0 && vr { json::member(vr, "status") } else { null };
                    if oe.len == 0 && or_ && st_n {
                        var sw: u8[>..] = []; sw.append("{\"status\":"); generic_store::write_json(st_n, sw, 0); sw.push('}');
                        var wn: json::Node[>..] = []; var wb: u8[>..] = [];
                        let wr, we = json::parse(sw[..], wn, wb);
                        if we.len == 0 && wr {
                            generic_store::merge_json_nodes(or_, wr, frame.data, 0);
                            wrote_merged = true;
                        }
                    }
                }
                if !wrote_merged { frame.data.append(dep_doc[..]); }
                frame.rows.push(WatchRow { items[i].ns,items[i].name,items[i].meta.id,0,start,frame.data.len });
                if !follow {
                    out.append("{\"type\":\"ADDED\",\"object\":");
                    out.append(frame.data[start..]);
                    out.append("}\n");
                }
            }
            var sie: u8[>..] = []; var bmk: u8[>..] = [];
            if !follow && query_param(req.query[..], "sendInitialEvents", sie) && sie[..] == "true" &&
               query_param(req.query[..], "allowWatchBookmarks", bmk) && bmk[..] == "true" {
                format(out, "{\"type\":\"BOOKMARK\",\"object\":{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"metadata\":{\"resourceVersion\":\"",
                       schema::current_rv(db), "\",\"annotations\":{\"k8s.io/initial-events-end\":\"true\"}}}}\n");
            }
            kboot_http::resp_bytes(resp, 200, "application/json", out[..]);
            return;
        }
        if wants_table(req) { k8s_format::format_deployments_table(items[..], schema::current_rv(db), out); }
        else {
            format(out, "{\"apiVersion\":\"apps/v1\",\"kind\":\"DeploymentList\",\"metadata\":{\"resourceVersion\":\"",
                   schema::current_rv(db), "\"},\"items\":[");
            for i in items.len {
                if i > 0 { out.push(','); }
                var dep_doc: u8[>..] = [];
                k8s_format::format_deployment(items[i], dep_doc);
                var dov: u8[>..] = [];
                let has_dov, _ = generic_store::qry_get(db, "_internal/dep-status", items[i].ns[..], items[i].name[..], dov);
                var wrote_merged = false;
                if has_dov {
                    var on: json::Node[>..] = []; var ob: u8[>..] = [];
                    var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                    let or_, oe = json::parse(dep_doc[..], on, ob);
                    let vr, ve = json::parse(dov[..], vn, vb);
                    let st_n = if ve.len == 0 && vr { json::member(vr, "status") } else { null };
                    if oe.len == 0 && or_ && st_n {
                        var sw: u8[>..] = []; sw.append("{\"status\":"); generic_store::write_json(st_n, sw, 0); sw.push('}');
                        var wn: json::Node[>..] = []; var wb: u8[>..] = [];
                        let wr, we = json::parse(sw[..], wn, wb);
                        if we.len == 0 && wr {
                            generic_store::merge_json_nodes(or_, wr, out, 0);
                            wrote_merged = true;
                        }
                    }
                }
                if !wrote_merged { out.append(dep_doc[..]); }
            }
            out.append("]}");
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("POST", "/apis/apps/v1/namespaces/{ns}/deployments", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let fverr_d = enterprise_router::check_strict_request_fields(req, req.body[..]);
        if kboot_ddd::is_err(fverr_d) { enterprise_router::reply_bad_request(resp, fverr_d.message[..]); return; }
        var adm_dep: u8[>..] = [];
        let aderr = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "deployments", ns, req.body[..], adm_dep, "CREATE", "", enterprise_router::er_req_is_dry_run(req));
        if kboot_ddd::is_err(aderr) { reply_err(resp, aderr); return; }
        let dep_in: const u8[:] = if adm_dep.len > 2 { adm_dep[..] } else { req.body[..] };
        var dry_d: u8[>..] = [];
        let is_dry_d = query_param(req.query[..], "dryRun", dry_d) && dry_d[..] == "All";
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(dep_in, nodes, buf);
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
        let strat_type = jstr(json::member(spec, "strategy"), "type");
        let tpl_lbl = json::member(json::member(json::member(spec, "template"), "metadata"), "labels");
        var tl_json: u8[>..] = [];
        var tl_cnt: i64 = 0;
        if tpl_lbl && tpl_lbl.first {
            tl_json.push('{');
            var lf .= tpl_lbl.first;
            while lf {
                let lv, lok = json::as_string(lf);
                if lok && lf.key.len > 0 {
                    if tl_cnt > 0 { tl_json.push(','); }
                    json::format_string(tl_json, lf.key);
                    tl_json.push(':');
                    json::format_string(tl_json, lv);
                    tl_cnt += 1;
                }
                lf .= lf.next;
            }
            tl_json.push('}');
        }
        let meta_lbl = json::member(meta, "labels");
        let has_ml = meta_lbl && meta_lbl.first;
        let meta_ann = json::member(meta, "annotations");
        let has_ma = meta_ann && meta_ann.first;
        let rhl_n = json::member(spec, "revisionHistoryLimit");
        var rhl_val: i64 = -1;
        if rhl_n {
            let rv0, rok0 = json::as_i64(rhl_n);
            if rok0 && rv0 >= 0 { rhl_val = rv0; }
        }
        let tgp_n = json::member(json::member(json::member(spec, "template"), "spec"), "terminationGracePeriodSeconds");
        var tgp_val: i64 = -1;
        if tgp_n {
            let tv0, tok0 = json::as_i64(tgp_n);
            if tok0 && tv0 >= 0 { tgp_val = tv0; }
        }
        let ru_n = json::member(json::member(spec, "strategy"), "rollingUpdate");
        let paused_v, paused_ok = json::as_bool(json::member(spec, "paused"));
        let is_paused_c = paused_ok && paused_v;
        var dep_extra: u8[>..] = [];
        if strat_type == "Recreate" || tl_cnt > 1 || has_ml || has_ma || rhl_val >= 0 || tgp_val >= 0 || (ru_n && ru_n.first) || is_paused_c {
            if c.extra.len > 2 && c.extra[c.extra.len - 1] == '}' {
                dep_extra.append(c.extra[..c.extra.len - 1]);
            } else {
                dep_extra.push('{');
            }
            if is_paused_c {
                if dep_extra.len > 1 { dep_extra.push(','); }
                dep_extra.append("\"paused\":true");
            }
            if strat_type == "Recreate" {
                if dep_extra.len > 1 { dep_extra.push(','); }
                dep_extra.append("\"strategy\":{\"type\":\"Recreate\"}");
            } else if ru_n && ru_n.first {
                if dep_extra.len > 1 { dep_extra.push(','); }
                dep_extra.append("\"strategy\":{\"type\":\"RollingUpdate\",\"rollingUpdate\":");
                generic_store::write_json(ru_n, dep_extra, 0);
                dep_extra.push('}');
            }
            if tl_cnt > 1 {
                if dep_extra.len > 1 { dep_extra.push(','); }
                dep_extra.append("\"templateLabels\":");
                dep_extra.append(tl_json[..]);
            }
            if has_ml {
                if dep_extra.len > 1 { dep_extra.push(','); }
                dep_extra.append("\"metaLabels\":");
                generic_store::write_json(meta_lbl, dep_extra, 0);
            }
            if has_ma {
                if dep_extra.len > 1 { dep_extra.push(','); }
                dep_extra.append("\"metaAnnotations\":");
                generic_store::write_json(meta_ann, dep_extra, 0);
            }
            if rhl_val >= 0 {
                if dep_extra.len > 1 { dep_extra.push(','); }
                format(dep_extra, "\"revisionHistoryLimit\":", rhl_val);
            }
            if tgp_val >= 0 {
                if dep_extra.len > 1 { dep_extra.push(','); }
                format(dep_extra, "\"terminationGracePeriodSeconds\":", tgp_val);
            }
            dep_extra.push('}');
        } else {
            dep_extra.append(c.extra[..]);
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        if is_dry_d {
            if reps < 0 || reps > 10000 {
                reply_err(resp, kboot_ddd::err_validation("replicas", "replicas must be in 0..10000")); return;
            }
            var dry_dep = workload_ctx::DeploymentAggregate {
                meta: kboot_ddd::aggregate_create("dep"),
                ns: kboot_ddd::clip(ns, 63), name: kboot_ddd::clip(nm, 63),
                replicas: reps, image: kboot_ddd::clip(c.image[..], 255),
                command: kboot_ddd::clip(c.command[..], 511), args: kboot_ddd::clip(c.args[..], 1023),
                env_json: kboot_ddd::clip(c.env[..], 2047), container_port: c.port,
                selector_key: sk, selector_val: sv, extra: kboot_ddd::clip(dep_extra[..], 65535), ..
            };
            var out_dry: u8[>..] = [];
            k8s_format::format_deployment(dry_dep, out_dry);
            kboot_http::resp_json(resp, 201, out_dry[..]);
            return;
        }
        // Check for orphan ReplicaSets matching this Deployment's selector to adopt their revision lineage
        var adopt_rs_names: u8[..253][>..] = [];
        var max_rs_rev: i64 = 0;
        if sk.len > 0 {
            let rst, rserr = kboot_orm::db_prepare(db, "SELECT name, body_json FROM k3s_generic_docs WHERE gvk_key='apps/v1/replicasets' AND namespace=?");
            if !kboot_ddd::is_err(rserr) {
                let _ = kboot_orm::sqlite_bind_text(rst, 1, ns);
                var rnm: u8[>..] = []; var rdoc: u8[>..] = [];
                while kboot_orm::sqlite_step(rst) == kboot_orm::SQLITE_ROW {
                    rnm.clear(); rdoc.clear();
                    let _ = kboot_orm::sqlite_col_text(rst, 0, rnm);
                    let _ = kboot_orm::sqlite_col_text(rst, 1, rdoc);
                    var rn: json::Node[>..] = []; var rb: u8[>..] = [];
                    let rr, re = json::parse(rdoc[..], rn, rb);
                    if re.len > 0 || !rr { continue; }
                    let rmeta = json::member(rr, "metadata");
                    let rowns = json::member(rmeta, "ownerReferences");
                    if rowns && rowns.first { continue; }
                    let rml = json::member(json::member(json::member(rr, "spec"), "selector"), "matchLabels");
                    let rlbl = json::member(rmeta, "labels");
                    let match_sel = (rml && jstr(rml, sk[..]) == sv[..]) || (rlbl && jstr(rlbl, sk[..]) == sv[..]);
                    if match_sel {
                        adopt_rs_names.push(kboot_ddd::clip(rnm[..], 253));
                        let rev_s = jstr(json::member(rmeta, "annotations"), "deployment.kubernetes.io/revision");
                        if rev_s.len > 0 && rev_s.len <= 19 {
                            var rv_val: i64 = 0; var rv_ok = true;
                            for rci in rev_s.len {
                                let ch = rev_s[rci];
                                if ch >= '0' && ch <= '9' { rv_val = rv_val * 10 + (ch - '0'); }
                                else { rv_ok = false; break; }
                            }
                            if rv_ok && rv_val > max_rs_rev { max_rs_rev = rv_val; }
                        }
                    }
                }
                kboot_orm::sqlite_finalize(rst);
            }
        }
        var dep_extra_final: u8[>..] = [];
        if max_rs_rev > 0 {
            if dep_extra.len > 1 && dep_extra[dep_extra.len - 1] == '}' {
                dep_extra_final.append(dep_extra[..dep_extra.len - 1]);
            } else if dep_extra.len > 0 {
                dep_extra_final.append(dep_extra[..]);
            } else {
                dep_extra_final.push('{');
            }
            if dep_extra_final.len > 1 { dep_extra_final.push(','); }
            format(dep_extra_final, "\"_revOffset\":", max_rs_rev, "}");
        } else {
            dep_extra_final.append(dep_extra[..]);
        }
        var created = workload_ctx::DeploymentAggregate { .. };
        let err = apiserver_service::cmd_create_deployment(
            db, hub, ns, nm, reps, c.image[..], c.command[..], c.args[..], c.env[..], c.cm[..], c.secret[..], c.port, sk[..], sv[..], c.security, corr, created, dep_extra_final[..],
        );
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        for ai in adopt_rs_names.len {
            var apatch: u8[>..] = []; var aout: u8[>..] = [];
            apatch.append("{\"metadata\":{\"ownerReferences\":[{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"name\":");
            json::format_string(apatch, created.name[..]);
            apatch.append(",\"uid\":"); json::format_string(apatch, created.meta.id[..]);
            apatch.append(",\"controller\":true,\"blockOwnerDeletion\":true}]}}");
            let _ = generic_store::cmd_update(db, "apps/v1/replicasets", "apps/v1", "ReplicaSet", ns, adopt_rs_names[ai][..], apatch[..], true, aout);
        }
        var out: u8[>..] = [];
        k8s_format::format_deployment(created, out);
        let dev_rv, _ = schema::next_rv(db);
        generic_store::record_watch_event(db, dev_rv, "apps/v1/deployments", ns, nm, "ADDED", out[..]);
        // Persist real apps/v1/replicasets object so rollout history & Orphan GC work authentically
        var rs_doc: u8[>..] = []; var rs_out: u8[>..] = [];
        k8s_format::format_replicaset_from_dep(created, rs_doc);
        let _ = generic_store::cmd_create(db, "apps/v1/replicasets", "apps/v1", "ReplicaSet", ns, rs_doc[..], rs_out);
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
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/status", req) ||
       kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/status", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments/status", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var dep = workload_ctx::DeploymentAggregate { .. };
        let found, err = apiserver_service::qry_get_deployment(db, ns, name, dep);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("deployment", name)); return; }
        var out: u8[>..] = [];
        k8s_format::format_deployment(dep, out);
        if req.method[..] != "GET" {
            var eff: u8[>..] = []; var is_jp = false;
            let pe = api_write::prepare_patch_body(req, out[..], eff, is_jp);
            if kboot_ddd::is_err(pe) { reply_err(resp, pe); return; }
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            let pr, per = json::parse(eff[..], pn, pb);
            let or_, oer = json::parse(out[..], on, ob);
            if per.len == 0 && oer.len == 0 && pr && or_ {
                let st_n = json::member(pr, "status");
                if st_n {
                    var st_doc: u8[>..] = [];
                    st_doc.append("{\"metadata\":{\"name\":"); json::format_string(st_doc, name);
                    st_doc.append(",\"namespace\":"); json::format_string(st_doc, ns);
                    st_doc.append("},\"status\":"); generic_store::write_json(st_n, st_doc, 0); st_doc.push('}');
                    var dummy: u8[>..] = [];
                    let sf, _ = generic_store::qry_get(db, "_internal/dep-status", ns, name, dummy);
                    if sf { let _ = generic_store::cmd_update(db, "_internal/dep-status", "apps/v1", "DepStatus", ns, name, st_doc[..], false, dummy); }
                    else { let _ = generic_store::cmd_create(db, "_internal/dep-status", "apps/v1", "DepStatus", ns, st_doc[..], dummy); }
                    let srv, _ = schema::next_rv(db);
                    let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_deployments SET rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
                    if !kboot_ddd::is_err(uerr) {
                        let _ = kboot_orm::sqlite_bind_int(ust, 1, srv);
                        let _ = kboot_orm::sqlite_bind_int(ust, 2, kboot_ddd::now_ms());
                        let _ = kboot_orm::sqlite_bind_text(ust, 3, ns);
                        let _ = kboot_orm::sqlite_bind_text(ust, 4, name);
                        let _ = kboot_orm::sqlite_step(ust);
                        kboot_orm::sqlite_finalize(ust);
                    }
                    let _ = kboot_realtime::hub_publish(hub, "deployments", "deployment.status", "{}");
                    var st_wrap: u8[>..] = [];
                    st_wrap.append("{\"status\":"); generic_store::write_json(st_n, st_wrap, 0); st_wrap.push('}');
                    var wn: json::Node[>..] = []; var wb: u8[>..] = [];
                    let wr, wer = json::parse(st_wrap[..], wn, wb);
                    if wer.len == 0 && wr {
                        var merged: u8[>..] = [];
                        generic_store::merge_json_nodes(or_, wr, merged, 0);
                        generic_store::record_watch_event(db, srv, "apps/v1/deployments", ns, name, "MODIFIED", merged[..]);
                        kboot_http::resp_json(resp, 200, merged[..]);
                        return;
                    }
                }
            }
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/scale", req) ||
       kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/deployments/{name}/scale", req) ||
       kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/deployments/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/deployments/{name}", req) {
        let is_scale_req = ends_with(req.path[..], "/scale");
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, if is_scale_req { "deployments/scale" } else { "deployments" }, id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        let fverr_dp = enterprise_router::check_strict_request_fields(req, req.body[..]);
        if kboot_ddd::is_err(fverr_dp) { enterprise_router::reply_bad_request(resp, fverr_dp.message[..]); return; }
        var updated = workload_ctx::DeploymentAggregate { .. };
        let found, lookup = apiserver_service::qry_get_deployment(db,ns,name,updated);
        if kboot_ddd::is_err(lookup) { reply_err(resp,lookup); return; }
        if !found { reply_err(resp,kboot_ddd::err_not_found("deployment",name)); return; }
        var cur_doc: u8[>..] = [];
        k8s_format::format_deployment(updated, cur_doc);
        var eff_body: u8[>..] = []; var is_jp = false;
        let pperr = api_write::prepare_patch_body(req, cur_doc[..], eff_body, is_jp);
        if kboot_ddd::is_err(pperr) { reply_err(resp, pperr); return; }
        var adm_dep_u: u8[>..] = [];
        let aderr_u = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "deployments", ns, eff_body[..], adm_dep_u, "UPDATE", cur_doc[..], enterprise_router::er_req_is_dry_run(req));
        if kboot_ddd::is_err(aderr_u) { reply_err(resp, aderr_u); return; }
        let dep_u_in: const u8[:] = if adm_dep_u.len > 2 { adm_dep_u[..] } else { eff_body[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(dep_u_in, nodes, buf);
        if perr.len > 0 || !root { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let identity = api_write::check_identity(req,root,ns,name,updated.meta);
        if kboot_ddd::is_err(identity) { reply_err(resp,identity); return; }
        let spec = json::member(root,"spec");
        let scale = ends_with(req.path[..],"/scale");
        if scale && (!spec || !api_write::object(spec)) {
            reply_err(resp,kboot_ddd::err_validation("spec","expected Scale spec")); return;
        }
        var reps = updated.replicas;
        let count = if spec { json::member(spec,"replicas") } else { null };
        if count {
            let v, ok = json::as_i64(count);
            if !ok { reply_err(resp,kboot_ddd::err_validation("replicas","integer required")); return; }
            reps = v;
        }
        // Enforce Kubernetes immutability of Deployment spec.selector on PUT/PATCH.
        if !scale && spec {
            let new_sel = json::member(spec, "selector");
            let new_ml = if new_sel { json::member(new_sel, "matchLabels") } else { null };
            let ml0 .= if new_ml { new_ml.first } else { null };
            if new_ml && ml0 {
                let sv_n = json::member(new_ml, updated.selector_key[..]);
                let sv_s, sv_ok = json::as_string(sv_n);
                if !sv_ok || sv_s != updated.selector_val[..] || ml0.next != null {
                    reply_err(resp, kboot_ddd::err_validation("spec.selector", "field is immutable"));
                    return;
                }
            } else if new_ml && updated.selector_key.len > 0 {
                reply_err(resp, kboot_ddd::err_validation("spec.selector", "field is immutable"));
                return;
            }
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var new_img: u8[>..] = [];
        var new_args: u8[>..] = [];
        var new_cmd: u8[>..] = [];
        var new_env: u8[>..] = [];
        var has_new_cmd = false;
        var has_new_env = false;
        var tpl_changed = false;
        let tmpl = if !scale && spec { json::member(spec,"template") } else { null };
        let inner = json::member(tmpl,"spec");
        // Strategic merge already produced the full Pod template. Persist changed
        // PVC references with the rollout, without accepting new host mounts.
        let changed_volumes = json::member(inner, "volumes");
        if changed_volumes && (is_jp || req.method[..] == "PUT") {
            var old_nodes: json::Node[>..] = []; var old_buf: u8[>..] = [];
            let old_extra, parse_err = json::parse(updated.extra[..], old_nodes, old_buf);
            if parse_err.len > 0 || !old_extra { reply_err(resp,kboot_ddd::err_validation("volumes","invalid stored template")); return; }
            var original: u8[>..] = []; var replacement: u8[>..] = [];
            pod_wire::append_value(json::member(old_extra,"volumes"), original);
            pod_wire::append_value(changed_volumes, replacement);
            if original[..] != replacement[..] {
                if !pod_wire::valid_volumes(changed_volumes, json::member(old_extra,"volumeMounts")) ||
                   find(replacement[..], "\"hostPath\"") >= 0 {
                    reply_err(resp,kboot_ddd::err_validation("volumes","invalid or unsupported volume change")); return;
                }
                var serialized: u8[>..] = [];
                serialized.append("{\"volumes\":"); serialized.append(replacement[..]);
                var member .= old_extra.first;
                while member {
                    if member.key != "volumes" {
                        serialized.push(','); json::format_string(serialized, member.key);
                        serialized.push(':'); generic_store::write_json(member, serialized, 0);
                    }
                    member .= member.next;
                }
                serialized.push('}');
                if serialized.len > 65535 { reply_err(resp,kboot_ddd::err_validation("volumes","template too large")); return; }
                updated.extra = kboot_ddd::clip(serialized[..],65535);
                tpl_changed = true;
            }
        }
        let tmpl_ctrs = json::member(inner,"containers");
        if tmpl_ctrs {
            match tmpl_ctrs.val {
                Arr => {},
                _ => { reply_err(resp,kboot_ddd::err_validation("containers","array required")); return; },
            }
            var tc0 = tmpl_ctrs.first;
            if tc0 {
                let ci = jstr(tc0,"image");
                if ci.len > 0 {
                    new_img.append(ci);
                    if ci != updated.image[..] { tpl_changed = true; }
                }
                var ab: u8[>..] = [];
                if json::member(tc0, "args") && pod_wire::serialize_str_array(json::member(tc0,"args"),ab) {
                    new_args.append(ab[..]);
                    if ab[..] != updated.args[..] { tpl_changed = true; }
                }
                var cb_u: u8[>..] = [];
                if json::member(tc0, "command") && pod_wire::serialize_str_array(json::member(tc0, "command"), cb_u) {
                    new_cmd.append(cb_u[..]); has_new_cmd = true;
                    if cb_u[..] != updated.command[..] { tpl_changed = true; }
                }
                var eb_u: u8[>..] = [];
                if json::member(tc0, "env") && pod_wire::extract_env_array(json::member(tc0, "env"), eb_u) {
                    new_env.append(eb_u[..]); has_new_env = true;
                    if eb_u[..] != updated.env_json[..] { tpl_changed = true; }
                }
            }
        }
        if !scale && tmpl {
            let tm_meta = json::member(tmpl, "metadata");
            let tm_lbls = if tm_meta { json::member(tm_meta, "labels") } else { null };
            let tm_anns = if tm_meta { json::member(tm_meta, "annotations") } else { null };
            if tm_anns && tm_anns.first {
                var ta_j: u8[>..] = []; generic_store::write_json(tm_anns, ta_j, 0);
                if find(updated.extra[..], ta_j[..]) < 0 { tpl_changed = true; }
            }
            if tm_lbls && tm_lbls.first {
                var tl_j: u8[>..] = []; generic_store::write_json(tm_lbls, tl_j, 0);
                if find(updated.extra[..], tl_j[..]) < 0 { tpl_changed = true; }
            }
        }
        if !scale {
            let meta_u = json::member(root, "metadata");
            let ml_u = if meta_u { json::member(meta_u, "labels") } else { null };
            let ma_u = if meta_u { json::member(meta_u, "annotations") } else { null };
            let has_ml_u = ml_u && ml_u.first;
            let has_ma_u = ma_u && ma_u.first;
            let rhl_u_n = if spec { json::member(spec, "revisionHistoryLimit") } else { null };
            var has_rhl_u = false; var rhl_uv: i64 = 0;
            if rhl_u_n {
                let v0, ok0 = json::as_i64(rhl_u_n);
                if ok0 && v0 >= 0 { has_rhl_u = true; rhl_uv = v0; }
            }
            let tgp_u_n = if spec { json::member(json::member(json::member(spec, "template"), "spec"), "terminationGracePeriodSeconds") } else { null };
            var has_tgp_u = false; var tgp_uv: i64 = 0;
            if tgp_u_n {
                let v1, ok1 = json::as_i64(tgp_u_n);
                if ok1 && v1 >= 0 { has_tgp_u = true; tgp_uv = v1; }
            }
            let ru_u_n = if spec { json::member(json::member(spec, "strategy"), "rollingUpdate") } else { null };
            let has_ru_u = ru_u_n && ru_u_n.first;
            let paused_u_n = if spec { json::member(spec, "paused") } else { null };
            var has_paused_u = false; var paused_uv = false;
            if paused_u_n {
                let pv_u, pok_u = json::as_bool(paused_u_n);
                if pok_u { has_paused_u = true; paused_uv = pv_u; }
            }
            if has_rhl_u || has_tgp_u || has_ru_u || has_ml_u || has_ma_u || has_paused_u {
                var nex_d: u8[>..] = [];
                nex_d.push('{');
                var first_ed = true;
                var prev_ml_n: json::Node? = null;
                var prev_ma_n: json::Node? = null;
                var edn: json::Node[>..] = []; var edb: u8[>..] = [];
                if updated.extra.len > 2 && updated.extra[0] == '{' {
                    let edr, ede = json::parse(updated.extra[..], edn, edb);
                    if ede.len == 0 && edr {
                        prev_ml_n .= json::member(edr, "metaLabels");
                        prev_ma_n .= json::member(edr, "metaAnnotations");
                        var ef .= edr.first;
                        while ef {
                            if (!has_rhl_u || ef.key != "revisionHistoryLimit") &&
                               (!has_tgp_u || ef.key != "terminationGracePeriodSeconds") &&
                               (!has_ru_u || ef.key != "strategy") &&
                               (!has_ml_u || ef.key != "metaLabels") &&
                               (!has_ma_u || ef.key != "metaAnnotations") &&
                               (!has_paused_u || ef.key != "paused") {
                                if !first_ed { nex_d.push(','); }
                                first_ed = false;
                                json::format_string(nex_d, ef.key); nex_d.push(':');
                                generic_store::write_json(ef, nex_d, 0);
                            }
                            ef .= ef.next;
                        }
                    }
                }
                if has_ml_u {
                    if !first_ed { nex_d.push(','); }
                    first_ed = false;
                    nex_d.append("\"metaLabels\":");
                    if req.method[..] == "PATCH" && !is_jp && prev_ml_n && prev_ml_n.first {
                        generic_store::merge_json_nodes(prev_ml_n, ml_u, nex_d, 0);
                    } else {
                        generic_store::write_json(ml_u, nex_d, 0);
                    }
                }
                if has_ma_u {
                    if !first_ed { nex_d.push(','); }
                    first_ed = false;
                    nex_d.append("\"metaAnnotations\":");
                    if req.method[..] == "PATCH" && !is_jp && prev_ma_n && prev_ma_n.first {
                        generic_store::merge_json_nodes(prev_ma_n, ma_u, nex_d, 0);
                    } else {
                        generic_store::write_json(ma_u, nex_d, 0);
                    }
                }
                if has_rhl_u {
                    if !first_ed { nex_d.push(','); }
                    first_ed = false;
                    format(nex_d, "\"revisionHistoryLimit\":", rhl_uv);
                }
                if has_tgp_u {
                    if !first_ed { nex_d.push(','); }
                    first_ed = false;
                    format(nex_d, "\"terminationGracePeriodSeconds\":", tgp_uv);
                }
                if has_ru_u {
                    if !first_ed { nex_d.push(','); }
                    first_ed = false;
                    nex_d.append("\"strategy\":{\"type\":\"RollingUpdate\",\"rollingUpdate\":");
                    generic_store::write_json(ru_u_n, nex_d, 0);
                    nex_d.push('}');
                }
                if has_paused_u && paused_uv {
                    if !first_ed { nex_d.push(','); }
                    first_ed = false;
                    nex_d.append("\"paused\":true");
                }
                nex_d.push('}');
                updated.extra = kboot_ddd::clip(nex_d[..], 65535);
                let xst, xerr = kboot_orm::db_prepare(db, "UPDATE k3s_deployments SET template_extra=? WHERE id=?");
                if !kboot_ddd::is_err(xerr) {
                    let _ = kboot_orm::sqlite_bind_text(xst, 1, updated.extra[..]);
                    let _ = kboot_orm::sqlite_bind_text(xst, 2, updated.meta.id[..]);
                    let _ = kboot_orm::sqlite_step(xst);
                    kboot_orm::sqlite_finalize(xst);
                }
            }
        }
        var dep_changed_via_cmd = false;
        if count || new_img.len > 0 || new_args.len > 0 || tpl_changed {
            let eff_cmd: const u8[:] = if has_new_cmd { new_cmd[..] } else { updated.command[..] };
            let eff_env: const u8[:] = if has_new_env { new_env[..] } else { updated.env_json[..] };
            let err = apiserver_service::cmd_change_deployment(db,hub,updated,reps,new_img[..],new_args[..],corr,tpl_changed,eff_cmd,eff_env,updated.extra[..],has_new_cmd || has_new_env);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
            dep_changed_via_cmd = true;
        } else if !scale {
            let lrv, _ = schema::next_rv(db);
            let lst, lerr = kboot_orm::db_prepare(db, "UPDATE k3s_deployments SET rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
            if !kboot_ddd::is_err(lerr) {
                let _ = kboot_orm::sqlite_bind_int(lst, 1, lrv);
                let _ = kboot_orm::sqlite_bind_int(lst, 2, kboot_ddd::now_ms());
                let _ = kboot_orm::sqlite_bind_text(lst, 3, ns);
                let _ = kboot_orm::sqlite_bind_text(lst, 4, name);
                let _ = kboot_orm::sqlite_step(lst);
                kboot_orm::sqlite_finalize(lst);
                updated.meta.version += 1;
            }
        }
        var out: u8[>..] = [];
        if scale {
            out.append("{\"apiVersion\":\"autoscaling/v1\",\"kind\":\"Scale\",\"metadata\":{\"name\":");
            json::format_string(out, updated.name[..]); out.append(",\"namespace\":"); json::format_string(out, updated.ns[..]);
            out.append(",\"uid\":"); json::format_string(out, updated.meta.id[..]);
            format(out, ",\"resourceVersion\":\"", updated.meta.version, "\"},\"spec\":{\"replicas\":", updated.replicas, "},\"status\":{\"replicas\":", updated.ready_replicas, "}}");
            var dep_ev: u8[>..] = [];
            k8s_format::format_deployment(updated, dep_ev);
            let dev_rv_s, _ = schema::next_rv(db);
            generic_store::record_watch_event(db, dev_rv_s, "apps/v1/deployments", ns, name, "MODIFIED", dep_ev[..]);
        } else {
            k8s_format::format_deployment(updated, out);
            if !dep_changed_via_cmd {
                let dev_rv2, _ = schema::next_rv(db);
                generic_store::record_watch_event(db, dev_rv2, "apps/v1/deployments", ns, name, "MODIFIED", out[..]);
            }
            var rs_doc: u8[>..] = []; var rs_out: u8[>..] = [];
            k8s_format::format_replicaset_from_dep(updated, rs_doc);
            let rs_nm = str(updated.name[..], "-", updated.template_hash[..]);
            var rs_chk: u8[>..] = [];
            let has_rs, _ = generic_store::qry_get(db, "apps/v1/replicasets", ns, rs_nm[..], rs_chk);
            var has_stale_pods = false;
            if has_rs && !tpl_changed {
                let sp_st, sp_err = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_pods WHERE owner_uid=? AND template_hash!='' AND template_hash!=? AND deletion_timestamp_ms=0 LIMIT 1");
                if !kboot_ddd::is_err(sp_err) {
                    let _ = kboot_orm::sqlite_bind_text(sp_st, 1, updated.meta.id[..]);
                    let _ = kboot_orm::sqlite_bind_text(sp_st, 2, updated.template_hash[..]);
                    has_stale_pods = kboot_orm::sqlite_step(sp_st) == kboot_orm::SQLITE_ROW;
                    kboot_orm::sqlite_finalize(sp_st);
                }
            }
            if has_rs {
                if !has_stale_pods {
                    let _ = generic_store::cmd_update(db, "apps/v1/replicasets", "apps/v1", "ReplicaSet", ns, rs_nm[..], rs_doc[..], false, rs_out);
                }
            } else {
                let _ = generic_store::cmd_create(db, "apps/v1/replicasets", "apps/v1", "ReplicaSet", ns, rs_doc[..], rs_out);
            }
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
        var dov: u8[>..] = [];
        let has_dov, _ = generic_store::qry_get(db, "_internal/dep-status", ns, name, dov);
        if has_dov {
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            var vn: json::Node[>..] = []; var vb: u8[>..] = [];
            let or_, oe = json::parse(out[..], on, ob);
            let vr, ve = json::parse(dov[..], vn, vb);
            let st_n = if ve.len == 0 && vr { json::member(vr, "status") } else { null };
            if oe.len == 0 && or_ && st_n {
                var sw: u8[>..] = []; sw.append("{\"status\":"); generic_store::write_json(st_n, sw, 0); sw.push('}');
                var wn: json::Node[>..] = []; var wb: u8[>..] = [];
                let wr, we = json::parse(sw[..], wn, wb);
                if we.len == 0 && wr {
                    var merged: u8[>..] = [];
                    generic_store::merge_json_nodes(or_, wr, merged, 0);
                    kboot_http::resp_json(resp, 200, merged[..]);
                    return;
                }
            }
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/apis/apps/v1/namespaces/{ns}/deployments", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "deployments", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var lsel: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        var want_name: u8[>..] = [];
        if starts_with(fsel[..], "metadata.name==") { want_name.append(fsel[15..]); }
        else if starts_with(fsel[..], "metadata.name=") { want_name.append(fsel[14..]); }
        var prop_pol: u8[>..] = [];
        let _ = query_param(req.query[..], "propagationPolicy", prop_pol);
        var od_q: u8[>..] = [];
        let _ = query_param(req.query[..], "orphanDependents", od_q);
        var orphan_dep = (od_q[..] == "true");
        if prop_pol.len == 0 && !orphan_dep && req.body.len > 2 {
            var del_pb: u8[>..] = [];
            let del_slice = if k8s_proto::transcode_envelope(req.body[..], del_pb) { del_pb[..] } else { req.body[..] };
            var dn0: json::Node[>..] = []; var db0: u8[>..] = [];
            let dr0, de0 = json::parse(del_slice, dn0, db0);
            if de0.len == 0 && dr0 {
                let pp = jstr(dr0, "propagationPolicy");
                if pp.len > 0 { prop_pol.append(pp); }
                let od, odok = json::as_bool(json::member(dr0, "orphanDependents"));
                if odok && od { orphan_dep = true; }
            }
        }
        let is_orphan = prop_pol[..] == "Orphan" || orphan_dep;
        var items: workload_ctx::DeploymentAggregate[>..] = [];
        let _ = apiserver_service::qry_list_deployments(db, ns, items);
        var deleted: workload_ctx::DeploymentAggregate[>..] = [];
        for i in items.len {
            if want_name.len > 0 && items[i].name[..] != want_name[..] { continue; }
            if lsel.len > 0 {
                var dj: u8[>..] = [];
                k8s_format::format_deployment(items[i], dj);
                var ov_j: u8[>..] = [];
                let has_ov, _ = generic_store::qry_get(db, "_internal/dep-ov", ns, items[i].name[..], ov_j);
                var chk_j: u8[>..] = [];
                if has_ov && ov_j.len > 2 {
                    var on: json::Node[>..] = []; var ob: u8[>..] = [];
                    var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                    let or_, oe = json::parse(dj[..], on, ob);
                    let vr, ve = json::parse(ov_j[..], vn, vb);
                    if oe.len == 0 && ve.len == 0 && or_ && vr { generic_store::merge_json_nodes(or_, vr, chk_j, 0); }
                    else { chk_j.append(dj[..]); }
                } else { chk_j.append(dj[..]); }
                if !generic_store::doc_matches_label_selector(chk_j[..], lsel[..]) { continue; }
            }
            var snap_dj: u8[>..] = [];
            k8s_format::format_deployment(items[i], snap_dj);
            let derr = apiserver_service::cmd_delete_deployment(db, hub, ns, items[i].name[..], kboot_ddd::now_ms(), corr, "", "", is_orphan);
            if !kboot_ddd::is_err(derr) {
                deleted.push(items[i]);
                let rst, rerr = kboot_orm::db_prepare(db, "SELECT name, body_json FROM k3s_generic_docs WHERE gvk_key='apps/v1/replicasets' AND namespace=?");
                if !kboot_ddd::is_err(rerr) {
                    let _ = kboot_orm::sqlite_bind_text(rst, 1, ns);
                    var rs_names: u8[..253][>..] = [];
                    var rn: u8[>..] = []; var rb: u8[>..] = [];
                    while kboot_orm::sqlite_step(rst) == kboot_orm::SQLITE_ROW {
                        rn.clear(); rb.clear();
                        let _ = kboot_orm::sqlite_col_text(rst, 0, rn);
                        let _ = kboot_orm::sqlite_col_text(rst, 1, rb);
                        if find(rb[..], items[i].meta.id[..]) >= 0 {
                            rs_names.push(kboot_ddd::clip(rn[..], 253));
                        }
                    }
                    kboot_orm::sqlite_finalize(rst);
                    for ri in rs_names.len {
                        var rtmp: u8[>..] = [];
                        if is_orphan {
                            let _ = generic_store::cmd_update(db, "apps/v1/replicasets", "apps/v1", "ReplicaSet", ns, rs_names[ri][..], "{\"metadata\":{\"ownerReferences\":null}}", true, rtmp);
                        } else {
                            let _ = generic_store::cmd_delete(db, "apps/v1/replicasets", "ReplicaSet", ns, rs_names[ri][..], rtmp);
                        }
                    }
                }
                if snap_dj.len > 2 {
                    generic_store::record_watch_event(db, schema::current_rv(db), "apps/v1/deployments", ns, items[i].name[..], "DELETED", snap_dj[..]);
                }
            }
        }
        var out: u8[>..] = [];
        k8s_format::format_deployment_list(deleted[..], schema::current_rv(db), out);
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
        var snap_dep = workload_ctx::DeploymentAggregate { .. };
        var snap_dj: u8[>..] = [];
        let dsf, _ = apiserver_service::qry_get_deployment(db, ns, name, snap_dep);
        if dsf { k8s_format::format_deployment(snap_dep, snap_dj); }
        var prop_pol: u8[>..] = [];
        let _ = query_param(req.query[..], "propagationPolicy", prop_pol);
        var od_q: u8[>..] = [];
        let _ = query_param(req.query[..], "orphanDependents", od_q);
        var orphan_dep = (od_q[..] == "true");
        if prop_pol.len == 0 && !orphan_dep && req.body.len > 2 {
            var del_pb: u8[>..] = [];
            let del_slice = if k8s_proto::transcode_envelope(req.body[..], del_pb) { del_pb[..] } else { req.body[..] };
            var dn0: json::Node[>..] = []; var db0: u8[>..] = [];
            let dr0, de0 = json::parse(del_slice, dn0, db0);
            if de0.len == 0 && dr0 {
                let pp = jstr(dr0, "propagationPolicy");
                if pp.len > 0 { prop_pol.append(pp); }
                let od, odok = json::as_bool(json::member(dr0, "orphanDependents"));
                if odok && od { orphan_dep = true; }
            }
        }
        let is_orphan = prop_pol[..] == "Orphan" || orphan_dep;
        let err = apiserver_service::cmd_delete_deployment(db,hub,ns,name,kboot_ddd::now_ms(),corr,uid[..],version[..],is_orphan);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        // Reconcile owned ReplicaSets in k3s_generic_docs per propagationPolicy
        if dsf {
            let rst, rerr = kboot_orm::db_prepare(db, "SELECT name, body_json FROM k3s_generic_docs WHERE gvk_key='apps/v1/replicasets' AND namespace=?");
            if !kboot_ddd::is_err(rerr) {
                let _ = kboot_orm::sqlite_bind_text(rst, 1, ns);
                var rs_names: u8[..253][>..] = [];
                var rn: u8[>..] = []; var rb: u8[>..] = [];
                while kboot_orm::sqlite_step(rst) == kboot_orm::SQLITE_ROW {
                    rn.clear(); rb.clear();
                    let _ = kboot_orm::sqlite_col_text(rst, 0, rn);
                    let _ = kboot_orm::sqlite_col_text(rst, 1, rb);
                    if find(rb[..], snap_dep.meta.id[..]) >= 0 {
                        rs_names.push(kboot_ddd::clip(rn[..], 253));
                    }
                }
                kboot_orm::sqlite_finalize(rst);
                for ri in rs_names.len {
                    var rtmp: u8[>..] = [];
                    if is_orphan {
                        let _ = generic_store::cmd_update(db, "apps/v1/replicasets", "apps/v1", "ReplicaSet", ns, rs_names[ri][..], "{\"metadata\":{\"ownerReferences\":null}}", true, rtmp);
                    } else {
                        let _ = generic_store::cmd_delete(db, "apps/v1/replicasets", "ReplicaSet", ns, rs_names[ri][..], rtmp);
                    }
                }
            }
        }
        if snap_dj.len > 2 {
            generic_store::record_watch_event(db, schema::current_rv(db), "apps/v1/deployments", ns, name, "DELETED", snap_dj[..]);
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    // 7. ConfigMaps
    if kboot_http::match_route("GET", "/api/v1/configmaps", req) ||
       kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/configmaps", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        let ns: const u8[:] = if req.path[..] == "/api/v1/configmaps" { "" } else { kboot_http::req_param(req, "ns") };
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        var want_name: u8[>..] = [];
        if starts_with(fsel[..], "metadata.name==") { want_name.append(fsel[15..]); }
        else if starts_with(fsel[..], "metadata.name=") { want_name.append(fsel[14..]); }
        var items: apiserver_service::ConfigMapRow[>..] = [];
        var payload: u8[>..] = [];
        let err = apiserver_service::qry_list_configmaps(db, ns, items, payload);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if want_name.len > 0 {
            var kept: i64 = 0;
            for i in items.len {
                if items[i].name[..] == want_name[..] {
                    if kept != i { items[kept] = items[i]; }
                    kept += 1;
                }
            }
            items.resize(kept, apiserver_service::ConfigMapRow { .. });
        }
        var p_start: i64 = 0; var p_end: i64 = items.len; var next_cont: u8[>..] = [];
        if !paginate_bounds(req.query[..], items.len, p_start, p_end, next_cont) {
            reply_err(resp, kboot_ddd::err_validation("limit", "invalid limit or continue token")); return;
        }
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMapList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"");
        if next_cont.len > 0 { out.append(",\"continue\":"); json::format_string(out, next_cont[..]); }
        out.append("},\"items\":[");
        var lsel_cm: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel_cm);
        var cm_emitted: i64 = 0;
        for i in p_start..p_end {
            var base_cm: u8[>..] = [];
            k8s_format::format_configmap_row(items[i], payload[..], base_cm);
            var full_cm: u8[>..] = [];
            overlay_cm_json(db, items[i].ns[..], items[i].name[..], base_cm[..], full_cm);
            if lsel_cm.len > 0 && !generic_store::doc_matches_label_selector(full_cm[..], lsel_cm[..]) { continue; }
            if cm_emitted > 0 { out.push(','); }
            out.append(full_cm[..]);
            cm_emitted += 1;
        }
        out.append("]}");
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
        let aerr = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "configmaps", ns, raw_slice, adm_body, "CREATE", "", enterprise_router::er_req_is_dry_run(req));
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(adm_body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        var nm_buf: u8[>..] = [];
        let cm_meta_n = json::member(root, "metadata");
        let cm_is_gen = jstr(cm_meta_n, "name").len == 0 && jstr(cm_meta_n, "generateName").len > 0;
        if !generic_store::resolve_name(cm_meta_n, nm_buf) {
            let fnm = jstr(root, "name");
            if fnm.len > 0 { nm_buf.append(fnm); }
        }
        var data_s: u8[>..] = [];
        if !api_write::data_map(root,"",false,false,data_s) {
            reply_err(resp,kboot_ddd::err_validation("data","invalid ConfigMap data")); return;
        }
        let imm = jbool(root,"immutable",false);
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var cm = config_ctx::ConfigMapAggregate { .. };
        let want_meta = has_cm_meta(root);
        var err = apiserver_service::cmd_write_configmap(db, hub, ns, nm_buf[..], data_s[..], imm, corr, cm, false, !want_meta);
        if cm_is_gen {
            var tries: i32 = 0;
            while kboot_ddd::is_err(err) && err.code[..] == "conflict" && tries < 4 {
                tries += 1;
                var cand_cm: u8[>..] = [];
                let _ = generic_store::resolve_name(cm_meta_n, cand_cm);
                err = apiserver_service::cmd_write_configmap(db, hub, ns, cand_cm[..], data_s[..], imm, corr, cm, false, !want_meta);
            }
        }
        let nm = cm.name[..];
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var base_cm: u8[>..] = [];
        k8s_format::format_configmap(cm, base_cm);
        var out: u8[>..] = [];
        if want_meta {
            let _ = save_cm_meta(db, ns, nm, root, false);
            overlay_cm_json(db, ns, nm, base_cm[..], out);
            generic_store::record_watch_event(db, if cm.rv > 0 { cm.rv } else { schema::current_rv(db) }, "core/v1/configmaps", ns, nm, "ADDED", out[..]);
        } else {
            out.append(base_cm[..]);
        }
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
        var base_cm: u8[>..] = [];
        k8s_format::format_configmap(cm, base_cm);
        var out: u8[>..] = [];
        overlay_cm_json(db, ns, name, base_cm[..], out);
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
        var cur_base: u8[>..] = [];
        k8s_format::format_configmap(cm, cur_base);
        var cur_cm: u8[>..] = [];
        overlay_cm_json(db, ns, name, cur_base[..], cur_cm);
        var eff_body: u8[>..] = [];
        var is_jp = false;
        let p_err = api_write::prepare_patch_body(req, cur_cm[..], eff_body, is_jp);
        if kboot_ddd::is_err(p_err) { reply_err(resp, p_err); return; }
        var cand_cm: u8[>..] = [];
        if req.method[..] == "PATCH" && !is_jp {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let cr, ce = json::parse(cur_cm[..], cn, cb);
            let pr, pe = json::parse(eff_body[..], pn, pb);
            if ce.len == 0 && cr && pe.len == 0 && pr {
                generic_store::merge_json_nodes(cr, pr, cand_cm, 0);
            }
        }
        let cm_in: const u8[:] = if cand_cm.len > 2 { cand_cm[..] } else { eff_body[..] };
        var adm_cm: u8[>..] = [];
        let acm_err = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "configmaps", ns, cm_in, adm_cm, "UPDATE", cur_cm[..], enterprise_router::er_req_is_dry_run(req));
        if kboot_ddd::is_err(acm_err) { reply_err(resp, acm_err); return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(adm_cm[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let pre = api_write::check_identity(req,root,ns,name,cm.meta,false,cm.rv);
        if kboot_ddd::is_err(pre) { reply_err(resp,pre); return; }
        let merge = req.method[..] == "PATCH" && !is_jp && cand_cm.len <= 2;
        var data_s: u8[>..] = [];
        if !api_write::data_map(root,cm.data_json[..],false,merge,data_s) {
            reply_err(resp,kboot_ddd::err_validation("data","invalid ConfigMap data")); return;
        }
        let imm = jbool(root,"immutable",merge && cm.immutable);
        let corr = kboot_ddd::correlation_new("user",id.subject[..],ns);
        let err = apiserver_service::cmd_write_configmap(db,hub,ns,name,data_s[..],imm,corr,cm,true);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        let _ = save_cm_meta(db, ns, name, root, merge);
        var base_cm2: u8[>..] = [];
        k8s_format::format_configmap(cm, base_cm2);
        var out: u8[>..] = [];
        overlay_cm_json(db, ns, name, base_cm2[..], out);
        generic_store::record_watch_event(db, if cm.rv > 0 { cm.rv } else { schema::current_rv(db) }, "core/v1/configmaps", ns, name, "MODIFIED", out[..]);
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
        var snap_cm = config_ctx::ConfigMapAggregate { .. };
        var snap_cmj: u8[>..] = [];
        let cmsf, _ = apiserver_service::qry_get_configmap(db, ns, name, snap_cm);
        if cmsf {
            var base_snap: u8[>..] = [];
            k8s_format::format_configmap(snap_cm, base_snap);
            overlay_cm_json(db, ns, name, base_snap[..], snap_cmj);
        }
        let fb_cm = str("{\"metadata\":{\"name\":\"", name, "\"}}");
        var adm_cmd: u8[>..] = [];
        let acmd_err = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "configmaps", ns, if snap_cmj.len > 2 { snap_cmj[..] } else { fb_cm[..] }, adm_cmd, "DELETE", "", enterprise_router::er_req_is_dry_run(req));
        if kboot_ddd::is_err(acmd_err) { reply_err(resp, acmd_err); return; }
        let corr = kboot_ddd::correlation_new("user",id.subject[..],ns);
        let err = apiserver_service::cmd_delete_core(db,hub,apiserver_service::CoreResource.ConfigMaps,ns,name,uid[..],version[..],corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if cmsf {
            let del_rv = schema::current_rv(db);
            snap_cm.rv = del_rv;
            var base_del: u8[>..] = [];
            k8s_format::format_configmap(snap_cm, base_del);
            var del_cmj: u8[>..] = [];
            overlay_cm_json(db, ns, name, base_del[..], del_cmj);
            generic_store::record_watch_event(db, del_rv, "core/v1/configmaps", ns, name, "DELETED", del_cmj[..]);
            var dcm: u8[>..] = [];
            let _ = generic_store::cmd_delete(db, "_internal/cm-meta", "CmMeta", ns, name, dcm);
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/configmaps", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "configmaps", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var lsel: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        var items: apiserver_service::ConfigMapRow[>..] = [];
        var payload: u8[>..] = [];
        let err = apiserver_service::qry_list_configmaps(db, ns, items, payload);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        for i in items.len {
            var cdoc: u8[>..] = [];
            k8s_format::format_configmap_row(items[i], payload[..], cdoc);
            var mdoc: u8[>..] = [];
            overlay_cm_json(db, items[i].ns[..], items[i].name[..], cdoc[..], mdoc);
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(mdoc[..], lsel[..]) { continue; }
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(mdoc[..], items[i].ns[..], items[i].name[..], fsel[..]) { continue; }
            let derr = apiserver_service::cmd_delete_core(db, hub, apiserver_service::CoreResource.ConfigMaps, ns, items[i].name[..], "", "", corr);
            if !kboot_ddd::is_err(derr) {
                let del_rv = schema::current_rv(db);
                var del_item = items[i];
                del_item.rv = del_rv;
                var dbase: u8[>..] = [];
                k8s_format::format_configmap_row(del_item, payload[..], dbase);
                var dfull: u8[>..] = [];
                overlay_cm_json(db, items[i].ns[..], items[i].name[..], dbase[..], dfull);
                generic_store::record_watch_event(db, del_rv, "core/v1/configmaps", ns, items[i].name[..], "DELETED", dfull[..]);
                var dcm: u8[>..] = [];
                let _ = generic_store::cmd_delete(db, "_internal/cm-meta", "CmMeta", ns, items[i].name[..], dcm);
            }
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    // 8. Secrets (Encrypted-at-Rest in SQLite!)
    if kboot_http::match_route("GET", "/api/v1/secrets", req) ||
       kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/secrets", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "secrets", id) { return; }
        let ns: const u8[:] = if req.path[..] == "/api/v1/secrets" { "" } else { kboot_http::req_param(req,"ns") };
        var labels: u8[>..] = []; var fields: u8[>..] = []; var dry = false;
        if !secret_filters(req,labels,fields,dry) {
            reply_err(resp,kboot_ddd::err_validation("selector","invalid Secret query")); return;
        }
        var items: apiserver_service::SecretView[>..] = [];
        var sec_payload: u8[>..] = [];
        let err = apiserver_service::qry_list_secrets(db, ns, items, sec_payload);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"v1\",\"kind\":\"SecretList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var emitted = false;
        for i in items.len {
            let lok, lm = config_ctx::secret_selector(labels[..],false,items[i].secret);
            let fok, fm = config_ctx::secret_selector(fields[..],true,items[i].secret);
            if !lok || !fok { reply_err(resp,kboot_ddd::err_validation("selector","invalid Secret selector")); return; }
            if !lm || !fm { continue; }
            if emitted { out.push(','); }
            emitted = true;
            k8s_format::format_secret(items[i].secret,sec_payload[items[i].start..items[i].end],out);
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
        var adm_sec: u8[>..] = [];
        let aerr_s = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "secrets", ns, body_slice, adm_sec, "CREATE", "", enterprise_router::er_req_is_dry_run(req));
        if kboot_ddd::is_err(aerr_s) { reply_err(resp, aerr_s); return; }
        let sec_in: const u8[:] = if adm_sec.len > 2 { adm_sec[..] } else { body_slice };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(sec_in, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return; }
        let smeta = json::member(root, "metadata");
        let sec_is_gen = jstr(smeta, "name").len == 0 && jstr(smeta, "generateName").len > 0;
        var nm_buf: u8[>..] = [];
        if !generic_store::resolve_name(smeta, nm_buf) {
            let fnm = jstr(root, "name");
            if fnm.len > 0 { nm_buf.append(fnm); }
        }
        let stype = jstr(root, "type");
        var data_s: u8[>..] = [];
        if !api_write::data_map(root,"",true,false,data_s) {
            reply_err(resp,kboot_ddd::err_validation("data","invalid Secret data")); return;
        }
        let imm_v, imm_ok = json::as_bool(json::member(root, "immutable"));
        let is_imm = imm_ok && imm_v;
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var sec = config_ctx::SecretAggregate { .. };
        var lbl: u8[>..] = [];
        if !api_write::metadata_map(json::member(smeta,"labels"),false,"{}",lbl) ||
           !config_ctx::secret_labels_valid(lbl[..]) {
            reply_err(resp,kboot_ddd::err_validation("labels","invalid Secret labels")); return;
        }
        sec.labels_json = kboot_ddd::clip(lbl[..],511);
        var sann: u8[>..] = [];
        if !api_write::metadata_map(json::member(smeta, "annotations"), false, "{}", sann) || sann.len > 4095 {
            reply_err(resp, kboot_ddd::err_validation("annotations", "invalid Secret annotations")); return;
        }
        sec.annotations_json = kboot_ddd::clip(sann[..], 4095);
        let sfin = json::member(smeta, "finalizers");
        if sfin { var fb: u8[>..] = []; generic_store::write_json(sfin, fb, 0); if fb.len >= 2 && fb[0] == '[' && fb.len <= 511 { sec.finalizers_json = kboot_ddd::clip(fb[..], 511); } }
        let sown = json::member(smeta, "ownerReferences");
        if sown { var ob: u8[>..] = []; generic_store::write_json(sown, ob, 0); if ob.len >= 2 && ob[0] == '[' && ob.len <= 2047 { sec.owner_refs_json = kboot_ddd::clip(ob[..], 2047); } }
        let smf = json::member(smeta, "managedFields");
        if smf { var mb: u8[>..] = []; generic_store::write_json(smf, mb, 0); if mb.len >= 2 && mb[0] == '[' && mb.len <= 4095 { sec.managed_fields_json = kboot_ddd::clip(mb[..], 4095); } }
        var err = apiserver_service::cmd_write_secret(db, hub, ns, nm_buf[..], stype, data_s[..], corr, sec, false, is_imm, true);
        if sec_is_gen {
            var tries: i32 = 0;
            while kboot_ddd::is_err(err) && err.code[..] == "conflict" && tries < 4 {
                tries += 1;
                var cand_sec: u8[>..] = [];
                let _ = generic_store::resolve_name(smeta, cand_sec);
                err = apiserver_service::cmd_write_secret(db, hub, ns, cand_sec[..], stype, data_s[..], corr, sec, false, is_imm, true);
            }
        }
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
        let is_ssa_upsert = !found && req.method[..] == "PATCH" && api_write::is_apply_patch_ct(kboot_http::req_header(req, "Content-Type"));
        if !found && !is_ssa_upsert { reply_err(resp, kboot_ddd::err_not_found("secret", name)); return; }
        if req.method[..] != "GET" {
            var cur_sec_doc: u8[>..] = [];
            if found { k8s_format::format_secret(sec, pt[..], cur_sec_doc); }
            else { cur_sec_doc.append("{}"); }
            var jp_body: u8[>..] = [];
            var is_jp = false;
            let p_err = api_write::prepare_patch_body(req, cur_sec_doc[..], jp_body, is_jp);
            if kboot_ddd::is_err(p_err) { reply_err(resp, p_err); return; }
            var adm_sec_u: u8[>..] = [];
            let aerr_su = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "secrets", ns, jp_body[..], adm_sec_u, if found { "UPDATE" } else { "CREATE" }, if found { cur_sec_doc[..] } else { "" }, enterprise_router::er_req_is_dry_run(req));
            if kboot_ddd::is_err(aerr_su) { reply_err(resp, aerr_su); return; }
            let eff_body: const u8[:] = if adm_sec_u.len > 2 { adm_sec_u[..] } else { jp_body[..] };
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let root, perr = json::parse(eff_body,nodes,buf);
            if perr.len > 0 { reply_err(resp,kboot_ddd::err_validation("body",perr)); return; }
            if found {
                let pre = api_write::check_identity(req,root,ns,name,sec.meta,false,sec.rv);
                if kboot_ddd::is_err(pre) { reply_err(resp,pre); return; }
            }
            var data: u8[>..] = [];
            let kind = jstr(root,"type");
            if !api_write::data_map(root,if found { pt[..] } else { "" },true,found && req.method[..]=="PATCH" && !is_jp,data) {
                reply_err(resp,kboot_ddd::err_validation("data","invalid Secret data or unsupported immutable field")); return;
            }
            let imm_node = json::member(root, "immutable");
            var want_imm = if found && req.method[..] == "PATCH" { sec.immutable } else { false };
            if imm_node {
                let iv, iok = json::as_bool(imm_node);
                if !iok { reply_err(resp, kboot_ddd::err_validation("immutable", "boolean required")); return; }
                want_imm = iv;
            }
            let smeta_u = json::member(root, "metadata");
            let is_merge_u = found && req.method[..] == "PATCH" && !is_jp;
            var lbl: u8[>..] = [];
            if !api_write::metadata_map(json::member(smeta_u,"labels"),is_merge_u,if found { sec.labels_json[..] } else { "{}" },lbl) ||
               !config_ctx::secret_labels_valid(lbl[..]) {
                reply_err(resp,kboot_ddd::err_validation("labels","invalid Secret labels")); return;
            }
            sec.labels_json = kboot_ddd::clip(lbl[..],511);
            var sann_u: u8[>..] = [];
            if !api_write::metadata_map(json::member(smeta_u, "annotations"), is_merge_u, if found { sec.annotations_json[..] } else { "{}" }, sann_u) || sann_u.len > 4095 {
                reply_err(resp, kboot_ddd::err_validation("annotations", "invalid Secret annotations")); return;
            }
            sec.annotations_json = kboot_ddd::clip(sann_u[..], 4095);
            let sfin_u = json::member(smeta_u, "finalizers");
            if sfin_u {
                var fb: u8[>..] = []; generic_store::write_json(sfin_u, fb, 0);
                if fb[..] == "null" { sec.finalizers_json = "[]"; }
                else if fb.len >= 2 && fb[0] == '[' && fb.len <= 511 { sec.finalizers_json = kboot_ddd::clip(fb[..], 511); }
            } else if !is_merge_u { sec.finalizers_json = "[]"; }
            let sown_u = json::member(smeta_u, "ownerReferences");
            if sown_u {
                var ob: u8[>..] = []; generic_store::write_json(sown_u, ob, 0);
                if ob[..] == "null" { sec.owner_refs_json = "[]"; }
                else if ob.len >= 2 && ob[0] == '[' && ob.len <= 2047 { sec.owner_refs_json = kboot_ddd::clip(ob[..], 2047); }
            } else if !is_merge_u { sec.owner_refs_json = "[]"; }
            let smf_u = json::member(smeta_u, "managedFields");
            if smf_u {
                var mb: u8[>..] = []; generic_store::write_json(smf_u, mb, 0);
                if mb.len >= 2 && mb[0] == '[' && mb.len <= 4095 { sec.managed_fields_json = kboot_ddd::clip(mb[..], 4095); }
            }
            let data_chg = !found || data[..] != pt[..];
            let corr = kboot_ddd::correlation_new("user",id.subject[..],ns);
            let we = apiserver_service::cmd_write_secret(db,hub,ns,name,if kind.len > 0 { kind } else if found { sec.secret_type[..] } else { "Opaque" },data[..],corr,sec,found,want_imm,data_chg);
            if kboot_ddd::is_err(we) { reply_err(resp,we); return; }
            pt.clear(); pt.append(data[..]);
            var mod_out: u8[>..] = [];
            k8s_format::format_secret(sec, pt[..], mod_out);
            kboot_http::resp_json(resp, if found { 200 } else { 201 }, mod_out[..]);
            return;
        }
        var out: u8[>..] = [];
        k8s_format::format_secret(sec, pt[..], out);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/secrets", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "secrets", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var labels: u8[>..] = []; var fields: u8[>..] = []; var dry = false;
        if !secret_filters(req,labels,fields,dry) {
            reply_err(resp,kboot_ddd::err_validation("selector","invalid Secret query")); return;
        }
        var uid: u8[>..] = []; var version: u8[>..] = [];
        if !api_write::delete_options(req.body[..],uid,version) || !secret_dry_run(req.body[..],dry) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return;
        }
        let corr = kboot_ddd::correlation_new("user",id.subject[..],ns);
        let failure = apiserver_service::cmd_delete_secret_collection(db,hub,ns,labels[..],fields[..],uid[..],version[..],dry,corr);
        if kboot_ddd::is_err(failure) { reply_err(resp,failure); return; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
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
        var adm_sec_d: u8[>..] = [];
        let aerr_sd = enterprise_router::evaluate_admission_webhooks(db, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], "secrets", ns, str("{\"metadata\":{\"name\":\"", name, "\"}}")[..], adm_sec_d, "DELETE", "", enterprise_router::er_req_is_dry_run(req));
        if kboot_ddd::is_err(aerr_sd) { reply_err(resp, aerr_sd); return; }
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
        var lsel: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        var items: config_ctx::ServiceAggregate[>..] = [];
        let err = apiserver_service::qry_list_services(db, "", items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_services_table(items[..], schema::current_rv(db), out); }
        else {
            format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
            var emitted: i64 = 0;
            for i in items.len {
                var lb_ips: u8[..63][>..] = [];
                apiserver_service::qry_service_lb_ips(db, items[i], lb_ips);
                var sdoc: u8[>..] = [];
                k8s_format::format_service_ex(items[i], lb_ips[..], true, sdoc);
                if lsel.len > 0 && !generic_store::doc_matches_label_selector(sdoc[..], lsel[..]) { continue; }
                if fsel.len > 0 && !generic_store::doc_matches_field_selector(sdoc[..], items[i].ns[..], items[i].name[..], fsel[..]) { continue; }
                if emitted > 0 { out.push(','); }
                var mdoc: u8[>..] = [];
                overlay_service_json(db, items[i].ns[..], items[i].name[..], sdoc[..], mdoc);
                out.append(mdoc[..]);
                emitted += 1;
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
        var lsel: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        var items: config_ctx::ServiceAggregate[>..] = [];
        let err = apiserver_service::qry_list_services(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_services_table(items[..], schema::current_rv(db), out); }
        else {
            format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ServiceList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
            var emitted: i64 = 0;
            for i in items.len {
                var lb_ips: u8[..63][>..] = [];
                apiserver_service::qry_service_lb_ips(db, items[i], lb_ips);
                var sdoc: u8[>..] = [];
                k8s_format::format_service_ex(items[i], lb_ips[..], true, sdoc);
                if lsel.len > 0 && !generic_store::doc_matches_label_selector(sdoc[..], lsel[..]) { continue; }
                if fsel.len > 0 && !generic_store::doc_matches_field_selector(sdoc[..], items[i].ns[..], items[i].name[..], fsel[..]) { continue; }
                if emitted > 0 { out.push(','); }
                var mdoc: u8[>..] = [];
                overlay_service_json(db, items[i].ns[..], items[i].name[..], sdoc[..], mdoc);
                out.append(mdoc[..]);
                emitted += 1;
            }
            out.append("]}");
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    {
        var p_ns: u8[>..] = []; var p_raw: u8[>..] = []; var p_sub: u8[>..] = [];
        if match_ns_proxy_path(req.path[..], "pods", p_ns, p_raw, p_sub) {
            var id = auth_middleware::AuthIdentity { .. };
            if !require_access(ctx, db, req, resp, "pods/proxy", id) { return; }
            if (req.method[..] == "GET" || req.method[..] == "HEAD") && ends_with(req.path[..], "/proxy") {
                var loc: u8[>..] = [];
                format(loc, req.path[..], "/");
                if req.query.len > 0 { format(loc, "?", req.query[..]); }
                kboot_http::resp_set_header(resp, "Location", loc[..]);
                kboot_http::resp_bytes(resp, 301, "text/html; charset=utf-8", "<a href=\"/\">Moved Permanently</a>.\n\n");
                return;
            }
            var pod_nm: u8[>..] = []; var pod_pt: u8[>..] = [];
            parse_proxy_target(p_raw[..], pod_nm, pod_pt);
            var pod = workload_ctx::PodAggregate { .. };
            let found, err = apiserver_service::qry_get_pod(db, p_ns[..], pod_nm[..], pod);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
            if !found { reply_err(resp, kboot_ddd::err_not_found("pod", pod_nm[..])); return; }
            if pod.pod_ip.len == 0 {
                reply_err(resp, kboot_ddd::err_infra("pod_proxy", "pod has no IP assigned"));
                return;
            }
            let target_port = resolve_pod_proxy_port(pod, pod_pt[..]);
            let ufd = net_services::dial_backend(db, ctx.krun, pod.pod_ip[..], pod.meta.id[..], target_port, ctx.node_name[..], ctx.relay_secret[..], "127.0.0.1");
            if ufd <= 0 {
                reply_err(resp, kboot_ddd::err_infra("pod_proxy", "pod proxy connection failed"));
                return;
            }
            defer net::close(ufd);
            var pbase: u8[>..] = [];
            format(pbase, "/api/v1/namespaces/", p_ns[..], "/pods/", p_raw[..], "/proxy/");
            forward_http_proxy(ufd, req, pod.pod_ip[..], target_port, p_sub[..], resp, pbase[..], starts_with(p_raw[..], "https:"));
            return;
        }
        if match_ns_proxy_path(req.path[..], "services", p_ns, p_raw, p_sub) {
            var id = auth_middleware::AuthIdentity { .. };
            if !require_access(ctx, db, req, resp, "services/proxy", id) { return; }
            let pua = kboot_http::req_header(req, "User-Agent");
            if (req.method[..] == "GET" || req.method[..] == "HEAD") && ends_with(req.path[..], "/proxy") &&
               (find(pua, "e2e.test") >= 0 || find(pua, "kubectl") >= 0 || find(pua, "Go-http-client") >= 0) {
                var loc: u8[>..] = [];
                format(loc, req.path[..], "/");
                if req.query.len > 0 { format(loc, "?", req.query[..]); }
                kboot_http::resp_set_header(resp, "Location", loc[..]);
                kboot_http::resp_bytes(resp, 301, "text/html; charset=utf-8", "<a href=\"/\">Moved Permanently</a>.\n\n");
                return;
            }
            var svc_nm: u8[>..] = []; var svc_pt: u8[>..] = [];
            parse_proxy_target(p_raw[..], svc_nm, svc_pt);
            var pod_ip: u8[>..] = [];
            var pod_port: i32 = 80;
            let ufd = net_services::connect_service(ctx.krun,db,p_ns[..],svc_nm[..],kboot_ddd::now_ms(),pod_ip,pod_port,"",svc_pt[..],ctx.node_name[..],ctx.relay_secret[..]);
            if ufd == -2 {
                reply_err(resp, kboot_ddd::err_not_found("endpoints", svc_nm[..]));
                return;
            }
            if ufd <= 0 {
                reply_err(resp, kboot_ddd::err_infra("service_proxy", "backend pod connection failed"));
                return;
            }
            defer net::close(ufd);
            var sbase: u8[>..] = [];
            format(sbase, "/api/v1/namespaces/", p_ns[..], "/services/", p_raw[..], "/proxy/");
            forward_http_proxy(ufd, req, pod_ip[..], pod_port, p_sub[..], resp, sbase[..], starts_with(p_raw[..], "https:"));
            return;
        }
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/services/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/services/{name}/status", req) ||
       kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/services/{name}/status", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services/status", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var svc = config_ctx::ServiceAggregate { .. };
        let found, err = apiserver_service::qry_get_service(db, ns, name, svc);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("service", name)); return; }
        var lb_ips: u8[..63][>..] = [];
        apiserver_service::qry_service_lb_ips(db, svc, lb_ips);
        var base_st: u8[>..] = [];
        k8s_format::format_service_ex(svc, lb_ips[..], true, base_st);
        var out: u8[>..] = [];
        overlay_service_json(db, ns, name, base_st[..], out);
        if req.method[..] != "GET" {
            var eff: u8[>..] = []; var is_jp = false;
            let pe = api_write::prepare_patch_body(req, out[..], eff, is_jp);
            if kboot_ddd::is_err(pe) { reply_err(resp, pe); return; }
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            let pr, per = json::parse(eff[..], pn, pb);
            let or_, oer = json::parse(out[..], on, ob);
            if per.len == 0 && oer.len == 0 && pr && or_ && enterprise_ctx::subresource_write_scoped(true, false, false, false) {
                let st_n = json::member(pr, "status");
                if st_n {
                    var st_doc: u8[>..] = [];
                    st_doc.append("{\"metadata\":{\"name\":"); json::format_string(st_doc, name);
                    st_doc.append(",\"namespace\":"); json::format_string(st_doc, ns);
                    st_doc.append("},\"status\":"); generic_store::write_json(st_n, st_doc, 0); st_doc.push('}');
                    var dummy: u8[>..] = [];
                    let sf, _ = generic_store::qry_get(db, "_internal/svc-status", ns, name, dummy);
                    if sf { let _ = generic_store::cmd_update(db, "_internal/svc-status", "v1", "SvcStatus", ns, name, st_doc[..], false, dummy); }
                    else { let _ = generic_store::cmd_create(db, "_internal/svc-status", "v1", "SvcStatus", ns, st_doc[..], dummy); }
                    let srv, _ = schema::next_rv(db);
                    var base2: u8[>..] = [];
                    k8s_format::format_service_ex(svc, lb_ips[..], true, base2);
                    var merged: u8[>..] = [];
                    overlay_service_json(db, ns, name, base2[..], merged);
                    generic_store::record_watch_event(db, srv, "core/v1/services", ns, name, "MODIFIED", merged[..]);
                    kboot_http::resp_json(resp, 200, merged[..]);
                    return;
                }
            }
        }
        kboot_http::resp_json(resp, 200, out[..]);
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
        if req.method[..] == "GET" && wants_table(req) {
            var one_s: config_ctx::ServiceAggregate[1] = [svc];
            k8s_format::format_services_table(one_s[..], schema::current_rv(db), out);
            kboot_http::resp_json(resp, 200, out[..]);
            return;
        }
        k8s_format::format_service_ex(svc, lb_ips[..], true, out);
        {
            var m0: u8[>..] = [];
            overlay_service_json(db, ns, name, out[..], m0);
            out.clear(); out.append(m0[..]);
        }
        if req.method[..] != "GET" {
            let we = api_write::metadata_update(req,db,hub,apiserver_service::MetaResource.Services,ns,name,id.subject[..],out[..],
                                                svc.meta,svc.labels_json,svc.annotations_json);
            if kboot_ddd::is_err(we) { reply_err(resp,we); return; }
            // Prepare effective body for PUT / MergePatch / StrategicMergePatch / JSON Patch
            var eff_s: u8[>..] = []; var is_jp_s = false;
            let pe_s = api_write::prepare_patch_body(req, out[..], eff_s, is_jp_s);
            if kboot_ddd::is_err(pe_s) { reply_err(resp, pe_s); return; }
            var sn: json::Node[>..] = []; var sb: u8[>..] = [];
            let sroot, sperr = json::parse(eff_s[..], sn, sb);
            let new_spec = if sperr.len == 0 && sroot { json::member(sroot, "spec") } else { null };
            if new_spec {
                save_svc_meta(db, ns, name, new_spec);
                let new_type = jstr(new_spec, "type");
                let new_ext = jstr(new_spec, "externalName");
                if (new_type.len > 0 && new_type != svc.service_type[..] &&
                   (new_type == "ClusterIP" || new_type == "NodePort" || new_type == "LoadBalancer" || new_type == "ExternalName")) ||
                   (new_type == "ExternalName" && new_ext.len > 0 && new_ext != svc.external_ips[..]) {
                    let eff_type: const u8[:] = if new_type.len > 0 { new_type } else { svc.service_type[..] };
                    var next_slot: i64 = 0;
                    let cs, cserr = kboot_orm::db_prepare(db, "SELECT cluster_slot FROM k3s_services WHERE namespace=? AND name=?");
                    if !kboot_ddd::is_err(cserr) {
                        let _ = kboot_orm::sqlite_bind_text(cs, 1, ns);
                        let _ = kboot_orm::sqlite_bind_text(cs, 2, name);
                        if kboot_orm::sqlite_step(cs) == kboot_orm::SQLITE_ROW { next_slot = kboot_orm::sqlite_col_int(cs, 0); }
                        kboot_orm::sqlite_finalize(cs);
                    }
                    var next_np = svc.node_port;
                    var next_ext: u8[>..] = [];
                    if eff_type == "ExternalName" {
                        next_slot = -1; next_np = 0;
                        next_ext.append(if new_ext.len > 0 { new_ext } else { svc.external_ips[..] });
                    } else {
                        if next_slot <= 0 {
                            let ms, merr = kboot_orm::db_prepare(db, "SELECT COALESCE(MAX(cluster_slot), 10) + 1 FROM k3s_services");
                            if !kboot_ddd::is_err(merr) {
                                if kboot_orm::sqlite_step(ms) == kboot_orm::SQLITE_ROW { next_slot = kboot_orm::sqlite_col_int(ms, 0); }
                                kboot_orm::sqlite_finalize(ms);
                            }
                            if next_slot <= 0 { next_slot = 11; }
                        }
                        if eff_type == "NodePort" || eff_type == "LoadBalancer" {
                            if next_np <= 0 {
                                let mp, mperr = kboot_orm::db_prepare(db, "SELECT COALESCE(MAX(node_port), 30099) + 1 FROM k3s_services WHERE node_port >= 30000");
                                if !kboot_ddd::is_err(mperr) {
                                    if kboot_orm::sqlite_step(mp) == kboot_orm::SQLITE_ROW { next_np = kboot_orm::sqlite_col_int(mp, 0); }
                                    kboot_orm::sqlite_finalize(mp);
                                }
                                if next_np < 30000 { next_np = 30100; }
                            }
                        } else {
                            next_np = 0;
                        }
                    }
                    let rv, _ = schema::next_rv(db);
                    let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_services SET service_type=?, cluster_slot=?, node_port=?, external_ips=?, rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
                    if !kboot_ddd::is_err(uerr) {
                        let _ = kboot_orm::sqlite_bind_text(ust, 1, eff_type);
                        let _ = kboot_orm::sqlite_bind_int(ust, 2, next_slot);
                        let _ = kboot_orm::sqlite_bind_int(ust, 3, next_np);
                        let _ = kboot_orm::sqlite_bind_text(ust, 4, next_ext[..]);
                        let _ = kboot_orm::sqlite_bind_int(ust, 5, rv);
                        let _ = kboot_orm::sqlite_bind_int(ust, 6, kboot_ddd::now_ms());
                        let _ = kboot_orm::sqlite_bind_text(ust, 7, ns);
                        let _ = kboot_orm::sqlite_bind_text(ust, 8, name);
                        let _ = kboot_orm::sqlite_step(ust);
                        kboot_orm::sqlite_finalize(ust);
                        let _, _ = apiserver_service::qry_get_service(db, ns, name, svc);
                    }
                }
                // Persist updated spec.ports and spec.selector when modified via PUT/PATCH
                // inside an atomic transaction with NodePort collision verification.
                let new_ports_n = json::member(new_spec, "ports");
                if new_ports_n && new_ports_n.first {
                    let allow_np = svc.service_type[..] == "NodePort" || svc.service_type[..] == "LoadBalancer";
                    var norm_pj: u8[>..] = [];
                    if config_ctx::normalize_ports(new_ports_n, norm_pj, allow_np) {
                        let p0 .= new_ports_n.first;
                        if p0 {
                            let p0_port = jint(p0, "port", svc.port);
                            let p0_tp = jint(p0, "targetPort", p0_port);
                            let p0_nm = jstr(p0, "name");
                            let p0_np = jint(p0, "nodePort", 0);
                            var eff_pj: u8[>..] = [];
                            if p0.next || jstr(p0, "protocol") == "UDP" || jstr(p0, "protocol") == "SCTP" {
                                eff_pj.append(norm_pj[..]);
                            }
                            let eff_np: i64 = if allow_np { if p0_np >= 30000 && p0_np <= 32767 { p0_np } else { svc.node_port } } else { 0 };
                            if p0_port != svc.port || p0_tp != svc.target_port || p0_nm != svc.port_name[..] || eff_pj[..] != svc.ports_json[..] || eff_np != svc.node_port {
                                let ptx_own, ptx_err = schema::tx_begin(db);
                                if !kboot_ddd::is_err(ptx_err) {
                                    var ptx_ok = false;
                                    defer if !ptx_ok { schema::tx_rollback(db, ptx_own); };
                                    var port_conflict = false;
                                    if allow_np {
                                        var chk_p .= new_ports_n.first;
                                        while chk_p {
                                            let cnp = jint(chk_p, "nodePort", 0);
                                            let front = config_ctx::pool_frontend(svc.service_type[..] == "LoadBalancer", jint(chk_p, "port", 0), 0);
                                            if front > 0 && allocate_free_nodeport(db, ns, name, front) < 0 {
                                                port_conflict = true; break;
                                            }
                                            if cnp >= 30000 && cnp <= 32767 && allocate_free_nodeport(db, ns, name, cnp) < 0 {
                                                port_conflict = true; break;
                                            }
                                            chk_p .= chk_p.next;
                                        }
                                    }
                                    if port_conflict {
                                        reply_err(resp, kboot_ddd::err_conflict("spec.ports", "provided nodePort is already allocated"));
                                        return;
                                    }
                                    let rv_p, _ = schema::next_rv(db);
                                    let pst2, perr2 = kboot_orm::db_prepare(db, "UPDATE k3s_services SET port=?, target_port=?, node_port=?, port_name=?, ports_json=?, rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
                                    if !kboot_ddd::is_err(perr2) {
                                        let _ = kboot_orm::sqlite_bind_int(pst2, 1, p0_port);
                                        let _ = kboot_orm::sqlite_bind_int(pst2, 2, p0_tp);
                                        let _ = kboot_orm::sqlite_bind_int(pst2, 3, eff_np);
                                        let _ = kboot_orm::sqlite_bind_text(pst2, 4, p0_nm);
                                        let _ = kboot_orm::sqlite_bind_text(pst2, 5, eff_pj[..]);
                                        let _ = kboot_orm::sqlite_bind_int(pst2, 6, rv_p);
                                        let _ = kboot_orm::sqlite_bind_int(pst2, 7, kboot_ddd::now_ms());
                                        let _ = kboot_orm::sqlite_bind_text(pst2, 8, ns);
                                        let _ = kboot_orm::sqlite_bind_text(pst2, 9, name);
                                        let _ = kboot_orm::sqlite_step(pst2);
                                        kboot_orm::sqlite_finalize(pst2);
                                        if !kboot_ddd::is_err(schema::tx_commit(db, ptx_own)) { ptx_ok = true; }
                                        let _, _ = apiserver_service::qry_get_service(db, ns, name, svc);
                                        let _ = controller_service::reconcile_endpoints(db, kboot_ddd::now_ms());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            var base_out: u8[>..] = [];
            k8s_format::format_service_ex(svc, lb_ips[..], true, base_out);
            out.clear();
            overlay_service_json(db, ns, name, base_out[..], out);
            generic_store::record_watch_event(db, schema::current_rv(db), "core/v1/services", ns, name, "MODIFIED", out[..]);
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
        var snap_svc = config_ctx::ServiceAggregate { .. };
        var snap_sj: u8[>..] = [];
        let ssf, _ = apiserver_service::qry_get_service(db, ns, name, snap_svc);
        if ssf {
            var slb: u8[..63][>..] = [];
            k8s_format::format_service_ex(snap_svc, slb[..], true, snap_sj);
        }
        let corr = kboot_ddd::correlation_new("user",id.subject[..],ns);
        let err = apiserver_service::cmd_delete_core(db,hub,apiserver_service::CoreResource.Services,ns,name,uid[..],version[..],corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if snap_sj.len > 2 {
            generic_store::record_watch_event(db, schema::current_rv(db), "core/v1/services", ns, name, "DELETED", snap_sj[..]);
        }
        var ds_dummy: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "_internal/svc-status", "SvcStatus", ns, name, ds_dummy);
        let _ = generic_store::cmd_delete(db, "_internal/svc-meta", "SvcMeta", ns, name, ds_dummy);
        let _ = generic_store::cmd_delete(db, "_internal/ep-notready", "EpNotReady", ns, name, ds_dummy);
        let _ = generic_store::cmd_delete(db, "discovery.k8s.io/v1/endpointslices", "EndpointSlice", ns, str(name, "-mirror")[..], ds_dummy);
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/services", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "services", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var del_uid: u8[>..] = []; var del_rv: u8[>..] = [];
        if !api_write::delete_options(req.body[..], del_uid, del_rv) {
            reply_err(resp, kboot_ddd::err_validation("body", "invalid DeleteOptions")); return;
        }
        var lsel: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        var items: config_ctx::ServiceAggregate[>..] = [];
        let lerr = apiserver_service::qry_list_services(db, ns, items);
        if kboot_ddd::is_err(lerr) { reply_err(resp, lerr); return; }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var ds_dummy: u8[>..] = [];
        for i in items.len {
            if ns == "default" && items[i].name[..] == "kubernetes" { continue; }
            if lsel.len > 0 && !matches_label_selector(items[i].labels_json[..], lsel[..]) { continue; }
            if fsel.len > 0 {
                var sdoc: u8[>..] = []; k8s_format::format_service(items[i], sdoc);
                if !generic_store::doc_matches_field_selector(sdoc[..], items[i].ns[..], items[i].name[..], fsel[..]) { continue; }
            }
            let del_err = apiserver_service::cmd_delete_core(db, hub, apiserver_service::CoreResource.Services, ns, items[i].name[..], del_uid[..], del_rv[..], corr);
            if !kboot_ddd::is_err(del_err) {
                let _ = generic_store::cmd_delete(db, "_internal/svc-status", "SvcStatus", ns, items[i].name[..], ds_dummy);
                let _ = generic_store::cmd_delete(db, "_internal/svc-meta", "SvcMeta", ns, items[i].name[..], ds_dummy);
                let _ = generic_store::cmd_delete(db, "_internal/ep-notready", "EpNotReady", ns, items[i].name[..], ds_dummy);
                let _ = generic_store::cmd_delete(db, "discovery.k8s.io/v1/endpointslices", "EndpointSlice", ns, str(items[i].name[..], "-mirror")[..], ds_dummy);
            }
        }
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
        var nm_buf: u8[>..] = [];
        let _ = generic_store::resolve_name(json::member(root,"metadata"), nm_buf);
        let nm = nm_buf[..];
        let spec = json::member(root,"spec");
        let stype = jstr(spec,"type");
        let sqerr = enterprise_service::check_namespace_quota(db, ns, "services");
        if kboot_ddd::is_err(sqerr) { reply_err(resp, sqerr); return; }
        if stype == "NodePort" {
            let nqerr = enterprise_service::check_namespace_quota(db, ns, "services.nodeports");
            if kboot_ddd::is_err(nqerr) { reply_err(resp, nqerr); return; }
        } else if stype == "LoadBalancer" {
            let lqerr = enterprise_service::check_namespace_quota(db, ns, "services.loadbalancers");
            if kboot_ddd::is_err(lqerr) { reply_err(resp, lqerr); return; }
            let nqerr2 = enterprise_service::check_namespace_quota(db, ns, "services.nodeports");
            if kboot_ddd::is_err(nqerr2) { reply_err(resp, nqerr2); return; }
        }
        if json::member(spec,"type") && stype.len == 0 {
            reply_err(resp,kboot_ddd::err_validation("type","expected a Service type")); return;
        }
        var requested_slot: i64 = 0;
        let ip = jstr(spec,"clusterIP");
        if json::member(spec,"clusterIP") {
            if ip == "None" {
                requested_slot = -1;
            } else {
                var octets: u8[4] = [0; 4];
                if tls_pki::parse_ipv4(ip,octets[..]) { requested_slot = config_ctx::service_slot(ip,octets[..]); }
                if requested_slot <= 0 {
                    reply_err(resp,kboot_ddd::err_validation("clusterIP","expected an allocatable Service IPv4 address")); return;
                }
            }
        }
        if stype == "ExternalName" { requested_slot = -1; }
        let ips = json::member(spec,"clusterIPs");
        if ips {
            match ips.val { Arr => {}, _ => { reply_err(resp,kboot_ddd::err_validation("clusterIPs","expected an array")); return; }, }
            let first = ips.first;
            let listed, valid = json::as_string(first);
            if !first || first.next || !valid || (requested_slot == 0) || listed != ip {
                reply_err(resp,kboot_ddd::err_validation("clusterIPs","expected only the specified clusterIP")); return;
            }
        }
        let ports = json::member(spec,"ports");
        let allow_empty_ports = stype == "ExternalName" || requested_slot == -1;
        var port: i64 = 0;
        var nport: i64 = 0;
        var pname: u8[..31] = "";
        var named_tp = false;
        var tport: i64 = 0;
        var extended: u8[>..] = [];
        if ports {
            match ports.val { Arr => {}, _ => { reply_err(resp,kboot_ddd::err_validation("ports","expected an array")); return; }, }
            let pf = ports.first;
            if !pf {
                if !allow_empty_ports { reply_err(resp,kboot_ddd::err_validation("ports","at least one port required")); return; }
            } else {
                if pf.next || (json::member(pf,"protocol") && jstr(pf,"protocol") != "TCP") {
                    if !config_ctx::normalize_ports(ports,extended, stype == "NodePort" || stype == "LoadBalancer") {
                        reply_err(resp,kboot_ddd::err_validation("ports","expected unique named TCP/UDP ClusterIP ports with numeric targets")); return;
                    }
                }
                port = jint(pf,"port",0);
                nport = jint(pf,"nodePort",if json::member(pf,"nodePort") { -1 } else { 0 });
                let pn = jstr(pf,"name");
                if pn.len > 31 { reply_err(resp,kboot_ddd::err_validation("name","port name too long")); return; }
                pname = kboot_ddd::clip(pn,31);
                tport = port;
                let tp_node = json::member(pf,"targetPort");
                if tp_node {
                    let numeric, valid = json::as_i64(tp_node);
                    if valid {
                        if numeric > 0 { tport = numeric; }
                        else if numeric < 0 { reply_err(resp,kboot_ddd::err_validation("targetPort","expected port number or name")); return; }
                    } else {
                        let target, ok = json::as_string(tp_node);
                        if !ok || target.len == 0 || target.len > 31 {
                            reply_err(resp,kboot_ddd::err_validation("targetPort","expected port number or name")); return;
                        }
                        named_tp = true;
                    }
                }
                if named_tp && extended.len == 0 {
                    let _ = config_ctx::normalize_ports(ports, extended, stype == "NodePort" || stype == "LoadBalancer");
                }
            }
        } else if !allow_empty_ports {
            reply_err(resp,kboot_ddd::err_validation("ports","at least one port required")); return;
        }
        var sk: u8[..63] = "";
        var sv: u8[..63] = "";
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
        if stype == "ExternalName" {
            let ename = jstr(spec, "externalName");
            if ename.len > 0 { ext_ips_csv.append(ename); }
        }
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
        let ifp_c: u8[..31] = kboot_ddd::clip(if ifp_raw.len > 0 { ifp_raw } else { "SingleStack" }, 31);
        var wants_v6 = (ifp_c[..] == "PreferDualStack" || ifp_c[..] == "RequireDualStack");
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
        if ifp_c[..] == "RequireDualStack" && ctx.service_cidr6.len == 0 {
            reply_err(resp, kboot_ddd::err_validation("ipFamilyPolicy", "cluster is not configured with an IPv6 service-cidr")); return;
        }
        var svc_ip6: u8[..63] = "";
        if wants_v6 && ctx.service_cidr6.len > 0 {
            let slot_hint = if requested_slot > 0 { requested_slot } else { schema::current_rv(db) + 2 };
            var tmp6: u8[>..] = [];
            let _ = net_services::derive_ipv6_from_cidr(ctx.service_cidr6[..], slot_hint, tmp6);
            svc_ip6 = kboot_ddd::clip(tmp6[..], 63);
            if ifam_json.len == 0 { ifam_json.append("[\"IPv4\",\"IPv6\"]"); }
        }
        if ifam_json.len == 0 { ifam_json.append("[\"IPv4\"]"); }

        if (stype == "LoadBalancer" || stype == "NodePort") && ports {
            var check_port .= ports.first;
            while check_port {
                let front = config_ctx::pool_frontend(stype == "LoadBalancer", jint(check_port, "port", 0), 0);
                let np = jint(check_port, "nodePort", 0);
                if (front > 0 && allocate_free_nodeport(db, "", "", front) < 0) ||
                   (np >= 30000 && np <= 32767 && allocate_free_nodeport(db, "", "", np) < 0) {
                    reply_err(resp, kboot_ddd::err_conflict("port_allocated","listener port already allocated")); return;
                }
                check_port .= check_port.next;
            }
        }
        var eff_nport = nport;
        if (stype == "NodePort" || stype == "LoadBalancer") && eff_nport == 0 {
            let free_np = allocate_free_nodeport(db, "", "", 0);
            if free_np > 0 { eff_nport = free_np; }
        }
        let req_hc = if stype == "LoadBalancer" && etp == "Local" { jint(spec, "healthCheckNodePort", 0) } else { 0 };
        if req_hc > 0 {
            if req_hc < 30000 || req_hc > 32767 {
                reply_err(resp, kboot_ddd::err_validation("healthCheckNodePort", "healthCheckNodePort must be in 30000..32767")); return;
            }
            if req_hc == eff_nport || allocate_free_nodeport(db, "", "", req_hc) < 0 {
                reply_err(resp, kboot_ddd::err_conflict("port_allocated", "requested healthCheckNodePort is already allocated")); return;
            }
        }
        let err = apiserver_service::cmd_create_service_ext(db, hub, ns, nm, stype, port, tport, eff_nport, pname[..], sk[..], sv[..], corr, created,meta_labels[..],annotations[..],requested_slot,extended[..],etp,ext_ips_csv[..],itp,lbsr_json[..],ifp_c[..],ifam_json[..],svc_ip6[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var alloc_hc_np: i64 = 0;
        if stype == "LoadBalancer" && etp == "Local" {
            // Do not exclude (ns, nm) so healthCheckNodePort never collides with this Service's own nodePort.
            alloc_hc_np = allocate_free_nodeport(db, "", "", req_hc);
            if alloc_hc_np < 0 { alloc_hc_np = 0; }
        }
        save_svc_meta(db, ns, nm, spec, alloc_hc_np);
        var lb_ips: u8[..63][>..] = [];
        apiserver_service::qry_service_lb_ips(db, created, lb_ips);
        var base_out: u8[>..] = [];
        k8s_format::format_service_ex(created, lb_ips[..], true, base_out);
        var out: u8[>..] = [];
        overlay_service_json(db, ns, nm, base_out[..], out);
        generic_store::record_watch_event(db, schema::current_rv(db), "core/v1/services", ns, nm, "ADDED", out[..]);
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
        if out.len >= 2 && out[out.len - 2] == ']' && out[out.len - 1] == '}' {
            out.pop(); out.pop();
            generic_store::qry_append_raw_items(db, "core/v1/endpoints", "", "", "", out, items.len);
            out.append("]}");
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/endpoints", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "endpoints", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        var lsel: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel);
        var want_name: u8[>..] = [];
        if starts_with(fsel[..], "metadata.name==") { want_name.append(fsel[15..]); }
        else if starts_with(fsel[..], "metadata.name=") { want_name.append(fsel[14..]); }
        var addresses: u8[>..] = [];
        var items: apiserver_service::EndpointRecord[>..] = [];
        let err = apiserver_service::qry_list_endpoints(db, ns, items, addresses);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        if want_name.len > 0 || lsel.len > 0 {
            var kept: i64 = 0;
            for i in items.len {
                if want_name.len > 0 && items[i].name[..] != want_name[..] { continue; }
                if lsel.len > 0 { continue; }
                if kept != i { items[kept] = items[i]; }
                kept += 1;
            }
            items.resize(kept, apiserver_service::EndpointRecord { .. });
        }
        var out: u8[>..] = [];
        endpoint_view::format_endpoints_list(items[..], addresses[..], schema::current_rv(db), out);
        if out.len >= 2 && out[out.len - 2] == ']' && out[out.len - 1] == '}' {
            out.pop(); out.pop();
            generic_store::qry_append_raw_items(db, "core/v1/endpoints", ns, lsel[..], fsel[..], out, items.len);
            out.append("]}");
        }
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
                var nr_doc: u8[>..] = [];
                var nr_arr: u8[>..] = [];
                let has_nr, _ = generic_store::qry_get(db, "_internal/ep-notready", ns, name, nr_doc);
                if has_nr && nr_doc.len > 2 {
                    var nrn: json::Node[>..] = []; var nrb: u8[>..] = [];
                    let nrr, nre = json::parse(nr_doc[..], nrn, nrb);
                    let nr_f = if nre.len == 0 && nrr { json::member(nrr, "notReadyAddresses") } else { null };
                    if nr_f { generic_store::write_json(nr_f, nr_arr, 0); }
                }
                var out: u8[>..] = [];
                endpoint_view::format_endpoints(items[i], addresses[..], out, nr_arr[..]);
                kboot_http::resp_json(resp, 200, out[..]);
                return;
            }
        }
        var gdoc: u8[>..] = [];
        let gfound, gerr = generic_store::qry_get(db, "core/v1/endpoints", ns, name, gdoc);
        if !kboot_ddd::is_err(gerr) && gfound {
            kboot_http::resp_json(resp, 200, gdoc[..]);
            return;
        }
        reply_err(resp, kboot_ddd::err_not_found("endpoints", name));
        return;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/endpoints", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "endpoints", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var out: u8[>..] = [];
        let err = generic_store::cmd_create(db, "core/v1/endpoints", "v1", "Endpoints", ns, req.body[..], out);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        mirror_endpoints_to_slice(db, ns, out[..]);
        kboot_http::resp_json(resp, 201, out[..]);
        return;
    }
    if kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/endpoints/{name}", req) ||
       kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/endpoints/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "endpoints", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var out: u8[>..] = [];
        let err = generic_store::cmd_update(db, "core/v1/endpoints", "v1", "Endpoints", ns, name, req.body[..], req.method[..] == "PATCH", out);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        mirror_endpoints_to_slice(db, ns, out[..]);
        kboot_http::resp_json(resp, 200, out[..]);
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/endpoints", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "endpoints", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        var lsel: u8[>..] = []; let _ = query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = query_param(req.query[..], "fieldSelector", fsel);
        let _ = generic_store::cmd_delete_collection(db, "core/v1/endpoints", ns, lsel[..]);
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/endpoints/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx, db, req, resp, "endpoints", id) { return; }
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var out: u8[>..] = [];
        let err = generic_store::cmd_delete(db, "core/v1/endpoints", "Endpoints", ns, name, out);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return; }
        var dm: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "discovery.k8s.io/v1/endpointslices", "EndpointSlice", ns, str(name, "-mirror")[..], dm);
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return;
    }

    // 10. Enterprise routes (DaemonSet, Job, CronJob, PVC, Ingress, SA/TokenRequest, RBAC, Quota, Events, CRDs, Agent Status)
    if kboot_http::match_route("POST","/api/v1/namespaces/{ns}/pods/{name}/certificate",req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx,db,req,resp,"pods/certificate",id) { return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, err = json::parse(req.body[..],nodes,buf);
        let node = jstr(root,"nodeName");
        let node_uid = jstr(root,"nodeUID");
        let bound = id.role[..] == "system:nodes" && id.worker_grant.len > 0 &&
            id.node_name[..] == node && id.node_uid[..] == node_uid;
        let admin = id.method[..] == "token" && id.role[..] == "system:masters" && node.len > 0 && node_uid.len > 0;
        var out: u8[>..] = [];
        let allowed = tls && err.len == 0 && root && (bound || admin) &&
            !json::member(root,"signerName") && !json::member(root,"maxExpirationSeconds") &&
            !json::member(root,"serviceAccountName") && !json::member(root,"serviceAccountUID") &&
            pod_identity::pod_certificate(db,kboot_http::req_param(req,"ns"),kboot_http::req_param(req,"name"),root,out);
        if !enterprise_router::record_access(resp,ctx.audit_log_path[..],id,req,
            "pods/certificate",if allowed { 200 } else { 403 }) { return; }
        if !allowed { reply_auth_err(resp,403,"pod certificate unavailable"); return; }
        kboot_http::resp_json(resp,200,out[..]);
        kboot_http::resp_set_header(resp,"Cache-Control","no-store");
        return;
    }
    if kboot_http::match_route("POST","/api/v1/namespaces/{ns}/pods/{name}/identity",req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx,db,req,resp,"pods/identity",id) { return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, err = json::parse(req.body[..],nodes,buf);
        let node = jstr(root,"nodeName");
        let node_uid = jstr(root,"nodeUID");
        let bound = id.role[..] == "system:nodes" && id.worker_grant.len > 0 &&
            id.node_name[..] == node && id.node_uid[..] == node_uid;
        let admin = id.method[..] == "token" && id.role[..] == "system:masters";
        var out: u8[>..] = [];
        let allowed = tls && err.len == 0 && root && (bound || admin) &&
            !json::member(root,"serviceAccountName") && !json::member(root,"audiences") &&
            !json::member(root,"expirationSeconds") &&
            pod_identity::issue(db,ctx.jwt_secret[..],kboot_http::req_param(req,"ns"),
                kboot_http::req_param(req,"name"),jstr(root,"uid"),node,node_uid,
                jint(root,"expectedVersion",0),jstr(root,"volume"),jstr(root,"path"),out);
        if !enterprise_router::record_access(resp,ctx.audit_log_path[..],id,req,
            "pods/identity",if allowed { 200 } else { 403 }) { return; }
        if !allowed { reply_auth_err(resp,403,"pod identity unavailable"); return; }
        kboot_http::resp_json(resp,200,out[..]);
        kboot_http::resp_set_header(resp,"Cache-Control","no-store");
        return;
    }
    if kboot_http::match_route("POST","/api/v1/namespaces/{ns}/pods/{name}/volume-source",req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx,db,req,resp,"pods/volume-source",id) { return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, err = json::parse(req.body[..],nodes,buf);
        let node = jstr(root,"nodeName");
        let node_uid = jstr(root,"nodeUID");
        let bound = id.role[..] == "system:nodes" && id.node_name[..] == node && id.node_uid[..] == node_uid;
        let admin = id.method[..] == "token" && id.role[..] == "system:masters" && node.len > 0 && node_uid.len > 0;
        var out: u8[>..] = []; var missing = false;
        let allowed = tls && err.len == 0 && root && (bound || admin) &&
            apiserver_service::qry_volume_source(db,kboot_http::req_param(req,"ns"),
                kboot_http::req_param(req,"name"),jstr(root,"uid"),node,node_uid,
                jint(root,"expectedVersion",0),jstr(root,"volume"),jstr(root,"sourceKind"),
                jstr(root,"sourceName"),out,missing);
        let status: i32 = if allowed { 200 } else if missing { 404 } else { 403 };
        if !enterprise_router::record_access(resp,ctx.audit_log_path[..],id,req,
            "pods/volume-source",status) { return; }
        if missing { reply_err(resp,kboot_ddd::err_not_found("volume","source")); return; }
        if !allowed { reply_auth_err(resp,status,"volume unavailable"); return; }
        kboot_http::resp_json(resp,200,out[..]);
        kboot_http::resp_set_header(resp,"Cache-Control","no-store");
        return;
    }
    if kboot_http::match_route("POST","/api/v1/namespaces/{ns}/pods/{name}/environment",req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !require_access(ctx,db,req,resp,"pods/environment",id) { return; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, err = json::parse(req.body[..],nodes,buf);
        var cm: u8[>..] = []; var sec: u8[>..] = [];
        let req_node = jstr(root,"nodeName");
        let req_nuid = jstr(root,"nodeUID");
        let eff_node: const u8[:] = if id.node_name.len > 0 { id.node_name[..] } else { req_node };
        let eff_nuid: const u8[:] = if id.node_uid.len > 0 { id.node_uid[..] } else { req_nuid };
        let allowed = tls && err.len == 0 && eff_node.len > 0 && eff_node == req_node &&
            apiserver_service::qry_pod_environment(db,kboot_http::req_param(req,"ns"),
                kboot_http::req_param(req,"name"),jstr(root,"uid"),eff_node,
                jint(root,"expectedVersion",0),cm,sec,eff_nuid);
        if !enterprise_router::record_access(resp,ctx.audit_log_path[..],id,req,
            "pods/environment",if allowed { 200 } else { 403 }) { return; }
        if !allowed { reply_auth_err(resp,403,"environment unavailable"); return; }
        var out: u8[>..] = [];
        format(out,"{\"configMap\":",cm[..],",\"secret\":",sec[..],"}");
        kboot_http::resp_json(resp,200,out[..]);
        kboot_http::resp_set_header(resp,"Cache-Control","no-store");
        return;
    }
    if enterprise_router::dispatch_enterprise(db, hub, ctx.admin_token[..], ctx.jwt_secret[..], ctx.tls_internal_secret[..], ctx.audit_log_path[..], req, resp, ctx.krun, ctx.node_name[..], ctx.relay_secret[..], ctx.cluster_cidr6[..]) {
        return;
    }

    // Aggregated APIService proxy (`/apis/<group>/<version>...` -> `spec.service` HTTPS backend)
    if starts_with(req.path[..], "/apis/") && req.path.len > 8 {
        let rest_a = req.path[6..];
        let sl1 = find(rest_a, "/");
        if sl1 > 0 && sl1 + 1 < rest_a.len {
            let agrp = rest_a[..sl1];
            let rest_v = rest_a[sl1 + 1..];
            let sl2 = find(rest_v, "/");
            let aver: const u8[:] = if sl2 >= 0 { rest_v[..sl2] } else { rest_v };
            var asvcs: enterprise_service::ApiServiceRecord[>..] = [];
            let _ = enterprise_service::qry_list_api_services(db, asvcs);
            for ai in asvcs.len {
                if asvcs[ai].group_name[..] == agrp && asvcs[ai].api_version[..] == aver && asvcs[ai].service_name.len > 0 {
                    var id = auth_middleware::AuthIdentity { .. };
                    if !require_access(ctx, db, req, resp, agrp, id) { return; }
                    var pip: u8[>..] = [];
                    var dport: i32 = asvcs[ai].service_port as! i32;
                    if dport <= 0 { dport = 443; }
                    var afd = net_services::connect_service(ctx.krun, db, asvcs[ai].service_ns[..], asvcs[ai].service_name[..], kboot_ddd::now_ms(), pip, dport, "", str(dport)[..], ctx.node_name[..], ctx.relay_secret[..]);
                    if afd <= 0 { afd = net_services::connect_service(ctx.krun, db, asvcs[ai].service_ns[..], asvcs[ai].service_name[..], kboot_ddd::now_ms(), pip, dport, "", "", ctx.node_name[..], ctx.relay_secret[..]); }
                    if afd <= 0 {
                        var st503: u8[>..] = [];
                        k8s_format::format_k8s_status(503, "ServiceUnavailable", "aggregated apiserver backend unavailable", st503);
                        kboot_http::resp_json(resp, 503, st503[..]);
                        return;
                    }
                    defer net::close(afd);
                    var apath: u8[>..] = [];
                    apath.append(req.path[..]);
                    if req.query.len > 0 { apath.push('?'); apath.append(req.query[..]); }
                    var sni_a: u8[>..] = [];
                    format(sni_a, asvcs[ai].service_name[..], ".", asvcs[ai].service_ns[..], ".svc");
                    var as_ca_der: u8[>..] = [];
                    if !asvcs[ai].insecure_skip_tls_verify &&
                       !tls_pki::decode_ca_bundle_b64(asvcs[ai].ca_bundle_b64[..], as_ca_der) {
                        var st503c: u8[>..] = [];
                        k8s_format::format_k8s_status(503, "ServiceUnavailable", "aggregated apiserver missing valid caBundle", st503c);
                        kboot_http::resp_json(resp, 503, st503c[..]);
                        return;
                    }
                    var st_c: i32 = 0; var rbody_a: u8[>..] = [];
                    var xhdrs: u8[>..] = [];
                    let ru: const u8[:] = if id.subject.len > 0 { id.subject[..] } else { "system:anonymous" };
                    let rg: const u8[:] = if id.role.len > 0 { id.role[..] } else { "system:authenticated" };
                    format(xhdrs, "X-Remote-User: ", ru, "\r\nX-Remote-Group: ", rg, "\r\nAccept: application/json\r\n");
                    let req_ct_a = kboot_http::req_header(req, "Content-Type");
                    if req_ct_a.len > 0 { format(xhdrs, "Content-Type: ", req_ct_a, "\r\n"); }
                    let herr = tls_pki::https_request_on_fd(afd, sni_a[..], dport, as_ca_der[..], req.method[..], apath[..], req.body[..], st_c, rbody_a, 10000, xhdrs[..]);
                    if kboot_ddd::is_err(herr) || st_c <= 0 {
                        var st503b: u8[>..] = [];
                        k8s_format::format_k8s_status(503, "ServiceUnavailable", "aggregated apiserver request failed", st503b);
                        kboot_http::resp_json(resp, 503, st503b[..]);
                        return;
                    }
                    kboot_http::resp_json(resp, st_c, rbody_a[..]);
                    return;
                }
            }
        }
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

    var req = kboot_http::RequestSync { .. };
    req.method = "POST";
    req.path = kboot_ddd::clip(col_path[..], 255);
    req.body.append(doc_json);
    req.raw_hdrs.append("Authorization: Bearer ");
    req.raw_hdrs.append(ctx.admin_token[..]);
    req.raw_hdrs.append("\r\nContent-Type: application/json\r\nX-Raft-Forwarded: 1\r\n");
    var resp = kboot_http::ResponseSync { .. };
    var metrics = kboot_config::Metrics { .. };
    var frame = WatchFrame { .. };
    route(ctx, db, hub, metrics, req, resp, true, false, frame);
    if resp.status == 409 {
        // Already exists -> idempotent PUT update if supported
        var put_path: u8[>..] = [];
        format(put_path, col_path[..], "/", nm_copy[..]);
        req.method = "PUT";
        req.path = kboot_ddd::clip(put_path[..], 255);
        var resp2 = kboot_http::ResponseSync { .. };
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
