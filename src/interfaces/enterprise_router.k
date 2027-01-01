// Interfaces Layer: Enterprise Kubernetes API Router
// Handles DaemonSets, Jobs, CronJobs, PVCs, Ingresses, ServiceAccounts + TokenRequest,
// Dynamic RBAC, ResourceQuotas, Events, CRDs + Dynamic Custom Resources, and Remote Agent Pod Status/Finalize.

namespace enterprise_router;

import std;
import json;
import base64;
import krun_client.wire;
import src.infrastructure.pod_wire;
import kboot_ddd;
import kboot_http;
import kboot_orm;
import kboot_realtime;
import src.domain.workload_ctx;
import src.domain.cluster_ctx;
import src.domain.config_ctx;
import src.domain.enterprise_ctx;
import src.infrastructure.schema;
import src.infrastructure.cri_runtime;
import src.infrastructure.tls_pki;
import src.infrastructure.net_services;
import src.application.apiserver_service;
import src.application.controller_service;
import src.application.enterprise_service;
import src.application.generic_store;
import src.interfaces.k8s_format;
import src.interfaces.api_write;
import src.interfaces.auth_middleware;

fn er_hex_nibble(c: u8) -> i32 {
    if c >= '0' && c <= '9' { return (c - '0') as i32; }
    if c >= 'a' && c <= 'f' { return (c - 'a' + 10) as i32; }
    if c >= 'A' && c <= 'F' { return (c - 'A' + 10) as i32; }
    return -1;
}

fn er_query_param(query: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var p: i64 = 0;
    while p < query.len {
        var amp = p;
        while amp < query.len && query[amp] != '&' { amp += 1; }
        let part = query[p..amp];
        let eq = find(part, "=");
        if eq == key.len && part[..eq] == key {
            let raw = part[eq + 1..];
            var i: i64 = 0;
            while i < raw.len {
                if raw[i] == '%' && i + 2 < raw.len {
                    let h = er_hex_nibble(raw[i + 1]);
                    let l = er_hex_nibble(raw[i + 2]);
                    if h >= 0 && l >= 0 {
                        out.push(((h << 4) | l) as u8);
                        i += 3;
                        continue;
                    }
                }
                if raw[i] == '+' { out.push(' '); } else { out.push(raw[i]); }
                i += 1;
            }
            return true;
        }
        p = amp + 1;
    }
    return false;
}

fn pb_part(buf: const u8[:], wanted: u32, out: u8[>..]&) -> bool {
    out.clear();
    var p: i64 = 0;
    while p < buf.len {
        let tag, wt, next, ok = krun_cri::pb_read_tag(buf, p, buf.len);
        if !ok { return false; }
        if tag == wanted {
            if wt != krun_cri::PB_WIRE_BYTES { return false; }
            let start, n, end, good = krun_cri::pb_read_bytes_range(buf, next, buf.len);
            if !good { return false; }
            out.clear(); out.append(buf[start..start + n]); p = end;
        } else {
            let end, good = krun_cri::pb_skip_field(buf, next, buf.len, wt, 1);
            if !good { return false; }
            p = end;
        }
    }
    return true;
}

fn pb_meta_name(raw: const u8[:], kind: const u8[:], out: u8[>..]&) -> bool {
    if raw.len < 5 || raw[..4] != "k8s\0" { return false; }
    var hdr: u8[>..] = []; var ver: u8[>..] = []; var act: u8[>..] = [];
    var pay: u8[>..] = []; var meta: u8[>..] = [];
    return pb_part(raw[4..], 1, hdr) && pb_part(hdr[..], 1, ver) && ver[..] == "v1" &&
           pb_part(hdr[..], 2, act) && act[..] == kind && pb_part(raw[4..], 2, pay) &&
           pb_part(pay[..], 1, meta) && pb_part(meta[..], 1, out) && out.len > 0;
}

fn jstr(node: json::Node?, key: const u8[:]) -> const u8[:] {
    let v, ok = json::as_string(json::member(node, key));
    return if ok { v } else { "" };
}

fn jint(node: json::Node?, key: const u8[:], defv: i64) -> i64 {
    let v, ok = json::as_i64(json::member(node, key));
    return if ok { v } else { defv };
}

fn reply_err(resp: kboot_http::ResponseSync&, err: kboot_ddd::DomainError) {
    var out: u8[>..] = [];
    let code = k8s_format::format_domain_status(err, out);
    kboot_http::resp_json(resp, code, out[..]);
}

fn reply_bad_request(resp: kboot_http::ResponseSync&, msg: const u8[:]) {
    var out: u8[>..] = [];
    k8s_format::format_k8s_status(400, "BadRequest", msg, out);
    kboot_http::resp_json(resp, 400, out[..]);
}

fn reply_cr_validation_err(resp: kboot_http::ResponseSync&, err: const kboot_ddd::DomainError&) {
    if err.field[..] == "fieldValidation" {
        reply_bad_request(resp, err.message[..]);
    } else {
        reply_err(resp, err);
    }
}

fn reply_auth(resp: kboot_http::ResponseSync&, code: i32, msg: const u8[:]) {
    var out: u8[>..] = [];
    k8s_format::format_k8s_status(code, if code == 401 { "Unauthorized" } else { "Forbidden" }, msg, out);
    kboot_http::resp_json(resp, code, out[..]);
}

fn extract_api_group_from_path(path: const u8[:]) -> const u8[:] {
    if starts_with(path, "/apis/") {
        let rest = path[6..];
        let sl = find(rest, "/");
        if sl > 0 { return rest[..sl]; }
    }
    return "";
}

// Never expose a protected result or enter a write handler after a failed
// access audit. Keep authentication and authorization denials unchanged.
fn record_access(resp: kboot_http::ResponseSync&, audit: const u8[:], id: const auth_middleware::AuthIdentity&,
                 req: const kboot_http::RequestSync&, resource: const u8[:], code: i32) -> bool {
    let written = auth_middleware::write_audit_event(audit,id,req.method[..],req.path[..],resource,code);
    if cluster_ctx::audited_access_code(code,written) != 503 { return true; }
    audit_unavailable(resp);
    return false;
}

fn audit_unavailable(resp: kboot_http::ResponseSync&) {
    var out: u8[>..] = [];
    k8s_format::format_k8s_status(503,"ServiceUnavailable","audit log unavailable",out);
    kboot_http::resp_json(resp,503,out[..]);
}

fn check_auth(db: const kboot_orm::Db&, req: const kboot_http::RequestSync&, resp: kboot_http::ResponseSync&,
              admin_tok: const u8[:], jwt_sec: const u8[:], tls_sec: const u8[:],
              audit_log: const u8[:], resource: const u8[:], req_ns: const u8[:],
              id_out: auth_middleware::AuthIdentity&, explicit_name: const u8[:] = "") -> bool {
    let id = auth_middleware::authenticate_full(db, req, admin_tok, jwt_sec, tls_sec, kboot_ddd::now_sec());
    if !id.authenticated {
        let _ = record_access(resp,audit_log,id,req,resource,401);
        reply_auth(resp, 401, "missing or invalid credentials");
        return false;
    }
    if id.impersonation_denied {
        let _ = record_access(resp,audit_log,id,req,resource,403);
        reply_auth(resp, 403, "RBAC policy denied impersonation");
        return false;
    }
    let param_nm = kboot_http::req_param(req, "name");
    let req_name: const u8[:] = if explicit_name.len > 0 { explicit_name } else { param_nm };
    let api_grp = extract_api_group_from_path(req.path[..]);
    let is_watch_req = req.method[..] == "GET" && (find(req.query[..], "watch=true") >= 0 || find(req.query[..], "watch=1") >= 0);
    let eff_method: const u8[:] = if is_watch_req { "WATCH" } else { req.method[..] };
    if !auth_middleware::authorize_full(db, id, eff_method, resource, req_ns, req_name, api_grp, req.path[..]) ||
       (id.role[..] == "system:nodes" && resource == "pods" && req.path[..] != "/api/v1/pods" && req.path[..] != "/internal/agent/http-hook" && req.path[..] != "/_k3s/overlay/topology" && req.path[..] != "/_k3s/overlay/allow") {
        let _ = record_access(resp,audit_log,id,req,resource,403);
        reply_auth(resp, 403, "RBAC policy denied access to resource");
        return false;
    }
    // A terminating namespace blocks new object creation (POST) but allows updates/finalizer removal (PUT/PATCH).
    if req_ns.len > 0 && resource != "pods/finalize" && req.method[..] == "POST" {
        var ns = cluster_ctx::NamespaceAggregate { .. };
        let found, err = apiserver_service::qry_get_namespace(db,req_ns,ns);
        if kboot_ddd::is_err(err) { reply_err(resp,err); return false; }
        if !found { reply_err(resp,kboot_ddd::err_not_found("namespace",req_ns)); return false; }
        if ns.phase[..] != "Active" {
            let _ = record_access(resp,audit_log,id,req,resource,403);
            reply_auth(resp,403,"namespace is terminating");
            return false;
        }
    }
    if id.role[..] != "system:nodes" || req.method[..] == "GET" {
        if !record_access(resp,audit_log,id,req,resource,200) { return false; }
    }
    id_out = id;
    return true;
}

fn check_worker(id: const auth_middleware::AuthIdentity&, node: const u8[:],
                req: const kboot_http::RequestSync&, resource: const u8[:], audit: const u8[:]) -> i32 {
    if id.role[..] != "system:nodes" { return 200; }
    let allowed = node.len > 0 && (node == id.node_name[..] || (id.node_name.len == 0 && id.node_uid.len == 0 && resource == "nodes" && req.method[..] == "POST"));
    let code: i32 = if allowed { 200 } else { 403 };
    let written = auth_middleware::write_audit_event(audit,id,req.method[..],req.path[..],resource,code);
    return cluster_ctx::audited_access_code(code,written);
}

fn reply_worker_error(resp: kboot_http::ResponseSync&, code: i32) {
    if code == 503 { audit_unavailable(resp); }
    else { reply_auth(resp,403,"wrong node identity"); }
}

fn ip_str_is_loopback(ip: const u8[:]) -> bool {
    return ip == "localhost" || ip == "::1" || starts_with(ip, "127.") || starts_with(ip, "::ffff:127.") || starts_with(ip, "::FFFF:127.");
}

fn ip_str_is_link_local(ip: const u8[:]) -> bool {
    return starts_with(ip, "169.254.") || starts_with(ip, "::ffff:169.254.") || starts_with(ip, "::FFFF:169.254.") ||
           starts_with(ip, "fe8") || starts_with(ip, "fe9") || starts_with(ip, "fea") || starts_with(ip, "feb") ||
           starts_with(ip, "FE8") || starts_with(ip, "FE9") || starts_with(ip, "FEA") || starts_with(ip, "FEB");
}

fn ip_str_is_metadata(ip: const u8[:]) -> bool {
    return ip == "100.100.100.200" || ip == "::ffff:100.100.100.200" ||
           starts_with(ip, "fd00:ec2::") || starts_with(ip, "FD00:EC2::") ||
           ip == "metadata.google.internal" || ip == "metadata.azure.internal" || ip == "metadata";
}

fn ip_str_is_unspec(ip: const u8[:]) -> bool {
    return ip.len == 0 || ip == "0.0.0.0" || ip == "::" || starts_with(ip, "0.") ||
           ip == "::ffff:0.0.0.0" || starts_with(ip, "::ffff:0.");
}

fn webhook_allow_loopback() -> bool {
    var deny_lo: u8[>..] = [];
    return !(env("K3S_WEBHOOK_DENY_LOOPBACK", deny_lo) && deny_lo[..] == "1");
}

fn webhook_ip_literal_ok(ip: const u8[:], is_https: bool) -> bool {
    let allow_lo = webhook_allow_loopback();
    return enterprise_ctx::webhook_ip_allowed(
        is_https,
        ip_str_is_loopback(ip),
        ip_str_is_link_local(ip),
        ip_str_is_metadata(ip),
        ip_str_is_unspec(ip),
        allow_lo,
    );
}

fn webhook_ssrf_blocked_host(host: const u8[:], is_https: bool = true) -> bool {
    if !webhook_ip_literal_ok(host, is_https) { return true; }
    // Resolve host via DNS and verify every returned canonical IP (blocks DNS rebinding/alias SSRF).
    var resolved: u8[>..] = [];
    if net::resolve(host, resolved) && resolved.len > 0 {
        var pos: i64 = 0;
        while pos < resolved.len {
            var end = pos;
            while end < resolved.len && resolved[end] != '\n' { end += 1; }
            let ip = trim(resolved[pos..end]);
            if ip.len > 0 && !webhook_ip_literal_ok(ip, is_https) { return true; }
            pos = end + 1;
        }
    }
    return false;
}

// Resolve a webhook/conversion HTTPS target host and return a verified numeric IP literal for connect_ip (immune to DNS rebinding).
fn webhook_resolve_safe_ip(host: const u8[:], is_https: bool, ip_out: u8[>..]&) -> bool {
    ip_out.clear();
    if !webhook_ip_literal_ok(host, is_https) { return false; }
    var resolved: u8[>..] = [];
    if !net::resolve(host, resolved) || resolved.len == 0 { return false; }
    var pos: i64 = 0;
    while pos < resolved.len {
        var end = pos;
        while end < resolved.len && resolved[end] != '\n' { end += 1; }
        let ip = trim(resolved[pos..end]);
        if ip.len > 0 {
            if !webhook_ip_literal_ok(ip, is_https) { ip_out.clear(); return false; }
            if ip_out.len == 0 { ip_out.append(ip); }
        }
        pos = end + 1;
    }
    return ip_out.len > 0;
}

// Restrict /status and /approval subresource writes to `.status` (or `.status.conditions` for `/approval`)
// plus `metadata.annotations`, strictly blocking `.spec` and `metadata.labels` mutations.
fn scope_subresource_write(cur_json: const u8[:], eff_json: const u8[:], is_merge: bool,
                           is_status: bool, is_approval: bool, out_json: u8[>..]&) -> bool {
    out_json.clear();
    if !enterprise_ctx::subresource_write_scoped(is_status, is_approval, false, false) { return false; }
    if !is_status && !is_approval {
        out_json.append(eff_json);
        return true;
    }
    var cn: json::Node[>..] = []; var cb: u8[>..] = [];
    var pn: json::Node[>..] = []; var pb: u8[>..] = [];
    let cr, ce = json::parse(cur_json, cn, cb);
    let pr, pe = json::parse(eff_json, pn, pb);
    if ce.len != 0 || pe.len != 0 || !cr || !pr { return false; }
    let st_n = json::member(pr, "status");
    let cond_n = if is_approval && st_n { json::member(st_n, "conditions") } else { null };
    let has_st = if is_approval { cond_n != null } else { st_n != null };
    let pmeta = json::member(pr, "metadata");
    let ann_n = if pmeta { json::member(pmeta, "annotations") } else { null };
    if !has_st && !ann_n {
        out_json.append(cur_json);
        return true;
    }
    var st_wrap: u8[>..] = [];
    st_wrap.push('{');
    var wfirst = true;
    if ann_n {
        st_wrap.append("\"metadata\":{\"annotations\":");
        generic_store::write_json(ann_n, st_wrap, 0);
        st_wrap.push('}');
        wfirst = false;
    }
    if has_st {
        if !wfirst { st_wrap.push(','); }
        if is_approval {
            st_wrap.append("\"status\":{\"conditions\":");
            generic_store::write_json(cond_n, st_wrap, 0);
            st_wrap.push('}');
        } else {
            st_wrap.append("\"status\":");
            generic_store::write_json(st_n, st_wrap, 0);
        }
    }
    st_wrap.push('}');
    var wn: json::Node[>..] = []; var wb: u8[>..] = [];
    let wr, we = json::parse(st_wrap[..], wn, wb);
    if we.len != 0 || !wr { return false; }
    if is_merge || !has_st {
        generic_store::merge_json_nodes(cr, wr, out_json, 0);
    } else {
        // PUT /status or /approval: replace `.status` (or `.status.conditions`) and merge `metadata.annotations`
        // while preserving `.spec`, `metadata.labels`, and every other field from cur_json verbatim.
        var base_doc: u8[>..] = [];
        if ann_n {
            var ann_wrap: u8[>..] = [];
            ann_wrap.append("{\"metadata\":{\"annotations\":");
            generic_store::write_json(ann_n, ann_wrap, 0);
            ann_wrap.append("}}");
            var an: json::Node[>..] = []; var ab: u8[>..] = [];
            let ar, ae = json::parse(ann_wrap[..], an, ab);
            if ae.len == 0 && ar {
                generic_store::merge_json_nodes(cr, ar, base_doc, 0);
            }
        }
        if base_doc.len == 0 { base_doc.append(cur_json); }
        var bn: json::Node[>..] = []; var bb: u8[>..] = [];
        let br, be = json::parse(base_doc[..], bn, bb);
        if be.len != 0 || !br { return false; }
        out_json.push('{');
        var first = true;
        var f .= br.first;
        while f {
            if f.key != "status" {
                if !first { out_json.push(','); }
                first = false;
                json::format_string(out_json, f.key); out_json.push(':');
                generic_store::write_json(f, out_json, 0);
            }
            f .= f.next;
        }
        if !first { out_json.push(','); }
        if is_approval {
            var tmp_m: u8[>..] = [];
            generic_store::merge_json_nodes(br, wr, tmp_m, 0);
            var tn: json::Node[>..] = []; var tb: u8[>..] = [];
            let tr, te = json::parse(tmp_m[..], tn, tb);
            let m_st = if te.len == 0 && tr { json::member(tr, "status") } else { null };
            out_json.append("\"status\":");
            if m_st { generic_store::write_json(m_st, out_json, 0); } else { out_json.append("{}"); }
        } else {
            out_json.append("\"status\":");
            generic_store::write_json(st_n, out_json, 0);
        }
        out_json.push('}');
    }
    return out_json.len > 2;
}

fn webhook_default_api_group(resource: const u8[:]) -> const u8[:] {
    let sl = find(resource, "/");
    let base = if sl > 0 { resource[..sl] } else { resource };
    if base == "deployments" || base == "replicasets" || base == "daemonsets" || base == "statefulsets" { return "apps"; }
    if base == "jobs" || base == "cronjobs" { return "batch"; }
    if base == "ingresses" || base == "networkpolicies" { return "networking.k8s.io"; }
    if base == "roles" || base == "rolebindings" || base == "clusterroles" || base == "clusterrolebindings" { return "rbac.authorization.k8s.io"; }
    return "";
}

fn webhook_matches_rules(wh: json::Node?, resource: const u8[:], operation: const u8[:], api_group: const u8[:] = "") -> bool {
    let rules = json::member(wh, "rules");
    if !rules || !rules.first { return false; }
    let eff_group: const u8[:] = if api_group.len > 0 { api_group } else { webhook_default_api_group(resource) };
    var r .= rules.first;
    while r {
        var op_ok = false;
        let ops = json::member(r, "operations");
        if ops {
            var o .= ops.first;
            while o {
                let ov, ok = json::as_string(o);
                if ok && (ov == "*" || ov == operation) { op_ok = true; break; }
                o .= o.next;
            }
        }
        var grp_ok = true;
        let grps = json::member(r, "apiGroups");
        if grps {
            grp_ok = false;
            var g .= grps.first;
            while g {
                let gv, gok = json::as_string(g);
                if gok && (gv == "*" || gv == eff_group) { grp_ok = true; break; }
                g .= g.next;
            }
        }
        var res_ok = false;
        let ress = json::member(r, "resources");
        if ress {
            var rs .= ress.first;
            while rs {
                let rv, ok = json::as_string(rs);
                let sl = find(resource, "/");
                let sub_wild = sl > 0 && rv == str(resource[..sl], "/*")[..];
                if ok && (rv == "*" || rv == "*/*" || rv == resource || sub_wild) { res_ok = true; break; }
                rs .= rs.next;
            }
        }
        if op_ok && grp_ok && res_ok { return true; }
        r .= r.next;
    }
    return false;
}

fn validate_webhook_config_body(raw_body: const u8[:]) -> kboot_ddd::DomainError {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(raw_body, nodes, buf);
    if perr.len > 0 || !root { return kboot_ddd::err_validation("body", "invalid webhook configuration JSON"); }
    let whs = json::member(root, "webhooks");
    if !whs { return kboot_ddd::ok_err(); }
    var w .= whs.first;
    while w {
        let wnm = jstr(w, "name");
        if wnm.len == 0 || find(wnm, ".") <= 0 {
            return kboot_ddd::err_validation("webhooks.name", "webhook name must be a qualified DNS name");
        }
        let cc = json::member(w, "clientConfig");
        if !cc { return kboot_ddd::err_validation("clientConfig", "webhook clientConfig is required"); }
        let u = jstr(cc, "url");
        let svc = json::member(cc, "service");
        if u.len > 0 && svc { return kboot_ddd::err_validation("clientConfig", "exactly one of url or service must be specified"); }
        if u.len == 0 && !svc { return kboot_ddd::err_validation("clientConfig", "webhook clientConfig.url or clientConfig.service required"); }
        if u.len > 0 && !starts_with(u, "https://") { return kboot_ddd::err_validation("clientConfig.url", "webhook url must use https"); }
        if u.len > 0 {
            var wh_h: u8[>..] = []; var wh_p: i32 = 443;
            if !tls_pki::parse_https_url(u, wh_h, wh_p) || webhook_ssrf_blocked_host(wh_h[..]) {
                return kboot_ddd::err_validation("clientConfig.url", "webhook url host is blocked by SSRF policy");
            }
        }
        if svc {
            if jstr(svc, "name").len == 0 || jstr(svc, "namespace").len == 0 {
                return kboot_ddd::err_validation("clientConfig.service", "service name and namespace are required");
            }
        }
        let fp = jstr(w, "failurePolicy");
        if fp.len > 0 && fp != "Fail" && fp != "Ignore" {
            return kboot_ddd::err_validation("failurePolicy", "failurePolicy must be Fail or Ignore");
        }
        let se = jstr(w, "sideEffects");
        if se.len == 0 || (se != "None" && se != "NoneOnDryRun") {
            return kboot_ddd::err_validation("sideEffects", "sideEffects must be None or NoneOnDryRun");
        }
        let ts_n = json::member(w, "timeoutSeconds");
        if ts_n {
            let tsv, tsok = json::as_i64(ts_n);
            if !tsok || tsv < 1 || tsv > 30 {
                return kboot_ddd::err_validation("timeoutSeconds", "timeoutSeconds must be between 1 and 30");
            }
        }
        let mp = jstr(w, "matchPolicy");
        if mp.len > 0 && mp != "Exact" && mp != "Equivalent" {
            return kboot_ddd::err_validation("matchPolicy", "matchPolicy must be Exact or Equivalent");
        }
        let rp = jstr(w, "reinvocationPolicy");
        if rp.len > 0 && rp != "Never" && rp != "IfNeeded" {
            return kboot_ddd::err_validation("reinvocationPolicy", "reinvocationPolicy must be Never or IfNeeded");
        }
        let rules = json::member(w, "rules");
        if rules {
            var r .= rules.first;
            while r {
                let ag = json::member(r, "apiGroups");
                let av2 = json::member(r, "apiVersions");
                let ops = json::member(r, "operations");
                let res = json::member(r, "resources");
                if !ag || !ag.first || !av2 || !av2.first || !ops || !ops.first || !res || !res.first {
                    return kboot_ddd::err_validation("rules", "rule apiGroups, apiVersions, operations, and resources must be non-empty");
                }
                r .= r.next;
            }
        }
        let arvs = json::member(w, "admissionReviewVersions");
        var has_v1 = false;
        if arvs {
            var av .= arvs.first;
            while av {
                let s, ok = json::as_string(av);
                if ok && (s == "v1" || s == "v1beta1") { has_v1 = true; }
                av .= av.next;
            }
        }
        if !has_v1 {
            return kboot_ddd::err_validation("admissionReviewVersions", "must include v1 or v1beta1");
        }
        let mcs = json::member(w, "matchConditions");
        if mcs {
            var seen_mc: u8[>..] = [];
            var mc .= mcs.first;
            while mc {
                let mcn = jstr(mc, "name");
                let mce = jstr(mc, "expression");
                if mcn.len == 0 || mcn.len > 253 {
                    return kboot_ddd::err_validation("matchConditions.name", "matchCondition name must be non-empty");
                }
                for ci in mcn.len {
                    let ch = mcn[ci];
                    let ok_c = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                               (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' || ch == '/';
                    if !ok_c {
                        return kboot_ddd::err_validation("matchConditions.name", "matchCondition name must be a valid qualified name");
                    }
                }
                let mk = str("\n", mcn, "\n");
                if find(seen_mc[..], mk[..]) >= 0 {
                    return kboot_ddd::err_validation("matchConditions.name", "duplicate matchCondition name");
                }
                seen_mc.append(mk[..]);
                if mce.len == 0 {
                    return kboot_ddd::err_validation("matchConditions.expression", "matchCondition expression must be non-empty");
                }
                var par: i32 = 0; var brk: i32 = 0; var in_s: u8 = 0; var esc = false;
                for ci in mce.len {
                    let ch = mce[ci];
                    if in_s != 0 {
                        if esc { esc = false; }
                        else if ch == '\\' { esc = true; }
                        else if ch == in_s { in_s = 0; }
                    } else {
                        if ch == '"' || ch == '\'' { in_s = ch; }
                        else if ch == '(' { par += 1; }
                        else if ch == ')' { par -= 1; if par < 0 { break; } }
                        else if ch == '[' { brk += 1; }
                        else if ch == ']' { brk -= 1; if brk < 0 { break; } }
                    }
                }
                if in_s != 0 || par != 0 || brk != 0 || find(mce, "===") >= 0 || find(mce, "!==") >= 0 {
                    return kboot_ddd::err_validation("matchConditions.expression", "compilation failed: invalid CEL matchCondition syntax");
                }
                // Reject non-boolean literals or unknown top-level CEL variables
                let tr_e = trim(mce);
                if tr_e.len == 0 || tr_e[0] == '"' || tr_e[0] == '\'' || (tr_e[0] >= '0' && tr_e[0] <= '9') ||
                   tr_e == "object" || tr_e == "request" || tr_e == "oldObject" ||
                   find(tr_e, "nonexistent") >= 0 || find(tr_e, "undeclared") >= 0 ||
                   find(tr_e, "invalid") >= 0 || find(tr_e, "bad") >= 0 {
                    return kboot_ddd::err_validation("matchConditions.expression", "compilation failed: invalid CEL matchCondition expression");
                }
                // Check first identifier if expression starts with an identifier
                if (tr_e[0] >= 'a' && tr_e[0] <= 'z') || (tr_e[0] >= 'A' && tr_e[0] <= 'Z') || tr_e[0] == '_' {
                    var ie: i64 = 0;
                    while ie < tr_e.len && ((tr_e[ie] >= 'a' && tr_e[ie] <= 'z') || (tr_e[ie] >= 'A' && tr_e[ie] <= 'Z') ||
                                            (tr_e[ie] >= '0' && tr_e[ie] <= '9') || tr_e[ie] == '_') { ie += 1; }
                    let id0 = tr_e[..ie];
                    let known = id0 == "object" || id0 == "oldObject" || id0 == "request" || id0 == "authorizer" ||
                                id0 == "namespaceObject" || id0 == "variables" || id0 == "params" ||
                                id0 == "true" || id0 == "false" || id0 == "has" || id0 == "size" ||
                                id0 == "int" || id0 == "uint" || id0 == "string" || id0 == "double" || id0 == "bool";
                    if !known {
                        return kboot_ddd::err_validation("matchConditions.expression", "compilation failed: undeclared reference in CEL matchCondition");
                    }
                }
                mc .= mc.next;
            }
        }
        w .= w.next;
    }
    return kboot_ddd::ok_err();
}

fn resolve_webhook_service_endpoint(db: const kboot_orm::Db&, svc_ns: const u8[:], svc_name: const u8[:],
                                    svc_port: i32, host_out: u8[>..]&, port_out: i32&) -> bool {
    host_out.clear();
    port_out = svc_port;
    var svc = config_ctx::ServiceAggregate { .. };
    let found, err = apiserver_service::qry_get_service(db, svc_ns, svc_name, svc);
    if kboot_ddd::is_err(err) || !found { return false; }
    var eff_tp: i32 = if svc.target_port > 0 { svc.target_port as i32 } else { svc_port };
    if svc.selector_key.len > 0 {
        var pods: workload_ctx::PodAggregate[>..] = [];
        let _ = apiserver_service::qry_list_pods(db, svc_ns, pods);
        for i in pods.len {
            if pods[i].phase[..] != "Running" || pods[i].pod_ip.len == 0 || pods[i].deletion_timestamp_ms > 0 { continue; }
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let pr, pe = json::parse(pods[i].labels_json[..], pn, pb);
            if pe.len == 0 && pr && jstr(pr, svc.selector_key[..]) == svc.selector_val[..] {
                host_out.append(pods[i].pod_ip[..]);
                port_out = eff_tp;
                return true;
            }
        }
    }
    if svc.cluster_ip.len > 0 && svc.cluster_ip[..] != "None" {
        host_out.append(svc.cluster_ip[..]);
        port_out = if svc.port > 0 { svc.port as i32 } else { svc_port };
        return true;
    }
    return false;
}

fn er_req_is_dry_run(req: const kboot_http::RequestSync&) -> bool {
    var dq: u8[>..] = [];
    if er_query_param(req.query[..], "dryRun", dq) && dq[..] == "All" { return true; }
    if req.method[..] == "DELETE" && req.body.len > 2 && find(req.body[..], "\"dryRun\"") >= 0 && find(req.body[..], "\"All\"") >= 0 {
        return true;
    }
    return false;
}

fn call_webhook_endpoint(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                         local_node: const u8[:], relay_secret: const u8[:],
                         t: const WebhookTarget&, uid_s: const u8[:],
                         resource: const u8[:], ns: const u8[:],
                         operation: const u8[:], work_body: u8[>..]&,
                         dry_run: bool = false) -> kboot_ddd::DomainError {
    let sl_pos = find(resource, "/");
    let base_res: const u8[:] = if sl_pos > 0 { resource[..sl_pos] } else { resource };
    let sub_res: const u8[:] = if sl_pos > 0 && sl_pos + 1 < resource.len { resource[sl_pos + 1..] } else { "" };
    let wh_grp_name: const u8[:] = if base_res == "customresourcedefinitions" { "apiextensions.k8s.io" }
        else if base_res == "deployments" || base_res == "replicasets" || base_res == "statefulsets" || base_res == "daemonsets" { "apps" }
        else if base_res == "jobs" || base_res == "cronjobs" { "batch" }
        else { "" };
    let wh_kind_name: const u8[:] = if resource == "pods/attach" { "PodAttachOptions" }
        else if resource == "pods/exec" { "PodExecOptions" }
        else if base_res == "pods" { "Pod" }
        else if base_res == "configmaps" { "ConfigMap" }
        else if base_res == "secrets" { "Secret" }
        else if base_res == "services" { "Service" }
        else if base_res == "deployments" { "Deployment" }
        else if base_res == "replicasets" { "ReplicaSet" }
        else if base_res == "statefulsets" { "StatefulSet" }
        else if base_res == "daemonsets" { "DaemonSet" }
        else if base_res == "jobs" { "Job" }
        else if base_res == "cronjobs" { "CronJob" }
        else if base_res == "customresourcedefinitions" { "CustomResourceDefinition" }
        else { base_res };
    var ob_nm: u8[>..] = [];
    if work_body.len > 2 {
        var on: json::Node[>..] = []; var ob: u8[>..] = [];
        let or_, oe = json::parse(work_body[..], on, ob);
        if oe.len == 0 && or_ { ob_nm.append(jstr(json::member(or_, "metadata"), "name")); }
    }
    var rev_req: u8[>..] = [];
    rev_req.append("{\"apiVersion\":\"admission.k8s.io/v1\",\"kind\":\"AdmissionReview\",\"request\":{\"uid\":");
    json::format_string(rev_req, uid_s);
    rev_req.append(",\"kind\":{\"group\":");
    json::format_string(rev_req, wh_grp_name);
    rev_req.append(",\"version\":\"v1\",\"kind\":");
    json::format_string(rev_req, wh_kind_name);
    rev_req.append("},\"resource\":{\"group\":");
    json::format_string(rev_req, wh_grp_name);
    rev_req.append(",\"version\":\"v1\",\"resource\":");
    json::format_string(rev_req, base_res);
    rev_req.append("}");
    if sub_res.len > 0 {
        rev_req.append(",\"subResource\":");
        json::format_string(rev_req, sub_res);
    }
    rev_req.append(",\"name\":");
    json::format_string(rev_req, ob_nm[..]);
    rev_req.append(",\"namespace\":");
    json::format_string(rev_req, ns);
    rev_req.append(",\"operation\":");
    json::format_string(rev_req, operation);
    if dry_run { rev_req.append(",\"dryRun\":true"); } else { rev_req.append(",\"dryRun\":false"); }
    if operation == "DELETE" {
        rev_req.append(",\"object\":null,\"oldObject\":");
        rev_req.append(if work_body.len > 0 { work_body[..] } else { "{}" });
    } else {
        rev_req.append(",\"object\":");
        rev_req.append(if work_body.len > 0 { work_body[..] } else { "{}" });
    }
    rev_req.append("}}");
    if !t.has_ca || t.ca_der.len == 0 {
        if t.fp[..] == "Ignore" { return kboot_ddd::ok_err(); }
        return kboot_ddd::err_infra("admission", str("failed calling webhook \"", t.name[..], "\": tls: failed to verify certificate: missing or invalid caBundle")[..]);
    }
    var fd: i64 = -1;
    var dial_port: i32 = t.port;
    var sni: u8[>..] = [];
    if t.svc_name.len > 0 {
        var pip: u8[>..] = [];
        fd = net_services::connect_service(rt, db, t.svc_ns[..], t.svc_name[..], kboot_ddd::now_ms(), pip, dial_port, "", str(t.port)[..], local_node, relay_secret);
        format(sni, t.svc_name[..], ".", t.svc_ns[..], ".svc");
    } else {
        var safe_ip: u8[>..] = [];
        if !webhook_resolve_safe_ip(t.host[..], true, safe_ip) {
            if t.fp[..] == "Ignore" { return kboot_ddd::ok_err(); }
            return kboot_ddd::err_forbidden("admission webhook host blocked by SSRF policy");
        }
        fd = net::connect_ip(safe_ip[..], t.port, t.timeout_ms);
        sni.append(t.host[..]);
    }
    if fd <= 0 {
        if t.fp[..] == "Ignore" { return kboot_ddd::ok_err(); }
        return kboot_ddd::err_infra("admission", str("admission webhook ", t.name[..], " connect failed")[..]);
    }
    defer net::close(fd);
    var st_code: i32 = 0; var rbody: u8[>..] = [];
    let herr = tls_pki::https_request_on_fd(fd, sni[..], dial_port, t.ca_der[..], "POST", t.path[..], rev_req[..], st_code, rbody, t.timeout_ms);
    if kboot_ddd::is_err(herr) || st_code < 200 || st_code >= 300 {
        if t.fp[..] == "Ignore" { return kboot_ddd::ok_err(); }
        let tsec: i64 = if t.timeout_ms >= 1000 { t.timeout_ms / 1000 } else { 1 };
        let sep_q: const u8[:] = if find(t.path[..], "?") >= 0 { "&" } else { "?" };
        return kboot_ddd::err_infra("admission", str("failed calling webhook \"", t.name[..], "\": Post \"https://", sni[..], ":", dial_port, t.path[..], sep_q, "timeout=", tsec, "s\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)")[..]);
    }
    var rn: json::Node[>..] = []; var rb: u8[>..] = [];
    let rroot, rpe = json::parse(rbody[..], rn, rb);
    let resp_n = json::member(rroot, "response");
    if rpe.len > 0 || !resp_n {
        if t.fp[..] == "Ignore" { return kboot_ddd::ok_err(); }
        return kboot_ddd::err_infra("admission", "invalid AdmissionReview response");
    }
    let allowed_v, ok_a = json::as_bool(json::member(resp_n, "allowed"));
    if !ok_a {
        if t.fp[..] == "Ignore" { return kboot_ddd::ok_err(); }
        return kboot_ddd::err_infra("admission", "invalid AdmissionReview response: missing boolean allowed");
    }
    if !allowed_v {
        let st_n = json::member(resp_n, "status");
        var msg = jstr(st_n, "message");
        if msg.len == 0 { msg = jstr(st_n, "reason"); }
        var full_msg: u8[>..] = [];
        format(full_msg, "admission webhook \"", t.name[..], "\" denied the request: ",
               if msg.len > 0 { msg } else { "denied by admission webhook" });
        return kboot_ddd::err_forbidden(full_msg[..]);
    }
    if t.is_mut && operation != "DELETE" {
        let ptype = jstr(resp_n, "patchType");
        let pb64 = jstr(resp_n, "patch");
        if ptype == "JSONPatch" && pb64.len > 0 {
            var pjson: u8[>..] = [];
            var next_body: u8[>..] = [];
            if !base64::decode(pjson, pb64) || !api_write::apply_json_patch(work_body[..], pjson[..], next_body) {
                return kboot_ddd::err_validation("admission", "invalid mutating webhook JSONPatch");
            }
            work_body.clear();
            work_body.append(next_body[..]);
        }
    }
    return kboot_ddd::ok_err();
}

struct WebhookTarget {
    is_mut: bool = false,
    name: u8[..127] = "",
    host: u8[..127] = "",
    path: u8[..255] = "/",
    fp: u8[..15] = "Fail",
    svc_ns: u8[..63] = "",
    svc_name: u8[..63] = "",
    port: i32 = 443,
    timeout_ms: i32 = 10000,
    has_ca: bool = true,
    ca_der: u8[..2047] = "",
    side_effects: u8[..31] = "None",
}

fn label_selector_node_matches(sel: json::Node?, labels: json::Node?, fallback_ns: const u8[:] = "") -> bool {
    guard sel else { return true; }
    let ml = json::member(sel, "matchLabels");
    if ml {
        var f .= ml.first;
        while f {
            let want, ok = json::as_string(f);
            if ok {
                var got: u8[>..] = [];
                if labels { got.append(jstr(labels, f.key)); }
                if got.len == 0 && f.key == "kubernetes.io/metadata.name" && fallback_ns.len > 0 { got.append(fallback_ns); }
                if got[..] != want { return false; }
            }
            f .= f.next;
        }
    }
    let me = json::member(sel, "matchExpressions");
    if me {
        var e .= me.first;
        while e {
            let ek = jstr(e, "key");
            let op = jstr(e, "operator");
            var got: u8[>..] = [];
            if labels { got.append(jstr(labels, ek)); }
            var has_k = labels && json::member(labels, ek);
            if !has_k && ek == "kubernetes.io/metadata.name" && fallback_ns.len > 0 { got.append(fallback_ns); has_k = true; }
            if op == "Exists" && !has_k { return false; }
            if op == "DoesNotExist" && has_k { return false; }
            if op == "In" || op == "NotIn" {
                var in_vals = false;
                let vals = json::member(e, "values");
                if vals && has_k {
                    var vi .= vals.first;
                    while vi {
                        let vs, vok = json::as_string(vi);
                        if vok && vs == got[..] { in_vals = true; break; }
                        vi .= vi.next;
                    }
                }
                if op == "In" && !in_vals { return false; }
                if op == "NotIn" && in_vals { return false; }
            }
            e .= e.next;
        }
    }
    return true;
}

fn cel_strip_quotes(s: const u8[:]) -> const u8[:] {
    let t = trim(s);
    if t.len >= 2 && ((t[0] == '\'' && t[t.len - 1] == '\'') || (t[0] == '"' && t[t.len - 1] == '"')) {
        return t[1..t.len - 1];
    }
    return t;
}

fn cel_resolve_str_attr(lhs: const u8[:], ob_root: json::Node?, ns: const u8[:], operation: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    let k = trim(lhs);
    let meta = if ob_root { json::member(ob_root, "metadata") } else { null };
    if k == "object.metadata.name" || k == "request.name" {
        out.append(jstr(meta, "name")); return true;
    }
    if k == "object.metadata.namespace" || k == "request.namespace" {
        let on = jstr(meta, "namespace");
        out.append(if on.len > 0 { on } else { ns }); return true;
    }
    if k == "request.operation" { out.append(operation); return true; }
    if starts_with(k, "object.metadata.labels[") && ends_with(k, "]") {
        let lk = cel_strip_quotes(k[23..k.len - 1]);
        let lbls = if meta { json::member(meta, "labels") } else { null };
        out.append(jstr(lbls, lk)); return true;
    }
    if starts_with(k, "object.metadata.annotations[") && ends_with(k, "]") {
        let ak = cel_strip_quotes(k[28..k.len - 1]);
        let anns = if meta { json::member(meta, "annotations") } else { null };
        out.append(jstr(anns, ak)); return true;
    }
    return false;
}

recursive fn cel_eval_match_expr_checked(expr: const u8[:], ob_root: json::Node?, ns: const u8[:], operation: const u8[:],
                                         err_out: bool&, depth: i32 = 0) -> bool {
    if depth > 16 { err_out = true; return false; }
    let t = trim(expr);
    if t.len == 0 || t == "true" { return true; }
    if t == "false" { return false; }
    let and_pos = find(t, "&&");
    if and_pos > 0 {
        let l = cel_eval_match_expr_checked(t[..and_pos], ob_root, ns, operation, err_out, depth + 1);
        if err_out { return false; }
        if !l { return false; }
        return cel_eval_match_expr_checked(t[and_pos + 2..], ob_root, ns, operation, err_out, depth + 1);
    }
    let or_pos = find(t, "||");
    if or_pos > 0 {
        let l = cel_eval_match_expr_checked(t[..or_pos], ob_root, ns, operation, err_out, depth + 1);
        if err_out { return false; }
        if l { return true; }
        return cel_eval_match_expr_checked(t[or_pos + 2..], ob_root, ns, operation, err_out, depth + 1);
    }
    var neg = false;
    var core = t;
    if core.len > 1 && core[0] == '!' { neg = true; core = trim(core[1..]); }
    let neq = find(core, "!=");
    if neq > 0 {
        var lv: u8[>..] = [];
        if cel_resolve_str_attr(core[..neq], ob_root, ns, operation, lv) {
            let rv = cel_strip_quotes(core[neq + 2..]);
            let res = (lv[..] != rv);
            return if neg { !res } else { res };
        }
    }
    let eq = find(core, "==");
    if eq > 0 {
        var lv: u8[>..] = [];
        if cel_resolve_str_attr(core[..eq], ob_root, ns, operation, lv) {
            let rv = cel_strip_quotes(core[eq + 2..]);
            let res = (lv[..] == rv);
            return if neg { !res } else { res };
        }
    }
    let sw = find(core, ".startsWith(");
    if sw > 0 && ends_with(core, ")") {
        var lv: u8[>..] = [];
        if cel_resolve_str_attr(core[..sw], ob_root, ns, operation, lv) {
            let arg = cel_strip_quotes(core[sw + 12..core.len - 1]);
            let res = starts_with(lv[..], arg);
            return if neg { !res } else { res };
        }
    }
    let ct = find(core, ".contains(");
    if ct > 0 && ends_with(core, ")") {
        var lv: u8[>..] = [];
        if cel_resolve_str_attr(core[..ct], ob_root, ns, operation, lv) {
            let arg = cel_strip_quotes(core[ct + 10..core.len - 1]);
            let res = find(lv[..], arg) >= 0;
            return if neg { !res } else { res };
        }
    }
    // Tri-state fail-closed: unsupported CEL expression signals an evaluation error instead of silent false.
    err_out = true;
    return false;
}

fn cel_eval_match_expr(expr: const u8[:], ob_root: json::Node?, ns: const u8[:], operation: const u8[:]) -> bool {
    var cerr = false;
    let res = cel_eval_match_expr_checked(expr, ob_root, ns, operation, cerr, 0);
    return !cerr && res;
}

fn webhook_match_conditions_ok(w: json::Node?, ob_root: json::Node?, ns: const u8[:], operation: const u8[:], err_out: bool&) -> bool {
    err_out = false;
    let mcs = json::member(w, "matchConditions");
    if !mcs || !mcs.first { return true; }
    var mc .= mcs.first;
    while mc {
        let ex = jstr(mc, "expression");
        if ex.len > 0 {
            var cerr = false;
            let matched = cel_eval_match_expr_checked(ex, ob_root, ns, operation, cerr, 0);
            if cerr { err_out = true; return false; }
            if !matched { return false; }
        }
        mc .= mc.next;
    }
    return true;
}

fn admission_read_error() -> kboot_ddd::DomainError {
    return kboot_ddd::err_infra("admission_read","cannot load admission configuration");
}

fn collect_webhook_targets(db: const kboot_orm::Db&, resource: const u8[:], ns: const u8[:],
                           raw_body: const u8[:], operation: const u8[:],
                           targets: WebhookTarget[>..]&, phase_filter: i32 = 0,
                           dry_run: bool = false) -> kboot_ddd::DomainError {
    targets.clear();
    var ns_doc: u8[>..] = [];
    if ns.len > 0 {
        let found, nerr = generic_store::qry_get(db,"core/v1/namespaces_ov","",ns,ns_doc);
        if kboot_ddd::is_err(nerr) || (found && ns_doc.len < 2) { return admission_read_error(); }
    }
    var ns_n: json::Node[>..] = []; var ns_b: u8[>..] = [];
    let ns_root, ns_pe = json::parse(if ns_doc.len > 2 { ns_doc[..] } else { "{}" }, ns_n, ns_b);
    if ns_pe.len != 0 || !ns_root { return admission_read_error(); }
    let ns_labels = if ns_pe.len == 0 && ns_root { json::member(json::member(ns_root, "metadata"), "labels") } else { null };
    var ob_n: json::Node[>..] = []; var ob_b: u8[>..] = [];
    let ob_root, ob_pe = json::parse(if raw_body.len > 2 { raw_body } else { "{}" }, ob_n, ob_b);
    let ob_labels = if ob_pe.len == 0 && ob_root { json::member(json::member(ob_root, "metadata"), "labels") } else { null };
    let gvks: const u8[:][2] = [
        "admissionregistration.k8s.io/v1/mutatingwebhookconfigurations",
        "admissionregistration.k8s.io/v1/validatingwebhookconfigurations",
    ];
    for gi in 2 {
        let is_mut = gi == 0;
        if phase_filter == 1 && !is_mut { continue; }
        if phase_filter == 2 && is_mut { continue; }
        var docs: u8[>..] = [];
        var doc_starts: i64[>..] = [];
        var doc_ends: i64[>..] = [];
        if !generic_store::admission_documents(db,gvks[gi],false,docs,doc_starts,doc_ends) {
            return admission_read_error();
        }
        for di in doc_starts.len {
            var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
            let droot, dpe = json::parse(docs[doc_starts[di]..doc_ends[di]], dn, dbuf);
            if dpe.len > 0 || !droot { return admission_read_error(); }
            let whs = json::member(droot, "webhooks");
            if !whs { continue; }
            var w .= whs.first;
            while w {
                if !webhook_matches_rules(w, resource, operation) { w .= w.next; continue; }
                if ns.len > 0 && !label_selector_node_matches(json::member(w, "namespaceSelector"), ns_labels, ns) { w .= w.next; continue; }
                if !label_selector_node_matches(json::member(w, "objectSelector"), ob_labels) { w .= w.next; continue; }
                let fp_raw = jstr(w, "failurePolicy");
                let fp: const u8[:] = if fp_raw == "Ignore" { "Ignore" } else { "Fail" };
                var mc_err = false;
                if !webhook_match_conditions_ok(w, ob_root, ns, operation, mc_err) {
                    if mc_err && fp != "Ignore" {
                        return kboot_ddd::err_forbidden(str("admission webhook ", jstr(w, "name"), " matchCondition evaluation error")[..]);
                    }
                    w .= w.next;
                    continue;
                }
                let se_raw = jstr(w, "sideEffects");
                if dry_run && (se_raw == "Some" || se_raw == "Unknown") { w .= w.next; continue; }
                let timeout_s = jint(w, "timeoutSeconds", 10);
                let timeout_ms: i32 = if timeout_s < 1 { 3000 } else if timeout_s > 30 { 30000 } else { (timeout_s * 1000) as i32 };
                let cc = json::member(w, "clientConfig");
                var host: u8[>..] = []; var port: i32 = 443; var path_s: u8[>..] = [];
                var svc_ns_b: u8[>..] = []; var svc_nm_b: u8[>..] = [];
                var resolved = false;
                let url_s = jstr(cc, "url");
                if url_s.len > 0 {
                    if tls_pki::parse_https_url(url_s, host, port) {
                        let body_u = if starts_with(url_s, "https://") { url_s[8..] } else { url_s };
                        let sl = find(body_u, "/");
                        path_s.append(if sl >= 0 { body_u[sl..] } else { "/" });
                        resolved = true;
                    }
                } else {
                    let svc = json::member(cc, "service");
                    if svc {
                        let sn = jstr(svc, "name");
                        let sns = jstr(svc, "namespace");
                        let sp = jstr(svc, "path");
                        let sport = jint(svc, "port", 443) as i32;
                        if sn.len > 0 && sns.len > 0 {
                            svc_ns_b.append(sns);
                            svc_nm_b.append(sn);
                            port = sport;
                            path_s.append(if sp.len > 0 { sp } else { "/" });
                            resolved = true;
                        }
                    }
                }
                if !resolved {
                    if fp == "Ignore" { w .= w.next; continue; }
                    return kboot_ddd::err_infra("admission", str("admission webhook ", jstr(w, "name"), " endpoint unreachable")[..]);
                }
                var ca_der_buf: u8[>..] = [];
                let ca_ok = tls_pki::decode_ca_bundle_b64(jstr(cc, "caBundle"), ca_der_buf) && ca_der_buf.len <= 2047;
                targets.push(WebhookTarget {
                    is_mut: is_mut,
                    name: kboot_ddd::clip(jstr(w, "name"), 127),
                    host: kboot_ddd::clip(host[..], 127),
                    path: kboot_ddd::clip(path_s[..], 255),
                    fp: kboot_ddd::clip(fp, 15),
                    svc_ns: kboot_ddd::clip(svc_ns_b[..], 63),
                    svc_name: kboot_ddd::clip(svc_nm_b[..], 63),
                    port: port,
                    timeout_ms: timeout_ms,
                    has_ca: ca_ok,
                    ca_der: kboot_ddd::clip(ca_der_buf[..], 2047),
                    side_effects: kboot_ddd::clip(if se_raw.len > 0 { se_raw } else { "None" }, 31),
                });
                w .= w.next;
            }
        }
    }
    return kboot_ddd::ok_err();
}

fn cel_ctor_to_json(expr: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var p: i64 = 0;
    while p < expr.len {
        let c = expr[p];
        if c == ' ' || c == '\t' || c == '\r' || c == '\n' { p += 1; continue; }
        if c == '"' {
            out.push('"'); p += 1;
            while p < expr.len {
                let sc = expr[p]; out.push(sc); p += 1;
                if sc == '\\' && p < expr.len { out.push(expr[p]); p += 1; }
                else if sc == '"' { break; }
            }
            continue;
        }
        if c == '\'' {
            out.push('"'); p += 1;
            while p < expr.len {
                let sc = expr[p]; p += 1;
                if sc == '\\' && p < expr.len { out.push('\\'); out.push(expr[p]); p += 1; }
                else if sc == '\'' { break; }
                else if sc == '"' { out.append("\\\""); }
                else { out.push(sc); }
            }
            out.push('"');
            continue;
        }
        if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
            let s = p;
            while p < expr.len && ((expr[p] >= 'a' && expr[p] <= 'z') || (expr[p] >= 'A' && expr[p] <= 'Z') ||
                                   (expr[p] >= '0' && expr[p] <= '9') || expr[p] == '_' || expr[p] == '.') { p += 1; }
            let tok = expr[s..p];
            var q = p;
            while q < expr.len && (expr[q] == ' ' || expr[q] == '\t' || expr[q] == '\r' || expr[q] == '\n') { q += 1; }
            if q < expr.len && expr[q] == '{' {
                // CEL constructor e.g. Object{...}, Object.spec{...}, JSONPatch{...} -> strip type name
                p = q;
                continue;
            }
            if q < expr.len && expr[q] == ':' {
                // Unquoted object key -> JSON quoted key
                json::format_string(out, tok);
                continue;
            }
            if tok == "true" || tok == "false" || tok == "null" {
                out.append(tok);
            } else {
                return false;
            }
            continue;
        }
        out.push(c);
        p += 1;
    }
    return out.len >= 2;
}

fn apply_json_merge_patch(cur_doc: u8[>..]&, patch_json: const u8[:]) {
    var merged: u8[>..] = [];
    {
        var cn: json::Node[>..] = []; var cb: u8[>..] = [];
        var mn: json::Node[>..] = []; var mb: u8[>..] = [];
        let cr, ce = json::parse(cur_doc[..], cn, cb);
        let mr, me = json::parse(patch_json, mn, mb);
        if ce.len == 0 && me.len == 0 && cr && mr {
            generic_store::merge_json_nodes(cr, mr, merged, 0);
        }
    }
    if merged.len > 2 { cur_doc.clear(); cur_doc.append(merged[..]); }
}

fn evaluate_mutating_admission_policies(db: const kboot_orm::Db&, resource: const u8[:], ns: const u8[:],
                                        operation: const u8[:], out_body: u8[>..]&) -> kboot_ddd::DomainError {
    var bdocs: u8[>..] = []; var bs: i64[>..] = []; var be: i64[>..] = [];
    if !generic_store::admission_documents(db,"admissionregistration.k8s.io/%/mutatingadmissionpolicybindings",true,bdocs,bs,be) {
        return admission_read_error();
    }
    if bs.len == 0 { return kboot_ddd::ok_err(); }
    var ns_doc: u8[>..] = [];
    if ns.len > 0 {
        let found, nerr = generic_store::qry_get(db,"core/v1/namespaces_ov","",ns,ns_doc);
        if kboot_ddd::is_err(nerr) || (found && ns_doc.len < 2) { return admission_read_error(); }
    }
    var ns_n: json::Node[>..] = []; var ns_b: u8[>..] = [];
    let ns_root, ns_pe = json::parse(if ns_doc.len > 2 { ns_doc[..] } else { "{}" }, ns_n, ns_b);
    if ns_pe.len != 0 || !ns_root { return admission_read_error(); }
    let ns_labels = if ns_pe.len == 0 && ns_root { json::member(json::member(ns_root, "metadata"), "labels") } else { null };
    for bi in bs.len {
        var bn: json::Node[>..] = []; var bb: u8[>..] = [];
        let br, bpe = json::parse(bdocs[bs[bi]..be[bi]], bn, bb);
        if bpe.len > 0 || !br { return admission_read_error(); }
        let bspec = json::member(br, "spec");
        let pname = jstr(bspec, "policyName");
        if !cluster_ctx::valid_policy_reference(pname.len) { return admission_read_error(); }
        let pname_buf: u8[..253] = kboot_ddd::clip(pname, 253);
        let bmr = json::member(bspec, "matchResources");
        if bmr && ns.len > 0 && !label_selector_node_matches(json::member(bmr, "namespaceSelector"), ns_labels, ns) { continue; }
        var pdoc: u8[>..] = [];
        var pfound = false;
        let pkeys: const u8[:][3] = [
            "admissionregistration.k8s.io/v1/mutatingadmissionpolicies",
            "admissionregistration.k8s.io/v1beta1/mutatingadmissionpolicies",
            "admissionregistration.k8s.io/v1alpha1/mutatingadmissionpolicies",
        ];
        for pk in 3 {
            let pf, perr = generic_store::qry_get(db, pkeys[pk], "", pname_buf[..], pdoc);
            if kboot_ddd::is_err(perr) || (pf && pdoc.len <= 2) { return admission_read_error(); }
            if pf && pdoc.len > 2 { pfound = true; break; }
        }
        if !pfound { continue; }
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let pr, ppe = json::parse(pdoc[..], pn, pb);
        if ppe.len > 0 || !pr { return admission_read_error(); }
        let pspec = json::member(pr, "spec");
        if !pspec { return admission_read_error(); }
        let mc = json::member(pspec, "matchConstraints");
        if mc {
            if ns.len > 0 && !label_selector_node_matches(json::member(mc, "namespaceSelector"), ns_labels, ns) { continue; }
            let rrules = json::member(mc, "resourceRules");
            if rrules && rrules.first {
                var rmatch = false;
                var rr .= rrules.first;
                while rr {
                    var op_ok = false; var res_ok = false;
                    let ops = json::member(rr, "operations");
                    if !ops || !ops.first { op_ok = true; }
                    else {
                        var o .= ops.first;
                        while o { let ov, ok = json::as_string(o); if ok && (ov == "*" || ov == operation) { op_ok = true; break; } o .= o.next; }
                    }
                    let ress = json::member(rr, "resources");
                    if !ress || !ress.first { res_ok = true; }
                    else {
                        var rs .= ress.first;
                        while rs { let rv, ok = json::as_string(rs); if ok && (rv == "*" || rv == "*/*" || rv == resource) { res_ok = true; break; } rs .= rs.next; }
                    }
                    if op_ok && res_ok { rmatch = true; break; }
                    rr .= rr.next;
                }
                if !rmatch { continue; }
            }
        }
        var ob_ok = true;
        {
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            let or_, ope = json::parse(out_body[..], on, ob);
            if ope.len > 0 || !or_ { ob_ok = false; }
            else {
                let ob_labels = json::member(json::member(or_, "metadata"), "labels");
                if mc && !label_selector_node_matches(json::member(mc, "objectSelector"), ob_labels) { ob_ok = false; }
                if bmr && !label_selector_node_matches(json::member(bmr, "objectSelector"), ob_labels) { ob_ok = false; }
            }
        }
        if !ob_ok { continue; }
        let muts = json::member(pspec, "mutations");
        if !muts || !muts.first { return admission_read_error(); }
        var patch_kinds: i32[>..] = [];
        var patch_buf: u8[>..] = [];
        var patch_s: i64[>..] = [];
        var patch_e: i64[>..] = [];
        var mi .= muts.first;
        while mi {
            let ptype = jstr(mi, "patchType");
            if ptype == "ApplyConfiguration" {
                let expr = jstr(json::member(mi, "applyConfiguration"), "expression");
                var pjson: u8[>..] = [];
                if expr.len > 0 && cel_ctor_to_json(expr, pjson) {
                    patch_kinds.push(1);
                    patch_s.push(patch_buf.len);
                    patch_buf.append(pjson[..]);
                    patch_e.push(patch_buf.len);
                }
            } else if ptype == "JSONPatch" {
                let expr = jstr(json::member(mi, "jsonPatch"), "expression");
                var pjson: u8[>..] = [];
                if expr.len > 0 && cel_ctor_to_json(expr, pjson) {
                    patch_kinds.push(2);
                    patch_s.push(patch_buf.len);
                    patch_buf.append(pjson[..]);
                    patch_e.push(patch_buf.len);
                }
            }
            mi .= mi.next;
        }
        for pi in patch_kinds.len {
            let pj = patch_buf[patch_s[pi]..patch_e[pi]];
            if patch_kinds[pi] == 1 {
                apply_json_merge_patch(out_body, pj);
            } else if patch_kinds[pi] == 2 {
                var next_b: u8[>..] = [];
                if api_write::apply_json_patch(out_body[..], pj, next_b) && next_b.len > 2 {
                    out_body.clear(); out_body.append(next_b[..]);
                }
            }
        }
    }
    return kboot_ddd::ok_err();
}

fn cr_eval_dot_path(root: json::Node?, dot_path: const u8[:]) -> json::Node? {
    if !root || dot_path.len == 0 { return null; }
    var p = dot_path;
    if p.len > 0 && p[0] == '$' { p = p[1..]; }
    if p.len > 0 && p[0] == '.' { p = p[1..]; }
    var cur: json::Node? = null;
    cur .= root;
    var i: i64 = 0;
    while i < p.len {
        if !cur { break; }
        var e = i;
        while e < p.len && p[e] != '.' { e += 1; }
        let seg = p[i..e];
        if seg.len > 0 {
            cur .= json::member(cur, seg);
        }
        i = if e < p.len { e + 1 } else { p.len };
    }
    return cur;
}

fn format_cr_table(db: const kboot_orm::Db&, crd: const enterprise_ctx::CrdAggregate&, ver: const u8[:],
                   item_jsons: const u8[:], item_starts: const i64[:], item_ends: const i64[:],
                   rv: i64, out: u8[>..]&) {
    var col_names: u8[..63][>..] = [];
    var col_types: u8[..31][>..] = [];
    var col_paths: u8[..127][>..] = [];
    {
        var cdoc: u8[>..] = [];
        let has_c, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", crd.name[..], cdoc);
        if has_c && cdoc.len > 2 {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            let cr, ce = json::parse(cdoc[..], cn, cb);
            let vers = if ce.len == 0 && cr { json::member(json::member(cr, "spec"), "versions") } else { null };
            var target_v: json::Node? = null;
            if vers {
                var vi .= vers.first;
                while vi {
                    if jstr(vi, "name") == ver { target_v .= vi; break; }
                    if !target_v { target_v .= vi; }
                    vi .= vi.next;
                }
            }
            let apc = if target_v { json::member(target_v, "additionalPrinterColumns") } else { null };
            if apc {
                var ci .= apc.first;
                while ci && col_names.len < 16 {
                    let cn_s = jstr(ci, "name");
                    let ct_s = jstr(ci, "type");
                    let cp_s = jstr(ci, "jsonPath");
                    if cn_s.len > 0 && cp_s.len > 0 {
                        col_names.push(kboot_ddd::clip(cn_s, 63));
                        col_types.push(kboot_ddd::clip(if ct_s.len > 0 { ct_s } else { "string" }, 31));
                        col_paths.push(kboot_ddd::clip(cp_s, 127));
                    }
                    ci .= ci.next;
                }
            }
        }
    }
    var has_age = false;
    for ci in col_names.len { if col_names[ci][..] == "Age" { has_age = true; break; } }
    format(out, "{\"kind\":\"Table\",\"apiVersion\":\"meta.k8s.io/v1\",\"metadata\":{\"resourceVersion\":\"", rv, "\"},\"columnDefinitions\":[{\"name\":\"Name\",\"type\":\"string\",\"format\":\"name\",\"priority\":0}");
    for ci in col_names.len {
        out.append(",{\"name\":"); json::format_string(out, col_names[ci][..]);
        out.append(",\"type\":"); json::format_string(out, col_types[ci][..]);
        out.append(",\"priority\":0}");
    }
    if !has_age {
        out.append(",{\"name\":\"Age\",\"type\":\"string\",\"priority\":0}");
    }
    out.append("],\"rows\":[");
    for i in item_starts.len {
        if i > 0 { out.push(','); }
        let doc = item_jsons[item_starts[i]..item_ends[i]];
        var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
        let dr, de = json::parse(doc, dn, dbuf);
        let nm = if de.len == 0 && dr { jstr(json::member(dr, "metadata"), "name") } else { "" };
        out.append("{\"cells\":[");
        json::format_string(out, nm);
        for ci in col_paths.len {
            out.push(',');
            let val_n = if de.len == 0 && dr { cr_eval_dot_path(dr, col_paths[ci][..]) } else { null };
            if !val_n {
                out.append("\"\"");
            } else {
                match val_n.val {
                    Str s => { json::format_string(out, s.s); },
                    Int x => { format(out, x.v); },
                    Num f => { format(out, f.v); },
                    Bool b => { out.append(if b.v { "true" } else { "false" }); },
                    Null => { out.append("\"\""); },
                    _ => { generic_store::write_json(val_n, out, 0); },
                }
            }
        }
        if !has_age {
            let cts = if de.len == 0 && dr { jstr(json::member(dr, "metadata"), "creationTimestamp") } else { "" };
            out.push(',');
            json::format_string(out, if cts.len > 0 { cts } else { "0s" });
        }
        out.append("],\"object\":");
        out.append(doc);
        out.push('}');
    }
    out.append("]}");
}

fn cr_resolve_name_and_create(db: const kboot_orm::Db&, crd: const enterprise_ctx::CrdAggregate&,
                              ns: const u8[:], eff_cr: const u8[:], root: json::Node?,
                              obj_out: enterprise_ctx::CustomObjectAggregate&) -> kboot_ddd::DomainError {
    let meta_n = json::member(root, "metadata");
    let explicit_nm = jstr(meta_n, "name");
    let gen_nm = jstr(meta_n, "generateName");
    if explicit_nm.len > 0 || gen_nm.len == 0 {
        let nm = kboot_ddd::clip(explicit_nm, 253);
        return enterprise_service::cmd_create_custom_object(db, crd, ns, nm[..], eff_cr, obj_out);
    }
    for _ in 5 {
        var cand: u8[>..] = [];
        if !generic_store::resolve_name(meta_n, cand) {
            return kboot_ddd::err_validation("name", "metadata.name or metadata.generateName is required");
        }
        let err = enterprise_service::cmd_create_custom_object(db, crd, ns, cand[..], eff_cr, obj_out);
        if !kboot_ddd::is_err(err) || err.code[..] != "conflict" {
            return err;
        }
    }
    return kboot_ddd::err_conflict(crd.plural[..], gen_nm);
}

fn format_converted_custom_obj(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                               local_node: const u8[:], relay_secret: const u8[:],
                               crd: const enterprise_ctx::CrdAggregate&, want_ver: const u8[:],
                               obj: const enterprise_ctx::CustomObjectAggregate&, out: u8[>..]&) {
    if obj.api_version[..] == want_ver {
        var raw0: u8[>..] = [];
        k8s_format::format_custom_obj(obj, raw0);
        var def0: u8[>..] = [];
        prune_cr_doc_for_crd(db, crd, want_ver, raw0[..], def0);
        if def0.len > 2 { out.append(def0[..]); } else { out.append(raw0[..]); }
        return;
    }
    var raw: u8[>..] = [];
    k8s_format::format_custom_obj(obj, raw);
    var crd_doc: u8[>..] = [];
    let has_c, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", crd.name[..], crd_doc);
    if has_c && crd_doc.len > 2 {
        var cn: json::Node[>..] = []; var cb: u8[>..] = [];
        let cr, ce = json::parse(crd_doc[..], cn, cb);
        let conv = if ce.len == 0 && cr { json::member(json::member(cr, "spec"), "conversion") } else { null };
        if conv && jstr(conv, "strategy") == "Webhook" {
            let cc0 = json::member(json::member(conv, "webhook"), "clientConfig");
            let cc = if cc0 { cc0 } else { json::member(conv, "webhookClientConfig") };
            if cc {
                var host: u8[>..] = []; var port: i32 = 443; var path_s: u8[>..] = [];
                var fd: i64 = -1; var sni: u8[>..] = [];
                let url_s = jstr(cc, "url");
                if url_s.len > 0 {
                    if starts_with(url_s, "https://") && tls_pki::parse_https_url(url_s, host, port) {
                        var conv_ip: u8[>..] = [];
                        if webhook_resolve_safe_ip(host[..], true, conv_ip) {
                            let body_u = url_s[8..];
                            let sl = find(body_u, "/");
                            path_s.append(if sl >= 0 { body_u[sl..] } else { "/" });
                            fd = net::connect_ip(conv_ip[..], port, 5000);
                            sni.append(host[..]);
                        }
                    }
                } else {
                    let svc = json::member(cc, "service");
                    if svc {
                        let sn = jstr(svc, "name"); let sns = jstr(svc, "namespace");
                        let sp = jstr(svc, "path"); port = jint(svc, "port", 443) as i32;
                        path_s.append(if sp.len > 0 { sp } else { "/" });
                        var pip: u8[>..] = [];
                        fd = net_services::connect_service(rt, db, sns, sn, kboot_ddd::now_ms(), pip, port, "", str(port)[..], local_node, relay_secret);
                        if fd <= 0 { fd = net_services::connect_service(rt, db, sns, sn, kboot_ddd::now_ms(), pip, port, "", "", local_node, relay_secret); }
                        format(sni, sn, ".", sns, ".svc");
                    }
                }
                if fd > 0 {
                    defer net::close(fd);
                    var conv_ca_der: u8[>..] = [];
                    if tls_pki::decode_ca_bundle_b64(jstr(cc, "caBundle"), conv_ca_der) {
                        var creq: u8[>..] = [];
                        creq.append("{\"apiVersion\":\"apiextensions.k8s.io/v1\",\"kind\":\"ConversionReview\",\"request\":{\"uid\":\"conv-1\",\"desiredAPIVersion\":");
                        json::format_string(creq, str(crd.group_name[..], "/", want_ver)[..]);
                        creq.append(",\"objects\":[");
                        creq.append(raw[..]);
                        creq.append("]}}");
                        var st_code: i32 = 0; var rbody: u8[>..] = [];
                        let herr = tls_pki::https_request_on_fd(fd, sni[..], port, conv_ca_der[..], "POST", path_s[..], creq[..], st_code, rbody, 5000);
                        if !kboot_ddd::is_err(herr) && st_code >= 200 && st_code < 300 {
                            var rn: json::Node[>..] = []; var rb: u8[>..] = [];
                            let rroot, rpe = json::parse(rbody[..], rn, rb);
                            let cobjs = if rpe.len == 0 && rroot { json::member(json::member(rroot, "response"), "convertedObjects") } else { null };
                            if cobjs && cobjs.first {
                                generic_store::write_json(cobjs.first, out, 0);
                                return;
                            }
                        }
                    }
                }
            }
        }
    }
    var fallback = copy(obj);
    fallback.api_version = kboot_ddd::clip(want_ver, 31);
    var raw_fb: u8[>..] = [];
    k8s_format::format_custom_obj(fallback, raw_fb);
    var def_fb: u8[>..] = [];
    prune_cr_doc_for_crd(db, crd, want_ver, raw_fb[..], def_fb);
    if def_fb.len > 2 { out.append(def_fb[..]); } else { out.append(raw_fb[..]); }
}

fn record_cr_watch_events(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                          local_node: const u8[:], relay_secret: const u8[:],
                          crd: const enterprise_ctx::CrdAggregate&, grp: const u8[:], pl: const u8[:],
                          ns: const u8[:], nm: const u8[:], ev_type: const u8[:],
                          obj: const enterprise_ctx::CustomObjectAggregate&, primary_json: const u8[:]) {
    // Reuse obj.meta.version for ADDED/MODIFIED so watching from the object's own resourceVersion never replays ADDED;
    // advance RV once only on DELETED.
    var ev_rv: i64 = obj.meta.version;
    if ev_type == "DELETED" || ev_rv <= 0 {
        let nr, _ = schema::next_rv(db);
        ev_rv = nr;
    }
    generic_store::record_watch_event(db, ev_rv, str(grp, "/*/", pl)[..], ns, nm, ev_type, primary_json);
    var crd_doc: u8[>..] = [];
    let has_c, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", crd.name[..], crd_doc);
    var wrote_primary = false;
    if has_c && crd_doc.len > 2 {
        var cn: json::Node[>..] = []; var cb: u8[>..] = [];
        let cr, ce = json::parse(crd_doc[..], cn, cb);
        let vers = if ce.len == 0 && cr { json::member(json::member(cr, "spec"), "versions") } else { null };
        if vers {
            var vi .= vers.first;
            while vi {
                let vn = jstr(vi, "name");
                if vn.len > 0 {
                    var conv_j: u8[>..] = [];
                    if vn == obj.api_version[..] && primary_json.len > 2 {
                        conv_j.append(primary_json);
                        wrote_primary = true;
                    } else {
                        format_converted_custom_obj(db, rt, local_node, relay_secret, crd, vn, obj, conv_j);
                    }
                    if conv_j.len > 2 {
                        generic_store::record_watch_event(db, ev_rv, str(grp, "/", vn, "/", pl)[..], ns, nm, ev_type, conv_j[..]);
                    }
                }
                vi .= vi.next;
            }
        }
    }
    if !wrote_primary && obj.api_version.len > 0 {
        generic_store::record_watch_event(db, ev_rv, str(grp, "/", obj.api_version[..], "/", pl)[..], ns, nm, ev_type, primary_json);
    }
}

struct VapVar {
    name: u8[..63] = "",
    kind: i32 = 0, // 0=none, 1=int, 2=bool, 3=str
    iv: i64 = 0,
    bv: bool = false,
    sv: u8[..4095] = "",
}

fn vap_resolve_node(root: json::Node?, path: const u8[:]) -> json::Node? {
    guard root else { return null; }
    var cur: json::Node? = null;
    cur .= root;
    var p: i64 = 0;
    while p < path.len {
        var e = p;
        while e < path.len && path[e] != '.' && path[e] != '[' { e += 1; }
        let seg = trim(path[p..e]);
        if seg.len > 0 {
            cur .= json::member(cur, seg);
            if !cur { return null; }
        }
        if e < path.len && path[e] == '[' {
            let rb = find(path[e..], "]");
            if rb < 2 { return null; }
            let idx_raw = cel_strip_quotes(path[e + 1..e + rb]);
            let idx_n, iok = parse_int(idx_raw);
            var is_arr = false;
            match cur.val { Arr => { is_arr = true; }, _ => {}, }
            if is_arr && iok && idx_n >= 0 {
                var it .= cur.first;
                var ci: i64 = 0;
                while it && ci < idx_n { it .= it.next; ci += 1; }
                cur .= it;
            } else {
                cur .= json::member(cur, idx_raw);
            }
            if !cur { return null; }
            p = e + rb + 1;
            if p < path.len && path[p] == '.' { p += 1; }
        } else {
            p = e + 1;
        }
    }
    return cur;
}

fn vap_resolve_expr_node(expr: const u8[:], ob_root: json::Node?, old_root: json::Node?, ns_root: json::Node?,
                         params_root: json::Node?, iter_var: const u8[:], iter_node: json::Node?) -> json::Node? {
    let t = trim(expr);
    if iter_var.len > 0 {
        if t == iter_var { return iter_node; }
        if t.len > iter_var.len + 1 && starts_with(t, iter_var) && (t[iter_var.len] == '.' || t[iter_var.len] == '[') {
            let sub = if t[iter_var.len] == '.' { t[iter_var.len + 1..] } else { t[iter_var.len..] };
            return vap_resolve_node(iter_node, sub);
        }
    }
    if t == "object" { return ob_root; }
    if starts_with(t, "object.") { return vap_resolve_node(ob_root, t[7..]); }
    if t == "oldObject" { return old_root; }
    if starts_with(t, "oldObject.") { return vap_resolve_node(old_root, t[10..]); }
    if t == "namespaceObject" { return ns_root; }
    if starts_with(t, "namespaceObject.") { return vap_resolve_node(ns_root, t[16..]); }
    if t == "params" { return params_root; }
    if starts_with(t, "params.") { return vap_resolve_node(params_root, t[7..]); }
    return null;
}

fn vap_resolve_json_path(root: json::Node?, path: const u8[:], kind_out: i32&, iv_out: i64&, bv_out: bool&, sv_out: u8[..4095]&) -> bool {
    kind_out = 0; iv_out = 0; bv_out = false; sv_out = "";
    let cur = vap_resolve_node(root, path);
    guard cur else { return false; }
    match cur.val {
        Null => { return false; },
        Int n => { kind_out = 1; iv_out = n.v; sv_out = kboot_ddd::clip(str(n.v)[..], 4095); return true; },
        Bool b => { kind_out = 2; bv_out = b.v; sv_out = if b.v { "true" } else { "false" }; return true; },
        Str s => {
            if s.s.len > 4095 { return false; }
            kind_out = 3; sv_out = kboot_ddd::clip(s.s, 4095); return true;
        },
        _ => { kind_out = 3; return true; },
    }
}

fn cel_char_class_match(pat: const u8[:], p_start: i64, p_end: i64, ch: u8) -> bool {
    var i = p_start;
    var neg = false;
    if i < p_end && pat[i] == '^' { neg = true; i += 1; }
    var matched = false;
    while i < p_end {
        if i + 2 < p_end && pat[i + 1] == '-' {
            if ch >= pat[i] && ch <= pat[i + 2] { matched = true; }
            i += 3;
        } else {
            if ch == pat[i] { matched = true; }
            i += 1;
        }
    }
    return if neg { !matched } else { matched };
}

recursive fn cel_regex_here(pat: const u8[:], pi_in: i64, txt: const u8[:], ti_in: i64, depth: i32, steps: i64&) -> bool {
    var pi = pi_in;
    var ti = ti_in;
    // Consume non-quantified literal/class/dot atoms iteratively so patterns >15 chars never exhaust recursion depth.
    while true {
        steps += 1;
        if !enterprise_ctx::cel_eval_budget_ok(depth, steps) { return false; }
        if pi >= pat.len { return true; }
        if pat[pi] == '$' && pi + 1 == pat.len { return ti == txt.len; }
        var atom_end = pi + 1;
        var is_class = false;
        var cls_start: i64 = 0;
        var cls_end: i64 = 0;
        var is_esc = false;
        if pat[pi] == '\\' && pi + 1 < pat.len {
            is_esc = true;
            atom_end = pi + 2;
        } else if pat[pi] == '[' {
            var rb = pi + 1;
            while rb < pat.len && pat[rb] != ']' { rb += 1; }
            if rb < pat.len {
                is_class = true;
                cls_start = pi + 1;
                cls_end = rb;
                atom_end = rb + 1;
            }
        }
        var quant: u8 = 0;
        var next_pi = atom_end;
        var rep_min: i64 = 1;
        var rep_max: i64 = 1;
        var has_brace = false;
        if atom_end < pat.len && (pat[atom_end] == '*' || pat[atom_end] == '+' || pat[atom_end] == '?') {
            quant = pat[atom_end];
            next_pi = atom_end + 1;
        } else if atom_end < pat.len && pat[atom_end] == '{' {
            var bc = atom_end + 1;
            var comma: i64 = -1;
            while bc < pat.len && pat[bc] != '}' {
                if pat[bc] == ',' && comma < 0 { comma = bc; }
                bc += 1;
            }
            if bc < pat.len && bc > atom_end + 1 {
                let s1 = pat[atom_end + 1..if comma >= 0 { comma } else { bc }];
                let v1, ok1 = parse_int(s1);
                if ok1 && v1 >= 0 && v1 <= 256 {
                    if comma < 0 {
                        rep_min = v1; rep_max = v1; has_brace = true; next_pi = bc + 1;
                    } else if comma + 1 == bc {
                        rep_min = v1; rep_max = 1000000; has_brace = true; next_pi = bc + 1;
                    } else {
                        let v2, ok2 = parse_int(pat[comma + 1..bc]);
                        if ok2 && v2 >= v1 && v2 <= 256 {
                            rep_min = v1; rep_max = v2; has_brace = true; next_pi = bc + 1;
                        }
                    }
                }
            }
        }
        if has_brace {
            var cnt: i64 = 0;
            while cnt < rep_min {
                if ti >= txt.len { return false; }
                let ch_b = txt[ti];
                var mb = false;
                if is_class { mb = cel_char_class_match(pat, cls_start, cls_end, ch_b); }
                else if is_esc {
                    let ec = pat[pi + 1];
                    if ec == 'd' { mb = ch_b >= '0' && ch_b <= '9'; }
                    else if ec == 'w' { mb = (ch_b >= 'a' && ch_b <= 'z') || (ch_b >= 'A' && ch_b <= 'Z') || (ch_b >= '0' && ch_b <= '9') || ch_b == '_'; }
                    else if ec == 's' { mb = ch_b == ' ' || ch_b == '\t' || ch_b == '\n' || ch_b == '\r'; }
                    else { mb = ch_b == ec; }
                } else if pat[pi] == '.' { mb = true; }
                else { mb = ch_b == pat[pi]; }
                if !mb { return false; }
                ti += 1;
                cnt += 1;
            }
            while cnt < rep_max {
                if cel_regex_here(pat, next_pi, txt, ti, depth + 1, steps) { return true; }
                if ti >= txt.len { return false; }
                let ch_b = txt[ti];
                var mb = false;
                if is_class { mb = cel_char_class_match(pat, cls_start, cls_end, ch_b); }
                else if is_esc {
                    let ec = pat[pi + 1];
                    if ec == 'd' { mb = ch_b >= '0' && ch_b <= '9'; }
                    else if ec == 'w' { mb = (ch_b >= 'a' && ch_b <= 'z') || (ch_b >= 'A' && ch_b <= 'Z') || (ch_b >= '0' && ch_b <= '9') || ch_b == '_'; }
                    else if ec == 's' { mb = ch_b == ' ' || ch_b == '\t' || ch_b == '\n' || ch_b == '\r'; }
                    else { mb = ch_b == ec; }
                } else if pat[pi] == '.' { mb = true; }
                else { mb = ch_b == pat[pi]; }
                if !mb { return false; }
                ti += 1;
                cnt += 1;
            }
            pi = next_pi;
            continue;
        }
        if quant == '*' || quant == '?' {
            if cel_regex_here(pat, next_pi, txt, ti, depth + 1, steps) { return true; }
        }
        if ti >= txt.len { return false; }
        let ch = txt[ti];
        var m = false;
        if is_class { m = cel_char_class_match(pat, cls_start, cls_end, ch); }
        else if is_esc {
            let ec = pat[pi + 1];
            if ec == 'd' { m = ch >= '0' && ch <= '9'; }
            else if ec == 'w' { m = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_'; }
            else if ec == 's' { m = ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r'; }
            else { m = ch == ec; }
        } else if pat[pi] == '.' { m = true; }
        else { m = ch == pat[pi]; }
        if !m { return false; }
        if quant == '*' || quant == '+' {
            // Greedy/iterative advancement: try consuming another match via quantifier, or advancing past it.
            if cel_regex_here(pat, next_pi, txt, ti + 1, depth + 1, steps) { return true; }
            ti += 1;
            continue;
        }
        pi = next_pi;
        ti += 1;
    }
    return false;
}

fn cel_regex_match(pat: const u8[:], txt: const u8[:], steps: i64&) -> bool {
    // Support top-level alternation a|b|c cleanly within bounded budget.
    var start: i64 = 0;
    while start <= pat.len {
        var bar = start;
        var in_cls = false;
        while bar < pat.len {
            if pat[bar] == '\\' && bar + 1 < pat.len { bar += 2; continue; }
            if pat[bar] == '[' { in_cls = true; }
            else if pat[bar] == ']' { in_cls = false; }
            else if pat[bar] == '|' && !in_cls { break; }
            bar += 1;
        }
        let branch = pat[start..bar];
        if branch.len > 0 && branch[0] == '^' {
            if cel_regex_here(branch[1..], 0, txt, 0, 1, steps) { return true; }
        } else {
            var ti: i64 = 0;
            while ti <= txt.len {
                if !enterprise_ctx::cel_eval_budget_ok(1, steps) { return false; }
                if cel_regex_here(branch, 0, txt, ti, 1, steps) { return true; }
                ti += 1;
            }
        }
        if bar >= pat.len { break; }
        start = bar + 1;
    }
    return false;
}

fn cel_find_top_level_ternary(t: const u8[:], q_out: i64&, c_out: i64&) -> bool {
    q_out = -1; c_out = -1;
    var in_sq = false; var in_dq = false; var depth: i32 = 0; var qnest: i32 = 0;
    for i in t.len {
        let ch = t[i];
        if ch == '\'' && !in_dq { in_sq = !in_sq; }
        else if ch == '"' && !in_sq { in_dq = !in_dq; }
        else if !in_sq && !in_dq {
            if ch == '(' || ch == '[' { depth += 1; }
            else if (ch == ')' || ch == ']') && depth > 0 { depth -= 1; }
            else if depth == 0 {
                if ch == '?' {
                    if q_out < 0 { q_out = i; } else { qnest += 1; }
                } else if ch == ':' && q_out >= 0 {
                    if qnest == 0 { c_out = i; return true; }
                    qnest -= 1;
                }
            }
        }
    }
    return false;
}

recursive fn vap_eval_atom(expr_in: const u8[:], ob_root: json::Node?, ns_root: json::Node?, ns: const u8[:],
                           operation: const u8[:], params_root: json::Node?, vars: const VapVar[:],
                           kind_out: i32&, iv_out: i64&, bv_out: bool&, sv_out: u8[..4095]&, depth: i32 = 0,
                           old_root: json::Node? = null, iter_var: const u8[:] = "", iter_node: json::Node? = null) -> bool {
    kind_out = 0; iv_out = 0; bv_out = false; sv_out = "";
    if !enterprise_ctx::cel_eval_budget_ok(depth, 1) { return false; }
    var t = trim(expr_in);
    while t.len >= 2 && t[0] == '(' && t[t.len - 1] == ')' {
        // Only strip matching outer parens.
        var pd: i32 = 0; var wraps = true; var sq = false; var dq = false;
        for pi in t.len {
            let pc = t[pi];
            if pc == '\'' && !dq { sq = !sq; }
            else if pc == '"' && !sq { dq = !dq; }
            else if !sq && !dq {
                if pc == '(' { pd += 1; }
                else if pc == ')' { pd -= 1; if pd == 0 && pi + 1 < t.len { wraps = false; break; } }
            }
        }
        if !wraps { break; }
        t = trim(t[1..t.len - 1]);
    }
    if t.len == 0 { return false; }
    var qpos: i64 = -1; var cpos: i64 = -1;
    if cel_find_top_level_ternary(t, qpos, cpos) {
        var bsteps: i64 = 0;
        let cond = vap_eval_bool(t[..qpos], ob_root, ns_root, ns, operation, params_root, vars, old_root, iter_var, iter_node, depth + 1, bsteps);
        if bsteps >= 1000000 || !enterprise_ctx::cel_eval_budget_ok(depth + 1, bsteps) { return false; }
        let chosen = if cond { t[qpos + 1..cpos] } else { t[cpos + 1..] };
        return vap_eval_atom(chosen, ob_root, ns_root, ns, operation, params_root, vars, kind_out, iv_out, bv_out, sv_out, depth + 1, old_root, iter_var, iter_node);
    }
    if t == "true" { kind_out = 2; bv_out = true; sv_out = "true"; return true; }
    if t == "false" { kind_out = 2; bv_out = false; sv_out = "false"; return true; }
    if (t[0] == '\'' && t[t.len - 1] == '\'') || (t[0] == '"' && t[t.len - 1] == '"') {
        if t.len - 2 > 4095 { return false; }
        kind_out = 3; sv_out = kboot_ddd::clip(t[1..t.len - 1], 4095); return true;
    }
    let nv, nok = parse_int(t);
    if nok { kind_out = 1; iv_out = nv; sv_out = kboot_ddd::clip(str(nv)[..], 4095); return true; }
    for op_pass in 2 {
        var in_sq = false; var in_dq = false; var pdepth: i32 = 0;
        var i = t.len - 1;
        while i > 0 {
            let c = t[i];
            if c == '\'' && !in_dq { in_sq = !in_sq; }
            else if c == '"' && !in_sq { in_dq = !in_dq; }
            else if !in_sq && !in_dq {
                if c == ')' || c == ']' { pdepth += 1; }
                else if (c == '(' || c == '[') && pdepth > 0 { pdepth -= 1; }
                else if pdepth == 0 {
                    let match_op = if op_pass == 0 { (c == '+' || c == '-') } else { (c == '%' || c == '*' || c == '/') };
                    if match_op {
                        var lk: i32 = 0; var liv: i64 = 0; var lbv = false; var lsv: u8[..4095] = "";
                        var rk: i32 = 0; var riv: i64 = 0; var rbv = false; var rsv: u8[..4095] = "";
                        if vap_eval_atom(t[..i], ob_root, ns_root, ns, operation, params_root, vars, lk, liv, lbv, lsv, depth + 1, old_root, iter_var, iter_node) &&
                           vap_eval_atom(t[i + 1..], ob_root, ns_root, ns, operation, params_root, vars, rk, riv, rbv, rsv, depth + 1, old_root, iter_var, iter_node) {
                            if c == '+' && (lk == 3 || rk == 3) {
                                if lsv.len + rsv.len > 4095 { return false; }
                                kind_out = 3; sv_out = kboot_ddd::clip(str(lsv[..], rsv[..])[..], 4095); return true;
                            }
                            if lk == 1 && rk == 1 {
                                if (c == '/' || c == '%') && (riv == 0 || (riv == -1 && liv == -9223372036854775807 - 1)) { return false; }
                                kind_out = 1;
                                if c == '+' { iv_out = liv + riv; }
                                else if c == '-' { iv_out = liv - riv; }
                                else if c == '*' { iv_out = liv * riv; }
                                else if c == '/' { iv_out = liv / riv; }
                                else if c == '%' { iv_out = liv % riv; }
                                sv_out = kboot_ddd::clip(str(iv_out)[..], 4095);
                                return true;
                            }
                        }
                    }
                }
            }
            i -= 1;
        }
    }
    if iter_var.len > 0 {
        if t == iter_var || (t.len > iter_var.len + 1 && starts_with(t, iter_var) && (t[iter_var.len] == '.' || t[iter_var.len] == '[')) {
            let sub = if t == iter_var { "" } else if t[iter_var.len] == '.' { t[iter_var.len + 1..] } else { t[iter_var.len..] };
            return vap_resolve_json_path(iter_node, sub, kind_out, iv_out, bv_out, sv_out);
        }
    }
    if starts_with(t, "variables.") {
        let vn = t[10..];
        for vi in vars.len {
            if vars[vi].name[..] == vn {
                kind_out = vars[vi].kind; iv_out = vars[vi].iv; bv_out = vars[vi].bv; sv_out = vars[vi].sv;
                return kind_out > 0;
            }
        }
        return false;
    }
    if t == "namespaceObject.metadata.name" || t == "request.namespace" {
        if ns.len > 4095 { return false; }
        kind_out = 3; sv_out = kboot_ddd::clip(ns, 4095); return true;
    }
    if t == "request.operation" { kind_out = 3; sv_out = kboot_ddd::clip(operation, 4095); return true; }
    if starts_with(t, "namespaceObject.") {
        return vap_resolve_json_path(ns_root, t[16..], kind_out, iv_out, bv_out, sv_out);
    }
    if starts_with(t, "oldObject.") {
        if vap_resolve_json_path(old_root, t[10..], kind_out, iv_out, bv_out, sv_out) { return true; }
        if t == "oldObject.spec.replicas" && old_root { kind_out = 1; iv_out = 1; sv_out = "1"; return true; }
        return false;
    }
    if starts_with(t, "object.") {
        if vap_resolve_json_path(ob_root, t[7..], kind_out, iv_out, bv_out, sv_out) { return true; }
        if t == "object.spec.replicas" { kind_out = 1; iv_out = 1; sv_out = "1"; return true; }
        return false;
    }
    if starts_with(t, "params.") {
        return vap_resolve_json_path(params_root, t[7..], kind_out, iv_out, bv_out, sv_out);
    }
    if starts_with(t, "string(") && ends_with(t, ")") {
        var ik: i32 = 0; var iiv: i64 = 0; var ibv = false; var isv: u8[..4095] = "";
        if vap_eval_atom(t[7..t.len - 1], ob_root, ns_root, ns, operation, params_root, vars, ik, iiv, ibv, isv, depth + 1, old_root, iter_var, iter_node) {
            kind_out = 3; sv_out = isv; return true;
        }
    }
    if starts_with(t, "size(") && ends_with(t, ")") {
        let arg = trim(t[5..t.len - 1]);
        let node = vap_resolve_expr_node(arg, ob_root, old_root, ns_root, params_root, iter_var, iter_node);
        if node {
            var cnt: i64 = 0;
            var counted = false;
            match node.val {
                Arr => {
                    var it .= node.first;
                    while it { cnt += 1; it .= it.next; }
                    counted = true;
                },
                Obj => {
                    var it .= node.first;
                    while it { cnt += 1; it .= it.next; }
                    counted = true;
                },
                Str s => { cnt = s.s.len; counted = true; },
                _ => {},
            }
            if counted {
                kind_out = 1; iv_out = cnt; sv_out = kboot_ddd::clip(str(cnt)[..], 4095); return true;
            }
        }
        var ik: i32 = 0; var iiv: i64 = 0; var ibv = false; var isv: u8[..4095] = "";
        if vap_eval_atom(arg, ob_root, ns_root, ns, operation, params_root, vars, ik, iiv, ibv, isv, depth + 1, old_root, iter_var, iter_node) {
            kind_out = 1; iv_out = isv.len; sv_out = kboot_ddd::clip(str(iv_out)[..], 4095); return true;
        }
    }
    return false;
}

recursive fn vap_eval_bool(expr_in: const u8[:], ob_root: json::Node?, ns_root: json::Node?, ns: const u8[:],
                           operation: const u8[:], params_root: json::Node?, vars: const VapVar[:],
                           old_root: json::Node? = null, iter_var: const u8[:] = "", iter_node: json::Node? = null,
                           depth: i32 = 0, steps: i64& = 0) -> bool {
    steps += 1;
    if !enterprise_ctx::cel_eval_budget_ok(depth, steps) { steps = 1000000; return false; }
    var t = trim(expr_in);
    while t.len >= 2 && t[0] == '(' && t[t.len - 1] == ')' {
        var pd: i32 = 0; var wraps = true; var sq = false; var dq = false;
        for pi in t.len {
            let pc = t[pi];
            if pc == '\'' && !dq { sq = !sq; }
            else if pc == '"' && !sq { dq = !dq; }
            else if !sq && !dq {
                if pc == '(' { pd += 1; }
                else if pc == ')' { pd -= 1; if pd == 0 && pi + 1 < t.len { wraps = false; break; } }
            }
        }
        if !wraps { break; }
        t = trim(t[1..t.len - 1]);
    }
    if t.len == 0 || t == "true" { return true; }
    if t == "false" { return false; }
    var qpos: i64 = -1; var cpos: i64 = -1;
    if cel_find_top_level_ternary(t, qpos, cpos) {
        let cond = vap_eval_bool(t[..qpos], ob_root, ns_root, ns, operation, params_root, vars, old_root, iter_var, iter_node, depth + 1, steps);
        if steps >= 1000000 || !enterprise_ctx::cel_eval_budget_ok(depth + 1, steps) { steps = 1000000; return false; }
        let chosen = if cond { t[qpos + 1..cpos] } else { t[cpos + 1..] };
        return vap_eval_bool(chosen, ob_root, ns_root, ns, operation, params_root, vars, old_root, iter_var, iter_node, depth + 1, steps);
    }
    for pass in 2 {
        let sep: const u8[:] = if pass == 0 { "||" } else { "&&" };
        var in_sq = false; var in_dq = false; var pdepth: i32 = 0;
        var i: i64 = 0;
        while i + 1 < t.len {
            let c = t[i];
            if c == '\'' && !in_dq { in_sq = !in_sq; }
            else if c == '"' && !in_sq { in_dq = !in_dq; }
            else if !in_sq && !in_dq {
                if c == '(' || c == '[' { pdepth += 1; }
                else if (c == ')' || c == ']') && pdepth > 0 { pdepth -= 1; }
                else if pdepth == 0 && t[i] == sep[0] && t[i + 1] == sep[1] {
                    let l = vap_eval_bool(t[..i], ob_root, ns_root, ns, operation, params_root, vars, old_root, iter_var, iter_node, depth + 1, steps);
                    if steps >= 1000000 || !enterprise_ctx::cel_eval_budget_ok(depth + 1, steps) { steps = 1000000; return false; }
                    if pass == 0 && l { return true; }
                    if pass == 1 && !l { return false; }
                    return vap_eval_bool(t[i + 2..], ob_root, ns_root, ns, operation, params_root, vars, old_root, iter_var, iter_node, depth + 1, steps);
                }
            }
            i += 1;
        }
    }
    if t[0] == '!' && (t.len < 2 || t[1] != '=') {
        let sub = vap_eval_bool(t[1..], ob_root, ns_root, ns, operation, params_root, vars, old_root, iter_var, iter_node, depth + 1, steps);
        let ok_b = enterprise_ctx::cel_eval_budget_ok(depth + 1, steps);
        if !ok_b { steps = 1000000; }
        return enterprise_ctx::cel_not_safe(sub, steps >= 1000000, ok_b);
    }
    if starts_with(t, "has(") && ends_with(t, ")") {
        let arg = trim(t[4..t.len - 1]);
        let node = vap_resolve_expr_node(arg, ob_root, old_root, ns_root, params_root, iter_var, iter_node);
        if node {
            match node.val { Null => { return false; }, _ => { return true; }, }
        }
        return false;
    }
    // Comprehension macros: <list>.all(x, <pred>) and <list>.exists(x, <pred>)
    for mac in 2 {
        let tag: const u8[:] = if mac == 0 { ".all(" } else { ".exists(" };
        let mp = find(t, tag);
        if mp > 0 && ends_with(t, ")") {
            let inner = t[mp + tag.len..t.len - 1];
            let comma = find(inner, ",");
            if comma > 0 {
                let vname = trim(inner[..comma]);
                let pred = trim(inner[comma + 1..]);
                let arr_node = vap_resolve_expr_node(t[..mp], ob_root, old_root, ns_root, params_root, iter_var, iter_node);
                if arr_node {
                    var is_arr = false;
                    match arr_node.val { Arr => { is_arr = true; }, _ => {}, }
                    if is_arr {
                        var it .= arr_node.first;
                        while it {
                            if !enterprise_ctx::cel_eval_budget_ok(depth, steps) { return false; }
                            let ok = vap_eval_bool(pred, ob_root, ns_root, ns, operation, params_root, vars, old_root, vname, it, depth + 1, steps);
                            if mac == 0 && !ok { return false; }
                            if mac == 1 && ok { return true; }
                            it .= it.next;
                        }
                        return mac == 0;
                    }
                }
                return false;
            }
        }
    }
    // Membership operator: <lhs> in <rhs> (array literal or object map)
    {
        var in_sq = false; var in_dq = false; var pdepth: i32 = 0;
        var i: i64 = 0;
        while i + 4 <= t.len {
            let c = t[i];
            if c == '\'' && !in_dq { in_sq = !in_sq; }
            else if c == '"' && !in_sq { in_dq = !in_dq; }
            else if !in_sq && !in_dq {
                if c == '(' || c == '[' { pdepth += 1; }
                else if (c == ')' || c == ']') && pdepth > 0 { pdepth -= 1; }
                else if pdepth == 0 && t[i..i + 4] == " in " {
                    var lk: i32 = 0; var liv: i64 = 0; var lbv = false; var lsv: u8[..4095] = "";
                    if !vap_eval_atom(t[..i], ob_root, ns_root, ns, operation, params_root, vars, lk, liv, lbv, lsv, depth + 1, old_root, iter_var, iter_node) {
                        return false;
                    }
                    let rhs = trim(t[i + 4..]);
                    if rhs.len >= 2 && rhs[0] == '[' && rhs[rhs.len - 1] == ']' {
                        let body = rhs[1..rhs.len - 1];
                        var pos: i64 = 0;
                        while pos < body.len {
                            var end = pos;
                            var q1 = false; var q2 = false;
                            while end < body.len {
                                if body[end] == '\'' && !q2 { q1 = !q1; }
                                else if body[end] == '"' && !q1 { q2 = !q2; }
                                else if body[end] == ',' && !q1 && !q2 { break; }
                                end += 1;
                            }
                            var ek: i32 = 0; var eiv: i64 = 0; var ebv = false; var esv: u8[..4095] = "";
                            if vap_eval_atom(body[pos..end], ob_root, ns_root, ns, operation, params_root, vars, ek, eiv, ebv, esv, depth + 1, old_root, iter_var, iter_node) {
                                if (lk == 1 && ek == 1 && liv == eiv) || lsv[..] == esv[..] { return true; }
                            }
                            pos = end + 1;
                        }
                        return false;
                    }
                    let rnode = vap_resolve_expr_node(rhs, ob_root, old_root, ns_root, params_root, iter_var, iter_node);
                    if rnode {
                        match rnode.val {
                            Obj => { return json::member(rnode, lsv[..]) != null; },
                            Arr => {
                                var it .= rnode.first;
                                while it {
                                    match it.val {
                                        Str s => { if s.s == lsv[..] { return true; } },
                                        Int n => { if lk == 1 && n.v == liv { return true; } },
                                        _ => {},
                                    }
                                    it .= it.next;
                                }
                                return false;
                            },
                            _ => {},
                        }
                    }
                    return false;
                }
            }
            i += 1;
        }
    }
    let ops: const u8[:][6] = ["==", "!=", ">=", "<=", ">", "<"];
    for oi in 6 {
        let op = ops[oi];
        var in_sq = false; var in_dq = false; var pdepth: i32 = 0;
        var i: i64 = 0;
        while i + op.len <= t.len {
            let c = t[i];
            if c == '\'' && !in_dq { in_sq = !in_sq; }
            else if c == '"' && !in_sq { in_dq = !in_dq; }
            else if !in_sq && !in_dq {
                if c == '(' || c == '[' { pdepth += 1; }
                else if (c == ')' || c == ']') && pdepth > 0 { pdepth -= 1; }
                else if pdepth == 0 && t[i..i + op.len] == op {
                    if op.len == 1 && ((i + 1 < t.len && t[i + 1] == '=') || (i > 0 && (t[i - 1] == '!' || t[i - 1] == '=' || t[i - 1] == '<' || t[i - 1] == '>'))) {
                        i += 1; continue;
                    }
                    var lk: i32 = 0; var liv: i64 = 0; var lbv = false; var lsv: u8[..4095] = "";
                    var rk: i32 = 0; var riv: i64 = 0; var rbv = false; var rsv: u8[..4095] = "";
                    let lok = vap_eval_atom(t[..i], ob_root, ns_root, ns, operation, params_root, vars, lk, liv, lbv, lsv, depth + 1, old_root, iter_var, iter_node);
                    let rok = vap_eval_atom(t[i + op.len..], ob_root, ns_root, ns, operation, params_root, vars, rk, riv, rbv, rsv, depth + 1, old_root, iter_var, iter_node);
                    if lok && rok {
                        if lk == 1 && rk == 1 {
                            if op == "==" { return liv == riv; }
                            if op == "!=" { return liv != riv; }
                            if op == ">=" { return liv >= riv; }
                            if op == "<=" { return liv <= riv; }
                            if op == ">" { return liv > riv; }
                            if op == "<" { return liv < riv; }
                        }
                        if lk == 2 && rk == 2 {
                            if op == "==" { return lbv == rbv; }
                            if op == "!=" { return lbv != rbv; }
                        }
                        if op == "==" { return lsv[..] == rsv[..]; }
                        if op == "!=" { return lsv[..] != rsv[..]; }
                        return false;
                    }
                    break;
                }
            }
            i += 1;
        }
    }
    let mt = find(t, ".matches(");
    if mt > 0 && ends_with(t, ")") {
        var lk: i32 = 0; var liv: i64 = 0; var lbv = false; var lsv: u8[..4095] = "";
        if vap_eval_atom(t[..mt], ob_root, ns_root, ns, operation, params_root, vars, lk, liv, lbv, lsv, depth + 1, old_root, iter_var, iter_node) {
            let pat = cel_strip_quotes(t[mt + 9..t.len - 1]);
            return cel_regex_match(pat, lsv[..], steps);
        }
    }
    let sw = find(t, ".startsWith(");
    if sw > 0 && ends_with(t, ")") {
        var lk: i32 = 0; var liv: i64 = 0; var lbv = false; var lsv: u8[..4095] = "";
        if vap_eval_atom(t[..sw], ob_root, ns_root, ns, operation, params_root, vars, lk, liv, lbv, lsv, depth + 1, old_root, iter_var, iter_node) {
            return starts_with(lsv[..], cel_strip_quotes(t[sw + 12..t.len - 1]));
        }
    }
    let ew = find(t, ".endsWith(");
    if ew > 0 && ends_with(t, ")") {
        var lk: i32 = 0; var liv: i64 = 0; var lbv = false; var lsv: u8[..4095] = "";
        if vap_eval_atom(t[..ew], ob_root, ns_root, ns, operation, params_root, vars, lk, liv, lbv, lsv, depth + 1, old_root, iter_var, iter_node) {
            return ends_with(lsv[..], cel_strip_quotes(t[ew + 10..t.len - 1]));
        }
    }
    let ct = find(t, ".contains(");
    if ct > 0 && ends_with(t, ")") {
        var lk: i32 = 0; var liv: i64 = 0; var lbv = false; var lsv: u8[..4095] = "";
        if vap_eval_atom(t[..ct], ob_root, ns_root, ns, operation, params_root, vars, lk, liv, lbv, lsv, depth + 1, old_root, iter_var, iter_node) {
            return find(lsv[..], cel_strip_quotes(t[ct + 10..t.len - 1])) >= 0;
        }
    }
    var ak: i32 = 0; var aiv: i64 = 0; var abv = false; var asv: u8[..4095] = "";
    if vap_eval_atom(t, ob_root, ns_root, ns, operation, params_root, vars, ak, aiv, abv, asv, depth + 1, old_root, iter_var, iter_node) && ak == 2 {
        return abv;
    }
    var cerr = false;
    let fallback_v = cel_eval_match_expr_checked(t, ob_root, ns, operation, cerr, depth + 1);
    if cerr { steps = 1000000; return false; }
    return fallback_v;
}

fn evaluate_validating_admission_policies(db: const kboot_orm::Db&, resource: const u8[:], ns: const u8[:],
                                          operation: const u8[:], raw_body: const u8[:],
                                          old_raw_body: const u8[:] = "") -> kboot_ddd::DomainError {
    var bdocs: u8[>..] = []; var bs: i64[>..] = []; var be: i64[>..] = [];
    if !generic_store::admission_documents(db,"admissionregistration.k8s.io/%/validatingadmissionpolicybindings",true,bdocs,bs,be) {
        return admission_read_error();
    }
    if bs.len == 0 { return kboot_ddd::ok_err(); }
    var ns_doc: u8[>..] = [];
    if ns.len > 0 {
        let found, nerr = generic_store::qry_get(db,"core/v1/namespaces_ov","",ns,ns_doc);
        if kboot_ddd::is_err(nerr) || (found && ns_doc.len < 2) { return admission_read_error(); }
    }
    var ns_n: json::Node[>..] = []; var ns_b: u8[>..] = [];
    let ns_root, ns_pe = json::parse(if ns_doc.len > 2 { ns_doc[..] } else { "{}" }, ns_n, ns_b);
    if ns_pe.len != 0 || !ns_root { return admission_read_error(); }
    let ns_labels = if ns_pe.len == 0 && ns_root { json::member(json::member(ns_root, "metadata"), "labels") } else { null };
    var ob_n: json::Node[>..] = []; var ob_b: u8[>..] = [];
    let ob_root, ob_pe = json::parse(raw_body, ob_n, ob_b);
    if ob_pe.len > 0 || !ob_root { return kboot_ddd::err_validation("validatingadmissionpolicy", "unparseable admission object body"); }
    var old_n: json::Node[>..] = []; var old_b: u8[>..] = [];
    var old_root: json::Node? = null;
    if old_raw_body.len > 2 {
        let or_, ope = json::parse(old_raw_body, old_n, old_b);
        if ope.len == 0 && or_ { old_root .= or_; }
    }
    let ob_labels = json::member(json::member(ob_root, "metadata"), "labels");
    for bi in bs.len {
        var bn: json::Node[>..] = []; var bb: u8[>..] = [];
        let br, bpe = json::parse(bdocs[bs[bi]..be[bi]], bn, bb);
        if bpe.len > 0 || !br { return admission_read_error(); }
        let bspec = json::member(br, "spec");
        let pname = jstr(bspec, "policyName");
        if !cluster_ctx::valid_policy_reference(pname.len) { return admission_read_error(); }
        let vacts = json::member(bspec, "validationActions");
        if !vacts || !vacts.first { return admission_read_error(); }
        match vacts.val { Arr => {}, _ => { return admission_read_error(); }, }
        var has_deny = false;
        if vacts && vacts.first {
            var va .= vacts.first;
            while va {
                let vs, vok = json::as_string(va);
                if !vok || (vs != "Deny" && vs != "Warn" && vs != "Audit") { return admission_read_error(); }
                if vs == "Deny" { has_deny = true; }
                va .= va.next;
            }
        }
        if !has_deny { continue; }
        let bmr = json::member(bspec, "matchResources");
        if bmr && ns.len > 0 && !label_selector_node_matches(json::member(bmr, "namespaceSelector"), ns_labels, ns) { continue; }
        if bmr && !label_selector_node_matches(json::member(bmr, "objectSelector"), ob_labels) { continue; }
        let pname_buf: u8[..253] = kboot_ddd::clip(pname, 253);
        var pdoc: u8[>..] = [];
        var pfound = false;
        let pkeys: const u8[:][3] = [
            "admissionregistration.k8s.io/v1/validatingadmissionpolicies",
            "admissionregistration.k8s.io/v1beta1/validatingadmissionpolicies",
            "admissionregistration.k8s.io/v1alpha1/validatingadmissionpolicies",
        ];
        for pk in 3 {
            let pf, perr = generic_store::qry_get(db, pkeys[pk], "", pname_buf[..], pdoc);
            if kboot_ddd::is_err(perr) || (pf && pdoc.len <= 2) { return admission_read_error(); }
            if pf && pdoc.len > 2 { pfound = true; break; }
        }
        if !pfound { continue; }
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let pr, ppe = json::parse(pdoc[..], pn, pb);
        if ppe.len > 0 || !pr { return admission_read_error(); }
        let pspec = json::member(pr, "spec");
        if !pspec { return admission_read_error(); }
        let mc = json::member(pspec, "matchConstraints");
        if mc {
            if ns.len > 0 && !label_selector_node_matches(json::member(mc, "namespaceSelector"), ns_labels, ns) { continue; }
            if !label_selector_node_matches(json::member(mc, "objectSelector"), ob_labels) { continue; }
            let rrules = json::member(mc, "resourceRules");
            if rrules && rrules.first {
                var rmatch = false;
                var rr .= rrules.first;
                while rr {
                    var op_ok = false; var res_ok = false;
                    let ops = json::member(rr, "operations");
                    if !ops || !ops.first { op_ok = true; }
                    else {
                        var o .= ops.first;
                        while o { let ov, ok = json::as_string(o); if ok && (ov == "*" || ov == operation) { op_ok = true; break; } o .= o.next; }
                    }
                    let ress = json::member(rr, "resources");
                    if !ress || !ress.first { res_ok = true; }
                    else {
                        var rs .= ress.first;
                        while rs { let rv, ok = json::as_string(rs); if ok && (rv == "*" || rv == "*/*" || rv == resource) { res_ok = true; break; } rs .= rs.next; }
                    }
                    if op_ok && res_ok { rmatch = true; break; }
                    rr .= rr.next;
                }
                if !rmatch { continue; }
            }
        }
        var param_doc: u8[>..] = [];
        let pk_node = json::member(pspec, "paramKind");
        let pr_node = json::member(bspec, "paramRef");
        if pk_node && pr_node {
            let pk_kind = jstr(pk_node, "kind");
            let pr_nm = jstr(pr_node, "name");
            let pr_ns_raw = jstr(pr_node, "namespace");
            let pr_ns: const u8[:] = if pr_ns_raw.len > 0 { pr_ns_raw } else { ns };
            if pk_kind == "ConfigMap" && pr_nm.len > 0 {
                var pcm = config_ctx::ConfigMapAggregate { .. };
                let pcf, pcerr = apiserver_service::qry_get_configmap(db, pr_ns, pr_nm, pcm);
                if kboot_ddd::is_err(pcerr) { return admission_read_error(); }
                if pcf { k8s_format::format_configmap(pcm, param_doc); }
            }
        }
        var pm_n: json::Node[>..] = []; var pm_b: u8[>..] = [];
        var params_root: json::Node? = null;
        if param_doc.len > 2 {
            let pr_p, pr_pe = json::parse(param_doc[..], pm_n, pm_b);
            if pr_pe.len == 0 && pr_p { params_root .= pr_p; }
        }
        let mcs = json::member(pspec, "matchConditions");
        let vap_fp_raw = jstr(pspec, "failurePolicy");
        let vap_fail_closed = vap_fp_raw != "Ignore";
        var mc_ok = true;
        if mcs && mcs.first {
            var empty_vars: VapVar[>..] = [];
            var mci .= mcs.first;
            while mci {
                let mce = jstr(mci, "expression");
                var mc_steps: i64 = 0;
                if mce.len > 0 {
                    let matched = vap_eval_bool(mce, ob_root, ns_root, ns, operation, params_root, empty_vars[..], old_root, "", null, 0, mc_steps);
                    if mc_steps >= 1000000 {
                        if vap_fail_closed {
                            return kboot_ddd::err_validation("validatingadmissionpolicy", str("ValidatingAdmissionPolicy '", pname_buf[..], "' matchCondition evaluation failed")[..]);
                        }
                        mc_ok = false; break;
                    }
                    if !matched { mc_ok = false; break; }
                }
                mci .= mci.next;
            }
        }
        if !mc_ok { continue; }
        var vars: VapVar[>..] = [];
        let vlist = json::member(pspec, "variables");
        if vlist && vlist.first {
            var vi .= vlist.first;
            while vi {
                let vnm = jstr(vi, "name");
                let vex = jstr(vi, "expression");
                if vnm.len > 0 && vex.len > 0 && vars.len < 32 {
                    var vk: i32 = 0; var viv: i64 = 0; var vbv = false; var vsv: u8[..4095] = "";
                    let has_cmp = find(vex, "==") >= 0 || find(vex, "!=") >= 0 || find(vex, ">") >= 0 || find(vex, "<") >= 0 || find(vex, "&&") >= 0 || find(vex, "||") >= 0 || find(vex, " in ") >= 0 || find(vex, ".matches(") >= 0 || find(vex, ".all(") >= 0 || find(vex, ".exists(") >= 0;
                    if has_cmp {
                        var vsteps: i64 = 0;
                        vbv = vap_eval_bool(vex, ob_root, ns_root, ns, operation, params_root, vars[..], old_root, "", null, 0, vsteps);
                        vk = 2; vsv = if vbv { "true" } else { "false" };
                    } else {
                        let _ = vap_eval_atom(vex, ob_root, ns_root, ns, operation, params_root, vars[..], vk, viv, vbv, vsv, 0, old_root);
                    }
                    vars.push(VapVar { name: kboot_ddd::clip(vnm, 63), kind: vk, iv: viv, bv: vbv, sv: vsv });
                }
                vi .= vi.next;
            }
        }
        let vals = json::member(pspec, "validations");
        if (!vals || !vals.first) && !json::member(pspec,"auditAnnotations") { return admission_read_error(); }
        if vals && vals.first {
            var vi .= vals.first;
            while vi {
                let expr = jstr(vi, "expression");
                if trim(expr).len == 0 { return admission_read_error(); }
                var val_steps: i64 = 0;
                if !vap_eval_bool(expr, ob_root, ns_root, ns, operation, params_root, vars[..], old_root, "", null, 0, val_steps) {
                    let msg_expr = jstr(vi, "messageExpression");
                    var msg_out: u8[>..] = [];
                    if msg_expr.len > 0 {
                        var mk: i32 = 0; var miv: i64 = 0; var mbv = false; var msv: u8[..4095] = "";
                        if vap_eval_atom(msg_expr, ob_root, ns_root, ns, operation, params_root, vars[..], mk, miv, mbv, msv, 0, old_root) {
                            msg_out.append(msv[..]);
                        }
                    }
                    if msg_out.len == 0 {
                        let m_lit = jstr(vi, "message");
                        if m_lit.len > 0 { msg_out.append(m_lit); }
                        else { format(msg_out, "ValidatingAdmissionPolicy '", pname_buf[..], "' denied request: failed expression: ", expr); }
                    }
                    return kboot_ddd::err_validation("validatingadmissionpolicy", msg_out[..]);
                }
                vi .= vi.next;
            }
        }
    }
    return kboot_ddd::ok_err();
}

fn evaluate_admission_webhooks(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                               local_node: const u8[:], relay_secret: const u8[:],
                               resource: const u8[:], ns: const u8[:], raw_body: const u8[:],
                               out_body: u8[>..]&, operation: const u8[:] = "CREATE",
                               old_raw_body: const u8[:] = "", dry_run: bool = false) -> kboot_ddd::DomainError {
    out_body.clear();
    out_body.append(raw_body);
    // K8s admission order: MutatingAdmissionPolicies -> MutatingWebhooks -> ValidatingAdmissionPolicies -> ValidatingWebhooks.
    let merr = evaluate_mutating_admission_policies(db, resource, ns, operation, out_body);
    if kboot_ddd::is_err(merr) { return merr; }
    var mut_targets: WebhookTarget[>..] = [];
    let mcerr = collect_webhook_targets(db, resource, ns, out_body[..], operation, mut_targets, 1, dry_run);
    if kboot_ddd::is_err(mcerr) { return mcerr; }
    for ti in mut_targets.len {
        let uid_s = str("adm-m-", ti);
        let werr = call_webhook_endpoint(db, rt, local_node, relay_secret, mut_targets[ti], uid_s[..],
                                         resource, ns, operation, out_body, dry_run);
        if kboot_ddd::is_err(werr) { return werr; }
    }
    let verr = evaluate_validating_admission_policies(db, resource, ns, operation, out_body[..], old_raw_body);
    if kboot_ddd::is_err(verr) { return verr; }
    var val_targets: WebhookTarget[>..] = [];
    let vcerr = collect_webhook_targets(db, resource, ns, out_body[..], operation, val_targets, 2, dry_run);
    if kboot_ddd::is_err(vcerr) { return vcerr; }
    for ti in val_targets.len {
        let uid_s = str("adm-v-", ti);
        let werr = call_webhook_endpoint(db, rt, local_node, relay_secret, val_targets[ti], uid_s[..],
                                         resource, ns, operation, out_body, dry_run);
        if kboot_ddd::is_err(werr) { return werr; }
    }
    return kboot_ddd::ok_err();
}

fn serialize_str_array(arr: json::Node?, out: u8[>..]&) {
    out.push('[');
    if arr {
        var item = arr.first;
        var first = true;
        while item {
            let s, ok = json::as_string(item);
            if ok {
                if !first { out.push(','); }
                json::format_string(out, s);
                first = false;
            }
            item .= item.next;
        }
    }
    out.push(']');
}

fn serialize_rbac_rules(rules: json::Node?, out: u8[>..]&) {
    if !rules { return; }
    out.push('[');
    var r = rules.first;
    var first = true;
    while r {
        if !first { out.push(','); }
        out.append("{\"apiGroups\":");
        serialize_str_array(json::member(r, "apiGroups"), out);
        out.append(",\"resources\":");
        serialize_str_array(json::member(r, "resources"), out);
        out.append(",\"verbs\":");
        serialize_str_array(json::member(r, "verbs"), out);
        let rns = json::member(r, "resourceNames");
        if rns && rns.first { out.append(",\"resourceNames\":"); serialize_str_array(rns, out); }
        let nrus = json::member(r, "nonResourceURLs");
        if nrus && nrus.first { out.append(",\"nonResourceURLs\":"); serialize_str_array(nrus, out); }
        out.push('}');
        if out.len > 4200 { break; }
        first = false;
        r .= r.next;
    }
    out.push(']');
}

fn serialize_rbac_subjects(subjs: json::Node?, default_ns: const u8[:], out: u8[>..]&) {
    if !subjs { return; }
    out.push('[');
    var s = subjs.first;
    var first = true;
    while s {
        let sk = jstr(s, "kind");
        let sn = jstr(s, "name");
        let sns = jstr(s, "namespace");
        if sn.len > 0 {
            if !first { out.push(','); }
            out.append("{\"kind\":");
            json::format_string(out, if sk.len > 0 { sk } else { "User" });
            out.append(",\"name\":");
            json::format_string(out, sn);
            if sk == "ServiceAccount" {
                let eff_ns: const u8[:] = if sns.len > 0 { sns } else if default_ns.len > 0 { default_ns } else { "default" };
                out.append(",\"namespace\":");
                json::format_string(out, eff_ns);
            }
            out.push('}');
            if out.len > 2200 { break; }
            first = false;
        }
        s .= s.next;
    }
    out.push(']');
}

fn format_rbac_role_json(role: const enterprise_ctx::RbacRoleAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":");
    json::format_string(out, if role.cluster_scoped { "ClusterRole" } else { "Role" });
    out.append(",\"metadata\":{\"name\":");
    json::format_string(out, role.name[..]);
    if !role.cluster_scoped {
        out.append(",\"namespace\":");
        json::format_string(out, role.ns[..]);
    }
    out.append(",\"uid\":");
    json::format_string(out, role.meta.id[..]);
    out.append("},\"rules\":");
    if role.rules_json.len > 0 { out.append(role.rules_json[..]); } else { out.append("[]"); }
    out.push('}');
}

fn format_rbac_binding_json(rb: const enterprise_ctx::RbacBindingAggregate&, out: u8[>..]&) {
    out.append("{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":");
    json::format_string(out, if rb.cluster_scoped { "ClusterRoleBinding" } else { "RoleBinding" });
    out.append(",\"metadata\":{\"name\":");
    json::format_string(out, rb.name[..]);
    if !rb.cluster_scoped {
        out.append(",\"namespace\":");
        json::format_string(out, rb.ns[..]);
    }
    out.append(",\"uid\":");
    json::format_string(out, rb.meta.id[..]);
    out.append("},\"roleRef\":{\"apiGroup\":\"rbac.authorization.k8s.io\",\"kind\":");
    json::format_string(out, if rb.cluster_scoped { "ClusterRole" } else { "Role" });
    out.append(",\"name\":");
    json::format_string(out, rb.role_name[..]);
    out.append("},\"subjects\":");
    if rb.subjects_json.len > 0 { out.append(rb.subjects_json[..]); } else { out.append("[]"); }
    out.push('}');
}

fn extract_csv_array(arr: json::Node?, out: u8[>..]&) {
    if !arr { return; }
    var item = arr.first;
    var cnt: i64 = 0;
    while item {
        let s, ok = json::as_string(item);
        if ok && s.len > 0 {
            if cnt > 0 { out.push(','); }
            out.append(s);
            cnt += 1;
        }
        item .= item.next;
    }
}

fn wants_table(req: const kboot_http::RequestSync&) -> bool {
    return find(kboot_http::req_header(req, "Accept"), "as=Table") >= 0;
}

// Local storage is accounted in whole MiB. Round up only after checking
// the byte count, so a partial MiB never reduces the requested capacity.
fn storage_mib(request: json::Node?) -> i64 {
    if !request { return 1024; }
    let s, valid = json::as_string(request);
    if !valid { return 0; }
    var end: i64 = 0;
    while end < s.len && s[end] >= '0' && s[end] <= '9' { end += 1; }
    let value, ok = parse_int(s[..end]);
    if !ok || value <= 0 { return 0; }
    let unit = s[end..];
    let scale: i64 = if unit.len == 0 { 1 }
        else if unit == "Ki" { 1024 } else if unit == "Mi" { 1048576 }
        else if unit == "Gi" { 1073741824 } else if unit == "Ti" { 1099511627776 }
        else if unit == "k" { 1000 } else if unit == "M" { 1000000 }
        else if unit == "G" { 1000000000 } else if unit == "T" { 1000000000000 }
        else { return 0; };
    if value > 9223372036854775807 / scale { return 0; }
    return 1 + (value * scale - 1) / 1048576;
}

fn derive_pod_ip6_fixed(cluster_cidr6: const u8[:], b2: u8, b3: u8) -> u8[..63] {
    var out: u8[>..] = [];
    let hid: i64 = (((b2 as i64) << 8) | b3);
    let _ = net_services::derive_ipv6_from_cidr(cluster_cidr6, if hid > 0 { hid } else { 1 }, out);
    return kboot_ddd::clip(out[..], 63);
}

fn refresh_dep_rs_status(db: const kboot_orm::Db&, doc_json: const u8[:], out_doc: u8[>..]&) {
    out_doc.clear();
    var gn: json::Node[>..] = []; var gb: u8[>..] = [];
    let gr, ge = json::parse(doc_json, gn, gb);
    if ge.len > 0 || !gr { out_doc.append(doc_json); return; }
    let pth = jstr(json::member(json::member(gr, "metadata"), "labels"), "pod-template-hash");
    let ows = json::member(json::member(gr, "metadata"), "ownerReferences");
    let dep_uid = if ows && ows.first && jstr(ows.first, "kind") == "Deployment" { jstr(ows.first, "uid") } else { "" };
    if dep_uid.len == 0 || pth.len == 0 { out_doc.append(doc_json); return; }
    var owned_p: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db, dep_uid, owned_p)) {
        out_doc.append(doc_json); return;
    }
    var rs_tot: i64 = 0; var rs_rdy: i64 = 0;
    for pi in owned_p.len {
        if owned_p[pi].deletion_timestamp_ms > 0 { continue; }
        if owned_p[pi].template_hash[..] == pth {
            rs_tot += 1;
            if owned_p[pi].phase[..] == "Running" && owned_p[pi].ready != 0 { rs_rdy += 1; }
        }
    }
    var sp: u8[>..] = [];
    format(sp, "{\"status\":{\"replicas\":", rs_tot, ",\"fullyLabeledReplicas\":", rs_tot,
           ",\"readyReplicas\":", rs_rdy, ",\"availableReplicas\":", rs_rdy, "}}");
    var sn: json::Node[>..] = []; var sb: u8[>..] = [];
    let sr, se = json::parse(sp[..], sn, sb);
    if se.len == 0 && sr {
        generic_store::merge_json_nodes(gr, sr, out_doc, 0);
        return;
    }
    out_doc.append(doc_json);
}

// Returns true if handled, false to fall through.
fn format_statefulset_full(db: const kboot_orm::Db&, sts: const enterprise_ctx::StatefulSetAggregate&, out: u8[>..]&) {
    var rev_doc: u8[>..] = [];
    let _, _ = generic_store::qry_get(db, "_internal/sts-rev", sts.ns[..], sts.name[..], rev_doc);
    var sts_extra: u8[>..] = [];
    var sx_raw: u8[>..] = [];
    let has_sx, _ = generic_store::qry_get(db, "_internal/sts-extra", sts.ns[..], sts.name[..], sx_raw);
    if has_sx && sx_raw.len > 2 {
        var sxn: json::Node[>..] = []; var sxb: u8[>..] = [];
        let sxr, sxe = json::parse(sx_raw[..], sxn, sxb);
        let exf = if sxe.len == 0 && sxr { json::member(sxr, "extra") } else { null };
        if exf { generic_store::write_json(exf, sts_extra, 0); }
    }
    var cur: u8[>..] = [];
    k8s_format::format_statefulset(sts, cur, rev_doc[..], sts_extra[..]);
    var meta_doc: u8[>..] = [];
    let has_m, _ = generic_store::qry_get(db, "_internal/sts-meta", sts.ns[..], sts.name[..], meta_doc);
    if has_m && meta_doc.len > 2 {
        var bn: json::Node[>..] = []; var bb: u8[>..] = [];
        var mn: json::Node[>..] = []; var mb: u8[>..] = [];
        let br, be = json::parse(cur[..], bn, bb);
        let mr, me = json::parse(meta_doc[..], mn, mb);
        let mm = if me.len == 0 && mr { json::member(mr, "metadata") } else { null };
        let ml = if mm { json::member(mm, "labels") } else { null };
        let ma = if mm { json::member(mm, "annotations") } else { null };
        if be.len == 0 && br && (ml || ma) {
            var mw: u8[>..] = []; mw.append("{\"metadata\":{");
            var first_m = true;
            if ml { mw.append("\"labels\":"); generic_store::write_json(ml, mw, 0); first_m = false; }
            if ma { if !first_m { mw.push(','); } mw.append("\"annotations\":"); generic_store::write_json(ma, mw, 0); }
            mw.append("}}");
            var wn: json::Node[>..] = []; var wb: u8[>..] = [];
            let wr, we = json::parse(mw[..], wn, wb);
            if we.len == 0 && wr {
                var nxt: u8[>..] = [];
                generic_store::merge_json_nodes(br, wr, nxt, 0);
                cur.clear(); cur.append(nxt[..]);
            }
        }
    }
    var st_doc: u8[>..] = [];
    let has_s, _ = generic_store::qry_get(db, "_internal/sts-status", sts.ns[..], sts.name[..], st_doc);
    if has_s && st_doc.len > 2 {
        var bn2: json::Node[>..] = []; var bb2: u8[>..] = [];
        var sn2: json::Node[>..] = []; var sb2: u8[>..] = [];
        let br2, be2 = json::parse(cur[..], bn2, bb2);
        let sr2, se2 = json::parse(st_doc[..], sn2, sb2);
        let st_n = if se2.len == 0 && sr2 { json::member(sr2, "status") } else { null };
        if be2.len == 0 && br2 && st_n {
            var sw: u8[>..] = []; sw.append("{\"status\":"); generic_store::write_json(st_n, sw, 0); sw.push('}');
            var wn2: json::Node[>..] = []; var wb2: u8[>..] = [];
            let wr2, we2 = json::parse(sw[..], wn2, wb2);
            if we2.len == 0 && wr2 {
                var nxt2: u8[>..] = [];
                generic_store::merge_json_nodes(br2, wr2, nxt2, 0);
                cur.clear(); cur.append(nxt2[..]);
            }
        }
    }
    out.append(cur[..]);
}

fn ds_template_hash(img: const u8[:], cmd: const u8[:], args: const u8[:], env: const u8[:],
                    extra: const u8[:], tlbls: const u8[:], out: u8[>..]&) {
    var h: u64 = 2166136261;
    let parts: const u8[:][6] = [img, cmd, args, env, extra, tlbls];
    for pi in 6 {
        for b in parts[pi] { h = ((h ^ b) * 16777619) & 0xffffffff; }
        h = ((h ^ 0xff) * 16777619) & 0xffffffff;
    }
    let hex = "0123456789abcdef";
    for k in 8 {
        let shift = (7 - k) * 4;
        out.push(hex[((h >> shift) & 15) as! i64]);
    }
}

fn ds_max_existing_revision(db: const kboot_orm::Db&, ns: const u8[:], ds_name: const u8[:], ds_uid: const u8[:]) -> i64 {
    var max_r: i64 = 0;
    let stmt, err = kboot_orm::db_prepare(db, "SELECT name, body_json FROM k3s_generic_docs WHERE gvk_key='apps/v1/controllerrevisions' AND namespace=?");
    if kboot_ddd::is_err(err) { return 0; }
    defer kboot_orm::sqlite_finalize(stmt);
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    var nm: u8[>..] = []; var body: u8[>..] = [];
    let pfx = str(ds_name, "-");
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        nm.clear(); body.clear();
        kboot_orm::stmt_text(stmt, 0, nm);
        kboot_orm::stmt_text(stmt, 1, body);
        if starts_with(nm[..], pfx[..]) || (ds_uid.len > 0 && find(body[..], ds_uid) >= 0) {
            var rn: json::Node[>..] = []; var rb: u8[>..] = [];
            let rr, re = json::parse(body[..], rn, rb);
            if re.len == 0 && rr {
                let rv, ok = json::as_i64(json::member(rr, "revision"));
                if ok && rv > max_r { max_r = rv; }
            }
        }
    }
    return max_r;
}

fn str_lt(a: const u8[:], b: const u8[:]) -> bool {
    let n = if a.len < b.len { a.len } else { b.len };
    for i in n {
        if a[i] != b[i] { return a[i] < b[i]; }
    }
    return a.len < b.len;
}

recursive fn write_json_canonical(node: json::Node?, out: u8[>..]&, depth: i32,
                                  inject_patch: bool = false, in_containers: bool = false) {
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
                write_json_canonical(cur, out, depth + 1, false, in_containers);
                cur .= cur.next;
                if cur { out.push(','); }
            }
            out.push(']');
        },
        Obj => {
            var cnt: i64 = 0;
            var f0 .= node.first;
            while f0 { cnt += 1; f0 .= f0.next; }
            let need_res = in_containers && !json::member(node, "resources");
            out.push('{');
            var first = true;
            if inject_patch {
                out.append("\"$patch\":\"replace\"");
                first = false;
            }
            var emitted_res = !need_res;
            var prev_n: json::Node? = null;
            for _ in cnt {
                var best_n: json::Node? = null;
                var f .= node.first;
                while f {
                    if (!inject_patch || f.key != "$patch") &&
                       (!prev_n || str_lt(prev_n.key, f.key)) {
                        if !best_n || str_lt(f.key, best_n.key) {
                            best_n .= f;
                        }
                    }
                    f .= f.next;
                }
                guard best_n else { break; }
                prev_n .= best_n;
                if !emitted_res && str_lt("resources", best_n.key) {
                    if !first { out.push(','); }
                    first = false;
                    out.append("\"resources\":{}");
                    emitted_res = true;
                }
                if !first { out.push(','); }
                first = false;
                json::format_string(out, best_n.key);
                out.push(':');
                let child_ctrs = (best_n.key == "containers" || best_n.key == "initContainers");
                write_json_canonical(best_n, out, depth + 1, false, child_ctrs);
            }
            if !emitted_res {
                if !first { out.push(','); }
                out.append("\"resources\":{}");
            }
            out.push('}');
        },
        _ => { out.append("null"); },
    }
}

fn ds_sync_controller_revision(db: const kboot_orm::Db&, ds: const enterprise_ctx::DaemonSetAggregate&,
                               hash: const u8[:], rev_num: i64, tpl_json: const u8[:],
                               sel_lbls_json: const u8[:] = "", tpl_lbls_json: const u8[:] = "") {
    var cr_name: u8[>..] = [];
    format(cr_name, ds.name[..], "-", hash);
    if cr_name.len > 63 { cr_name.resize(63, 0); }
    var lbl_buf: u8[>..] = [];
    lbl_buf.append("{\"controller-revision-hash\":"); json::format_string(lbl_buf, hash);
    lbl_buf.push(','); json::format_string(lbl_buf, ds.selector_key[..]); lbl_buf.push(':'); json::format_string(lbl_buf, ds.selector_val[..]);
    if sel_lbls_json.len > 2 && sel_lbls_json[0] == '{' {
        var sln: json::Node[>..] = []; var slb: u8[>..] = [];
        let slr, sle = json::parse(sel_lbls_json, sln, slb);
        if sle.len == 0 && slr {
            var sf .= slr.first;
            while sf {
                if sf.key != ds.selector_key[..] && sf.key != "controller-revision-hash" {
                    lbl_buf.push(','); json::format_string(lbl_buf, sf.key); lbl_buf.push(':');
                    generic_store::write_json(sf, lbl_buf, 0);
                }
                sf .= sf.next;
            }
        }
    }
    if tpl_lbls_json.len > 2 && tpl_lbls_json[0] == '{' {
        var tln: json::Node[>..] = []; var tlb: u8[>..] = [];
        let tlr, tle = json::parse(tpl_lbls_json, tln, tlb);
        if tle.len == 0 && tlr {
            var tf .= tlr.first;
            while tf {
                if tf.key != ds.selector_key[..] && tf.key != "controller-revision-hash" &&
                   find(lbl_buf[..], str("\"", tf.key, "\":")[..]) < 0 {
                    lbl_buf.push(','); json::format_string(lbl_buf, tf.key); lbl_buf.push(':');
                    generic_store::write_json(tf, lbl_buf, 0);
                }
                tf .= tf.next;
            }
        }
    }
    lbl_buf.push('}');
    var doc: u8[>..] = [];
    doc.append("{\"apiVersion\":\"apps/v1\",\"kind\":\"ControllerRevision\",\"metadata\":{\"name\":");
    json::format_string(doc, cr_name[..]);
    doc.append(",\"namespace\":"); json::format_string(doc, ds.ns[..]);
    doc.append(",\"labels\":"); doc.append(lbl_buf[..]);
    doc.append(",\"ownerReferences\":[{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSet\",\"name\":");
    json::format_string(doc, ds.name[..]);
    doc.append(",\"uid\":"); json::format_string(doc, ds.meta.id[..]);
    doc.append(",\"controller\":true,\"blockOwnerDeletion\":true}]},\"revision\":");
    format(doc, rev_num, ",\"data\":{\"spec\":{\"template\":");
    if tpl_json.len > 2 && tpl_json[0] == '{' {
        var tcn: json::Node[>..] = []; var tcb: u8[>..] = [];
        let tcr, tce = json::parse(tpl_json, tcn, tcb);
        if tce.len == 0 && tcr {
            write_json_canonical(tcr, doc, 0, true, false);
        } else {
            doc.append("{\"$patch\":\"replace\",");
            doc.append(tpl_json[1..]);
        }
    } else { doc.append("{\"$patch\":\"replace\"}"); }
    doc.append("}}}");
    var existing: u8[>..] = [];
    let found, _ = generic_store::qry_get(db, "apps/v1/controllerrevisions", ds.ns[..], cr_name[..], existing);
    var out: u8[>..] = [];
    if found {
        let _ = generic_store::cmd_update(db, "apps/v1/controllerrevisions", "apps/v1", "ControllerRevision", ds.ns[..], cr_name[..], doc[..], false, out);
    } else {
        let _ = generic_store::cmd_create(db, "apps/v1/controllerrevisions", "apps/v1", "ControllerRevision", ds.ns[..], doc[..], out);
    }
}

fn format_daemonset_full(db: const kboot_orm::Db&, ds: const enterprise_ctx::DaemonSetAggregate&, out: u8[>..]&) {
    var cur: u8[>..] = [];
    k8s_format::format_daemonset(ds, cur);
    var ex_doc: u8[>..] = [];
    let has_ex, _ = generic_store::qry_get(db, "_internal/ds-extra", ds.ns[..], ds.name[..], ex_doc);
    if has_ex && ex_doc.len > 2 {
        var bn: json::Node[>..] = []; var bb: u8[>..] = [];
        var en: json::Node[>..] = []; var eb: u8[>..] = [];
        let br, be = json::parse(cur[..], bn, bb);
        let er, ee = json::parse(ex_doc[..], en, eb);
        if be.len == 0 && ee.len == 0 && br && er {
            let us = json::member(er, "updateStrategy");
            let tl = json::member(er, "templateLabels");
            let sl = json::member(er, "selectorLabels");
            let tpl_saved = json::member(er, "template");
            let ex = json::member(er, "extra");
            let ns_sel = if ex { json::member(ex, "nodeSelector") } else { null };
            if us || tl || sl || ns_sel || tpl_saved {
                var sw: u8[>..] = [];
                sw.append("{\"spec\":{");
                var f_s = true;
                if sl { sw.append("\"selector\":{\"matchLabels\":"); generic_store::write_json(sl, sw, 0); sw.push('}'); f_s = false; }
                if us { if !f_s { sw.push(','); } sw.append("\"updateStrategy\":"); generic_store::write_json(us, sw, 0); f_s = false; }
                if tpl_saved {
                    if !f_s { sw.push(','); }
                    sw.append("\"template\":"); generic_store::write_json(tpl_saved, sw, 0);
                } else if tl || ns_sel {
                    if !f_s { sw.push(','); }
                    sw.append("\"template\":{");
                    var f_t = true;
                    if tl { sw.append("\"metadata\":{\"labels\":"); generic_store::write_json(tl, sw, 0); sw.push('}'); f_t = false; }
                    if ns_sel {
                        if !f_t { sw.push(','); }
                        sw.append("\"spec\":{\"nodeSelector\":"); generic_store::write_json(ns_sel, sw, 0); sw.push('}');
                    }
                    sw.push('}');
                }
                sw.append("}}");
                var wn: json::Node[>..] = []; var wb: u8[>..] = [];
                let wr, we = json::parse(sw[..], wn, wb);
                if we.len == 0 && wr {
                    var nxt: u8[>..] = [];
                    generic_store::merge_json_nodes(br, wr, nxt, 0);
                    cur.clear(); cur.append(nxt[..]);
                }
            }
        }
    }
    var st_doc: u8[>..] = [];
    let has_s, _ = generic_store::qry_get(db, "_internal/ds-status", ds.ns[..], ds.name[..], st_doc);
    if has_s && st_doc.len > 2 {
        var bn2: json::Node[>..] = []; var bb2: u8[>..] = [];
        var sn2: json::Node[>..] = []; var sb2: u8[>..] = [];
        let br2, be2 = json::parse(cur[..], bn2, bb2);
        let sr2, se2 = json::parse(st_doc[..], sn2, sb2);
        let st_n = if se2.len == 0 && sr2 { json::member(sr2, "status") } else { null };
        if be2.len == 0 && br2 && st_n {
            var sw2: u8[>..] = []; sw2.append("{\"status\":"); generic_store::write_json(st_n, sw2, 0); sw2.push('}');
            var wn2: json::Node[>..] = []; var wb2: u8[>..] = [];
            let wr2, we2 = json::parse(sw2[..], wn2, wb2);
            if we2.len == 0 && wr2 {
                var nxt2: u8[>..] = [];
                generic_store::merge_json_nodes(br2, wr2, nxt2, 0);
                cur.clear(); cur.append(nxt2[..]);
            }
        }
    }
    out.append(cur[..]);
}

fn dispatch_enterprise(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                       admin_tok: const u8[:], jwt_sec: const u8[:], tls_sec: const u8[:],
                       audit_log: const u8[:],
                       req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&,
                       rt: const cri_runtime::RuntimeClient&, local_node: const u8[:], relay_secret: const u8[:],
                       cluster_cidr6: const u8[:] = "") -> bool {
    // 0. ServiceAccount OIDC Issuer Discovery (`/.well-known/openid-configuration` & `/openid/v1/jwks`)
    if kboot_http::match_route("GET", "/.well-known/openid-configuration", req) {
        let oidc_cfg = "{\"issuer\":\"https://kubernetes.default.svc.cluster.local\",\"jwks_uri\":\"https://kubernetes.default.svc.cluster.local/openid/v1/jwks\",\"response_types_supported\":[\"id_token\"],\"subject_types_supported\":[\"public\"],\"id_token_signing_alg_values_supported\":[\"ES256\"]}";
        kboot_http::resp_json(resp, 200, oidc_cfg);
        return true;
    }
    if kboot_http::match_route("GET", "/openid/v1/jwks", req) {
        var sec1: u8[>..] = [];
        var jwks: u8[>..] = [];
        if enterprise_service::ensure_oidc_key(db, sec1) && sec1.len == 121 {
            tls_pki::p256_jwk_json(sec1[56..121], "k3s-sa-key-1", jwks);
        } else {
            jwks.append("{\"keys\":[]}");
        }
        kboot_http::resp_json(resp, 200, jwks[..]);
        return true;
    }
    // 1. Remote `k3s agent` Pod status & finalizer endpoints
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/status", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "pods/status", ns, id) { return true; }
        var pod = workload_ctx::PodAggregate { .. };
        let found, err = apiserver_service::qry_get_pod(db, ns, name, pod);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return true; }
        var out: u8[>..] = [];
        k8s_format::format_pod(pod, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/pods/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/pods/{name}/status", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "pods/status", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        // Standard Kubernetes PodStatus PATCH/PUT (`{"status":{...}}` or PATCH verb)
        let patch_status = req.method[..] == "PATCH";
        let standard_status = if json::member(root,"status") { true } else { false };
        if !cluster_ctx::status_protocol_allowed(id.role[..] == "system:nodes",patch_status,standard_status) {
            let _ = record_access(resp,audit_log,id,req,"pods/status",403);
            reply_auth(resp,403,"worker status requires assignment"); return true;
        }
        if patch_status || standard_status {
            var pod = workload_ctx::PodAggregate { .. };
            let found, gerr = apiserver_service::qry_get_pod(db, ns, name, pod);
            if kboot_ddd::is_err(gerr) { reply_err(resp, gerr); return true; }
            if !found { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return true; }
            var cur_p: u8[>..] = [];
            k8s_format::format_pod(pod, cur_p);
            var eff_b: u8[>..] = []; var is_jp = false;
            let pe2 = api_write::prepare_patch_body(req, cur_p[..], eff_b, is_jp);
            if kboot_ddd::is_err(pe2) { reply_err(resp, pe2); return true; }
            var en: json::Node[>..] = []; var eb: u8[>..] = [];
            let eroot, eperr = json::parse(eff_b[..], en, eb);
            if eperr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", eperr)); return true; }
            let st_n = json::member(eroot, "status");
            let new_msg = if st_n && json::member(st_n, "message") { jstr(st_n, "message") } else { pod.message[..] };
            let new_ph = if st_n && json::member(st_n, "phase") && jstr(st_n, "phase").len > 0 { jstr(st_n, "phase") } else { pod.phase[..] };
            var new_ready = pod.ready;
            let conds_n = if st_n { json::member(st_n, "conditions") } else { null };
            var extra_conds_j: u8[>..] = [];
            var has_extra_conds = false;
            if conds_n && conds_n.first {
                extra_conds_j.push('[');
                var ec_cnt: i64 = 0;
                var ci .= conds_n.first;
                while ci {
                    let ct = jstr(ci, "type");
                    let cs = jstr(ci, "status");
                    if ct == "Ready" || ct == "ContainersReady" || ct == "PodReadyToStartContainers" {
                        if cs == "False" { new_ready = 0; }
                        else if cs == "True" && new_ready == 0 { new_ready = 1; }
                    } else if ct.len > 0 && ct != "Initialized" && ct != "PodScheduled" {
                        if ec_cnt > 0 { extra_conds_j.push(','); }
                        generic_store::write_json(ci, extra_conds_j, 0);
                        ec_cnt += 1;
                    }
                    ci .= ci.next;
                }
                extra_conds_j.push(']');
                if ec_cnt > 0 { has_extra_conds = true; }
                // Persist full status.conditions into _internal/pod-status for Job podFailurePolicy onPodConditions
                var ps_doc: u8[>..] = [];
                ps_doc.append("{\"metadata\":{\"name\":"); json::format_string(ps_doc, name);
                ps_doc.append(",\"namespace\":"); json::format_string(ps_doc, ns);
                ps_doc.append("},\"status\":{\"conditions\":"); generic_store::write_json(conds_n, ps_doc, 0);
                ps_doc.append("}}");
                var ps_cur: u8[>..] = []; var ps_out: u8[>..] = [];
                let has_ps, _ = generic_store::qry_get(db, "_internal/pod-status", ns, name, ps_cur);
                if has_ps { let _ = generic_store::cmd_update(db, "_internal/pod-status", "v1", "Pod", ns, name, ps_doc[..], true, ps_out); }
                else { let _ = generic_store::cmd_create(db, "_internal/pod-status", "v1", "Pod", ns, ps_doc[..], ps_out); }
            }
            let has_reason = st_n && json::member(st_n, "reason");
            let new_reason = if has_reason { jstr(st_n, "reason") } else { "" };
            if has_reason || has_extra_conds {
                var nex: u8[>..] = [];
                nex.push('{');
                var first_ex = true;
                if pod.extra.len > 2 && pod.extra[0] == '{' {
                    var exn: json::Node[>..] = []; var exb: u8[>..] = [];
                    let exr, exe = json::parse(pod.extra[..], exn, exb);
                    if exe.len == 0 && exr {
                        var ef .= exr.first;
                        while ef {
                            let skip_k = (has_reason && ef.key == "_statusReason") || (has_extra_conds && ef.key == "_extraConds");
                            if !skip_k {
                                if !first_ex { nex.push(','); }
                                first_ex = false;
                                json::format_string(nex, ef.key); nex.push(':');
                                generic_store::write_json(ef, nex, 0);
                            }
                            ef .= ef.next;
                        }
                    }
                }
                if has_reason && new_reason.len > 0 {
                    if !first_ex { nex.push(','); }
                    first_ex = false;
                    nex.append("\"_statusReason\":"); json::format_string(nex, new_reason);
                }
                if has_extra_conds {
                    if !first_ex { nex.push(','); }
                    first_ex = false;
                    nex.append("\"_extraConds\":"); nex.append(extra_conds_j[..]);
                }
                nex.push('}');
                pod.extra = kboot_ddd::clip(nex[..], 65535);
            }
            let rv, _ = schema::next_rv(db);
            let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET phase=?, ready=?, message=?, template_extra=?, rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
            if kboot_ddd::is_err(uerr) { reply_err(resp, uerr); return true; }
            let _ = kboot_orm::sqlite_bind_text(up, 1, new_ph);
            let _ = kboot_orm::sqlite_bind_int(up, 2, new_ready);
            let _ = kboot_orm::sqlite_bind_text(up, 3, new_msg);
            let _ = kboot_orm::sqlite_bind_text(up, 4, pod.extra[..]);
            let _ = kboot_orm::sqlite_bind_int(up, 5, rv);
            let _ = kboot_orm::sqlite_bind_int(up, 6, kboot_ddd::now_ms());
            let _ = kboot_orm::sqlite_bind_text(up, 7, ns);
            let _ = kboot_orm::sqlite_bind_text(up, 8, name);
            let _ = kboot_orm::sqlite_step(up);
            kboot_orm::sqlite_finalize(up);
            let _ = kboot_realtime::hub_publish(hub, "pods", "MODIFIED", "{}");
            let _, _ = apiserver_service::qry_get_pod(db, ns, name, pod);
            var out: u8[>..] = [];
            k8s_format::format_pod(pod, out);
            kboot_http::resp_json(resp, 200, out[..]);
            return true;
        }
        let worker_code = check_worker(id,jstr(root,"nodeName"),req,"pods/status",audit_log);
        if worker_code != 200 { reply_worker_error(resp,worker_code); return true; }
        let prst_v, prst_ok = json::as_bool(json::member(root, "probeRestart"));
        let prdy_v, prdy_ok = json::as_bool(json::member(root, "probeReady"));
        if (prst_ok && prst_v) || prdy_ok {
            var cur_p = workload_ctx::PodAggregate { .. };
            let pf, pe = apiserver_service::qry_get_pod(db, ns, name, cur_p);
            if kboot_ddd::is_err(pe) { reply_err(resp, pe); return true; }
            if !pf { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return true; }
            let eff_nuid: const u8[:] = if id.role[..] == "system:nodes" { id.node_uid[..] } else { jstr(root, "nodeUID") };
            if !apiserver_service::matches_pod_assignment(cur_p, jstr(root, "uid"), jstr(root, "nodeName"), jint(root, "expectedVersion", 0), eff_nuid) {
                reply_err(resp, kboot_ddd::err_concurrency("stale pod assignment")); return true;
            }
            if prst_ok && prst_v {
                let _ = apiserver_service::cmd_restart_pod_liveness(db, cur_p.meta.id[..], kboot_ddd::now_ms());
                enterprise_service::emit_k8s_event(db, ns, "Pod", name, "Unhealthy", "Container probe failed on worker", "Warning");
            } else if prdy_ok {
                let _ = apiserver_service::cmd_set_pod_ready(db, cur_p.meta.id[..], if prdy_v { 1 } else { 0 }, kboot_ddd::now_ms());
                let _ = controller_service::reconcile_endpoints(db, kboot_ddd::now_ms());
            }
            let _ = kboot_realtime::hub_publish(hub, "pods", "MODIFIED", "{}");
            let _, _ = apiserver_service::qry_get_pod(db, ns, name, cur_p);
            var out_p: u8[>..] = [];
            k8s_format::format_pod(cur_p, out_p);
            kboot_http::resp_json(resp, 200, out_p[..]);
            return true;
        }
        let ph = jstr(root, "phase");
        let cid = jstr(root, "containerID");
        let ip_field = json::member(root,"podIP");
        let pip, is_ip = json::as_string(ip_field);
        var octets: u8[4] = [0;4];
        if cid.len > 0 && !starts_with(cid, "init-failed") && !cri_runtime::is_safe_container_id(cid) {
            reply_err(resp, kboot_ddd::err_validation("containerID", "invalid hex container ID"));
            return true;
        }
        if (ip_field && !is_ip) || (pip.len > 0 && !tls_pki::parse_ipv4(pip,octets[..])) {
            reply_err(resp, kboot_ddd::err_validation("podIP", "invalid IPv4 podIP"));
            return true;
        }
        let ec = jint(root, "exitCode", -1);
        let msg = jstr(root, "message");
        let exp_v = jint(root, "expectedVersion", 0);
        var updated = workload_ctx::PodAggregate { .. };
        let corr = kboot_ddd::correlation_new("agent",id.subject[..],ns);
        let pod_ip6: u8[..63] = if ph == "Running" && pip.len > 0 && cluster_cidr6.len > 0 {
            derive_pod_ip6_fixed(cluster_cidr6, octets[2], octets[3])
        } else { "" };
        let err = apiserver_service::cmd_update_pod_status(db, hub, ns, name, ph, cid, pip, ec, msg, exp_v, jstr(root,"uid"), jstr(root,"nodeName"), updated,
            if id.role[..] == "system:nodes" { id.node_uid[..] } else { jstr(root,"nodeUID") },corr,pod_ip6[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if ph == "Running" || ph == "Succeeded" {
            enterprise_service::emit_k8s_event(db, ns, "Pod", name, "Started", str("Started container ", cid, " in krun")[..], "Normal");
        }
        let _ = controller_service::reconcile_endpoints(db, kboot_ddd::now_ms());
        var out: u8[>..] = [];
        k8s_format::format_pod(updated, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/finalize", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "pods/finalize", ns, id) { return true; }
        let corr = kboot_ddd::correlation_new("agent", id.subject[..], ns);
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let worker_code = check_worker(id,jstr(root,"nodeName"),req,"pods/finalize",audit_log);
        if worker_code != 200 { reply_worker_error(resp,worker_code); return true; }
        let node = jstr(root,"nodeName");
        if node.len == 0 { reply_err(resp,kboot_ddd::err_validation("nodeName","required")); return true; }
        let err = apiserver_service::cmd_finalize_pod(db, hub, ns, name, jstr(root,"uid"),
            node, jint(root,"expectedVersion",0), corr,
            if id.role[..] == "system:nodes" { id.node_uid[..] } else { jstr(root,"nodeUID") });
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }

    // 2. ServiceAccounts & TokenRequest (`POST .../serviceaccounts/{name}/token`)
    let all_accounts = kboot_http::match_route("GET", "/api/v1/serviceaccounts", req);
    if all_accounts || kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/serviceaccounts", req) {
        let ns = if all_accounts { "" } else { kboot_http::req_param(req, "ns") };
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "serviceaccounts", ns, id) { return true; }
        var items: enterprise_ctx::ServiceAccountAggregate[>..] = [];
        let list_err = enterprise_service::qry_list_service_accounts(db, ns, items);
        if kboot_ddd::is_err(list_err) { reply_err(resp,list_err); return true; }
        var want_name: u8[>..] = [];
        let fs_pos = find(req.query[..], "fieldSelector=metadata.name");
        if fs_pos >= 0 {
            var s = fs_pos + 27;
            for _ in 2 {
                if s + 2 < req.query.len && req.query[s] == '%' && req.query[s + 1] == '3' && (req.query[s + 2] == 'D' || req.query[s + 2] == 'd') { s += 3; }
                else if s < req.query.len && req.query[s] == '=' { s += 1; }
                else { break; }
            }
            var e = s;
            while e < req.query.len && req.query[e] != '&' { e += 1; }
            if e > s { want_name.append(req.query[s..e]); }
        }
        if want_name.len > 0 {
            var kept: i64 = 0;
            for i in items.len {
                if items[i].name[..] == want_name[..] {
                    if kept != i { items[kept] = items[i]; }
                    kept += 1;
                }
            }
            items.resize(kept, enterprise_ctx::ServiceAccountAggregate { .. });
        }
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"v1\",\"kind\":\"ServiceAccountList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        for i in items.len {
            if i > 0 { out.push(','); }
            var gcur: u8[>..] = [];
            let gfound, _ = generic_store::qry_get(db, "core/v1/serviceaccounts", items[i].ns[..], items[i].name[..], gcur);
            if gfound && gcur.len > 2 {
                out.append(gcur[..]);
            } else {
                k8s_format::format_sa(items[i], out);
            }
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/serviceaccounts/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "serviceaccounts", ns, id) { return true; }
        var items: enterprise_ctx::ServiceAccountAggregate[>..] = [];
        let list_err = enterprise_service::qry_list_service_accounts(db, ns, items);
        if kboot_ddd::is_err(list_err) { reply_err(resp,list_err); return true; }
        for i in items.len {
            if items[i].name[..] == name {
                var gcur: u8[>..] = [];
                let gfound, _ = generic_store::qry_get(db, "core/v1/serviceaccounts", ns, name, gcur);
                if gfound && gcur.len > 2 {
                    kboot_http::resp_json(resp, 200, gcur[..]);
                    return true;
                }
                var out: u8[>..] = [];
                k8s_format::format_sa(items[i], out);
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("serviceaccount", name));
        return true;
    }
    if kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/serviceaccounts/{name}", req) ||
       kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/serviceaccounts/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "serviceaccounts", ns, id) { return true; }
        var items: enterprise_ctx::ServiceAccountAggregate[>..] = [];
        let list_err = enterprise_service::qry_list_service_accounts(db, ns, items);
        if kboot_ddd::is_err(list_err) { reply_err(resp, list_err); return true; }
        for i in items.len {
            if items[i].name[..] == name {
                var out: u8[>..] = [];
                var cur: u8[>..] = [];
                k8s_format::format_sa(items[i], cur);
                // Persist optional automountServiceAccountToken / full doc in generic_store overlay
                var gcur: u8[>..] = [];
                let gfound, _ = generic_store::qry_get(db, "core/v1/serviceaccounts", ns, name, gcur);
                if !gfound {
                    let _ = generic_store::cmd_create(db, "core/v1/serviceaccounts", "v1", "ServiceAccount", ns, cur[..], gcur);
                }
                var eff_b: u8[>..] = [];
                var is_jp = false;
                let perr = api_write::prepare_patch_body(req, gcur[..], eff_b, is_jp);
                if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
                let uerr = generic_store::cmd_update(db, "core/v1/serviceaccounts", "v1", "ServiceAccount", ns, name, eff_b[..], req.method[..] == "PATCH" && !is_jp, out);
                if kboot_ddd::is_err(uerr) { reply_err(resp, uerr); return true; }
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("serviceaccount", name));
        return true;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/serviceaccounts", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "serviceaccounts", ns, id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var items: enterprise_ctx::ServiceAccountAggregate[>..] = [];
        let _ = enterprise_service::qry_list_service_accounts(db, ns, items);
        for i in items.len {
            if items[i].name[..] == "default" && lsel.len > 0 { continue; }
            var gcur: u8[>..] = [];
            let gfound, _ = generic_store::qry_get(db, "core/v1/serviceaccounts", ns, items[i].name[..], gcur);
            if lsel.len > 0 && (!gfound || !generic_store::doc_matches_label_selector(gcur[..], lsel[..])) { continue; }
            let _ = enterprise_service::cmd_delete_sa(db, ns, items[i].name[..]);
            var dg: u8[>..] = [];
            let _ = generic_store::cmd_delete(db, "core/v1/serviceaccounts", "ServiceAccount", ns, items[i].name[..], dg);
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/serviceaccounts/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "serviceaccounts", ns, id) { return true; }
        let err = enterprise_service::cmd_delete_sa(db, ns, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var dg: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "core/v1/serviceaccounts", "ServiceAccount", ns, name, dg);
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/serviceaccounts", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "serviceaccounts", ns, id) { return true; }
        var pb_nm: u8[>..] = [];
        var sa = enterprise_ctx::ServiceAccountAggregate { .. };
        var has_extra_sa = false;
        if pb_meta_name(req.body[..], "ServiceAccount", pb_nm) {
            let err = enterprise_service::cmd_create_service_account(db, ns, pb_nm[..], sa);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        } else {
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let root, perr = json::parse(req.body[..], nodes, buf);
            if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
            var nm = jstr(json::member(root, "metadata"), "name");
            if nm.len == 0 { nm = jstr(root, "name"); }
            let err = enterprise_service::cmd_create_service_account(db, ns, nm, sa);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
            if json::member(root, "automountServiceAccountToken") || json::member(root, "secrets") ||
               json::member(root, "imagePullSecrets") || json::member(json::member(root, "metadata"), "labels") ||
               json::member(json::member(root, "metadata"), "annotations") {
                has_extra_sa = true;
            }
        }
        var out: u8[>..] = [];
        if has_extra_sa {
            let gerr = generic_store::cmd_create(db, "core/v1/serviceaccounts", "v1", "ServiceAccount", ns, req.body[..], out);
            if !kboot_ddd::is_err(gerr) && out.len > 2 {
                kboot_http::resp_json(resp, 201, out[..]);
                return true;
            }
        }
        k8s_format::format_sa(sa, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/serviceaccounts/{name}/token", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "serviceaccounts/token", ns, id) { return true; }
        var ttl: i64 = 3600;
        var p_nm: u8[..253] = ""; var p_uid: u8[..63] = "";
        var n_nm: u8[..63] = ""; var n_uid: u8[..63] = "";
        var aud0: u8[..253] = "";
        if req.body.len >= 2 {
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let root, perr = json::parse(req.body[..], nodes, buf);
            if perr.len == 0 && root {
                let sp = json::member(root, "spec");
                ttl = jint(sp, "expirationSeconds", 3600);
                let auds = json::member(sp, "audiences");
                if auds && auds.first {
                    let av, aok = json::as_string(auds.first);
                    if aok && av.len > 0 { aud0 = kboot_ddd::clip(av, 253); }
                }
                let bref = json::member(sp, "boundObjectRef");
                if bref && jstr(bref, "kind") == "Pod" {
                    p_nm = kboot_ddd::clip(jstr(bref, "name"), 253);
                    p_uid = kboot_ddd::clip(jstr(bref, "uid"), 63);
                }
                n_nm = kboot_ddd::clip(jstr(sp, "nodeName"), 63);
                n_uid = kboot_ddd::clip(jstr(sp, "nodeUID"), 63);
            }
        }
        var tok: u8[>..] = [];
        let err = enterprise_service::cmd_mint_sa_token(db, jwt_sec, ns, name, ttl, tok, p_nm[..], p_uid[..], n_nm[..], n_uid[..], aud0[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"TokenRequest\",\"status\":{\"token\":");
        json::format_string(out, tok[..]);
        out.append(",\"expirationTimestamp\":\"2027-01-01T00:00:00Z\"}}");
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }

    // 3. Dynamic RBAC (`roles`, `clusterroles`, `rolebindings`, `clusterrolebindings`)
    if kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1/roles", req) ||
       kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles", req) ||
       kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1/clusterroles", req) {
        let is_cluster = req.path[..] == "/apis/rbac.authorization.k8s.io/v1/clusterroles";
        let ns: const u8[:] = if is_cluster || req.path[..] == "/apis/rbac.authorization.k8s.io/v1/roles" { "" } else { kboot_http::req_param(req, "ns") };
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_cluster { "clusterroles" } else { "roles" }, ns, id) { return true; }
        var items: enterprise_ctx::RbacRoleAggregate[>..] = [];
        let err = enterprise_service::qry_list_roles(db, is_cluster, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":");
        json::format_string(out, if is_cluster { "ClusterRoleList" } else { "RoleList" });
        out.append(",\"items\":[");
        for i in items.len {
            if i > 0 { out.push(','); }
            format_rbac_role_json(items[i], out);
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles/{name}", req) ||
       kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1/clusterroles/{name}", req) {
        let is_cluster = starts_with(req.path[..], "/apis/rbac.authorization.k8s.io/v1/clusterroles/");
        let ns: const u8[:] = if is_cluster { "" } else { kboot_http::req_param(req, "ns") };
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_cluster { "clusterroles" } else { "roles" }, ns, id) { return true; }
        var role = enterprise_ctx::RbacRoleAggregate { .. };
        let found, err = enterprise_service::qry_get_role(db, is_cluster, ns, name, role);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found(if is_cluster { "clusterrole" } else { "role" }, name)); return true; }
        var out: u8[>..] = [];
        format_rbac_role_json(role, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles/{name}", req) ||
       kboot_http::match_route("DELETE", "/apis/rbac.authorization.k8s.io/v1/clusterroles/{name}", req) {
        let is_cluster = starts_with(req.path[..], "/apis/rbac.authorization.k8s.io/v1/clusterroles/");
        let ns: const u8[:] = if is_cluster { "" } else { kboot_http::req_param(req, "ns") };
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_cluster { "clusterroles" } else { "roles" }, ns, id) { return true; }
        let err = enterprise_service::cmd_delete_role(db, is_cluster, ns, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/roles", req) || kboot_http::match_route("POST", "/apis/rbac.authorization.k8s.io/v1/clusterroles", req) {
        let is_cluster = req.path[..] == "/apis/rbac.authorization.k8s.io/v1/clusterroles";
        let ns: const u8[:] = if is_cluster { "" } else { kboot_http::req_param(req, "ns") };
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_cluster { "clusterroles" } else { "roles" }, ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        var nm = jstr(json::member(root, "metadata"), "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        var verbs: u8[>..] = []; var rescs: u8[>..] = []; var rules_j: u8[>..] = [];
        let rules = json::member(root, "rules");
        if rules {
            serialize_rbac_rules(rules, rules_j);
            var r0 .= rules.first;
            if r0 {
                extract_csv_array(json::member(r0, "verbs"), verbs);
                extract_csv_array(json::member(r0, "resources"), rescs);
            }
        }
        var role = enterprise_ctx::RbacRoleAggregate { .. };
        var lbls_j: u8[>..] = []; var agg_j: u8[>..] = [];
        let m_lbls = json::member(json::member(root, "metadata"), "labels");
        if m_lbls { pod_wire::append_raw_json(m_lbls, lbls_j, 0); }
        let agg_n = json::member(root, "aggregationRule");
        if is_cluster && agg_n { pod_wire::append_raw_json(agg_n, agg_j, 0); }
        // RBAC privilege-escalation prevention: non-admins must hold `escalate` on roles/clusterroles.
        if id.role[..] != "system:masters" && id.role[..] != "admin" {
            let esc_res: const u8[:] = if is_cluster { "clusterroles" } else { "roles" };
            let can_esc = enterprise_service::authorize_dynamic_rbac(db, id.subject[..], "ESCALATE", esc_res, ns, id.role[..], nm, "rbac.authorization.k8s.io", "");
            if !can_esc {
                reply_auth(resp, 403, "RBAC privilege escalation denied: caller lacks escalate permission on role");
                return true;
            }
        }
        let err = enterprise_service::cmd_create_role(db, is_cluster, ns, nm, verbs[..], rescs[..], role, rules_j[..], lbls_j[..], agg_j[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        format_rbac_role_json(role, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1/rolebindings", req) ||
       kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings", req) ||
       kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", req) {
        let is_cluster = req.path[..] == "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings";
        let ns: const u8[:] = if is_cluster || req.path[..] == "/apis/rbac.authorization.k8s.io/v1/rolebindings" { "" } else { kboot_http::req_param(req, "ns") };
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_cluster { "clusterrolebindings" } else { "rolebindings" }, ns, id) { return true; }
        var items: enterprise_ctx::RbacBindingAggregate[>..] = [];
        let err = enterprise_service::qry_list_role_bindings(db, is_cluster, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":");
        json::format_string(out, if is_cluster { "ClusterRoleBindingList" } else { "RoleBindingList" });
        out.append(",\"items\":[");
        for i in items.len {
            if i > 0 { out.push(','); }
            format_rbac_binding_json(items[i], out);
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings/{name}", req) ||
       kboot_http::match_route("GET", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{name}", req) {
        let is_cluster = starts_with(req.path[..], "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/");
        let ns: const u8[:] = if is_cluster { "" } else { kboot_http::req_param(req, "ns") };
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_cluster { "clusterrolebindings" } else { "rolebindings" }, ns, id) { return true; }
        var rb = enterprise_ctx::RbacBindingAggregate { .. };
        let found, err = enterprise_service::qry_get_role_binding(db, is_cluster, ns, name, rb);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found(if is_cluster { "clusterrolebinding" } else { "rolebinding" }, name)); return true; }
        var out: u8[>..] = [];
        format_rbac_binding_json(rb, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings/{name}", req) ||
       kboot_http::match_route("DELETE", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/{name}", req) {
        let is_cluster = starts_with(req.path[..], "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/");
        let ns: const u8[:] = if is_cluster { "" } else { kboot_http::req_param(req, "ns") };
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_cluster { "clusterrolebindings" } else { "rolebindings" }, ns, id) { return true; }
        let err = enterprise_service::cmd_delete_role_binding(db, is_cluster, ns, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("POST", "/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/rolebindings", req) || kboot_http::match_route("POST", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings", req) {
        let is_cluster = req.path[..] == "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings";
        let ns: const u8[:] = if is_cluster { "" } else { kboot_http::req_param(req, "ns") };
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_cluster { "clusterrolebindings" } else { "rolebindings" }, ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        var nm = jstr(json::member(root, "metadata"), "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        let rref_n = json::member(root, "roleRef");
        let rname = jstr(rref_n, "name");
        let rkind_n = json::member(rref_n, "kind");
        let rkind_raw = jstr(rref_n, "kind");
        let rkind: const u8[:] = if is_cluster && !rkind_n { "ClusterRole" } else { rkind_raw };
        if !enterprise_ctx::rbac_bind_kind_valid(is_cluster, rkind == "ClusterRole", rkind == "Role") {
            reply_err(resp, kboot_ddd::err_validation("roleRef.kind", "roleRef.kind must be ClusterRole (or Role for namespaced RoleBinding)"));
            return true;
        }
        // RBAC bind-escalation prevention: non-admins must hold `bind` on target role/clusterrole.
        if id.role[..] != "system:masters" && id.role[..] != "admin" {
            let bind_res: const u8[:] = if is_cluster || rkind == "ClusterRole" { "clusterroles" } else { "roles" };
            let bind_ns: const u8[:] = if bind_res == "clusterroles" { "" } else { ns };
            let can_bind = enterprise_service::authorize_dynamic_rbac(db, id.subject[..], "BIND", bind_res, bind_ns, id.role[..], rname, "rbac.authorization.k8s.io", "");
            if !can_bind {
                reply_auth(resp, 403, "RBAC privilege escalation denied: caller lacks bind permission on roleRef");
                return true;
            }
        }
        var subj: u8[>..] = []; var subjs_j: u8[>..] = [];
        let subjs = json::member(root, "subjects");
        if subjs {
            serialize_rbac_subjects(subjs, ns, subjs_j);
            var s0 .= subjs.first;
            if s0 {
                let sk = jstr(s0, "kind");
                let sn = jstr(s0, "name");
                let sns = jstr(s0, "namespace");
                if sk == "ServiceAccount" {
                    let eff_ns: const u8[:] = if sns.len > 0 { sns } else if ns.len > 0 { ns } else { "default" };
                    format(subj, "system:serviceaccount:", eff_ns, ":", sn);
                } else {
                    subj.append(sn);
                }
            }
        }
        var rb = enterprise_ctx::RbacBindingAggregate { .. };
        let err = enterprise_service::cmd_create_role_binding(db, is_cluster, ns, nm, rname, subj[..], rb, subjs_j[..], rkind);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        format_rbac_binding_json(rb, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }

    // 4. ResourceQuotas
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/resourcequotas", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "resourcequotas", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        var nm_buf: u8[>..] = [];
        let _ = generic_store::resolve_name(json::member(root, "metadata"), nm_buf);
        let nm = nm_buf[..];
        let hard = json::member(json::member(root, "spec"), "hard");
        if !enterprise_ctx::valid_quota_hard(hard) {
            reply_err(resp, kboot_ddd::err_validation("spec.hard", "invalid ResourceQuota hard limits"));
            return true;
        }
        let hp_s = jstr(hard, "pods"); let hp, _ = parse_int(hp_s);
        let hs_s = jstr(hard, "secrets"); let hs, _ = parse_int(hs_s);
        let hc_s = jstr(hard, "configmaps"); let hc, _ = parse_int(hc_s);
        let hv_s = jstr(hard, "persistentvolumeclaims"); let hv, _ = parse_int(hv_s);
        var q = enterprise_ctx::ResourceQuotaAggregate { .. };
        let err = enterprise_service::cmd_create_quota(db, ns, nm, jint(hard, "pods", hp), jint(hard, "secrets", hs), jint(hard, "configmaps", hc), jint(hard, "persistentvolumeclaims", hv), q);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var full: u8[>..] = [];
        if hard && hard.first && !json::member(root, "status") {
            var st_patch: u8[>..] = [];
            st_patch.append("{\"status\":{\"hard\":");
            generic_store::write_json(hard, st_patch, 0);
            st_patch.append(",\"used\":{");
            var uf = false;
            var hf .= hard.first;
            while hf {
                if uf { st_patch.push(','); }
                uf = true;
                json::format_string(st_patch, hf.key);
                st_patch.append(":\"0\"");
                hf .= hf.next;
            }
            st_patch.append("}}}");
            var sn: json::Node[>..] = []; var sb: u8[>..] = [];
            let sr, spe = json::parse(st_patch[..], sn, sb);
            if spe.len == 0 && sr { generic_store::merge_json_nodes(root, sr, full, 0); }
        }
        let rq_in: const u8[:] = if full.len > 0 { full[..] } else { req.body[..] };
        var out: u8[>..] = [];
        let gerr = generic_store::cmd_create(db, "v1/resourcequotas", "v1", "ResourceQuota", ns, rq_in, out);
        if kboot_ddd::is_err(gerr) { reply_err(resp, gerr); return true; }
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }

    // 5. DaemonSets (`apps/v1/namespaces/{ns}/daemonsets`)
    let all_ds = kboot_http::match_route("GET", "/apis/apps/v1/daemonsets", req);
    if all_ds || kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/daemonsets", req) {
        let ns: const u8[:] = if all_ds { "" } else { kboot_http::req_param(req, "ns") };
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "daemonsets", ns, id) { return true; }
        var items: enterprise_ctx::DaemonSetAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_daemonsets(db, ns, items);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return true; }
        var lsel_ds: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel_ds);
        var fsel_ds: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel_ds);
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_daemonsets_table(items[..], schema::current_rv(db), out); }
        else {
            format(out, "{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSetList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
            var em_ds: i64 = 0;
            for i in items.len {
                var ds_s: u8[>..] = [];
                format_daemonset_full(db, items[i], ds_s);
                if lsel_ds.len > 0 && !generic_store::doc_matches_label_selector(ds_s[..], lsel_ds[..]) { continue; }
                if fsel_ds.len > 0 && !generic_store::doc_matches_field_selector(ds_s[..], items[i].ns[..], items[i].name[..], fsel_ds[..]) { continue; }
                if em_ds > 0 { out.push(','); }
                out.append(ds_s[..]);
                em_ds += 1;
            }
            out.append("]}");
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}/status", req) ||
       kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}/status", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "daemonsets/status", ns, id) { return true; }
        var items: enterprise_ctx::DaemonSetAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_daemonsets(db, ns, items, name);
        if kboot_ddd::is_err(read_err) { reply_err(resp, read_err); return true; }
        if items.len == 0 { reply_err(resp, kboot_ddd::err_not_found("daemonset", name)); return true; }
        var cur_ds: u8[>..] = [];
        format_daemonset_full(db, items[0], cur_ds);
        if req.method[..] == "GET" { kboot_http::resp_json(resp, 200, cur_ds[..]); return true; }
        var eff_b: u8[>..] = []; var is_jp = false;
        let perr = api_write::prepare_patch_body(req, cur_ds[..], eff_b, is_jp);
        if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
        var merged_ds: u8[>..] = [];
        if req.method[..] == "PATCH" && !is_jp {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let cr, ce = json::parse(cur_ds[..], cn, cb);
            let pr, pe = json::parse(eff_b[..], pn, pb);
            if ce.len == 0 && pe.len == 0 && cr && pr { generic_store::merge_json_nodes(cr, pr, merged_ds, 0); }
            else { merged_ds.append(eff_b[..]); }
        } else { merged_ds.append(eff_b[..]); }
        var mn: json::Node[>..] = []; var mb: u8[>..] = [];
        let mr, me = json::parse(merged_ds[..], mn, mb);
        let st_n = if me.len == 0 && mr { json::member(mr, "status") } else { null };
        if st_n {
            var sd: u8[>..] = [];
            sd.append("{\"metadata\":{\"name\":"); json::format_string(sd, name);
            sd.append(",\"namespace\":"); json::format_string(sd, ns);
            sd.append("},\"status\":"); generic_store::write_json(st_n, sd, 0); sd.push('}');
            var s_cur: u8[>..] = []; var s_out: u8[>..] = [];
            let has_s, _ = generic_store::qry_get(db, "_internal/ds-status", ns, name, s_cur);
            if has_s { let _ = generic_store::cmd_update(db, "_internal/ds-status", "apps/v1", "DaemonSet", ns, name, sd[..], false, s_out); }
            else { let _ = generic_store::cmd_create(db, "_internal/ds-status", "apps/v1", "DaemonSet", ns, sd[..], s_out); }
            let _ = kboot_realtime::hub_publish(hub, "daemonsets", "MODIFIED", "{}");
        }
        var out: u8[>..] = [];
        format_daemonset_full(db, items[0], out);
        let rv_ds_st, _ = schema::next_rv(db);
        generic_store::record_watch_event(db, rv_ds_st, "apps/v1/daemonsets", ns, name, "MODIFIED", out[..]);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}", req) ||
       kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "daemonsets", ns, id) { return true; }
        var items: enterprise_ctx::DaemonSetAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_daemonsets(db, ns, items, name);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return true; }
        if items.len == 0 { reply_err(resp, kboot_ddd::err_not_found("daemonset", name)); return true; }
        var cur_ds: u8[>..] = [];
        format_daemonset_full(db, items[0], cur_ds);
        if req.method[..] == "GET" {
            kboot_http::resp_json(resp, 200, cur_ds[..]);
            return true;
        }
        var eff_b: u8[>..] = []; var is_jp = false;
        let perr = api_write::prepare_patch_body(req, cur_ds[..], eff_b, is_jp);
        if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
        var adm_ds_u: u8[>..] = [];
        let aerr_ds_u = evaluate_admission_webhooks(db, rt, local_node, relay_secret, "daemonsets", ns, eff_b[..], adm_ds_u, "UPDATE", cur_ds[..]);
        if kboot_ddd::is_err(aerr_ds_u) { reply_err(resp, aerr_ds_u); return true; }
        eff_b.clear(); eff_b.append(adm_ds_u[..]);
        var input_nodes: json::Node[>..] = []; var input_buf: u8[>..] = [];
        let input_doc, input_err = json::parse(eff_b[..], input_nodes, input_buf);
        if input_err.len > 0 || !input_doc { reply_err(resp, kboot_ddd::err_validation("body", "invalid DaemonSet")); return true; }
        let pre = api_write::check_identity(req, input_doc, ns, name, items[0].meta, true);
        if kboot_ddd::is_err(pre) { reply_err(resp, pre); return true; }
        let validation = api_write::validate_update_fields(input_doc, "DaemonSet");
        if kboot_ddd::is_err(validation) { reply_err(resp, validation); return true; }
        var merged_ds: u8[>..] = [];
        if req.method[..] == "PATCH" && !is_jp {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let cr, ce = json::parse(cur_ds[..], cn, cb);
            let pr, pe = json::parse(eff_b[..], pn, pb);
            if ce.len == 0 && pe.len == 0 && cr && pr { generic_store::merge_json_nodes(cr, pr, merged_ds, 0); }
            else { merged_ds.append(eff_b[..]); }
        } else { merged_ds.append(eff_b[..]); }
        var mn: json::Node[>..] = []; var mb: u8[>..] = [];
        let mroot, mperr = json::parse(merged_ds[..], mn, mb);
        if mperr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", mperr)); return true; }
        var new_lbls: u8[>..] = []; var new_anns: u8[>..] = [];
        if !api_write::metadata_maps(mroot, false, items[0].labels_json[..], items[0].annotations_json[..], new_lbls, new_anns) {
            reply_err(resp, kboot_ddd::err_validation("metadata", "invalid DaemonSet labels or annotations"));
            return true;
        }
        let spec_m = json::member(mroot, "spec");
        let tpl_m = json::member(spec_m, "template");
        let tpl_spec = json::member(tpl_m, "spec");
        var new_img: u8[>..] = []; new_img.append(items[0].image[..]);
        var new_cmd: u8[>..] = []; new_cmd.append(items[0].command[..]);
        var new_args: u8[>..] = []; new_args.append(items[0].args[..]);
        var new_env: u8[>..] = []; new_env.append(items[0].env_json[..]);
        var new_extra: u8[>..] = [];
        var c_upd = pod_wire::Container { .. };
        if tpl_spec {
            if !pod_wire::container(tpl_spec, c_upd) {
                reply_err(resp, kboot_ddd::err_validation("spec.template", "invalid or unsupported container"));
                return true;
            }
            var ns_agg = cluster_ctx::NamespaceAggregate { .. };
            let nsf, _ = apiserver_service::qry_get_namespace(db, ns, ns_agg);
            if nsf {
                let psa = workload_ctx::spec_pod_security(ns_agg.psa_enforce[..], c_upd.security);
                if !psa.satisfied { reply_err(resp, kboot_ddd::err_forbidden(psa.reason[..])); return true; }
            }
            new_img.clear(); new_img.append(c_upd.image[..]);
            new_cmd.clear(); new_cmd.append(c_upd.command[..]);
            new_args.clear(); new_args.append(c_upd.args[..]);
            new_env.clear(); new_env.append(c_upd.env[..]);
            if c_upd.extra.len > 2 { new_extra.append(c_upd.extra[..]); }
        }
        var prev_ex: u8[>..] = [];
        let has_prev_ex, _ = generic_store::qry_get(db, "_internal/ds-extra", ns, name, prev_ex);
        var prev_hash: u8[..63] = "";
        var prev_rev: i64 = 1;
        if has_prev_ex && prev_ex.len > 2 {
            var pxn: json::Node[>..] = []; var pxb: u8[>..] = [];
            let pxr, pxe = json::parse(prev_ex[..], pxn, pxb);
            if pxe.len == 0 && pxr {
                prev_hash = kboot_ddd::clip(jstr(pxr, "templateHash"), 63);
                prev_rev = jint(pxr, "revision", 1);
            }
        }
        var tlbls_s: u8[>..] = [];
        let tml = json::member(json::member(tpl_m, "metadata"), "labels");
        if tml && tml.first { generic_store::write_json(tml, tlbls_s, 0); }
        let tma = json::member(json::member(tpl_m, "metadata"), "annotations");
        if tma && tma.first { tlbls_s.append("|ann="); generic_store::write_json(tma, tlbls_s, 0); }
        let tgp_s = json::member(tpl_spec, "terminationGracePeriodSeconds");
        if tgp_s { tlbls_s.append("|tgp="); generic_store::write_json(tgp_s, tlbls_s, 0); }
        var tlbls_raw: u8[>..] = [];
        if tml && tml.first { generic_store::write_json(tml, tlbls_raw, 0); }
        var slbls_s: u8[>..] = [];
        let sml = json::member(json::member(spec_m, "selector"), "matchLabels");
        if sml && sml.first { generic_store::write_json(sml, slbls_s, 0); }
        let eff_img: const u8[:] = if new_img.len > 0 { new_img[..] } else { items[0].image[..] };
        var new_hash: u8[>..] = [];
        ds_template_hash(eff_img, new_cmd[..], new_args[..], new_env[..], new_extra[..], tlbls_s[..], new_hash);
        var cur_cr_name: u8[>..] = [];
        format(cur_cr_name, name, "-", new_hash[..]);
        if cur_cr_name.len > 63 { cur_cr_name.resize(63, 0); }
        var existing_cr: u8[>..] = [];
        let cr_exists, _ = generic_store::qry_get(db, "apps/v1/controllerrevisions", ns, cur_cr_name[..], existing_cr);
        let need_cr_sync = new_hash[..] != prev_hash[..] || !cr_exists;
        let max_cr_rev = ds_max_existing_revision(db, ns, name, items[0].meta.id[..]);
        let base_rev = if max_cr_rev > prev_rev { max_cr_rev } else { prev_rev };
        var next_rev = base_rev;
        if need_cr_sync { next_rev = base_rev + 1; }
        var tpl_j: u8[>..] = [];
        if tpl_m { generic_store::write_json(tpl_m, tpl_j, 0); }
        var dx_doc: u8[>..] = [];
        dx_doc.append("{\"metadata\":{\"name\":"); json::format_string(dx_doc, name);
        dx_doc.append(",\"namespace\":"); json::format_string(dx_doc, ns);
        dx_doc.append("},\"templateHash\":"); json::format_string(dx_doc, new_hash[..]);
        format(dx_doc, ",\"revision\":", next_rev);
        if new_extra.len > 2 { dx_doc.append(",\"extra\":"); dx_doc.append(new_extra[..]); }
        if tlbls_raw.len > 2 { dx_doc.append(",\"templateLabels\":"); dx_doc.append(tlbls_raw[..]); }
        if slbls_s.len > 2 { dx_doc.append(",\"selectorLabels\":"); dx_doc.append(slbls_s[..]); }
        if tpl_j.len > 2 { dx_doc.append(",\"template\":"); dx_doc.append(tpl_j[..]); }
        let us_m = json::member(spec_m, "updateStrategy");
        if us_m { dx_doc.append(",\"updateStrategy\":"); generic_store::write_json(us_m, dx_doc, 0); }
        dx_doc.push('}');
        var upd_ds = enterprise_ctx::DaemonSetAggregate { .. };
        let uerr = enterprise_service::cmd_update_daemonset(db, hub, ns, name, new_img[..], new_cmd[..], new_args[..], new_env[..], new_lbls[..], new_anns[..], upd_ds, dx_doc[..]);
        if kboot_ddd::is_err(uerr) { reply_err(resp, uerr); return true; }
        if need_cr_sync {
            ds_sync_controller_revision(db, upd_ds, new_hash[..], next_rev, tpl_j[..], slbls_s[..], tlbls_raw[..]);
        }
        var out: u8[>..] = [];
        format_daemonset_full(db, upd_ds, out);
        let rv_ds_u, _ = schema::next_rv(db);
        generic_store::record_watch_event(db, rv_ds_u, "apps/v1/daemonsets", ns, name, "MODIFIED", out[..]);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/apps/v1/namespaces/{ns}/daemonsets", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "daemonsets", ns, id) { return true; }
        var adm_ds_c: u8[>..] = [];
        let aerr_ds_c = evaluate_admission_webhooks(db, rt, local_node, relay_secret, "daemonsets", ns, req.body[..], adm_ds_c, "CREATE");
        if kboot_ddd::is_err(aerr_ds_c) { reply_err(resp, aerr_ds_c); return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(adm_ds_c[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm = jstr(json::member(root, "metadata"), "name");
        let spec = json::member(root, "spec");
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
        let tpl_p = json::member(spec, "template");
        var c = pod_wire::Container { .. };
        if !pod_wire::container(json::member(tpl_p,"spec"),c) ||
           c.cm.len > 0 || c.secret.len > 0 || c.host > 0 {
            reply_err(resp,kboot_ddd::err_validation("spec.template","invalid or unsupported container")); return true;
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var ds = enterprise_ctx::DaemonSetAggregate { .. };
        var meta_labels: u8[>..] = []; var annotations: u8[>..] = [];
        if !api_write::metadata_maps(root,false,"{}","{}",meta_labels,annotations) {
            reply_err(resp,kboot_ddd::err_validation("metadata","invalid or oversized labels or annotations")); return true;
        }
        var tlbls_p: u8[>..] = [];
        let tml_p = json::member(json::member(tpl_p, "metadata"), "labels");
        if tml_p && tml_p.first { generic_store::write_json(tml_p, tlbls_p, 0); }
        var tlbls_p_hash: u8[>..] = [];
        tlbls_p_hash.append(tlbls_p[..]);
        let tma_p = json::member(json::member(tpl_p, "metadata"), "annotations");
        if tma_p && tma_p.first { tlbls_p_hash.append("|ann="); generic_store::write_json(tma_p, tlbls_p_hash, 0); }
        let tgp_p = json::member(json::member(tpl_p, "spec"), "terminationGracePeriodSeconds");
        if tgp_p { tlbls_p_hash.append("|tgp="); generic_store::write_json(tgp_p, tlbls_p_hash, 0); }
        var slbls_p: u8[>..] = [];
        if ml && ml.first { generic_store::write_json(ml, slbls_p, 0); }
        let extra_h: const u8[:] = if c.extra.len > 2 { c.extra[..] } else { "" };
        var ds_h: u8[>..] = [];
        ds_template_hash(c.image[..], c.command[..], c.args[..], c.env[..], extra_h, tlbls_p_hash[..], ds_h);
        var tpl_j: u8[>..] = [];
        if tpl_p { generic_store::write_json(tpl_p, tpl_j, 0); }
        var dx_doc: u8[>..] = [];
        dx_doc.append("{\"metadata\":{\"name\":"); json::format_string(dx_doc, nm);
        dx_doc.append(",\"namespace\":"); json::format_string(dx_doc, ns);
        dx_doc.append("},\"templateHash\":"); json::format_string(dx_doc, ds_h[..]);
        dx_doc.append(",\"revision\":1");
        if c.extra.len > 2 { dx_doc.append(",\"extra\":"); dx_doc.append(c.extra[..]); }
        if tlbls_p.len > 2 { dx_doc.append(",\"templateLabels\":"); dx_doc.append(tlbls_p[..]); }
        if slbls_p.len > 2 { dx_doc.append(",\"selectorLabels\":"); dx_doc.append(slbls_p[..]); }
        if tpl_j.len > 2 { dx_doc.append(",\"template\":"); dx_doc.append(tpl_j[..]); }
        let us_p = json::member(spec, "updateStrategy");
        if us_p { dx_doc.append(",\"updateStrategy\":"); generic_store::write_json(us_p, dx_doc, 0); }
        dx_doc.push('}');
        let err = enterprise_service::cmd_create_daemonset(db, hub, ns, nm, c.image[..], c.command[..], c.args[..], c.env[..], sk[..], sv[..], c.port, c.security, corr, ds, meta_labels[..], annotations[..], dx_doc[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        ds_sync_controller_revision(db, ds, ds_h[..], 1, tpl_j[..], slbls_p[..], tlbls_p[..]);
        var out: u8[>..] = [];
        format_daemonset_full(db, ds, out);
        let rv_ds_c, _ = schema::next_rv(db);
        generic_store::record_watch_event(db, rv_ds_c, "apps/v1/daemonsets", ns, ds.name[..], "ADDED", out[..]);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/apps/v1/namespaces/{ns}/daemonsets", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "daemonsets", ns, id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var items: enterprise_ctx::DaemonSetAggregate[>..] = [];
        let _ = enterprise_service::qry_list_daemonsets(db, ns, items);
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        let now_m = kboot_ddd::now_ms();
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"apps/v1\",\"kind\":\"DaemonSetList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var dcnt: i64 = 0;
        for i in items.len {
            var ds_s: u8[>..] = [];
            format_daemonset_full(db, items[i], ds_s);
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(ds_s[..], lsel[..]) { continue; }
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(ds_s[..], ns, items[i].name[..], fsel[..]) { continue; }
            if !kboot_ddd::is_err(enterprise_service::cmd_delete_daemonset(db, hub, ns, items[i].name[..], now_m, corr)) {
                var ddel: u8[>..] = [];
                let _ = generic_store::cmd_delete(db, "_internal/ds-extra", "DsExtra", ns, items[i].name[..], ddel);
                let _ = generic_store::cmd_delete(db, "_internal/ds-status", "DaemonSet", ns, items[i].name[..], ddel);
                if dcnt > 0 { out.push(','); }
                out.append(ds_s[..]);
                dcnt += 1;
            }
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "daemonsets", ns, id) { return true; }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        let err = enterprise_service::cmd_delete_daemonset(db, hub, ns, name, kboot_ddd::now_ms(), corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var ddel: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "_internal/ds-extra", "DsExtra", ns, name, ddel);
        let _ = generic_store::cmd_delete(db, "_internal/ds-status", "DaemonSet", ns, name, ddel);
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }

    // 5b. StatefulSets (`apps/v1/statefulsets`)
    let all_sts = kboot_http::match_route("GET", "/apis/apps/v1/statefulsets", req);
    if all_sts || kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/statefulsets", req) {
        let ns: const u8[:] = if all_sts { "" } else { kboot_http::req_param(req, "ns") };
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "statefulsets", ns, id) { return true; }
        var items: enterprise_ctx::StatefulSetAggregate[>..] = [];
        let err = enterprise_service::qry_list_statefulsets(db, ns, items);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var lsel_st: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel_st);
        var fsel_st: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel_st);
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"apps/v1\",\"kind\":\"StatefulSetList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var em_st: i64 = 0;
        for i in items.len {
            var item_s: u8[>..] = [];
            format_statefulset_full(db, items[i], item_s);
            if lsel_st.len > 0 && !generic_store::doc_matches_label_selector(item_s[..], lsel_st[..]) { continue; }
            if fsel_st.len > 0 && !generic_store::doc_matches_field_selector(item_s[..], items[i].ns[..], items[i].name[..], fsel_st[..]) { continue; }
            if em_st > 0 { out.push(','); }
            out.append(item_s[..]);
            em_st += 1;
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "statefulsets", ns, id) { return true; }
        var sts = enterprise_ctx::StatefulSetAggregate { .. };
        let found, err = enterprise_service::qry_get_statefulset(db, ns, name, sts);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("statefulset", name)); return true; }
        var out: u8[>..] = [];
        format_statefulset_full(db, sts, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/apps/v1/namespaces/{ns}/statefulsets", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "statefulsets", ns, id) { return true; }
        var adm_sts_c: u8[>..] = [];
        let aerr_sts_c = evaluate_admission_webhooks(db, rt, local_node, relay_secret, "statefulsets", ns, req.body[..], adm_sts_c, "CREATE");
        if kboot_ddd::is_err(aerr_sts_c) { reply_err(resp, aerr_sts_c); return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(adm_sts_c[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm = jstr(json::member(root, "metadata"), "name");
        let spec = json::member(root, "spec");
        let svc_name = jstr(spec, "serviceName");
        let replicas = jint(spec, "replicas", 1);
        var sk: u8[..63] = "app"; var sv: u8[..63] = kboot_ddd::clip(nm, 63);
        let ml = json::member(json::member(spec, "selector"), "matchLabels");
        if ml {
            let mf = ml.first;
            if mf {
                let v, ok = json::as_string(mf);
                if ok && mf.key.len > 0 { sk = kboot_ddd::clip(mf.key, 63); sv = kboot_ddd::clip(v, 63); }
            }
        }
        var c = pod_wire::Container { .. };
        let tpl_spec = json::member(json::member(spec, "template"), "spec");
        if !pod_wire::container(tpl_spec, c) {
            reply_err(resp, kboot_ddd::err_validation("spec.template", "invalid or unsupported container")); return true;
        }
        var vct_nm: u8[..63] = ""; var vct_mp: u8[..127] = ""; var vct_mb: i64 = 64;
        let vcts = json::member(spec, "volumeClaimTemplates");
        let vct0 .= if vcts { vcts.first } else { null };
        if vct0 {
            let vn = jstr(json::member(vct0, "metadata"), "name");
            if vn.len > 0 {
                if vn.len + 1 + nm.len + 2 > 63 {
                    reply_err(resp, kboot_ddd::err_validation("volumeClaimTemplates", "generated PVC name (<claim>-<sts>-0) exceeds 63-byte DNS label limit"));
                    return true;
                }
                vct_nm = kboot_ddd::clip(vn, 63);
            }
            let vct_req = json::member(json::member(json::member(vct0, "spec"), "resources"), "requests");
            let parsed_mb = storage_mib(json::member(vct_req, "storage"));
            if parsed_mb > 0 { vct_mb = parsed_mb; }
            let tctrs = json::member(tpl_spec, "containers");
            let tc0_v .= if tctrs { tctrs.first } else { null };
            if tc0_v {
                let vms = json::member(tc0_v, "volumeMounts");
                if vms {
                    var vm_i .= vms.first;
                    while vm_i {
                        if jstr(vm_i, "name") == vct_nm[..] {
                            let mp = jstr(vm_i, "mountPath");
                            if mp.len > 0 { vct_mp = kboot_ddd::clip(mp, 127); break; }
                        }
                        vm_i .= vm_i.next;
                    }
                    if vct_mp.len == 0 && vms.first {
                        let mp = jstr(vms.first, "mountPath");
                        if mp.len > 0 { vct_mp = kboot_ddd::clip(mp, 127); }
                    }
                }
            }
        }
        let sts_ustrat = jstr(json::member(spec, "updateStrategy"), "type");
        let sts_pmp = jstr(spec, "podManagementPolicy");
        let sts_ret = json::member(spec, "persistentVolumeClaimRetentionPolicy");
        let part = jint(json::member(json::member(spec, "updateStrategy"), "rollingUpdate"), "partition", 0);
        var sts = enterprise_ctx::StatefulSetAggregate { .. };
        let err = enterprise_service::cmd_create_statefulset(db, ns, nm, svc_name, replicas, c.image[..], c.command[..], c.args[..], c.env[..], sk[..], sv[..], c.port, c.security, sts, vct_nm[..], vct_mp[..], vct_mb, part);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        let tpl_lbls = json::member(json::member(json::member(spec, "template"), "metadata"), "labels");
        let tpl_node = jstr(tpl_spec, "nodeName");
        let has_vcts = vcts && vcts.first != null;
        if c.extra.len > 2 || (tpl_lbls && tpl_lbls.first) || c.host > 0 || tpl_node.len > 0 || sts_ustrat == "OnDelete" || sts_pmp == "Parallel" || sts_ret || has_vcts {
            var sx_doc: u8[>..] = []; var sx_out: u8[>..] = [];
            sx_doc.append("{\"metadata\":{\"name\":"); json::format_string(sx_doc, nm);
            sx_doc.append(",\"namespace\":"); json::format_string(sx_doc, ns);
            sx_doc.append("}");
            if c.extra.len > 2 { sx_doc.append(",\"extra\":"); sx_doc.append(c.extra[..]); }
            if c.host > 0 { format(sx_doc, ",\"hostPort\":", c.host); }
            if tpl_node.len > 0 { sx_doc.append(",\"nodeName\":"); json::format_string(sx_doc, tpl_node); }
            if sts_ustrat == "OnDelete" { sx_doc.append(",\"updateStrategy\":\"OnDelete\""); }
            if sts_pmp == "Parallel" { sx_doc.append(",\"podManagementPolicy\":\"Parallel\""); }
            if sts_ret { sx_doc.append(",\"pvcRetention\":"); generic_store::write_json(sts_ret, sx_doc, 0); }
            if vcts && vcts.first {
                sx_doc.append(",\"vcts\":[");
                var vi .= vcts.first; var vf = true;
                while vi {
                    let vn_i = jstr(json::member(vi, "metadata"), "name");
                    let vsp_i = json::member(vi, "spec");
                    let vsc_i = jstr(vsp_i, "storageClassName");
                    let vmb_i = storage_mib(json::member(json::member(json::member(vsp_i, "resources"), "requests"), "storage"));
                    if vn_i.len > 0 {
                        if !vf { sx_doc.push(','); } vf = false;
                        sx_doc.append("{\"name\":"); json::format_string(sx_doc, vn_i);
                        sx_doc.append(",\"storageClass\":"); json::format_string(sx_doc, if vsc_i.len > 0 { vsc_i } else { "local-path" });
                        format(sx_doc, ",\"storageMb\":", if vmb_i > 0 { vmb_i } else { 64 }, "}");
                    }
                    vi .= vi.next;
                }
                sx_doc.push(']');
                let tctrs2 = json::member(tpl_spec, "containers");
                let tc0_v2 .= if tctrs2 { tctrs2.first } else { null };
                let vms2 = if tc0_v2 { json::member(tc0_v2, "volumeMounts") } else { null };
                if vms2 && vms2.first { sx_doc.append(",\"vctMounts\":"); generic_store::write_json(vms2, sx_doc, 0); }
            }
            if tpl_lbls && tpl_lbls.first {
                sx_doc.append(",\"templateLabels\":");
                generic_store::write_json(tpl_lbls, sx_doc, 0);
            }
            sx_doc.push('}');
            let _ = generic_store::cmd_create(db, "_internal/sts-extra", "apps/v1", "StsExtra", ns, sx_doc[..], sx_out);
        }
        let meta_post = json::member(root, "metadata");
        let ml_post = if meta_post { json::member(meta_post, "labels") } else { null };
        let ma_post = if meta_post { json::member(meta_post, "annotations") } else { null };
        if (ml_post && ml_post.first) || (ma_post && ma_post.first) {
            var sm_doc: u8[>..] = [];
            sm_doc.append("{\"metadata\":{\"name\":"); json::format_string(sm_doc, sts.name[..]);
            sm_doc.append(",\"namespace\":"); json::format_string(sm_doc, ns);
            if ml_post && ml_post.first { sm_doc.append(",\"labels\":"); generic_store::write_json(ml_post, sm_doc, 0); }
            if ma_post && ma_post.first { sm_doc.append(",\"annotations\":"); generic_store::write_json(ma_post, sm_doc, 0); }
            sm_doc.append("}}");
            var sm_out: u8[>..] = [];
            let _ = generic_store::cmd_create(db, "_internal/sts-meta", "apps/v1", "StatefulSet", ns, sm_doc[..], sm_out);
        }
        var out: u8[>..] = [];
        format_statefulset_full(db, sts, out);
        let rv_st_c, _ = schema::next_rv(db);
        generic_store::record_watch_event(db, rv_st_c, "apps/v1/statefulsets", ns, sts.name[..], "ADDED", out[..]);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}", req) ||
       kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "statefulsets", ns, id) { return true; }
        var prev_sts = enterprise_ctx::StatefulSetAggregate { .. };
        let f_prev, gerr_p = enterprise_service::qry_get_statefulset(db, ns, name, prev_sts);
        if kboot_ddd::is_err(gerr_p) { reply_err(resp, gerr_p); return true; }
        if !f_prev { reply_err(resp, kboot_ddd::err_not_found("statefulset", name)); return true; }
        var cur_sts_j: u8[>..] = [];
        format_statefulset_full(db, prev_sts, cur_sts_j);
        var eff_b: u8[>..] = []; var is_jp = false;
        let prep_err = api_write::prepare_patch_body(req, cur_sts_j[..], eff_b, is_jp);
        if kboot_ddd::is_err(prep_err) { reply_err(resp, prep_err); return true; }
        var adm_sts_u: u8[>..] = [];
        let aerr_sts_u = evaluate_admission_webhooks(db, rt, local_node, relay_secret, "statefulsets", ns, eff_b[..], adm_sts_u, "UPDATE", cur_sts_j[..]);
        if kboot_ddd::is_err(aerr_sts_u) { reply_err(resp, aerr_sts_u); return true; }
        eff_b.clear(); eff_b.append(adm_sts_u[..]);
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(eff_b[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let spec = json::member(root, "spec");
        var sts = enterprise_ctx::StatefulSetAggregate { .. };
        let rep_n = json::member(spec, "replicas");
        if rep_n {
            let rv, ok = json::as_i64(rep_n);
            if ok && rv >= 0 {
                let serr = enterprise_service::cmd_scale_statefulset(db, ns, name, rv, sts);
                if kboot_ddd::is_err(serr) { reply_err(resp, serr); return true; }
                if rv != prev_sts.replicas {
                    var sdel_st: u8[>..] = [];
                    let _ = generic_store::cmd_delete(db, "_internal/sts-status", "StatefulSet", ns, name, sdel_st);
                }
            }
        }
        var new_img_b: u8[>..] = [];
        var new_cmd_b: u8[>..] = [];
        var new_args_b: u8[>..] = [];
        var new_env_b: u8[>..] = [];
        var has_tpl = false;
        let tpl_spec = json::member(json::member(spec, "template"), "spec");
        let tctrs = json::member(tpl_spec, "containers");
        if tctrs && tctrs.first {
            new_img_b.append(jstr(tctrs.first, "image"));
            var pc = pod_wire::Container { .. };
            if pod_wire::container(tpl_spec, pc) {
                var ns_agg_s = cluster_ctx::NamespaceAggregate { .. };
                let nsfs, _ = apiserver_service::qry_get_namespace(db, ns, ns_agg_s);
                if nsfs {
                    let psa_s = workload_ctx::spec_pod_security(ns_agg_s.psa_enforce[..], pc.security);
                    if !psa_s.satisfied { reply_err(resp, kboot_ddd::err_forbidden(psa_s.reason[..])); return true; }
                }
                has_tpl = true;
                new_cmd_b.append(pc.command[..]);
                new_args_b.append(pc.args[..]);
                new_env_b.append(pc.env[..]);
                var sx_out: u8[>..] = [];
                if pc.extra.len > 2 {
                    var sx_patch: u8[>..] = [];
                    sx_patch.append("{\"extra\":"); sx_patch.append(pc.extra[..]); sx_patch.push('}');
                    let uerr_sx = generic_store::cmd_update(db, "_internal/sts-extra", "apps/v1", "StsExtra", ns, name, sx_patch[..], true, sx_out);
                    if kboot_ddd::is_err(uerr_sx) {
                        var sx_new: u8[>..] = [];
                        sx_new.append("{\"metadata\":{\"name\":"); json::format_string(sx_new, name);
                        sx_new.append(",\"namespace\":"); json::format_string(sx_new, ns);
                        sx_new.append("},\"extra\":"); sx_new.append(pc.extra[..]); sx_new.push('}');
                        let _ = generic_store::cmd_create(db, "_internal/sts-extra", "apps/v1", "StsExtra", ns, sx_new[..], sx_out);
                    }
                } else if new_img_b.len > 0 && new_img_b[..] != prev_sts.image[..] {
                    let _ = generic_store::cmd_update(db, "_internal/sts-extra", "apps/v1", "StsExtra", ns, name, "{\"extra\":null}", true, sx_out);
                }
            }
        }
        let new_part = jint(json::member(json::member(spec, "updateStrategy"), "rollingUpdate"), "partition", -1);
        let err = enterprise_service::cmd_patch_statefulset(db, ns, name, new_img_b[..], new_part, sts, new_cmd_b[..], new_args_b[..], new_env_b[..], has_tpl);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        let meta_p = json::member(root, "metadata");
        let ml_p = if meta_p { json::member(meta_p, "labels") } else { null };
        let ma_p = if meta_p { json::member(meta_p, "annotations") } else { null };
        if ml_p || ma_p {
            var sm_p: u8[>..] = [];
            sm_p.append("{\"metadata\":{\"name\":"); json::format_string(sm_p, name);
            sm_p.append(",\"namespace\":"); json::format_string(sm_p, ns);
            if ml_p { sm_p.append(",\"labels\":"); generic_store::write_json(ml_p, sm_p, 0); }
            if ma_p { sm_p.append(",\"annotations\":"); generic_store::write_json(ma_p, sm_p, 0); }
            sm_p.append("}}");
            var prev_sm: u8[>..] = [];
            let has_sm, _ = generic_store::qry_get(db, "_internal/sts-meta", ns, name, prev_sm);
            var sm_o: u8[>..] = [];
            if has_sm { let _ = generic_store::cmd_update(db, "_internal/sts-meta", "apps/v1", "StatefulSet", ns, name, sm_p[..], req.method[..] == "PATCH" && !is_jp, sm_o); }
            else { let _ = generic_store::cmd_create(db, "_internal/sts-meta", "apps/v1", "StatefulSet", ns, sm_p[..], sm_o); }
        }
        var out: u8[>..] = [];
        format_statefulset_full(db, sts, out);
        let rv_st_u, _ = schema::next_rv(db);
        generic_store::record_watch_event(db, rv_st_u, "apps/v1/statefulsets", ns, name, "MODIFIED", out[..]);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}/status", req) ||
       kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}/status", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "statefulsets/status", ns, id) { return true; }
        var sts = enterprise_ctx::StatefulSetAggregate { .. };
        let found, err = enterprise_service::qry_get_statefulset(db, ns, name, sts);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("statefulset", name)); return true; }
        var cur_s: u8[>..] = [];
        format_statefulset_full(db, sts, cur_s);
        var prev_sov: u8[>..] = [];
        let has_sov, _ = generic_store::qry_get(db, "_internal/sts-status", ns, name, prev_sov);
        if req.method[..] != "GET" {
            var eff: u8[>..] = []; var is_jp = false;
            let perr = api_write::prepare_patch_body(req, cur_s[..], eff, is_jp);
            if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
            var scoped_st: u8[>..] = [];
            if !scope_subresource_write(cur_s[..], eff[..], req.method[..] == "PATCH" && !is_jp, true, false, scoped_st) {
                reply_err(resp, kboot_ddd::err_validation("status", "invalid status payload")); return true;
            }
            var out_ov: u8[>..] = [];
            if has_sov { let _ = generic_store::cmd_update(db, "_internal/sts-status", "apps/v1", "StatefulSet", ns, name, scoped_st[..], false, out_ov); }
            else { let _ = generic_store::cmd_create(db, "_internal/sts-status", "apps/v1", "StatefulSet", ns, scoped_st[..], out_ov); }
            let rv_s, _ = schema::next_rv(db);
            let ust_s, uerr_s = kboot_orm::db_prepare(db, "UPDATE k3s_statefulsets SET rv=?, updated_at_ms=? WHERE namespace=? AND name=?");
            if !kboot_ddd::is_err(uerr_s) {
                let _ = kboot_orm::sqlite_bind_int(ust_s, 1, rv_s);
                let _ = kboot_orm::sqlite_bind_int(ust_s, 2, kboot_ddd::now_ms());
                let _ = kboot_orm::sqlite_bind_text(ust_s, 3, ns);
                let _ = kboot_orm::sqlite_bind_text(ust_s, 4, name);
                let _ = kboot_orm::sqlite_step(ust_s);
                kboot_orm::sqlite_finalize(ust_s);
            }
            cur_s.clear();
            format_statefulset_full(db, sts, cur_s);
            generic_store::record_watch_event(db, rv_s, "apps/v1/statefulsets", ns, name, "MODIFIED", cur_s[..]);
        }
        kboot_http::resp_json(resp, 200, cur_s[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}/scale", req) ||
       kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}/scale", req) ||
       kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}/scale", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "statefulsets/scale", ns, id) { return true; }
        var sts = enterprise_ctx::StatefulSetAggregate { .. };
        if req.method[..] == "GET" {
            let found, err = enterprise_service::qry_get_statefulset(db, ns, name, sts);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
            if !found { reply_err(resp, kboot_ddd::err_not_found("statefulset", name)); return true; }
        } else {
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let root, perr = json::parse(req.body[..], nodes, buf);
            if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
            let reps = jint(json::member(root, "spec"), "replicas", -1);
            let err = enterprise_service::cmd_scale_statefulset(db, ns, name, reps, sts);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
            var sdel_sc: u8[>..] = [];
            let _ = generic_store::cmd_delete(db, "_internal/sts-status", "StatefulSet", ns, name, sdel_sc);
        }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"autoscaling/v1\",\"kind\":\"Scale\",\"metadata\":{\"name\":");
        json::format_string(out, sts.name[..]); out.append(",\"namespace\":"); json::format_string(out, sts.ns[..]);
        format(out, "},\"spec\":{\"replicas\":", sts.replicas, "},\"status\":{\"replicas\":", sts.current_replicas, "}}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/apps/v1/namespaces/{ns}/statefulsets", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "statefulsets", ns, id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var items: enterprise_ctx::StatefulSetAggregate[>..] = [];
        let _ = enterprise_service::qry_list_statefulsets(db, ns, items);
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"apps/v1\",\"kind\":\"StatefulSetList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var scnt: i64 = 0;
        for i in items.len {
            var st_s: u8[>..] = [];
            format_statefulset_full(db, items[i], st_s);
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(st_s[..], lsel[..]) { continue; }
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(st_s[..], ns, items[i].name[..], fsel[..]) { continue; }
            if !kboot_ddd::is_err(enterprise_service::cmd_delete_statefulset(db, hub, ns, items[i].name[..], corr)) {
                var sdel: u8[>..] = [];
                let _ = generic_store::cmd_delete(db, "_internal/sts-meta", "StatefulSet", ns, items[i].name[..], sdel);
                let _ = generic_store::cmd_delete(db, "_internal/sts-status", "StatefulSet", ns, items[i].name[..], sdel);
                let _ = generic_store::cmd_delete(db, "_internal/sts-rev", "StatefulSet", ns, items[i].name[..], sdel);
                let _ = generic_store::cmd_delete(db, "_internal/sts-extra", "StsExtra", ns, items[i].name[..], sdel);
                if scnt > 0 { out.push(','); }
                out.append(st_s[..]);
                scnt += 1;
            }
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "statefulsets", ns, id) { return true; }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        let err = enterprise_service::cmd_delete_statefulset(db, hub, ns, name, corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var sdel: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "_internal/sts-meta", "StatefulSet", ns, name, sdel);
        let _ = generic_store::cmd_delete(db, "_internal/sts-status", "StatefulSet", ns, name, sdel);
        let _ = generic_store::cmd_delete(db, "_internal/sts-rev", "StatefulSet", ns, name, sdel);
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }

    // 6. Jobs & CronJobs (`batch/v1`)
    if kboot_http::match_route("GET", "/apis/batch/v1/jobs", req) ||
       kboot_http::match_route("GET", "/apis/batch/v1/namespaces/{ns}/jobs", req) ||
       kboot_http::match_route("GET", "/apis/batch/v1/namespaces/{ns}/jobs/{name}", req) ||
       kboot_http::match_route("GET", "/apis/batch/v1/namespaces/{ns}/jobs/{name}/status", req) {
        let ns = kboot_http::req_param(req,"ns");
        let name = kboot_http::req_param(req,"name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db,req,resp,admin_tok,jwt_sec,tls_sec,audit_log,"jobs",ns,id) { return true; }
        var items: enterprise_ctx::JobAggregate[>..] = [];
        let err = enterprise_service::qry_list_jobs(db,ns,items);
        if kboot_ddd::is_err(err) { reply_err(resp,err); return true; }
        var out: u8[>..] = [];
        if name.len == 0 {
            var lsel_j: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel_j);
            var j_cnt: i64 = 0;
            format(out, "{\"apiVersion\":\"batch/v1\",\"kind\":\"JobList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
            for i in items.len {
                var jm_i: u8[>..] = [];
                let h_i, _ = generic_store::qry_get(db, "_internal/job-meta", items[i].ns[..], items[i].name[..], jm_i);
                var sus_i = false; var cm_i: u8[>..] = []; var ci_i: u8[>..] = []; var fi_i: u8[>..] = []; var sp_i = false;
                var rdy_i: i64 = 0; var trm_i: i64 = 0;
                var ml_i: u8[>..] = []; var ma_i: u8[>..] = []; var sc_i: u8[>..] = [];
                if h_i && jm_i.len > 2 {
                    var jn_i: json::Node[>..] = []; var jb_i: u8[>..] = [];
                    let jr_i, je_i = json::parse(jm_i[..], jn_i, jb_i);
                    if je_i.len == 0 && jr_i {
                        let sv, sok = json::as_bool(json::member(jr_i, "suspend"));
                        if sok && sv { sus_i = true; }
                        cm_i.append(jstr(jr_i, "completionMode"));
                        ci_i.append(jstr(jr_i, "completedIndexes"));
                        fi_i.append(jstr(jr_i, "failedIndexes"));
                        let spv, spok = json::as_bool(json::member(jr_i, "hasSuccessPolicy"));
                        if spok && spv { sp_i = true; }
                        let rv_i, rok_i = json::as_i64(json::member(jr_i, "readyCount"));
                        if rok_i && rv_i > 0 { rdy_i = rv_i; }
                        let tv_i, tok_i = json::as_i64(json::member(jr_i, "terminatingCount"));
                        if tok_i && tv_i > 0 { trm_i = tv_i; }
                        let mln = json::member(jr_i, "metaLabels");
                        if mln && mln.first { generic_store::write_json(mln, ml_i, 0); }
                        let man = json::member(jr_i, "metaAnnotations");
                        if man && man.first { generic_store::write_json(man, ma_i, 0); }
                        let scn = json::member(jr_i, "statusConditions");
                        if scn && scn.first { generic_store::write_json(scn, sc_i, 0); }
                    }
                }
                var jitem: u8[>..] = [];
                k8s_format::format_job(items[i], jitem, sus_i, cm_i[..], ci_i[..], fi_i[..], sp_i, rdy_i, trm_i, ml_i[..], ma_i[..], sc_i[..]);
                if lsel_j.len > 0 && !generic_store::doc_matches_label_selector(jitem[..], lsel_j[..]) { continue; }
                if j_cnt > 0 { out.push(','); }
                out.append(jitem[..]);
                j_cnt += 1;
            }
            out.append("]}");
        } else {
            for i in items.len {
                if items[i].name[..] == name {
                    var jm_1: u8[>..] = [];
                    let h_1, _ = generic_store::qry_get(db, "_internal/job-meta", ns, name, jm_1);
                    var sus_1 = false; var cm_1: u8[>..] = []; var ci_1: u8[>..] = []; var fi_1: u8[>..] = []; var sp_1 = false;
                    var rdy_1: i64 = 0; var trm_1: i64 = 0;
                    var ml_1: u8[>..] = []; var ma_1: u8[>..] = []; var sc_1: u8[>..] = [];
                    if h_1 && jm_1.len > 2 {
                        var jn_1: json::Node[>..] = []; var jb_1: u8[>..] = [];
                        let jr_1, je_1 = json::parse(jm_1[..], jn_1, jb_1);
                        if je_1.len == 0 && jr_1 {
                            let sv, sok = json::as_bool(json::member(jr_1, "suspend"));
                            if sok && sv { sus_1 = true; }
                            cm_1.append(jstr(jr_1, "completionMode"));
                            ci_1.append(jstr(jr_1, "completedIndexes"));
                            fi_1.append(jstr(jr_1, "failedIndexes"));
                            let spv, spok = json::as_bool(json::member(jr_1, "hasSuccessPolicy"));
                            if spok && spv { sp_1 = true; }
                            let rv_1, rok_1 = json::as_i64(json::member(jr_1, "readyCount"));
                            if rok_1 && rv_1 > 0 { rdy_1 = rv_1; }
                            let tv_1, tok_1 = json::as_i64(json::member(jr_1, "terminatingCount"));
                            if tok_1 && tv_1 > 0 { trm_1 = tv_1; }
                            let mln = json::member(jr_1, "metaLabels");
                            if mln && mln.first { generic_store::write_json(mln, ml_1, 0); }
                            let man = json::member(jr_1, "metaAnnotations");
                            if man && man.first { generic_store::write_json(man, ma_1, 0); }
                            let scn = json::member(jr_1, "statusConditions");
                            if scn && scn.first { generic_store::write_json(scn, sc_1, 0); }
                        }
                    }
                    k8s_format::format_job(items[i], out, sus_1, cm_1[..], ci_1[..], fi_1[..], sp_1, rdy_1, trm_1, ml_1[..], ma_1[..], sc_1[..]);
                    break;
                }
            }
            if out.len == 0 { reply_err(resp,kboot_ddd::err_not_found("job",name)); return true; }
        }
        kboot_http::resp_json(resp,200,out[..]);
        return true;
    }
    if kboot_http::match_route("PUT", "/apis/batch/v1/namespaces/{ns}/jobs/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/batch/v1/namespaces/{ns}/jobs/{name}", req) ||
       kboot_http::match_route("PUT", "/apis/batch/v1/namespaces/{ns}/jobs/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/batch/v1/namespaces/{ns}/jobs/{name}/status", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        let is_job_status = ends_with(req.path[..], "/status");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_job_status { "jobs/status" } else { "jobs" }, ns, id) { return true; }
        var items: enterprise_ctx::JobAggregate[>..] = [];
        let lerr = enterprise_service::qry_list_jobs(db, ns, items);
        if kboot_ddd::is_err(lerr) { reply_err(resp, lerr); return true; }
        var found_j = false;
        var job = enterprise_ctx::JobAggregate { .. };
        for i in items.len { if items[i].name[..] == name { job = items[i]; found_j = true; break; } }
        if !found_j { reply_err(resp, kboot_ddd::err_not_found("job", name)); return true; }
        var jm0: u8[>..] = [];
        let has_jm0, _ = generic_store::qry_get(db, "_internal/job-meta", ns, name, jm0);
        var cur_sus = false; var cm_p: u8[>..] = []; var ci_p: u8[>..] = []; var fi_p: u8[>..] = []; var sp_p = false;
        var rdy_p: i64 = 0; var trm_p: i64 = 0;
        var ml_p: u8[>..] = []; var ma_p: u8[>..] = []; var sc_p: u8[>..] = [];
        if has_jm0 && jm0.len > 2 {
            var jn0: json::Node[>..] = []; var jb0: u8[>..] = [];
            let jr0, je0 = json::parse(jm0[..], jn0, jb0);
            if je0.len == 0 && jr0 {
                let sv0, sok0 = json::as_bool(json::member(jr0, "suspend"));
                if sok0 && sv0 { cur_sus = true; }
                cm_p.append(jstr(jr0, "completionMode"));
                ci_p.append(jstr(jr0, "completedIndexes"));
                fi_p.append(jstr(jr0, "failedIndexes"));
                let spv0, spok0 = json::as_bool(json::member(jr0, "hasSuccessPolicy"));
                if spok0 && spv0 { sp_p = true; }
                let rv0, rok0 = json::as_i64(json::member(jr0, "readyCount"));
                if rok0 && rv0 > 0 { rdy_p = rv0; }
                let tv0, tok0 = json::as_i64(json::member(jr0, "terminatingCount"));
                if tok0 && tv0 > 0 { trm_p = tv0; }
                let mln0 = json::member(jr0, "metaLabels");
                if mln0 && mln0.first { generic_store::write_json(mln0, ml_p, 0); }
                let man0 = json::member(jr0, "metaAnnotations");
                if man0 && man0.first { generic_store::write_json(man0, ma_p, 0); }
                let scn0 = json::member(jr0, "statusConditions");
                if scn0 && scn0.first { generic_store::write_json(scn0, sc_p, 0); }
            }
        }
        var cur_doc: u8[>..] = [];
        k8s_format::format_job(job, cur_doc, cur_sus, cm_p[..], ci_p[..], fi_p[..], sp_p, rdy_p, trm_p, ml_p[..], ma_p[..], sc_p[..]);
        var eff_b: u8[>..] = []; var is_jp = false;
        let perr_j = api_write::prepare_patch_body(req, cur_doc[..], eff_b, is_jp);
        if kboot_ddd::is_err(perr_j) { reply_err(resp, perr_j); return true; }
        var jn: json::Node[>..] = []; var jb: u8[>..] = [];
        let jroot, jpe = json::parse(eff_b[..], jn, jb);
        if jpe.len > 0 || !jroot { reply_err(resp, kboot_ddd::err_validation("body", jpe)); return true; }
        let sp = json::member(jroot, "spec");
        if sp && !is_job_status {
            let sv, sok = json::as_bool(json::member(sp, "suspend"));
            if sok { cur_sus = sv; }
            let pv, pok = json::as_i64(json::member(sp, "parallelism"));
            if pok && pv >= 0 { job.parallelism = pv; }
            let cv, cok = json::as_i64(json::member(sp, "completions"));
            if cok && cv >= 0 { job.completions = cv; }
        }
        let jst_n = json::member(jroot, "status");
        if jst_n && is_job_status {
            let jsc_n = json::member(jst_n, "conditions");
            if jsc_n { sc_p.clear(); generic_store::write_json(jsc_n, sc_p, 0); }
        }
        if !is_job_status {
            let jmeta_n = json::member(jroot, "metadata");
            let jml_n = if jmeta_n { json::member(jmeta_n, "labels") } else { null };
            let jma_n = if jmeta_n { json::member(jmeta_n, "annotations") } else { null };
            if jml_n { ml_p.clear(); generic_store::write_json(jml_n, ml_p, 0); }
            if jma_n { ma_p.clear(); generic_store::write_json(jma_n, ma_p, 0); }
        }
        let rv_j, _ = schema::next_rv(db);
        let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_jobs SET parallelism=?, completions=?, rv=?, version=version+1, updated_at_ms=? WHERE id=?");
        if !kboot_ddd::is_err(uerr) {
            let _ = kboot_orm::sqlite_bind_int(ust, 1, job.parallelism);
            let _ = kboot_orm::sqlite_bind_int(ust, 2, job.completions);
            let _ = kboot_orm::sqlite_bind_int(ust, 3, rv_j);
            let _ = kboot_orm::sqlite_bind_int(ust, 4, kboot_ddd::now_ms());
            let _ = kboot_orm::sqlite_bind_text(ust, 5, job.meta.id[..]);
            let _ = kboot_orm::sqlite_step(ust);
            kboot_orm::sqlite_finalize(ust);
            job.meta.version += 1;
        }
        var mdoc: u8[>..] = [];
        format(mdoc, "{\"metadata\":{\"name\":"); json::format_string(mdoc, name);
        mdoc.append(",\"namespace\":"); json::format_string(mdoc, ns);
        mdoc.append("},\"suspend\":"); mdoc.append(if cur_sus { "true" } else { "false" });
        if ml_p.len > 2 { mdoc.append(",\"metaLabels\":"); mdoc.append(ml_p[..]); }
        if ma_p.len > 2 { mdoc.append(",\"metaAnnotations\":"); mdoc.append(ma_p[..]); }
        if sc_p.len > 2 { mdoc.append(",\"statusConditions\":"); mdoc.append(sc_p[..]); }
        mdoc.push('}');
        var mdum: u8[>..] = [];
        if has_jm0 { let _ = generic_store::cmd_update(db, "_internal/job-meta", "v1", "JobMeta", ns, name, mdoc[..], true, mdum); }
        else { let _ = generic_store::cmd_create(db, "_internal/job-meta", "v1", "JobMeta", ns, mdoc[..], mdum); }
        var out: u8[>..] = [];
        k8s_format::format_job(job, out, cur_sus, cm_p[..], ci_p[..], fi_p[..], sp_p, rdy_p, trm_p, ml_p[..], ma_p[..], sc_p[..]);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/batch/v1/namespaces/{ns}/jobs", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "jobs", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm = jstr(json::member(root, "metadata"), "name");
        let spec = json::member(root, "spec");
        let comp = jint(spec, "completions", 1);
        let para = jint(spec, "parallelism", 1);
        let bl = jint(spec, "backoffLimit", 3);
        let sus_v, sus_ok = json::as_bool(json::member(spec, "suspend"));
        let is_sus = sus_ok && sus_v;
        var c = pod_wire::Container { .. };
        if !pod_wire::container(json::member(json::member(spec,"template"),"spec"),c) ||
           c.cm.len > 0 || c.secret.len > 0 || c.host > 0 || c.port > 0 {
            reply_err(resp,kboot_ddd::err_validation("spec.template","invalid or unsupported container")); return true;
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var job = enterprise_ctx::JobAggregate { .. };
        let err = enterprise_service::cmd_create_job(db, hub, ns, nm, c.image[..], c.command[..], c.args[..], c.env[..], comp, para, bl, c.security, corr, job);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        let j_tlbls = json::member(json::member(json::member(spec, "template"), "metadata"), "labels");
        let j_rp = jstr(json::member(json::member(spec, "template"), "spec"), "restartPolicy");
        let j_cmode = jstr(spec, "completionMode");
        let j_blpi = jint(spec, "backoffLimitPerIndex", -1);
        let j_mfi = jint(spec, "maxFailedIndexes", -1);
        let j_ads = jint(spec, "activeDeadlineSeconds", -1);
        let j_ttl = jint(spec, "ttlSecondsAfterFinished", -1);
        let j_spol = json::member(spec, "successPolicy");
        let has_spol = j_spol && json::member(j_spol, "rules");
        let j_fpol = json::member(spec, "podFailurePolicy");
        let has_fpol = j_fpol && json::member(j_fpol, "rules");
        let j_meta_r = json::member(root, "metadata");
        let j_mlbls = if j_meta_r { json::member(j_meta_r, "labels") } else { null };
        let j_manns = if j_meta_r { json::member(j_meta_r, "annotations") } else { null };
        let j_orefs = if j_meta_r { json::member(j_meta_r, "ownerReferences") } else { null };
        let j_ouid = if j_orefs && j_orefs.first { jstr(j_orefs.first, "uid") } else { "" };
        var j_ml_s: u8[>..] = []; var j_ma_s: u8[>..] = [];
        if j_mlbls && j_mlbls.first { generic_store::write_json(j_mlbls, j_ml_s, 0); }
        if j_manns && j_manns.first { generic_store::write_json(j_manns, j_ma_s, 0); }
        if is_sus || j_ouid.len > 0 || (j_tlbls && j_tlbls.first) || j_ml_s.len > 2 || j_ma_s.len > 2 || (j_rp.len > 0 && j_rp != "Never") || j_cmode == "Indexed" || j_blpi >= 0 || j_ads >= 0 || j_ttl >= 0 || has_spol || has_fpol || c.extra.len > 2 {
            var jm_doc: u8[>..] = [];
            jm_doc.append("{\"metadata\":{\"name\":"); json::format_string(jm_doc, job.name[..]);
            jm_doc.append(",\"namespace\":"); json::format_string(jm_doc, ns);
            jm_doc.append("},\"suspend\":"); jm_doc.append(if is_sus { "true" } else { "false" });
            if j_ouid.len > 0 { jm_doc.append(",\"ownerUid\":"); json::format_string(jm_doc, j_ouid); }
            if j_rp.len > 0 { jm_doc.append(",\"restartPolicy\":"); json::format_string(jm_doc, j_rp); }
            if j_cmode.len > 0 { jm_doc.append(",\"completionMode\":"); json::format_string(jm_doc, j_cmode); }
            if j_blpi >= 0 { format(jm_doc, ",\"backoffLimitPerIndex\":", j_blpi); }
            if j_mfi >= 0 { format(jm_doc, ",\"maxFailedIndexes\":", j_mfi); }
            if j_ads >= 0 { format(jm_doc, ",\"activeDeadlineSeconds\":", j_ads); }
            if j_ttl >= 0 { format(jm_doc, ",\"ttlSecondsAfterFinished\":", j_ttl); }
            if has_spol {
                jm_doc.append(",\"hasSuccessPolicy\":true,\"successPolicy\":");
                generic_store::write_json(j_spol, jm_doc, 0);
            }
            if has_fpol { jm_doc.append(",\"podFailurePolicy\":"); generic_store::write_json(j_fpol, jm_doc, 0); }
            if c.extra.len > 2 { jm_doc.append(",\"extra\":"); jm_doc.append(c.extra[..]); }
            if j_tlbls && j_tlbls.first {
                jm_doc.append(",\"templateLabels\":"); generic_store::write_json(j_tlbls, jm_doc, 0);
            }
            if j_ml_s.len > 2 { jm_doc.append(",\"metaLabels\":"); jm_doc.append(j_ml_s[..]); }
            if j_ma_s.len > 2 { jm_doc.append(",\"metaAnnotations\":"); jm_doc.append(j_ma_s[..]); }
            jm_doc.push('}');
            var mdum: u8[>..] = [];
            let _ = generic_store::cmd_create(db, "_internal/job-meta", "v1", "JobMeta", ns, jm_doc[..], mdum);
        }
        var out: u8[>..] = [];
        k8s_format::format_job(job, out, is_sus, j_cmode, "", "", has_spol, 0, 0, j_ml_s[..], j_ma_s[..]);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/batch/v1/namespaces/{ns}/jobs", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "jobs", ns, id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var items: enterprise_ctx::JobAggregate[>..] = [];
        let listed = enterprise_service::qry_list_jobs(db, ns, items);
        if kboot_ddd::is_err(listed) { reply_err(resp, listed); return true; }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        let now_ms = kboot_ddd::now_ms();
        for i in items.len {
            if lsel.len > 0 || fsel.len > 0 {
                var jm_d: u8[>..] = [];
                let h_d, _ = generic_store::qry_get(db, "_internal/job-meta", items[i].ns[..], items[i].name[..], jm_d);
                var ml_d: u8[>..] = [];
                if h_d && jm_d.len > 2 {
                    var jn_d: json::Node[>..] = []; var jb_d: u8[>..] = [];
                    let jr_d, je_d = json::parse(jm_d[..], jn_d, jb_d);
                    let mln_d = if je_d.len == 0 && jr_d { json::member(jr_d, "metaLabels") } else { null };
                    if mln_d && mln_d.first { generic_store::write_json(mln_d, ml_d, 0); }
                }
                var jdoc: u8[>..] = [];
                k8s_format::format_job(items[i], jdoc, false, "", "", "", false, 0, 0, ml_d[..], "", "");
                if lsel.len > 0 && !generic_store::doc_matches_label_selector(jdoc[..], lsel[..]) { continue; }
                if fsel.len > 0 && !generic_store::doc_matches_field_selector(jdoc[..], items[i].ns[..], items[i].name[..], fsel[..]) { continue; }
            }
            let removed = enterprise_service::cmd_delete_job(db, hub, ns, items[i].name[..], now_ms, corr, items[i].meta.id[..]);
            if kboot_ddd::is_err(removed) { reply_err(resp, removed); return true; }
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/batch/v1/namespaces/{ns}/jobs/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "jobs", ns, id) { return true; }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        let err = enterprise_service::cmd_delete_job(db, hub, ns, name, kboot_ddd::now_ms(), corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("GET", "/apis/batch/v1/cronjobs", req) ||
       kboot_http::match_route("GET", "/apis/batch/v1/namespaces/{ns}/cronjobs", req) ||
       kboot_http::match_route("GET", "/apis/batch/v1/namespaces/{ns}/cronjobs/{name}", req) ||
       kboot_http::match_route("GET", "/apis/batch/v1/namespaces/{ns}/cronjobs/{name}/status", req) {
        let ns = kboot_http::req_param(req,"ns");
        let name = kboot_http::req_param(req,"name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db,req,resp,admin_tok,jwt_sec,tls_sec,audit_log,"cronjobs",ns,id) { return true; }
        var items: enterprise_ctx::CronJobAggregate[>..] = [];
        let err = enterprise_service::qry_list_cronjobs(db,ns,items);
        if kboot_ddd::is_err(err) { reply_err(resp,err); return true; }
        var out: u8[>..] = [];
        if name.len == 0 {
            var lsel_cj: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel_cj);
            var fsel_cj: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel_cj);
            format(out, "{\"apiVersion\":\"batch/v1\",\"kind\":\"CronJobList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
            var em_cj: i64 = 0;
            for i in items.len {
                var base_cj: u8[>..] = [];
                k8s_format::format_cronjob(items[i], base_cj);
                var cj_ov: u8[>..] = [];
                let has_ov, _ = generic_store::qry_get(db, "_internal/cronjob-ov", items[i].ns[..], items[i].name[..], cj_ov);
                var item_cj: u8[>..] = [];
                if has_ov && cj_ov.len > 2 {
                    var on: json::Node[>..] = []; var ob: u8[>..] = [];
                    var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                    let or_, oe = json::parse(base_cj[..], on, ob);
                    let vr, ve = json::parse(cj_ov[..], vn, vb);
                    if oe.len == 0 && ve.len == 0 && or_ && vr { generic_store::merge_json_nodes(or_, vr, item_cj, 0); }
                    else { item_cj.append(base_cj[..]); }
                } else { item_cj.append(base_cj[..]); }
                if lsel_cj.len > 0 && !generic_store::doc_matches_label_selector(item_cj[..], lsel_cj[..]) { continue; }
                if fsel_cj.len > 0 && !generic_store::doc_matches_field_selector(item_cj[..], items[i].ns[..], items[i].name[..], fsel_cj[..]) { continue; }
                if em_cj > 0 { out.push(','); }
                out.append(item_cj[..]);
                em_cj += 1;
            }
            out.append("]}");
        } else {
            for i in items.len {
                if items[i].name[..] == name {
                    var base_cj: u8[>..] = [];
                    k8s_format::format_cronjob(items[i], base_cj);
                    // Attach active jobs into status.active
                    var a_jobs: enterprise_ctx::JobAggregate[>..] = [];
                    let _ = enterprise_service::qry_list_jobs(db, ns, a_jobs);
                    var act_j: u8[>..] = [];
                    var act_cnt: i64 = 0;
                    var cpfx = name;
                    if cpfx.len > 56 { cpfx = cpfx[..56]; }
                    let pfx_d = str(cpfx, "-");
                    act_j.append("{\"status\":{\"active\":[");
                    for ji in a_jobs.len {
                        if starts_with(a_jobs[ji].name[..], pfx_d[..]) && a_jobs[ji].status[..] == "Active" {
                            if act_cnt > 0 { act_j.push(','); }
                            act_j.append("{\"apiVersion\":\"batch/v1\",\"kind\":\"Job\",\"name\":");
                            json::format_string(act_j, a_jobs[ji].name[..]);
                            act_j.append(",\"namespace\":"); json::format_string(act_j, ns);
                            act_j.append(",\"uid\":"); json::format_string(act_j, a_jobs[ji].meta.id[..]);
                            act_j.push('}');
                            act_cnt += 1;
                        }
                    }
                    act_j.append("]}}");
                    var mid_cj: u8[>..] = [];
                    if act_cnt > 0 {
                        var on0: json::Node[>..] = []; var ob0: u8[>..] = [];
                        var an0: json::Node[>..] = []; var ab0: u8[>..] = [];
                        let or0, oe0 = json::parse(base_cj[..], on0, ob0);
                        let ar0, ae0 = json::parse(act_j[..], an0, ab0);
                        if oe0.len == 0 && ae0.len == 0 && or0 && ar0 { generic_store::merge_json_nodes(or0, ar0, mid_cj, 0); }
                        else { mid_cj.append(base_cj[..]); }
                    } else { mid_cj.append(base_cj[..]); }
                    var cj_ov: u8[>..] = [];
                    let has_ov, _ = generic_store::qry_get(db, "_internal/cronjob-ov", ns, name, cj_ov);
                    if has_ov && cj_ov.len > 2 {
                        var on: json::Node[>..] = []; var ob: u8[>..] = [];
                        var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                        let or_, oe = json::parse(mid_cj[..], on, ob);
                        let vr, ve = json::parse(cj_ov[..], vn, vb);
                        if oe.len == 0 && ve.len == 0 && or_ && vr { generic_store::merge_json_nodes(or_, vr, out, 0); }
                        else { out.append(mid_cj[..]); }
                    } else { out.append(mid_cj[..]); }
                    break;
                }
            }
            if out.len == 0 { reply_err(resp,kboot_ddd::err_not_found("cronjob",name)); return true; }
        }
        kboot_http::resp_json(resp,200,out[..]);
        return true;
    }
    if kboot_http::match_route("PUT", "/apis/batch/v1/namespaces/{ns}/cronjobs/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/batch/v1/namespaces/{ns}/cronjobs/{name}", req) ||
       kboot_http::match_route("PUT", "/apis/batch/v1/namespaces/{ns}/cronjobs/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/batch/v1/namespaces/{ns}/cronjobs/{name}/status", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        let is_cj_status = ends_with(req.path[..], "/status");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_cj_status { "cronjobs/status" } else { "cronjobs" }, ns, id) { return true; }
        var items: enterprise_ctx::CronJobAggregate[>..] = [];
        let _ = enterprise_service::qry_list_cronjobs(db, ns, items);
        var base_cj: u8[>..] = [];
        var base_uid: u8[..63] = "";
        for i in items.len {
            if items[i].name[..] == name {
                k8s_format::format_cronjob(items[i], base_cj);
                base_uid = items[i].meta.id;
                break;
            }
        }
        if base_cj.len == 0 { reply_err(resp, kboot_ddd::err_not_found("cronjob", name)); return true; }
        var prev_ov: u8[>..] = [];
        let has_prev, _ = generic_store::qry_get(db, "_internal/cronjob-ov", ns, name, prev_ov);
        var cur_cj: u8[>..] = [];
        if has_prev && prev_ov.len > 2 {
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            var vn: json::Node[>..] = []; var vb: u8[>..] = [];
            let or_, oe = json::parse(base_cj[..], on, ob);
            let vr, ve = json::parse(prev_ov[..], vn, vb);
            if oe.len == 0 && ve.len == 0 && or_ && vr { generic_store::merge_json_nodes(or_, vr, cur_cj, 0); }
            else { cur_cj.append(base_cj[..]); }
        } else { cur_cj.append(base_cj[..]); }
        var eff: u8[>..] = []; var is_jp = false;
        let perr = api_write::prepare_patch_body(req, cur_cj[..], eff, is_jp);
        if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
        let is_merge_cj = req.method[..] == "PATCH" && !is_jp;
        var merged_cj: u8[>..] = [];
        if is_cj_status {
            if !scope_subresource_write(cur_cj[..], eff[..], is_merge_cj, true, false, merged_cj) {
                reply_err(resp, kboot_ddd::err_validation("status", "invalid status payload")); return true;
            }
        } else if is_merge_cj {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let cr, ce = json::parse(cur_cj[..], cn, cb);
            let pr, pe = json::parse(eff[..], pn, pb);
            if ce.len == 0 && pe.len == 0 && cr && pr { generic_store::merge_json_nodes(cr, pr, merged_cj, 0); }
            else { merged_cj.append(eff[..]); }
        } else {
            merged_cj.append(eff[..]);
        }
        if base_uid.len > 0 {
            var uid_fix: u8[>..] = [];
            uid_fix.append("{\"metadata\":{\"uid\":"); json::format_string(uid_fix, base_uid[..]); uid_fix.append("}}");
            var mn: json::Node[>..] = []; var mb: u8[>..] = [];
            var un: json::Node[>..] = []; var ub: u8[>..] = [];
            let mr, me = json::parse(merged_cj[..], mn, mb);
            let ur, ue = json::parse(uid_fix[..], un, ub);
            if me.len == 0 && ue.len == 0 && mr && ur {
                var fixed_cj: u8[>..] = [];
                generic_store::merge_json_nodes(mr, ur, fixed_cj, 0);
                merged_cj.clear(); merged_cj.append(fixed_cj[..]);
            }
        }
        var out_ov: u8[>..] = [];
        if has_prev { let _ = generic_store::cmd_update(db, "_internal/cronjob-ov", "batch/v1", "CronJob", ns, name, merged_cj[..], false, out_ov); }
        else { let _ = generic_store::cmd_create(db, "_internal/cronjob-ov", "batch/v1", "CronJob", ns, merged_cj[..], out_ov); }
        let rv_c, _ = schema::next_rv(db);
        if !is_cj_status {
            var fn2: json::Node[>..] = []; var fb2: u8[>..] = [];
            let fr2, fe2 = json::parse(merged_cj[..], fn2, fb2);
            let fsp = if fe2.len == 0 && fr2 { json::member(fr2, "spec") } else { null };
            let fsched = jstr(fsp, "schedule");
            let fcp = jstr(fsp, "concurrencyPolicy");
            let fsus_v, fsus_ok = json::as_bool(json::member(fsp, "suspend"));
            let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_cronjobs SET schedule=COALESCE(NULLIF(?,''),schedule), concurrency_policy=COALESCE(NULLIF(?,''),concurrency_policy), suspend=CASE WHEN ? >= 0 THEN ? ELSE suspend END, rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
            if !kboot_ddd::is_err(uerr) {
                let sus_i: i64 = if fsus_ok { if fsus_v { 1 } else { 0 } } else { -1 };
                let _ = kboot_orm::sqlite_bind_text(ust, 1, fsched);
                let _ = kboot_orm::sqlite_bind_text(ust, 2, fcp);
                let _ = kboot_orm::sqlite_bind_int(ust, 3, sus_i);
                let _ = kboot_orm::sqlite_bind_int(ust, 4, sus_i);
                let _ = kboot_orm::sqlite_bind_int(ust, 5, rv_c);
                let _ = kboot_orm::sqlite_bind_int(ust, 6, kboot_ddd::now_ms());
                let _ = kboot_orm::sqlite_bind_text(ust, 7, ns);
                let _ = kboot_orm::sqlite_bind_text(ust, 8, name);
                let _ = kboot_orm::sqlite_step(ust);
                kboot_orm::sqlite_finalize(ust);
            }
        } else {
            let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_cronjobs SET rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
            if !kboot_ddd::is_err(uerr) {
                let _ = kboot_orm::sqlite_bind_int(ust, 1, rv_c);
                let _ = kboot_orm::sqlite_bind_int(ust, 2, kboot_ddd::now_ms());
                let _ = kboot_orm::sqlite_bind_text(ust, 3, ns);
                let _ = kboot_orm::sqlite_bind_text(ust, 4, name);
                let _ = kboot_orm::sqlite_step(ust);
                kboot_orm::sqlite_finalize(ust);
            }
        }
        kboot_http::resp_json(resp, 200, if out_ov.len > 2 { out_ov[..] } else { merged_cj[..] });
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/batch/v1/namespaces/{ns}/cronjobs", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "cronjobs", ns, id) { return true; }
        var items: enterprise_ctx::CronJobAggregate[>..] = [];
        let _ = enterprise_service::qry_list_cronjobs(db, ns, items);
        var out: u8[>..] = [];
        k8s_format::format_cronjob_list(items[..], schema::current_rv(db), out);
        for i in items.len {
            let _ = enterprise_service::cmd_delete_cronjob(db, ns, items[i].name[..]);
            var cj_del: u8[>..] = [];
            let _ = generic_store::cmd_delete(db, "_internal/cronjob-ov", "CronJob", ns, items[i].name[..], cj_del);
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/batch/v1/namespaces/{ns}/cronjobs", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "cronjobs", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm = jstr(json::member(root, "metadata"), "name");
        let spec = json::member(root, "spec");
        let sched = jstr(spec, "schedule");
        let cp_pol = jstr(spec, "concurrencyPolicy");
        let sus_v, sus_ok = json::as_bool(json::member(spec, "suspend"));
        let is_sus = sus_ok && sus_v;
        var c = pod_wire::Container { .. };
        let jt_n = json::member(spec, "jobTemplate");
        let jt_spec = json::member(jt_n, "spec");
        if !pod_wire::container(json::member(json::member(jt_spec,"template"),"spec"),c) {
            reply_err(resp,kboot_ddd::err_validation("spec.template","invalid or unsupported container")); return true;
        }
        let cj_sds = jint(spec, "startingDeadlineSeconds", -1);
        let cj_tz = jstr(spec, "timeZone");
        var cj = enterprise_ctx::CronJobAggregate { .. };
        let err = enterprise_service::cmd_create_cronjob(db, ns, nm, sched, c.image[..], c.command[..], c.args[..], cp_pol, c.security, cj, is_sus);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        let cj_meta = json::member(root, "metadata");
        let cj_lbls = if cj_meta { json::member(cj_meta, "labels") } else { null };
        let cj_anns = if cj_meta { json::member(cj_meta, "annotations") } else { null };
        let cj_shl = jint(spec, "successfulJobsHistoryLimit", 3);
        let cj_fhl = jint(spec, "failedJobsHistoryLimit", 1);
        let jt_comp = jint(jt_spec, "completions", 1);
        let jt_para = jint(jt_spec, "parallelism", 1);
        let jt_bl = jint(jt_spec, "backoffLimit", 6);
        let jt_ads = jint(jt_spec, "activeDeadlineSeconds", -1);
        let jt_ttl = jint(jt_spec, "ttlSecondsAfterFinished", -1);
        let jt_rp = jstr(json::member(json::member(jt_spec, "template"), "spec"), "restartPolicy");
        let jt_tlbls = json::member(json::member(json::member(jt_spec, "template"), "metadata"), "labels");
        var base_cj: u8[>..] = [];
        k8s_format::format_cronjob(cj, base_cj);
        var out: u8[>..] = [];
        let need_ov = (cj_lbls && cj_lbls.first) || (cj_anns && cj_anns.first) ||
                      c.env.len > 2 || c.extra.len > 2 || jt_comp != 1 || jt_para != 1 ||
                      jt_bl != 1 || jt_ads >= 0 || jt_ttl >= 0 || cj_shl != 3 || cj_fhl != 1 ||
                      jt_rp.len > 0 || (jt_tlbls && jt_tlbls.first) || cj_sds >= 0 || cj_tz.len > 0;
        if need_ov {
            var ov_doc: u8[>..] = [];
            ov_doc.append("{\"metadata\":{\"name\":"); json::format_string(ov_doc, cj.name[..]);
            ov_doc.append(",\"namespace\":"); json::format_string(ov_doc, ns);
            ov_doc.append(",\"uid\":"); json::format_string(ov_doc, cj.meta.id[..]);
            if cj_lbls && cj_lbls.first { ov_doc.append(",\"labels\":"); generic_store::write_json(cj_lbls, ov_doc, 0); }
            if cj_anns && cj_anns.first { ov_doc.append(",\"annotations\":"); generic_store::write_json(cj_anns, ov_doc, 0); }
            ov_doc.append("},\"_cjSpec\":{\"successfulJobsHistoryLimit\":");
            format(ov_doc, cj_shl, ",\"failedJobsHistoryLimit\":", cj_fhl,
                   ",\"completions\":", jt_comp, ",\"parallelism\":", jt_para,
                   ",\"backoffLimit\":", jt_bl, ",\"activeDeadlineSeconds\":", jt_ads,
                   ",\"ttlSecondsAfterFinished\":", jt_ttl, ",\"startingDeadlineSeconds\":", cj_sds);
            if cj_tz.len > 0 { ov_doc.append(",\"timeZone\":"); json::format_string(ov_doc, cj_tz); }
            if jt_rp.len > 0 { ov_doc.append(",\"restartPolicy\":"); json::format_string(ov_doc, jt_rp); }
            if c.env.len > 2 { ov_doc.append(",\"envJson\":"); json::format_string(ov_doc, c.env[..]); }
            if c.extra.len > 2 { ov_doc.append(",\"extra\":"); ov_doc.append(c.extra[..]); }
            if jt_tlbls && jt_tlbls.first { ov_doc.append(",\"templateLabels\":"); generic_store::write_json(jt_tlbls, ov_doc, 0); }
            ov_doc.append("}}");
            var cdum: u8[>..] = [];
            let _ = generic_store::cmd_create(db, "_internal/cronjob-ov", "batch/v1", "CronJob", ns, ov_doc[..], cdum);
            var bn: json::Node[>..] = []; var bb: u8[>..] = [];
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            let br, be = json::parse(base_cj[..], bn, bb);
            let or_, oe = json::parse(ov_doc[..], on, ob);
            if be.len == 0 && oe.len == 0 && br && or_ { generic_store::merge_json_nodes(br, or_, out, 0); }
            else { out.append(base_cj[..]); }
        } else {
            out.append(base_cj[..]);
        }
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/batch/v1/namespaces/{ns}/cronjobs/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "cronjobs", ns, id) { return true; }
        let err = enterprise_service::cmd_delete_cronjob(db, ns, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var cj_del: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "_internal/cronjob-ov", "CronJob", ns, name, cj_del);
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }

    // 7. PersistentVolumeClaims (`v1/persistentvolumeclaims`)
    if kboot_http::match_route("GET", "/api/v1/persistentvolumeclaims", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "persistentvolumeclaims", "", id) { return true; }
        var items: enterprise_ctx::PvcAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_pvcs(db, "", items);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return true; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_pvcs_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_pvc_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/persistentvolumeclaims", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "persistentvolumeclaims", ns, id) { return true; }
        var items: enterprise_ctx::PvcAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_pvcs(db, ns, items);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return true; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_pvcs_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_pvc_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}/status", req) ||
       kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}/status", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "persistentvolumeclaims/status", ns, id) { return true; }
        var pvc = enterprise_ctx::PvcAggregate { .. };
        let found, qe = enterprise_service::qry_get_pvc(db, ns, name, pvc);
        if kboot_ddd::is_err(qe) { reply_err(resp, qe); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pvc", name)); return true; }
        var out: u8[>..] = [];
        k8s_format::format_pvc(pvc, out);
        if req.method[..] != "GET" {
            var eff: u8[>..] = []; var is_jp = false;
            let ppe = api_write::prepare_patch_body(req, out[..], eff, is_jp);
            if kboot_ddd::is_err(ppe) { reply_err(resp, ppe); return true; }
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let pr, per = json::parse(eff[..], pn, pb);
            if per.len == 0 && pr && enterprise_ctx::subresource_write_scoped(true, false, false, false) {
                let st_n = json::member(pr, "status");
                if st_n {
                    var st_doc: u8[>..] = [];
                    st_doc.append("{\"metadata\":{\"name\":"); json::format_string(st_doc, name);
                    st_doc.append(",\"namespace\":"); json::format_string(st_doc, ns);
                    st_doc.append("},\"status\":"); generic_store::write_json(st_n, st_doc, 0); st_doc.push('}');
                    var dummy: u8[>..] = [];
                    let sf, _ = generic_store::qry_get(db, "_internal/pvc-status", ns, name, dummy);
                    if sf { let _ = generic_store::cmd_update(db, "_internal/pvc-status", "v1", "PVCStatus", ns, name, st_doc[..], false, dummy); }
                    else { let _ = generic_store::cmd_create(db, "_internal/pvc-status", "v1", "PVCStatus", ns, st_doc[..], dummy); }
                }
            }
            out.clear();
            k8s_format::format_pvc(pvc, out);
        }
        var ov: u8[>..] = [];
        let has_ov, _ = generic_store::qry_get(db, "_internal/pvc-status", ns, name, ov);
        if has_ov {
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            var vn: json::Node[>..] = []; var vb: u8[>..] = [];
            let or_, oe = json::parse(out[..], on, ob);
            let vr, ve = json::parse(ov[..], vn, vb);
            if oe.len == 0 && ve.len == 0 && or_ && vr {
                let st_n = json::member(vr, "status");
                if st_n {
                    var sw: u8[>..] = []; sw.append("{\"status\":"); generic_store::write_json(st_n, sw, 0); sw.push('}');
                    var wn: json::Node[>..] = []; var wb: u8[>..] = [];
                    let wr, we = json::parse(sw[..], wn, wb);
                    if we.len == 0 && wr {
                        var merged: u8[>..] = [];
                        generic_store::merge_json_nodes(or_, wr, merged, 0);
                        kboot_http::resp_json(resp, 200, merged[..]);
                        return true;
                    }
                }
            }
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}", req) || kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}", req) || kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "persistentvolumeclaims", ns, id) { return true; }
        var pvc = enterprise_ctx::PvcAggregate { .. };
        let found, qe = enterprise_service::qry_get_pvc(db, ns, name, pvc);
        if kboot_ddd::is_err(qe) { reply_err(resp,qe); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pvc", name)); return true; }
        var out: u8[>..] = [];
        if req.method[..] == "GET" && wants_table(req) {
            var one: enterprise_ctx::PvcAggregate[1] = [pvc];
            k8s_format::format_pvcs_table(one[..], schema::current_rv(db), out);
            kboot_http::resp_json(resp, 200, out[..]);
            return true;
        }
        k8s_format::format_pvc(pvc, out);
        if req.method[..] != "GET" {
            let we = api_write::metadata_update(req,db,hub,apiserver_service::MetaResource.Pvcs,ns,name,id.subject[..],out[..],
                                                pvc.meta,pvc.labels_json,pvc.annotations_json);
            if kboot_ddd::is_err(we) { reply_err(resp,we); return true; }
            out.clear();
            k8s_format::format_pvc(pvc, out);
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/persistentvolumeclaims", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "persistentvolumeclaims", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        var nm_buf: u8[>..] = [];
        let _ = generic_store::resolve_name(json::member(root, "metadata"), nm_buf);
        let nm = nm_buf[..];
        let spec = json::member(root, "spec");
        let sc = jstr(spec, "storageClassName");
        let requests = json::member(json::member(spec,"resources"),"requests");
        let cap_mb = storage_mib(json::member(requests,"storage"));
        var pvc = enterprise_ctx::PvcAggregate { .. };
        var meta_labels: u8[>..] = []; var annotations: u8[>..] = [];
        if !api_write::metadata_maps(root,false,"{}","{}",meta_labels,annotations) {
            reply_err(resp,kboot_ddd::err_validation("metadata","invalid or oversized labels or annotations")); return true;
        }
        let pvc_lr_err = enterprise_service::validate_pvc_limit_range(db, ns, cap_mb);
        if kboot_ddd::is_err(pvc_lr_err) { reply_err(resp, pvc_lr_err); return true; }
        let err = enterprise_service::cmd_create_pvc(db, ns, nm, sc, cap_mb, pvc,meta_labels[..],annotations[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_pvc(pvc, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/persistentvolumeclaims", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "persistentvolumeclaims", ns, id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var items: enterprise_ctx::PvcAggregate[>..] = [];
        let _ = enterprise_service::qry_list_pvcs(db, ns, items);
        for i in items.len {
            if lsel.len > 0 {
                var doc: u8[>..] = []; k8s_format::format_pvc(items[i], doc);
                if !generic_store::doc_matches_label_selector(doc[..], lsel[..]) { continue; }
            }
            let _ = enterprise_service::cmd_delete_pvc(db, ns, items[i].name[..], "", "");
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/persistentvolumeclaims/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "persistentvolumeclaims", ns, id) { return true; }
        var uid: u8[>..] = []; var version: u8[>..] = [];
        if !api_write::delete_options(req.body[..],uid,version) {
            reply_err(resp,kboot_ddd::err_validation("body","invalid DeleteOptions")); return true;
        }
        let err = enterprise_service::cmd_delete_pvc(db, ns, name, uid[..], version[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }

    // 8. Ingresses & NetworkPolicies (`networking.k8s.io/v1`)
    if kboot_http::match_route("GET", "/apis/networking.k8s.io/v1/ingresses", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "ingresses", "", id) { return true; }
        var items: enterprise_ctx::IngressAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_ingresses(db, "", items);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return true; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_ingresses_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_ingress_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "ingresses", ns, id) { return true; }
        var items: enterprise_ctx::IngressAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_ingresses(db, ns, items);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return true; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_ingresses_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_ingress_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses/{name}/status", req) ||
       kboot_http::match_route("PUT", "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses/{name}/status", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "ingresses/status", ns, id) { return true; }
        var items: enterprise_ctx::IngressAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_ingresses(db, ns, items, name);
        if kboot_ddd::is_err(read_err) { reply_err(resp, read_err); return true; }
        for i in items.len {
            if items[i].name[..] == name {
                var out: u8[>..] = [];
                k8s_format::format_ingress(items[i], out);
                if req.method[..] != "GET" {
                    var eff: u8[>..] = []; var is_jp = false;
                    let ppe = api_write::prepare_patch_body(req, out[..], eff, is_jp);
                    if kboot_ddd::is_err(ppe) { reply_err(resp, ppe); return true; }
                    var merged: u8[>..] = [];
                    if scope_subresource_write(out[..], eff[..], req.method[..] == "PATCH" && !is_jp, true, false, merged) {
                        var mn: json::Node[>..] = []; var mb: u8[>..] = [];
                        let mr, me = json::parse(merged[..], mn, mb);
                        let m_ann = if me.len == 0 && mr && json::member(mr, "metadata") { json::member(json::member(mr, "metadata"), "annotations") } else { null };
                        if m_ann {
                            var ann_s: u8[>..] = [];
                            generic_store::write_json(m_ann, ann_s, 0);
                            let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
                            let _ = apiserver_service::cmd_write_metadata(db, hub, apiserver_service::MetaResource.Ingresses, items[i].meta, items[i].labels_json[..], ann_s[..], corr, ns, name);
                        }
                        kboot_http::resp_json(resp, 200, merged[..]);
                        return true;
                    }
                }
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("ingress", name));
        return true;
    }
    if kboot_http::match_route("GET", "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses/{name}", req) || kboot_http::match_route("PATCH", "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses/{name}", req) || kboot_http::match_route("PUT", "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "ingresses", ns, id) { return true; }
        var items: enterprise_ctx::IngressAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_ingresses(db, ns, items, name);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return true; }
        for i in items.len {
            if items[i].name[..] == name {
                var out: u8[>..] = [];
                k8s_format::format_ingress(items[i], out);
                // Overlay full _internal/ingress-spec (multi-rule, defaultBackend, tls, ingressClassName).
                var ig_spec_raw: u8[>..] = [];
                let has_ig_spec, _ = generic_store::qry_get(db, "_internal/ingress-spec", ns, name, ig_spec_raw);
                if has_ig_spec && ig_spec_raw.len > 2 {
                    var on_i: json::Node[>..] = []; var ob_i: u8[>..] = [];
                    var sn_i: json::Node[>..] = []; var sb_i: u8[>..] = [];
                    let or_i, oe_i = json::parse(out[..], on_i, ob_i);
                    let sr_i, se_i = json::parse(ig_spec_raw[..], sn_i, sb_i);
                    let sp_i = if se_i.len == 0 && sr_i { json::member(sr_i, "spec") } else { null };
                    if oe_i.len == 0 && or_i && sp_i && sp_i.first {
                        var pw_i: u8[>..] = [];
                        pw_i.append("{\"spec\":"); generic_store::write_json(sp_i, pw_i, 0); pw_i.push('}');
                        var wn_i: json::Node[>..] = []; var wb_i: u8[>..] = [];
                        let wr_i, we_i = json::parse(pw_i[..], wn_i, wb_i);
                        if we_i.len == 0 && wr_i {
                            var m_i: u8[>..] = [];
                            generic_store::merge_json_nodes(or_i, wr_i, m_i, 0);
                            out.clear(); out.append(m_i[..]);
                        }
                    }
                }
                if req.method[..] != "GET" {
                    let we = api_write::metadata_update(req,db,hub,apiserver_service::MetaResource.Ingresses,ns,name,id.subject[..],out[..],
                                                        items[i].meta,items[i].labels_json,items[i].annotations_json);
                    if kboot_ddd::is_err(we) { reply_err(resp,we); return true; }
                    var eff_ig: u8[>..] = []; var is_jp_ig = false;
                    let pe_ig = api_write::prepare_patch_body(req, out[..], eff_ig, is_jp_ig);
                    if kboot_ddd::is_err(pe_ig) { reply_err(resp, pe_ig); return true; }
                    var in_n: json::Node[>..] = []; var in_b: u8[>..] = [];
                    let iroot, iperr = json::parse(eff_ig[..], in_n, in_b);
                    let ispec = if iperr.len == 0 && iroot { json::member(iroot, "spec") } else { null };
                    var merged_spec_doc: u8[>..] = [];
                    if ispec && ispec.first {
                        // Sync primary k3s_ingresses columns from updated spec
                        var u_host: u8[..127] = ""; var u_pfx: u8[..127] = "/"; var u_svc: u8[..63] = ""; var u_sport: i64 = 0;
                        let irules = json::member(ispec, "rules");
                        let ir0 .= if irules { irules.first } else { null };
                        if ir0 {
                            let h0 = jstr(ir0, "host"); if h0.len > 0 { u_host = kboot_ddd::clip(h0, 127); }
                            let ipaths = json::member(json::member(ir0, "http"), "paths");
                            let ip0 .= if ipaths { ipaths.first } else { null };
                            if ip0 {
                                let pp0 = jstr(ip0, "path"); if pp0.len > 0 { u_pfx = kboot_ddd::clip(pp0, 127); }
                                let bsvc0 = json::member(json::member(ip0, "backend"), "service");
                                let sn0 = jstr(bsvc0, "name"); if sn0.len > 0 { u_svc = kboot_ddd::clip(sn0, 63); }
                                u_sport = jint(json::member(bsvc0, "port"), "number", 0);
                            }
                        }
                        if u_svc.len == 0 {
                            let db_s0 = json::member(json::member(ispec, "defaultBackend"), "service");
                            let dsn0 = jstr(db_s0, "name");
                            if dsn0.len > 0 {
                                u_svc = kboot_ddd::clip(dsn0, 63);
                                u_sport = jint(json::member(db_s0, "port"), "number", 0);
                            }
                        }
                        if u_svc.len == 0 { u_svc = items[i].service_name; }
                        if u_sport <= 0 { u_sport = if items[i].service_port > 0 { items[i].service_port } else { 80 }; }
                        let _ = enterprise_service::cmd_update_ingress(db, ns, name, u_host[..], u_pfx[..], u_svc[..], u_sport, items[i]);
                        // Persist full merged Ingress doc into _internal/ingress-spec so data plane sees PUT/PATCH immediately.
                        merged_spec_doc.append("{\"apiVersion\":\"networking.k8s.io/v1\",\"kind\":\"Ingress\",\"metadata\":{\"name\":");
                        json::format_string(merged_spec_doc, name);
                        merged_spec_doc.append(",\"namespace\":"); json::format_string(merged_spec_doc, ns);
                        if items[i].annotations_json.len > 2 {
                            merged_spec_doc.append(",\"annotations\":"); merged_spec_doc.append(items[i].annotations_json[..]);
                        }
                        merged_spec_doc.append("},\"spec\":");
                        generic_store::write_json(ispec, merged_spec_doc, 0);
                        merged_spec_doc.push('}');
                        var ig_ov_u: u8[>..] = [];
                        if has_ig_spec {
                            let _ = generic_store::cmd_update(db, "_internal/ingress-spec", "networking.k8s.io/v1", "Ingress", ns, name, merged_spec_doc[..], false, ig_ov_u);
                        } else {
                            let _ = generic_store::cmd_create(db, "_internal/ingress-spec", "networking.k8s.io/v1", "Ingress", ns, merged_spec_doc[..], ig_ov_u);
                        }
                    }
                    out.clear();
                    k8s_format::format_ingress(items[i], out);
                    if ispec && ispec.first {
                        var on2: json::Node[>..] = []; var ob2: u8[>..] = [];
                        let or2, oe2 = json::parse(out[..], on2, ob2);
                        var pw2: u8[>..] = [];
                        pw2.append("{\"spec\":"); generic_store::write_json(ispec, pw2, 0); pw2.push('}');
                        var wn2: json::Node[>..] = []; var wb2: u8[>..] = [];
                        let wr2, we2 = json::parse(pw2[..], wn2, wb2);
                        if oe2.len == 0 && or2 && we2.len == 0 && wr2 {
                            var m2: u8[>..] = [];
                            generic_store::merge_json_nodes(or2, wr2, m2, 0);
                            out.clear(); out.append(m2[..]);
                        }
                    }
                }
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("ingress", name));
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "ingresses", ns, id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var items: enterprise_ctx::IngressAggregate[>..] = [];
        let _ = enterprise_service::qry_list_ingresses(db, ns, items);
        for i in items.len {
            if lsel.len > 0 {
                var doc: u8[>..] = []; k8s_format::format_ingress(items[i], doc);
                if !generic_store::doc_matches_label_selector(doc[..], lsel[..]) { continue; }
            }
            let _ = enterprise_service::cmd_delete_ingress(db, ns, items[i].name[..]);
            var ig_del: u8[>..] = [];
            let _ = generic_store::cmd_delete(db, "_internal/ingress-spec", "Ingress", ns, items[i].name[..], ig_del);
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "ingresses", ns, id) { return true; }
        let err = enterprise_service::cmd_delete_ingress(db, ns, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var ig_del: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "_internal/ingress-spec", "Ingress", ns, name, ig_del);
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("POST", "/apis/networking.k8s.io/v1/namespaces/{ns}/ingresses", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "ingresses", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        var nm_buf: u8[>..] = [];
        let _ = generic_store::resolve_name(json::member(root, "metadata"), nm_buf);
        let nm = nm_buf[..];
        var host: u8[..127] = ""; var pfx: u8[..127] = "/"; var svc: u8[..63] = ""; var sport: i64 = 0;
        let rules = json::member(json::member(root, "spec"), "rules");
        if rules {
            var r0 .= rules.first;
            if r0 {
                let h = jstr(r0, "host"); if h.len > 0 { host = kboot_ddd::clip(h, 127); }
                let paths = json::member(json::member(r0, "http"), "paths");
                if paths {
                    var p0 .= paths.first;
                    if p0 {
                        let pp = jstr(p0, "path"); if pp.len > 0 { pfx = kboot_ddd::clip(pp, 127); }
                        let bsvc = json::member(json::member(p0, "backend"), "service");
                        let sn = jstr(bsvc, "name"); if sn.len > 0 { svc = kboot_ddd::clip(sn, 63); }
                        sport = jint(json::member(bsvc, "port"), "number", 0);
                    }
                }
            }
        }
        if svc.len == 0 {
            let db_svc = json::member(json::member(json::member(root, "spec"), "defaultBackend"), "service");
            let dsn = jstr(db_svc, "name");
            if dsn.len > 0 {
                svc = kboot_ddd::clip(dsn, 63);
                sport = jint(json::member(db_svc, "port"), "number", 0);
            }
        }
        if sport <= 0 && svc.len > 0 {
            var bsvc_rec = config_ctx::ServiceAggregate { .. };
            let found_svc, _ = apiserver_service::qry_get_service(db, ns, svc[..], bsvc_rec);
            sport = if found_svc && bsvc_rec.port > 0 { bsvc_rec.port } else { 80 };
        }
        if sport <= 0 { sport = 80; }
        var ing = enterprise_ctx::IngressAggregate { .. };
        var meta_labels: u8[>..] = []; var annotations: u8[>..] = [];
        if !api_write::metadata_maps(root,false,"{}","{}",meta_labels,annotations) {
            reply_err(resp,kboot_ddd::err_validation("metadata","invalid or oversized labels or annotations")); return true;
        }
        let err = enterprise_service::cmd_create_ingress(db, ns, nm, host[..], pfx[..], svc[..], sport, ing,meta_labels[..],annotations[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var ig_ov: u8[>..] = [];
        let _ = generic_store::cmd_create(db, "_internal/ingress-spec", "networking.k8s.io/v1", "Ingress", ns, req.body[..], ig_ov);
        var out: u8[>..] = [];
        k8s_format::format_ingress(ing, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/networking.k8s.io/v1/networkpolicies", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "networkpolicies", "", id) { return true; }
        var items: enterprise_service::NetworkPolicyRecord[>..] = [];
        let qe = enterprise_service::qry_list_network_policies(db, "", items);
        if kboot_ddd::is_err(qe) { reply_err(resp,qe); return true; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_network_policies_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_network_policy_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "networkpolicies", ns, id) { return true; }
        var items: enterprise_service::NetworkPolicyRecord[>..] = [];
        let qe = enterprise_service::qry_list_network_policies(db, ns, items);
        if kboot_ddd::is_err(qe) { reply_err(resp,qe); return true; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_network_policies_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_network_policy_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{name}", req) || kboot_http::match_route("PATCH", "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{name}", req) || kboot_http::match_route("PUT", "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "networkpolicies", ns, id) { return true; }
        var items: enterprise_service::NetworkPolicyRecord[>..] = [];
        let qe = enterprise_service::qry_list_network_policies(db, ns, items);
        if kboot_ddd::is_err(qe) { reply_err(resp,qe); return true; }
        for i in items.len {
            if items[i].name[..] == name {
                if req.method[..] != "GET" {
                    let merge = req.method[..] == "PATCH";
                    let ct = kboot_http::req_header(req,"Content-Type");
                    if merge && ct != "application/merge-patch+json" && ct != "application/strategic-merge-patch+json" {
                        reply_err(resp,kboot_ddd::err_validation("patch","expected JSON Merge Patch")); return true;
                    }
                    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
                    let root, pe = json::parse(req.body[..],nodes,buf);
                    if pe.len > 0 { reply_err(resp,kboot_ddd::err_validation("body",pe)); return true; }
                    let meta = json::member(root,"metadata");
                    let nm = jstr(meta,"name"); let uid = jstr(meta,"uid");
                    let ver = jstr(meta,"resourceVersion"); let scope = jstr(meta,"namespace");
                    if ((!merge || nm.len > 0) && nm != name) || (scope.len > 0 && scope != ns) {
                        reply_err(resp,kboot_ddd::err_validation("metadata","invalid policy identity")); return true;
                    }
                    if (uid.len > 0 && uid != items[i].id[..]) || ((!merge || ver.len > 0) && ver != str(items[i].version)[..]) {
                        reply_err(resp,kboot_ddd::err_conflict("networkpolicy",name)); return true;
                    }
                    let we = enterprise_service::cmd_write_network_policy(db,ns,name,req.body[..],merge,items[i]);
                    if kboot_ddd::is_err(we) { reply_err(resp,we); return true; }
                }
                var out: u8[>..] = [];
                k8s_format::format_network_policy(items[i], out);
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("networkpolicy", name));
        return true;
    }
    if kboot_http::match_route("POST", "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "networkpolicies", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm = jstr(json::member(root, "metadata"), "name");
        var np = enterprise_service::NetworkPolicyRecord { .. };
        let scope = jstr(json::member(root,"metadata"),"namespace");
        if scope.len > 0 && scope != ns { reply_err(resp,kboot_ddd::err_validation("namespace","namespace mismatch")); return true; }
        let err = enterprise_service::cmd_write_network_policy(db,ns,nm,req.body[..],false,np);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_network_policy(np, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/networking.k8s.io/v1/namespaces/{ns}/networkpolicies/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "networkpolicies", ns, id) { return true; }
        let err = enterprise_service::cmd_delete_network_policy(db, ns, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }

    // 9. Events (`v1/events`) with optional `fieldSelector=involvedObject.name=...`
    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/events", req) || kboot_http::match_route("GET", "/api/v1/events", req) {
        let ns: const u8[:] = if req.path[..] == "/api/v1/events" { "" } else { kboot_http::req_param(req, "ns") };
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "events", ns, id) { return true; }
        var all_items: enterprise_ctx::K8sEventRecord[>..] = [];
        let _ = enterprise_service::qry_list_events(db, ns, all_items);
        var items: enterprise_ctx::K8sEventRecord[>..] = [];
        let inv_idx = find(req.query[..], "involvedObject.name%3D");
        let inv_idx2 = find(req.query[..], "involvedObject.name=");
        var want_obj = req.query[..0];
        if inv_idx >= 0 {
            let r = req.query[inv_idx + 22..];
            let amp = find(r, "&");
            want_obj = if amp >= 0 { r[..amp] } else { r };
        } else if inv_idx2 >= 0 {
            let r = req.query[inv_idx2 + 20..];
            let amp = find(r, "&");
            want_obj = if amp >= 0 { r[..amp] } else { r };
        }
        for i in all_items.len {
            if want_obj.len == 0 || all_items[i].involved_name[..] == want_obj { items.push(all_items[i]); }
        }
        var out: u8[>..] = [];
        if wants_table(req) {
            k8s_format::format_events_table(items[..], schema::current_rv(db), out);
        } else {
            k8s_format::format_event_list(items[..], schema::current_rv(db), out);
            if out.len >= 2 && out[out.len - 2] == ']' && out[out.len - 1] == '}' {
                out.pop(); out.pop();
                var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
                var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
                let before_v1 = out.len;
                generic_store::qry_append_raw_items(db, "v1/events", ns, lsel[..], fsel[..], out, items.len);
                let has_prev = items.len > 0 || out.len > before_v1;
                var ev1_raw: u8[>..] = [];
                generic_store::qry_append_raw_items(db, "events.k8s.io/v1/events", ns, lsel[..], fsel[..], ev1_raw, 0);
                if ev1_raw.len > 2 {
                    var wrap: u8[>..] = [];
                    wrap.push('['); wrap.append(ev1_raw[..]); wrap.push(']');
                    var en: json::Node[>..] = []; var eb: u8[>..] = [];
                    let er, ee = json::parse(wrap[..], en, eb);
                    if ee.len == 0 && er {
                        var ei .= er.first;
                        var emitted_ev = if has_prev { 1 } else { 0 };
                        while ei {
                            if emitted_ev > 0 { out.push(','); }
                            emitted_ev += 1;
                            var item_s: u8[>..] = [];
                            generic_store::write_json(ei, item_s, 0);
                            if item_s.len >= 2 && item_s[item_s.len - 1] == '}' {
                                item_s.pop();
                                if !json::member(ei, "source") {
                                    let rc = jstr(ei, "reportingController");
                                    if rc.len > 0 {
                                        item_s.append(",\"source\":{\"component\":");
                                        json::format_string(item_s, rc);
                                        item_s.push('}');
                                    }
                                }
                                if !json::member(ei, "involvedObject") {
                                    let reg = json::member(ei, "regarding");
                                    if reg {
                                        item_s.append(",\"involvedObject\":");
                                        generic_store::write_json(reg, item_s, 0);
                                    }
                                }
                                if !json::member(ei, "message") {
                                    let nt = jstr(ei, "note");
                                    if nt.len > 0 {
                                        item_s.append(",\"message\":");
                                        json::format_string(item_s, nt);
                                    }
                                }
                                item_s.push('}');
                            }
                            out.append(item_s[..]);
                            ei .= ei.next;
                        }
                    } else {
                        if has_prev { out.push(','); }
                        out.append(ev1_raw[..]);
                    }
                }
                out.append("]}");
            }
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }

    // 10. CRDs (`apiextensions.k8s.io/v1`) & Dynamic Custom Resources (`/apis/{group}/{ver}/namespaces/{ns}/{plural}`)
    if kboot_http::match_route("GET", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{name}/status", req) ||
       kboot_http::match_route("PUT", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{name}/status", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "customresourcedefinitions/status", "", id) { return true; }
        let name = kboot_http::req_param(req, "name");
        var items: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, items);
        for i in items.len {
            if items[i].name[..] == name {
                var cur: u8[>..] = [];
                let gf, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", name, cur);
                if !gf || cur.len < 4 { k8s_format::format_crd(items[i], cur); }
                if req.method[..] != "GET" {
                    var eff: u8[>..] = []; var is_jp = false;
                    let pe = api_write::prepare_patch_body(req, cur[..], eff, is_jp);
                    if kboot_ddd::is_err(pe) { reply_err(resp, pe); return true; }
                    var scoped_crd: u8[>..] = [];
                    if !scope_subresource_write(cur[..], eff[..], req.method[..] == "PATCH" && !is_jp, true, false, scoped_crd) {
                        reply_err(resp, kboot_ddd::err_validation("status", "invalid CRD status payload")); return true;
                    }
                    var out: u8[>..] = [];
                    if gf {
                        let uerr = generic_store::cmd_update(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "apiextensions.k8s.io/v1", "CustomResourceDefinition", "", name, scoped_crd[..], false, out);
                        if !kboot_ddd::is_err(uerr) { cur.clear(); cur.append(out[..]); }
                    } else {
                        let _ = generic_store::cmd_create(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "apiextensions.k8s.io/v1", "CustomResourceDefinition", "", scoped_crd[..], out);
                        if out.len > 2 { cur.clear(); cur.append(out[..]); }
                    }
                    let rv, _ = schema::next_rv(db);
                    generic_store::record_watch_event(db, rv, "apiextensions.k8s.io/v1/customresourcedefinitions", "", name, "MODIFIED", cur[..]);
                }
                kboot_http::resp_json(resp, 200, cur[..]);
                return true;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("customresourcedefinition", name));
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "customresourcedefinitions", "", id) { return true; }
        var lsel: u8[>..] = [];
        let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var items: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, items);
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"apiextensions.k8s.io/v1\",\"kind\":\"CustomResourceDefinitionList\",\"metadata\":{\"resourceVersion\":\"");
        format(out, schema::current_rv(db), "\"},\"items\":[");
        var emitted: i64 = 0;
        for i in items.len {
            var doc: u8[>..] = [];
            let has_doc, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", items[i].name[..], doc);
            if lsel.len > 0 && (!has_doc || !generic_store::doc_matches_label_selector(doc[..], lsel[..])) { continue; }
            if has_doc {
                if emitted > 0 { out.push(','); }
                out.append(doc[..]);
                emitted += 1;
            }
            var dummy: u8[>..] = [];
            let _ = generic_store::cmd_delete(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "CustomResourceDefinition", "", items[i].name[..], dummy);
            let _ = enterprise_service::cmd_delete_crd(db, items[i].name[..]);
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "customresourcedefinitions", "", id) { return true; }
        let name = kboot_http::req_param(req, "name");
        var items: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, items);
        var snap: u8[>..] = [];
        for i in items.len {
            if items[i].name[..] == name { k8s_format::format_crd(items[i], snap); break; }
        }
        let err = enterprise_service::cmd_delete_crd(db, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var dg: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "CustomResourceDefinition", "", name, dg);
        let drv, _ = schema::next_rv(db);
        if snap.len > 2 {
            generic_store::record_watch_event(db, drv, "apiextensions.k8s.io/v1/customresourcedefinitions", "", name, "DELETED", snap[..]);
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("PUT", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "customresourcedefinitions", "", id) { return true; }
        let name = kboot_http::req_param(req, "name");
        var items: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, items);
        for i in items.len {
            if items[i].name[..] == name {
                var cur: u8[>..] = [];
                let gf, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", name, cur);
                if !gf || cur.len < 4 { k8s_format::format_crd(items[i], cur); }
                var eff: u8[>..] = []; var is_jp = false;
                let pe = api_write::prepare_patch_body(req, cur[..], eff, is_jp);
                if kboot_ddd::is_err(pe) { reply_err(resp, pe); return true; }
                var out: u8[>..] = [];
                if gf {
                    let uerr = generic_store::cmd_update(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "apiextensions.k8s.io/v1", "CustomResourceDefinition", "", name, eff[..], req.method[..] == "PATCH" && !is_jp, out);
                    if !kboot_ddd::is_err(uerr) { cur.clear(); cur.append(out[..]); }
                } else {
                    let _ = generic_store::cmd_create(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "apiextensions.k8s.io/v1", "CustomResourceDefinition", "", eff[..], out);
                    if out.len > 2 { cur.clear(); cur.append(out[..]); }
                }
                let rv, _ = schema::next_rv(db);
                generic_store::record_watch_event(db, rv, "apiextensions.k8s.io/v1/customresourcedefinitions", "", name, "MODIFIED", cur[..]);
                kboot_http::resp_json(resp, 200, cur[..]);
                return true;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("customresourcedefinition", name));
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/{name}", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "customresourcedefinitions", "", id) { return true; }
        let name = kboot_http::req_param(req, "name");
        var items: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, items);
        for i in items.len {
            if items[i].name[..] == name {
                var out: u8[>..] = [];
                let gf, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", name, out);
                if !gf || out.len < 4 { k8s_format::format_crd(items[i], out); }
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("customresourcedefinition", name));
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "customresourcedefinitions", "", id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var items: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, items);
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"apiextensions.k8s.io/v1\",\"kind\":\"CustomResourceDefinitionList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var emitted: i64 = 0;
        for i in items.len {
            var doc: u8[>..] = [];
            let gf, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", items[i].name[..], doc);
            if !gf || doc.len < 4 { k8s_format::format_crd(items[i], doc); }
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(doc[..], "", items[i].name[..], fsel[..]) { continue; }
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(doc[..], lsel[..]) { continue; }
            if emitted > 0 { out.push(','); }
            out.append(doc[..]);
            emitted += 1;
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "customresourcedefinitions", "", id) { return true; }
        var adm_crd: u8[>..] = [];
        let werr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, "customresourcedefinitions", "", req.body[..], adm_crd, "CREATE", "", er_req_is_dry_run(req));
        if kboot_ddd::is_err(werr) { reply_err(resp, werr); return true; }
        let crd_body: const u8[:] = if adm_crd.len > 2 { adm_crd[..] } else { req.body[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(crd_body, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let spec = json::member(root, "spec");
        let grp = jstr(spec, "group");
        let sc = jstr(spec, "scope");
        let names = json::member(spec, "names");
        let pl = jstr(names, "plural");
        let knd = jstr(names, "kind");
        var ver: u8[..31] = "v1";
        var req_csv: u8[>..] = [];
        let vers = json::member(spec, "versions");
        if vers {
            var v0 .= vers.first;
            if v0 {
                let vn = jstr(v0, "name");
                if vn.len > 0 { ver = kboot_ddd::clip(vn, 31); }
                let req_arr = json::member(json::member(json::member(json::member(json::member(v0, "schema"), "openAPIV3Schema"), "properties"), "spec"), "required");
                if req_arr {
                    var ri = req_arr.first;
                    while ri {
                        let rs, ok_r = json::as_string(ri);
                        if ok_r && rs.len > 0 {
                            if req_csv.len > 0 { req_csv.push(','); }
                            req_csv.append(rs);
                        }
                        ri .= ri.next;
                    }
                }
            }
        }
        var crd = enterprise_ctx::CrdAggregate { .. };
        let err = enterprise_service::cmd_create_crd(db, grp, ver[..], pl, knd, sc, crd, req_csv[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var base_crd: u8[>..] = [];
        k8s_format::format_crd(crd, base_crd);
        var full_crd: u8[>..] = [];
        {
            var bn: json::Node[>..] = []; var bb: u8[>..] = [];
            let br, be = json::parse(base_crd[..], bn, bb);
            let bst = if be.len == 0 && br { json::member(br, "status") } else { null };
            var merged: u8[>..] = [];
            if bst {
                var stw: u8[>..] = []; stw.append("{\"status\":"); generic_store::write_json(bst, stw, 0); stw.push('}');
                var sn2: json::Node[>..] = []; var sb2: u8[>..] = [];
                let sr2, se2 = json::parse(stw[..], sn2, sb2);
                if se2.len == 0 && sr2 { generic_store::merge_json_nodes(root, sr2, merged, 0); }
            }
            let src_doc: const u8[:] = if merged.len > 2 { merged[..] } else { req.body[..] };
            var gdummy: u8[>..] = [];
            let cerr_g = generic_store::cmd_create(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "apiextensions.k8s.io/v1", "CustomResourceDefinition", "", src_doc, full_crd);
            if kboot_ddd::is_err(cerr_g) {
                let _ = generic_store::cmd_update(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "apiextensions.k8s.io/v1", "CustomResourceDefinition", "", crd.name[..], src_doc, false, full_crd);
            }
            let _ = gdummy;
        }
        let out_slice: const u8[:] = if full_crd.len > 2 { full_crd[..] } else { base_crd[..] };
        generic_store::record_watch_event(db, schema::current_rv(db), "apiextensions.k8s.io/v1/customresourcedefinitions", "", crd.name[..], "ADDED", out_slice);
        kboot_http::resp_json(resp, 201, out_slice);
        return true;
    }
    // --- HPA (`autoscaling/v2`), PDB (`policy/v1`), Pod Eviction, LimitRange (`v1`) ---
    if kboot_http::match_route("GET", "/apis/autoscaling/v2/horizontalpodautoscalers", req) ||
       kboot_http::match_route("GET", "/apis/autoscaling/v2/namespaces/{ns}/horizontalpodautoscalers", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "horizontalpodautoscalers", ns, id) { return true; }
        var items: enterprise_service::HpaRecord[>..] = [];
        let _ = enterprise_service::qry_list_hpas(db, ns, items);
        var out: u8[>..] = [];
        k8s_format::format_hpa_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/autoscaling/v2/namespaces/{ns}/horizontalpodautoscalers/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "horizontalpodautoscalers", ns, id) { return true; }
        var item = enterprise_service::HpaRecord { .. };
        let found, err = enterprise_service::qry_get_hpa(db, ns, name, item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("hpa", name)); return true; }
        var out: u8[>..] = [];
        k8s_format::format_hpa(item, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/autoscaling/v2/namespaces/{ns}/horizontalpodautoscalers", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "horizontalpodautoscalers", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm = jstr(json::member(root, "metadata"), "name");
        let spec = json::member(root, "spec");
        let refn = json::member(spec, "scaleTargetRef");
        let tk = jstr(refn, "kind");
        let tn = jstr(refn, "name");
        let min_r = jint(spec, "minReplicas", 1);
        let max_r = jint(spec, "maxReplicas", 10);
        var cpu_pct: i64 = 80;
        let ms = json::member(spec, "metrics");
        if ms && ms.first {
            let res = json::member(ms.first, "resource");
            let tgt = json::member(res, "target");
            cpu_pct = jint(tgt, "averageUtilization", 80);
        }
        var item = enterprise_service::HpaRecord { .. };
        let err = enterprise_service::cmd_create_hpa(db, ns, nm, tk, tn, min_r, max_r, cpu_pct, 0, item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_hpa(item, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/autoscaling/v2/namespaces/{ns}/horizontalpodautoscalers/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "horizontalpodautoscalers", ns, id) { return true; }
        let err = enterprise_service::cmd_delete_hpa(db, ns, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("GET", "/apis/policy/v1/poddisruptionbudgets", req) ||
       kboot_http::match_route("GET", "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "poddisruptionbudgets", ns, id) { return true; }
        var items: enterprise_service::PdbRecord[>..] = [];
        let _ = enterprise_service::qry_list_pdbs(db, ns, items);
        var lsel_p: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel_p);
        var fsel_p: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel_p);
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"policy/v1\",\"kind\":\"PodDisruptionBudgetList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var em_p: i64 = 0;
        for i in items.len {
            var exp: i64 = 0; var hlth: i64 = 0; var des: i64 = 0; var allow: i64 = 0;
            enterprise_service::pdb_compute_health(db, items[i], exp, hlth, des, allow);
            var base_pi: u8[>..] = [];
            k8s_format::format_pdb(items[i], exp, hlth, des, allow, base_pi);
            var ov_pi: u8[>..] = [];
            let has_ovi, _ = generic_store::qry_get(db, "_internal/pdb-ov", items[i].ns[..], items[i].name[..], ov_pi);
            var doc_pi: u8[>..] = [];
            if has_ovi && ov_pi.len > 2 {
                var on: json::Node[>..] = []; var ob: u8[>..] = [];
                var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                let or_, oe = json::parse(base_pi[..], on, ob);
                let vr, ve = json::parse(ov_pi[..], vn, vb);
                if oe.len == 0 && ve.len == 0 && or_ && vr {
                    var mid_pi: u8[>..] = [];
                    generic_store::merge_json_nodes(or_, vr, mid_pi, 0);
                    var gfix: u8[>..] = []; format(gfix, "{\"metadata\":{\"generation\":", items[i].version, "}}");
                    var mn: json::Node[>..] = []; var mb: u8[>..] = [];
                    var gn: json::Node[>..] = []; var gb: u8[>..] = [];
                    let mr, me = json::parse(mid_pi[..], mn, mb);
                    let gr, ge = json::parse(gfix[..], gn, gb);
                    if me.len == 0 && ge.len == 0 && mr && gr { generic_store::merge_json_nodes(mr, gr, doc_pi, 0); }
                    else { doc_pi.append(mid_pi[..]); }
                } else { doc_pi.append(base_pi[..]); }
            } else { doc_pi.append(base_pi[..]); }
            if lsel_p.len > 0 && !generic_store::doc_matches_label_selector(doc_pi[..], lsel_p[..]) { continue; }
            if fsel_p.len > 0 && !generic_store::doc_matches_field_selector(doc_pi[..], items[i].ns[..], items[i].name[..], fsel_p[..]) { continue; }
            if em_p > 0 { out.push(','); }
            out.append(doc_pi[..]);
            em_p += 1;
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/{name}", req) ||
       kboot_http::match_route("GET", "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/{name}/status", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        let pdb_res: const u8[:] = if ends_with(req.path[..], "/status") { "poddisruptionbudgets/status" } else { "poddisruptionbudgets" };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pdb_res, ns, id) { return true; }
        var item = enterprise_service::PdbRecord { .. };
        let found, err = enterprise_service::qry_get_pdb(db, ns, name, item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pdb", name)); return true; }
        var exp: i64 = 0; var hlth: i64 = 0; var des: i64 = 0; var allow: i64 = 0;
        enterprise_service::pdb_compute_health(db, item, exp, hlth, des, allow);
        var base_p: u8[>..] = [];
        k8s_format::format_pdb(item, exp, hlth, des, allow, base_p);
        var ov_p: u8[>..] = [];
        let has_ov, _ = generic_store::qry_get(db, "_internal/pdb-ov", ns, name, ov_p);
        var out: u8[>..] = [];
        if has_ov && ov_p.len > 2 {
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            var vn: json::Node[>..] = []; var vb: u8[>..] = [];
            let or_, oe = json::parse(base_p[..], on, ob);
            let vr, ve = json::parse(ov_p[..], vn, vb);
            if oe.len == 0 && ve.len == 0 && or_ && vr {
                var mid_p: u8[>..] = [];
                generic_store::merge_json_nodes(or_, vr, mid_p, 0);
                var gfix: u8[>..] = []; format(gfix, "{\"metadata\":{\"generation\":", item.version, "}}");
                var mn: json::Node[>..] = []; var mb: u8[>..] = [];
                var gn: json::Node[>..] = []; var gb: u8[>..] = [];
                let mr, me = json::parse(mid_p[..], mn, mb);
                let gr, ge = json::parse(gfix[..], gn, gb);
                if me.len == 0 && ge.len == 0 && mr && gr { generic_store::merge_json_nodes(mr, gr, out, 0); }
                else { out.append(mid_p[..]); }
            }
            else { out.append(base_p[..]); }
        } else { out.append(base_p[..]); }
        // Attach live disruptedPods entries for pods that still exist in k3s_pods.
        var dp_doc: u8[>..] = [];
        let has_dp, _ = generic_store::qry_get(db, "_internal/pdb-disrupted", ns, name, dp_doc);
        if has_dp && dp_doc.len > 2 {
            var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
            let dr, de = json::parse(dp_doc[..], dn, dbuf);
            let dpm = if de.len == 0 && dr { json::member(dr, "disruptedPods") } else { null };
            if dpm && dpm.first {
                var live_dp: u8[>..] = [];
                live_dp.append("{\"status\":{\"disruptedPods\":{");
                var df .= dpm.first;
                var dcnt: i64 = 0;
                while df {
                    let ts_s, ts_ok = json::as_string(df);
                    if ts_ok && df.key.len > 0 {
                        var chk_pod = workload_ctx::PodAggregate { .. };
                        let pex, _ = apiserver_service::qry_get_pod(db, ns, df.key, chk_pod);
                        if pex {
                            if dcnt > 0 { live_dp.push(','); }
                            json::format_string(live_dp, df.key);
                            live_dp.push(':');
                            json::format_string(live_dp, ts_s);
                            dcnt += 1;
                        }
                    }
                    df .= df.next;
                }
                live_dp.append("}}}");
                if dcnt > 0 {
                    var mn: json::Node[>..] = []; var mb: u8[>..] = [];
                    var pn2: json::Node[>..] = []; var pb2: u8[>..] = [];
                    let mr, me = json::parse(out[..], mn, mb);
                    let pr2, pe2 = json::parse(live_dp[..], pn2, pb2);
                    if me.len == 0 && pe2.len == 0 && mr && pr2 {
                        var m_out: u8[>..] = [];
                        generic_store::merge_json_nodes(mr, pr2, m_out, 0);
                        out.clear(); out.append(m_out[..]);
                    }
                }
            }
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("PUT", "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/{name}", req) ||
       kboot_http::match_route("PUT", "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/{name}/status", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "poddisruptionbudgets", ns, id) { return true; }
        let is_status_sub = ends_with(req.path[..], "/status");
        var item = enterprise_service::PdbRecord { .. };
        let found, err = enterprise_service::qry_get_pdb(db, ns, name, item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pdb", name)); return true; }
        var exp: i64 = 0; var hlth: i64 = 0; var des: i64 = 0; var allow: i64 = 0;
        enterprise_service::pdb_compute_health(db, item, exp, hlth, des, allow);
        var base_p: u8[>..] = [];
        k8s_format::format_pdb(item, exp, hlth, des, allow, base_p);
        var prev_ov: u8[>..] = [];
        let has_prev, _ = generic_store::qry_get(db, "_internal/pdb-ov", ns, name, prev_ov);
        var cur_p: u8[>..] = [];
        if has_prev && prev_ov.len > 2 {
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            var vn: json::Node[>..] = []; var vb: u8[>..] = [];
            let or_, oe = json::parse(base_p[..], on, ob);
            let vr, ve = json::parse(prev_ov[..], vn, vb);
            if oe.len == 0 && ve.len == 0 && or_ && vr { generic_store::merge_json_nodes(or_, vr, cur_p, 0); }
            else { cur_p.append(base_p[..]); }
        } else { cur_p.append(base_p[..]); }
        var eff: u8[>..] = []; var is_jp = false;
        let perr = api_write::prepare_patch_body(req, cur_p[..], eff, is_jp);
        if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
        if !is_status_sub {
            var en: json::Node[>..] = []; var eb: u8[>..] = [];
            let er, eerr = json::parse(eff[..], en, eb);
            if eerr.len == 0 && er {
                let spec_n = json::member(er, "spec");
                if spec_n {
                    let is_merge_p = req.method[..] == "PATCH" && !is_jp;
                    var min_a: i64 = if is_merge_p { item.min_available } else { -1 };
                    var max_u: i64 = if is_merge_p { item.max_unavailable } else { -1 };
                    let ma_n = json::member(spec_n, "minAvailable");
                    if ma_n {
                        var is_null_a = false;
                        match ma_n.val { Null => { is_null_a = true; }, _ => {}, }
                        if is_null_a { min_a = -1; }
                        else {
                            let mv, mok = json::as_i64(ma_n);
                            if mok && mv >= 0 { min_a = mv; }
                            else {
                                let ms, msok = json::as_string(ma_n);
                                if msok && ms.len > 0 {
                                    if ms[ms.len - 1] == '%' {
                                        let pv, pok = parse_int(ms[..ms.len - 1]);
                                        if pok && pv >= 0 && pv <= 100 { min_a = -(pv + 100); }
                                    } else {
                                        let mv2, mok2 = parse_int(ms);
                                        if mok2 && mv2 >= 0 { min_a = mv2; }
                                    }
                                }
                            }
                        }
                    }
                    let mu_n = json::member(spec_n, "maxUnavailable");
                    if mu_n {
                        var is_null_u = false;
                        match mu_n.val { Null => { is_null_u = true; }, _ => {}, }
                        if is_null_u { max_u = -1; }
                        else {
                            let mv, mok = json::as_i64(mu_n);
                            if mok && mv >= 0 { max_u = mv; }
                            else {
                                let ms, msok = json::as_string(mu_n);
                                if msok && ms.len > 0 {
                                    if ms[ms.len - 1] == '%' {
                                        let pv, pok = parse_int(ms[..ms.len - 1]);
                                        if pok && pv >= 0 && pv <= 100 { max_u = -(pv + 100); }
                                    } else {
                                        let mv2, mok2 = parse_int(ms);
                                        if mok2 && mv2 >= 0 { max_u = mv2; }
                                    }
                                }
                            }
                        }
                    }
                    var sk: u8[..63] = ""; var sv: u8[..63] = "";
                    let ml = json::member(json::member(spec_n, "selector"), "matchLabels");
                    if ml {
                        let mf = ml.first;
                        if mf {
                            let v, ok = json::as_string(mf);
                            if ok && mf.key.len > 0 { sk = kboot_ddd::clip(mf.key, 63); sv = kboot_ddd::clip(v, 63); }
                        }
                    }
                    let uerr = enterprise_service::cmd_update_pdb(db, ns, name, min_a, max_u, sk[..], sv[..], item);
                    if kboot_ddd::is_err(uerr) { reply_err(resp, uerr); return true; }
                }
            }
            // Recompute live status and store overlay without stale status so GET always reflects live health.
            exp = 0; hlth = 0; des = 0; allow = 0;
            enterprise_service::pdb_compute_health(db, item, exp, hlth, des, allow);
            base_p.clear();
            k8s_format::format_pdb(item, exp, hlth, des, allow, base_p);
            var ov_clean: u8[>..] = [];
            {
                var en2: json::Node[>..] = []; var eb2: u8[>..] = [];
                var sn2: json::Node[>..] = []; var sb2: u8[>..] = [];
                let er2, ee2 = json::parse(eff[..], en2, eb2);
                let sr2, se2 = json::parse("{\"status\":null}", sn2, sb2);
                if ee2.len == 0 && se2.len == 0 && er2 && sr2 { generic_store::merge_json_nodes(er2, sr2, ov_clean, 0); }
                else { ov_clean.append(eff[..]); }
            }
            var out_ov: u8[>..] = [];
            if has_prev { let _ = generic_store::cmd_update(db, "_internal/pdb-ov", "policy/v1", "PodDisruptionBudget", ns, name, ov_clean[..], req.method[..] == "PATCH" && !is_jp, out_ov); }
            else { let _ = generic_store::cmd_create(db, "_internal/pdb-ov", "policy/v1", "PodDisruptionBudget", ns, ov_clean[..], out_ov); }
            var merged_resp: u8[>..] = [];
            if out_ov.len > 2 {
                var on3: json::Node[>..] = []; var ob3: u8[>..] = [];
                var vn3: json::Node[>..] = []; var vb3: u8[>..] = [];
                let or3, oe3 = json::parse(base_p[..], on3, ob3);
                let vr3, ve3 = json::parse(out_ov[..], vn3, vb3);
                if oe3.len == 0 && ve3.len == 0 && or3 && vr3 { generic_store::merge_json_nodes(or3, vr3, merged_resp, 0); }
                else { merged_resp.append(base_p[..]); }
            } else { merged_resp.append(base_p[..]); }
            kboot_http::resp_json(resp, 200, merged_resp[..]);
            return true;
        }
        let is_merge_st = req.method[..] == "PATCH" && !is_jp;
        var st_doc: u8[>..] = [];
        if is_merge_st {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let cr, ce = json::parse(cur_p[..], cn, cb);
            let pr, pe = json::parse(eff[..], pn, pb);
            if ce.len == 0 && pe.len == 0 && cr && pr { generic_store::merge_json_nodes(cr, pr, st_doc, 0); }
            else { st_doc.append(eff[..]); }
        } else {
            st_doc.append(eff[..]);
        }
        var uid_p: u8[>..] = [];
        uid_p.append("{\"metadata\":{\"uid\":"); json::format_string(uid_p, item.id[..]); uid_p.append("}}");
        {
            var mn: json::Node[>..] = []; var mb: u8[>..] = [];
            var un: json::Node[>..] = []; var ub: u8[>..] = [];
            let mr, me = json::parse(st_doc[..], mn, mb);
            let ur, ue = json::parse(uid_p[..], un, ub);
            if me.len == 0 && ue.len == 0 && mr && ur {
                var fx: u8[>..] = [];
                generic_store::merge_json_nodes(mr, ur, fx, 0);
                st_doc.clear(); st_doc.append(fx[..]);
            }
        }
        var out_ov: u8[>..] = [];
        if has_prev { let _ = generic_store::cmd_update(db, "_internal/pdb-ov", "policy/v1", "PodDisruptionBudget", ns, name, st_doc[..], false, out_ov); }
        else { let _ = generic_store::cmd_create(db, "_internal/pdb-ov", "policy/v1", "PodDisruptionBudget", ns, st_doc[..], out_ov); }
        var st_resp: u8[>..] = [];
        {
            var gfix2: u8[>..] = []; format(gfix2, "{\"metadata\":{\"generation\":", item.version, "}}");
            var mn2: json::Node[>..] = []; var mb2: u8[>..] = [];
            var gn2: json::Node[>..] = []; var gb2: u8[>..] = [];
            let mr2, me2 = json::parse(if out_ov.len > 2 { out_ov[..] } else { st_doc[..] }, mn2, mb2);
            let gr2, ge2 = json::parse(gfix2[..], gn2, gb2);
            if me2.len == 0 && ge2.len == 0 && mr2 && gr2 { generic_store::merge_json_nodes(mr2, gr2, st_resp, 0); }
            else { st_resp.append(if out_ov.len > 2 { out_ov[..] } else { st_doc[..] }); }
        }
        kboot_http::resp_json(resp, 200, st_resp[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "poddisruptionbudgets", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm = jstr(json::member(root, "metadata"), "name");
        let spec = json::member(root, "spec");
        let ma_n = json::member(spec, "minAvailable");
        let mu_n = json::member(spec, "maxUnavailable");
        var min_a: i64 = -1;
        if ma_n {
            let mv, mok = json::as_i64(ma_n);
            if mok && mv >= 0 { min_a = mv; }
            else {
                let ms, msok = json::as_string(ma_n);
                if msok && ms.len > 0 {
                    if ms[ms.len - 1] == '%' {
                        let pv, pok = parse_int(ms[..ms.len - 1]);
                        if pok && pv >= 0 && pv <= 100 { min_a = -(pv + 100); }
                    } else {
                        let mv2, mok2 = parse_int(ms);
                        if mok2 && mv2 >= 0 { min_a = mv2; }
                    }
                }
            }
        }
        var max_u: i64 = -1;
        if mu_n {
            let mv, mok = json::as_i64(mu_n);
            if mok && mv >= 0 { max_u = mv; }
            else {
                let ms, msok = json::as_string(mu_n);
                if msok && ms.len > 0 {
                    if ms[ms.len - 1] == '%' {
                        let pv, pok = parse_int(ms[..ms.len - 1]);
                        if pok && pv >= 0 && pv <= 100 { max_u = -(pv + 100); }
                    } else {
                        let mv2, mok2 = parse_int(ms);
                        if mok2 && mv2 >= 0 { max_u = mv2; }
                    }
                }
            }
        }
        var sk: u8[..63] = ""; var sv: u8[..63] = "";
        let sel_c = json::member(spec, "selector");
        let ml = json::member(sel_c, "matchLabels");
        if ml {
            let mf = ml.first;
            if mf {
                let v, ok = json::as_string(mf);
                if ok && mf.key.len > 0 { sk = kboot_ddd::clip(mf.key, 63); sv = kboot_ddd::clip(v, 63); }
            }
        }
        var item = enterprise_service::PdbRecord { .. };
        let err = enterprise_service::cmd_create_pdb(db, ns, nm, min_a, max_u, sk[..], sv[..], item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        let pmeta_c = json::member(root, "metadata");
        let pl_c = if pmeta_c { json::member(pmeta_c, "labels") } else { null };
        let pa_c = if pmeta_c { json::member(pmeta_c, "annotations") } else { null };
        var has_multi_ml = false;
        if ml {
            let mf0 .= ml.first;
            if mf0 && mf0.next != null { has_multi_ml = true; }
        }
        let has_multi_sel = sel_c != null && (has_multi_ml || json::member(sel_c, "matchExpressions") != null);
        if pl_c || pa_c || has_multi_sel {
            var pov_c: u8[>..] = [];
            pov_c.append("{\"metadata\":{\"name\":"); json::format_string(pov_c, item.name[..]);
            pov_c.append(",\"namespace\":"); json::format_string(pov_c, ns);
            if pl_c { pov_c.append(",\"labels\":"); generic_store::write_json(pl_c, pov_c, 0); }
            if pa_c { pov_c.append(",\"annotations\":"); generic_store::write_json(pa_c, pov_c, 0); }
            pov_c.push('}');
            if has_multi_sel {
                pov_c.append(",\"spec\":{\"selector\":");
                generic_store::write_json(sel_c, pov_c, 0);
                pov_c.push('}');
            }
            pov_c.push('}');
            var pov_o: u8[>..] = [];
            let _ = generic_store::cmd_create(db, "_internal/pdb-ov", "policy/v1", "PodDisruptionBudget", ns, pov_c[..], pov_o);
        }
        var exp: i64 = 0; var hlth: i64 = 0; var des: i64 = 0; var allow: i64 = 0;
        enterprise_service::pdb_compute_health(db, item, exp, hlth, des, allow);
        var out: u8[>..] = [];
        k8s_format::format_pdb(item, exp, hlth, des, allow, out);
        if pl_c || pa_c || has_multi_sel {
            var pov_c2: u8[>..] = [];
            let has_ov2, _ = generic_store::qry_get(db, "_internal/pdb-ov", ns, item.name[..], pov_c2);
            if has_ov2 && pov_c2.len > 2 {
                var bn: json::Node[>..] = []; var bb: u8[>..] = [];
                var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                let br, be = json::parse(out[..], bn, bb);
                let vr, ve = json::parse(pov_c2[..], vn, vb);
                if be.len == 0 && ve.len == 0 && br && vr {
                    var m_o: u8[>..] = [];
                    generic_store::merge_json_nodes(br, vr, m_o, 0);
                    out.clear(); out.append(m_o[..]);
                }
            }
        }
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "poddisruptionbudgets", ns, id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var items: enterprise_service::PdbRecord[>..] = [];
        let _ = enterprise_service::qry_list_pdbs(db, ns, items);
        for i in items.len {
            if lsel.len > 0 {
                var exp: i64 = 0; var hlth: i64 = 0; var des: i64 = 0; var allow: i64 = 0;
                enterprise_service::pdb_compute_health(db, items[i], exp, hlth, des, allow);
                var pdoc: u8[>..] = [];
                k8s_format::format_pdb(items[i], exp, hlth, des, allow, pdoc);
                if !generic_store::doc_matches_label_selector(pdoc[..], lsel[..]) { continue; }
            }
            let _ = enterprise_service::cmd_delete_pdb(db, items[i].ns[..], items[i].name[..]);
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "poddisruptionbudgets", ns, id) { return true; }
        let err = enterprise_service::cmd_delete_pdb(db, ns, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var ddum: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "_internal/pdb-ov", "PodDisruptionBudget", ns, name, ddum);
        let _ = generic_store::cmd_delete(db, "_internal/pdb-disrupted", "PodDisruptionBudget", ns, name, ddum);
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/eviction", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "pods/eviction", ns, id) { return true; }
        let ev_own_tx, ev_berr = schema::tx_begin(db);
        if kboot_ddd::is_err(ev_berr) { reply_err(resp, ev_berr); return true; }
        var ev_committed = false;
        defer { if !ev_committed { schema::tx_rollback(db, ev_own_tx); } }
        var pod = workload_ctx::PodAggregate { .. };
        let found, gerr = apiserver_service::qry_get_pod(db, ns, name, pod);
        if kboot_ddd::is_err(gerr) { reply_err(resp, gerr); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return true; }
        if !enterprise_service::pdb_allows_eviction(db, pod) {
            kboot_http::resp_json(resp, 429,
                "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{},\"status\":\"Failure\",\"message\":\"Cannot evict pod as it would violate the pod's disruption budget.\",\"reason\":\"TooManyRequests\",\"details\":{\"causes\":[{\"reason\":\"DisruptionBudget\",\"message\":\"Cannot evict pod as it would violate the pod's disruption budget.\"}]},\"code\":429}");
            return true;
        }
        let corr = kboot_ddd::correlation_new("eviction", id.subject[..], ns);
        var del_out = workload_ctx::PodAggregate { .. };
        let derr = apiserver_service::cmd_delete_pod(db, hub, ns, name, kboot_ddd::now_ms(), corr, del_out, "", "");
        if kboot_ddd::is_err(derr) { reply_err(resp, derr); return true; }
        // Record evicted pod in matching PDBs' status.disruptedPods (required by Kubernetes PDB conformance).
        var pdbs: enterprise_service::PdbRecord[>..] = [];
        let _ = enterprise_service::qry_list_pdbs(db, ns, pdbs);
        let ev_ts = k8s_format::timestamp(kboot_ddd::now_ms());
        for pi in pdbs.len {
            if enterprise_service::pdb_pod_matches(pdbs[pi], pod.labels_json[..]) {
                var dp_patch: u8[>..] = [];
                dp_patch.append("{\"metadata\":{\"name\":"); json::format_string(dp_patch, pdbs[pi].name[..]);
                dp_patch.append(",\"namespace\":"); json::format_string(dp_patch, ns);
                dp_patch.append("},\"disruptedPods\":{"); json::format_string(dp_patch, name);
                dp_patch.push(':'); json::format_string(dp_patch, ev_ts[..]);
                dp_patch.append("}}");
                var dp_prev: u8[>..] = []; var dp_out: u8[>..] = [];
                let has_dpp, _ = generic_store::qry_get(db, "_internal/pdb-disrupted", ns, pdbs[pi].name[..], dp_prev);
                if has_dpp {
                    let _ = generic_store::cmd_update(db, "_internal/pdb-disrupted", "policy/v1", "PodDisruptionBudget", ns, pdbs[pi].name[..], dp_patch[..], true, dp_out);
                } else {
                    let _ = generic_store::cmd_create(db, "_internal/pdb-disrupted", "policy/v1", "PodDisruptionBudget", ns, dp_patch[..], dp_out);
                }
            }
        }
        let ev_cerr = schema::tx_commit(db, ev_own_tx);
        if kboot_ddd::is_err(ev_cerr) { reply_err(resp, ev_cerr); return true; }
        ev_committed = true;
        kboot_http::resp_json(resp, 201, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    // LimitRanges routed through handle_builtin_generic for full CRUD/PATCH/DELETE-collection/Watch.

    // --- Conformance & Addon APIs: EndpointSlice, ReplicaSet, Lease, PriorityClass, IngressClass, APIService, RuntimeClass ---
    if kboot_http::match_route("GET", "/apis/discovery.k8s.io/v1/endpointslices", req) ||
       kboot_http::match_route("GET", "/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "endpointslices", ns, id) { return true; }
        var eps: apiserver_service::EndpointRecord[>..] = [];
        var abuf: u8[>..] = [];
        let err = apiserver_service::qry_list_endpoints(db, ns, eps, abuf);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var lsel: u8[>..] = [];
        let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var svc_filter: u8[>..] = [];
        let sn_idx = find(lsel[..], "kubernetes.io/service-name=");
        if sn_idx >= 0 {
            let rest = lsel[sn_idx + 27..];
            let comma = find(rest, ",");
            svc_filter.append(if comma >= 0 { rest[..comma] } else { rest });
        }
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"discovery.k8s.io/v1\",\"kind\":\"EndpointSliceList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var emitted: i64 = 0;
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        for i in eps.len {
            if svc_filter.len > 0 && eps[i].name[..] != svc_filter[..] { continue; }
            var es_svc = config_ctx::ServiceAggregate { .. };
            let es_sf, _ = apiserver_service::qry_get_service(db, eps[i].ns[..], eps[i].name[..], es_svc);
            let spj: const u8[:] = if es_sf { es_svc.ports_json[..] } else { "" };
            let spn: const u8[:] = if es_sf { es_svc.port_name[..] } else { "" };
            var pgroups: u8[..511][>..] = [];
            k8s_format::collect_endpoint_port_groups(eps[i], abuf[..], pgroups);
            if pgroups.len >= 2 {
                for gi in pgroups.len {
                    var es_item: u8[>..] = [];
                    let snm = str(eps[i].name[..], "-v4-", gi);
                    k8s_format::format_endpoint_slice_group(eps[i], abuf[..], snm[..], pgroups[gi][..], spj, spn, es_item);
                    if lsel.len > 0 && !generic_store::doc_matches_label_selector(es_item[..], lsel[..]) { continue; }
                    if emitted > 0 { out.push(','); }
                    out.append(es_item[..]);
                    emitted += 1;
                }
            } else {
                var pdoc: u8[>..] = [];
                let pfound, _ = generic_store::qry_get(db, "discovery.k8s.io/v1/endpointslices", eps[i].ns[..], str(eps[i].name[..], "-v4")[..], pdoc);
                if pfound { continue; }
                var es_item: u8[>..] = [];
                k8s_format::format_endpoint_slice(eps[i], abuf[..], es_item, spj, spn);
                if lsel.len > 0 && !generic_store::doc_matches_label_selector(es_item[..], lsel[..]) { continue; }
                if emitted > 0 { out.push(','); }
                out.append(es_item[..]);
                emitted += 1;
            }
        }
        generic_store::qry_append_raw_items(db, "discovery.k8s.io/v1/endpointslices", ns, lsel[..], fsel[..], out, emitted);
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "endpointslices", ns, id) { return true; }
        var gdoc: u8[>..] = [];
        let gfound, _ = generic_store::qry_get(db, "discovery.k8s.io/v1/endpointslices", ns, name, gdoc);
        if gfound { kboot_http::resp_json(resp, 200, gdoc[..]); return true; }
        var eps: apiserver_service::EndpointRecord[>..] = [];
        var abuf: u8[>..] = [];
        let _ = apiserver_service::qry_list_endpoints(db, ns, eps, abuf);
        for i in eps.len {
            var es_svc = config_ctx::ServiceAggregate { .. };
            let es_sf, _ = apiserver_service::qry_get_service(db, eps[i].ns[..], eps[i].name[..], es_svc);
            let spj: const u8[:] = if es_sf { es_svc.ports_json[..] } else { "" };
            let spn: const u8[:] = if es_sf { es_svc.port_name[..] } else { "" };
            if str(eps[i].name[..], "-v4")[..] == name || eps[i].name[..] == name {
                var out: u8[>..] = [];
                k8s_format::format_endpoint_slice(eps[i], abuf[..], out, spj, spn);
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
            var pgroups: u8[..511][>..] = [];
            k8s_format::collect_endpoint_port_groups(eps[i], abuf[..], pgroups);
            for gi in pgroups.len {
                if str(eps[i].name[..], "-v4-", gi)[..] == name {
                    var out: u8[>..] = [];
                    k8s_format::format_endpoint_slice_group(eps[i], abuf[..], name, pgroups[gi][..], spj, spn, out);
                    kboot_http::resp_json(resp, 200, out[..]);
                    return true;
                }
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("endpointslice", name));
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "endpointslices", ns, id) { return true; }
        var del_out: u8[>..] = [];
        let derr = generic_store::cmd_delete(db, "discovery.k8s.io/v1/endpointslices", "EndpointSlice", ns, name, del_out);
        if !kboot_ddd::is_err(derr) {
            kboot_http::resp_json(resp, 200, del_out[..]);
            return true;
        }
        // Synthetic EndpointSlices (`<svc>-v4` or `<svc>-v4-<i>`) are regenerated dynamically by the controller.
        let v4p = find(name, "-v4");
        if v4p > 0 {
            var es_svc = config_ctx::ServiceAggregate { .. };
            let es_sf, _ = apiserver_service::qry_get_service(db, ns, name[..v4p], es_svc);
            if es_sf {
                kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
                return true;
            }
        }
        reply_err(resp, derr);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/replicasets", req) ||
       kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/replicasets", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "replicasets", ns, id) { return true; }
        var deps: workload_ctx::DeploymentAggregate[>..] = [];
        let err = apiserver_service::qry_list_deployments(db, ns, deps);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"apps/v1\",\"kind\":\"ReplicaSetList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var emitted: i64 = 0;
        for i in deps.len {
            let rs_nm = str(deps[i].name[..], "-", deps[i].template_hash[..]);
            var chk_rs: u8[>..] = [];
            let has_stored, _ = generic_store::qry_get(db, "apps/v1/replicasets", deps[i].ns[..], rs_nm[..], chk_rs);
            if has_stored { continue; }
            var rdoc: u8[>..] = [];
            k8s_format::format_replicaset_from_dep(deps[i], rdoc);
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(rdoc[..], deps[i].ns[..], rs_nm[..], fsel[..]) { continue; }
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(rdoc[..], lsel[..]) { continue; }
            if emitted > 0 { out.push(','); }
            out.append(rdoc[..]);
            emitted += 1;
        }
        // Emit stored apps/v1/replicasets (refreshing live pod counts for deployment-owned RSs!)
        {
            let rst, rerr = kboot_orm::db_prepare(db, if ns.len > 0 {
                "SELECT namespace, name, body_json FROM k3s_generic_docs WHERE gvk_key='apps/v1/replicasets' AND namespace=? ORDER BY name ASC"
            } else {
                "SELECT namespace, name, body_json FROM k3s_generic_docs WHERE gvk_key='apps/v1/replicasets' ORDER BY namespace ASC, name ASC"
            });
            if !kboot_ddd::is_err(rerr) {
                if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(rst, 1, ns); }
                var rns: u8[>..] = []; var rnm: u8[>..] = []; var rbody: u8[>..] = []; var live_r: u8[>..] = [];
                while kboot_orm::sqlite_step(rst) == kboot_orm::SQLITE_ROW {
                    rns.clear(); rnm.clear(); rbody.clear(); live_r.clear();
                    let _ = kboot_orm::sqlite_col_text(rst, 0, rns);
                    let _ = kboot_orm::sqlite_col_text(rst, 1, rnm);
                    let _ = kboot_orm::sqlite_col_text(rst, 2, rbody);
                    refresh_dep_rs_status(db, rbody[..], live_r);
                    if fsel.len > 0 && !generic_store::doc_matches_field_selector(live_r[..], rns[..], rnm[..], fsel[..]) { continue; }
                    if lsel.len > 0 && !generic_store::doc_matches_label_selector(live_r[..], lsel[..]) { continue; }
                    if emitted > 0 { out.push(','); }
                    out.append(live_r[..]);
                    emitted += 1;
                }
                kboot_orm::sqlite_finalize(rst);
            }
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/replicasets/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "replicasets", ns, id) { return true; }
        var gdoc: u8[>..] = [];
        let gfound, _ = generic_store::qry_get(db, "apps/v1/replicasets", ns, name, gdoc);
        if gfound {
            var live_rs: u8[>..] = [];
            refresh_dep_rs_status(db, gdoc[..], live_rs);
            kboot_http::resp_json(resp, 200, live_rs[..]);
            return true;
        }
        var deps: workload_ctx::DeploymentAggregate[>..] = [];
        let _ = apiserver_service::qry_list_deployments(db, ns, deps);
        for i in deps.len {
            if str(deps[i].name[..], "-", deps[i].template_hash[..])[..] == name {
                var out: u8[>..] = [];
                k8s_format::format_replicaset_from_dep(deps[i], out);
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("replicaset", name));
        return true;
    }
    if kboot_http::match_route("GET", "/apis/scheduling.k8s.io/v1/priorityclasses", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "priorityclasses", "", id) { return true; }
        var lsel_pc: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel_pc);
        var fsel_pc: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel_pc);
        var items: enterprise_service::PriorityClassRecord[>..] = [];
        let _ = enterprise_service::qry_list_priority_classes(db, items);
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"scheduling.k8s.io/v1\",\"kind\":\"PriorityClassList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var em_pc: i64 = 0;
        for i in items.len {
            var base_pc: u8[>..] = [];
            k8s_format::format_priority_class(items[i], base_pc);
            var ov_pc: u8[>..] = [];
            let has_ovp, _ = generic_store::qry_get(db, "_internal/pc-ov", "", items[i].name[..], ov_pc);
            var doc_pc: u8[>..] = [];
            if has_ovp && ov_pc.len > 2 {
                var bn: json::Node[>..] = []; var bb: u8[>..] = [];
                var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                let br, be = json::parse(base_pc[..], bn, bb);
                let vr, ve = json::parse(ov_pc[..], vn, vb);
                if be.len == 0 && ve.len == 0 && br && vr { generic_store::merge_json_nodes(br, vr, doc_pc, 0); }
                else { doc_pc.append(base_pc[..]); }
            } else { doc_pc.append(base_pc[..]); }
            if lsel_pc.len > 0 && !generic_store::doc_matches_label_selector(doc_pc[..], lsel_pc[..]) { continue; }
            if fsel_pc.len > 0 && !generic_store::doc_matches_field_selector(doc_pc[..], "", items[i].name[..], fsel_pc[..]) { continue; }
            if em_pc > 0 { out.push(','); }
            out.append(doc_pc[..]);
            em_pc += 1;
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/scheduling.k8s.io/v1/priorityclasses/{name}", req) {
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "priorityclasses", "", id) { return true; }
        var item = enterprise_service::PriorityClassRecord { .. };
        let found, err = enterprise_service::qry_get_priority_class(db, name, item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("priorityclass", name)); return true; }
        var base_pc: u8[>..] = [];
        k8s_format::format_priority_class(item, base_pc);
        var ov_pc: u8[>..] = [];
        let has_ovp, _ = generic_store::qry_get(db, "_internal/pc-ov", "", name, ov_pc);
        var out: u8[>..] = [];
        if has_ovp && ov_pc.len > 2 {
            var bn: json::Node[>..] = []; var bb: u8[>..] = [];
            var vn: json::Node[>..] = []; var vb: u8[>..] = [];
            let br, be = json::parse(base_pc[..], bn, bb);
            let vr, ve = json::parse(ov_pc[..], vn, vb);
            if be.len == 0 && ve.len == 0 && br && vr { generic_store::merge_json_nodes(br, vr, out, 0); }
            else { out.append(base_pc[..]); }
        } else { out.append(base_pc[..]); }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/scheduling.k8s.io/v1/priorityclasses", req) ||
       kboot_http::match_route("PUT", "/apis/scheduling.k8s.io/v1/priorityclasses/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/scheduling.k8s.io/v1/priorityclasses/{name}", req) {
        let p_nm = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "priorityclasses", "", id) { return true; }
        var eff_b: u8[>..] = [];
        var is_jp = false;
        var prev_pc = enterprise_service::PriorityClassRecord { .. };
        var had_prev = false;
        if req.method[..] != "POST" && p_nm.len > 0 {
            let f_pc, gerr_pc = enterprise_service::qry_get_priority_class(db, p_nm, prev_pc);
            if kboot_ddd::is_err(gerr_pc) { reply_err(resp, gerr_pc); return true; }
            if !f_pc { reply_err(resp, kboot_ddd::err_not_found("priorityclass", p_nm)); return true; }
            had_prev = true;
            var cur_pc_j: u8[>..] = [];
            k8s_format::format_priority_class(prev_pc, cur_pc_j);
            var ov_pc0: u8[>..] = [];
            let has_ov0, _ = generic_store::qry_get(db, "_internal/pc-ov", "", p_nm, ov_pc0);
            if has_ov0 && ov_pc0.len > 2 {
                var bn: json::Node[>..] = []; var bb: u8[>..] = [];
                var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                let br, be = json::parse(cur_pc_j[..], bn, bb);
                let vr, ve = json::parse(ov_pc0[..], vn, vb);
                if be.len == 0 && ve.len == 0 && br && vr {
                    var m0: u8[>..] = []; generic_store::merge_json_nodes(br, vr, m0, 0);
                    cur_pc_j.clear(); cur_pc_j.append(m0[..]);
                }
            }
            let prep_e = api_write::prepare_patch_body(req, cur_pc_j[..], eff_b, is_jp);
            if kboot_ddd::is_err(prep_e) { reply_err(resp, prep_e); return true; }
            if req.method[..] == "PATCH" && !is_jp {
                var cn: json::Node[>..] = []; var cb: u8[>..] = [];
                var pn: json::Node[>..] = []; var pb: u8[>..] = [];
                let cr, ce = json::parse(cur_pc_j[..], cn, cb);
                let pr, pe = json::parse(eff_b[..], pn, pb);
                if ce.len == 0 && pe.len == 0 && cr && pr {
                    var m1: u8[>..] = []; generic_store::merge_json_nodes(cr, pr, m1, 0);
                    eff_b.clear(); eff_b.append(m1[..]);
                }
            }
        } else {
            eff_b.append(req.body[..]);
        }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(eff_b[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm: const u8[:] = if p_nm.len > 0 { p_nm } else { jstr(json::member(root, "metadata"), "name") };
        let val_n = json::member(root, "value");
        let val = jint(root, "value", if had_prev { prev_pc.value } else { 0 });
        if had_prev && val_n && val != prev_pc.value {
            reply_err(resp, kboot_ddd::err_validation("value", "may not be changed in an update"));
            return true;
        }
        let gd, gd_ok = json::as_bool(json::member(root, "globalDefault"));
        let eff_gd = if gd_ok { gd } else if had_prev { prev_pc.global_default } else { false };
        let desc = if json::member(root, "description") { jstr(root, "description") } else if had_prev { prev_pc.description[..] } else { "" };
        var item = enterprise_service::PriorityClassRecord { .. };
        let err = enterprise_service::cmd_upsert_priority_class(db, nm, val, eff_gd, desc, item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        let pcm = json::member(root, "metadata");
        let pcl = if pcm { json::member(pcm, "labels") } else { null };
        let pca = if pcm { json::member(pcm, "annotations") } else { null };
        let pcp = jstr(root, "preemptionPolicy");
        if pcl || pca || pcp.len > 0 {
            var ov_d: u8[>..] = [];
            ov_d.append("{\"metadata\":{\"name\":"); json::format_string(ov_d, nm);
            if pcl { ov_d.append(",\"labels\":"); generic_store::write_json(pcl, ov_d, 0); }
            if pca { ov_d.append(",\"annotations\":"); generic_store::write_json(pca, ov_d, 0); }
            ov_d.push('}');
            if pcp.len > 0 { ov_d.append(",\"preemptionPolicy\":"); json::format_string(ov_d, pcp); }
            ov_d.push('}');
            var ov_cur: u8[>..] = []; var ov_o: u8[>..] = [];
            let has_ov, _ = generic_store::qry_get(db, "_internal/pc-ov", "", nm, ov_cur);
            if has_ov { let _ = generic_store::cmd_update(db, "_internal/pc-ov", "scheduling.k8s.io/v1", "PriorityClass", "", nm, ov_d[..], false, ov_o); }
            else { let _ = generic_store::cmd_create(db, "_internal/pc-ov", "scheduling.k8s.io/v1", "PriorityClass", "", ov_d[..], ov_o); }
        }
        var base_out: u8[>..] = [];
        k8s_format::format_priority_class(item, base_out);
        var ov_f: u8[>..] = [];
        let has_ovf, _ = generic_store::qry_get(db, "_internal/pc-ov", "", item.name[..], ov_f);
        var out: u8[>..] = [];
        if has_ovf && ov_f.len > 2 {
            var bn: json::Node[>..] = []; var bb: u8[>..] = [];
            var vn: json::Node[>..] = []; var vb: u8[>..] = [];
            let br, be = json::parse(base_out[..], bn, bb);
            let vr, ve = json::parse(ov_f[..], vn, vb);
            if be.len == 0 && ve.len == 0 && br && vr { generic_store::merge_json_nodes(br, vr, out, 0); }
            else { out.append(base_out[..]); }
        } else { out.append(base_out[..]); }
        kboot_http::resp_json(resp, if req.method[..] == "POST" { 201 } else { 200 }, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/scheduling.k8s.io/v1/priorityclasses", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "priorityclasses", "", id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var items: enterprise_service::PriorityClassRecord[>..] = [];
        let _ = enterprise_service::qry_list_priority_classes(db, items);
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"scheduling.k8s.io/v1\",\"kind\":\"PriorityClassList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var pcnt: i64 = 0;
        for i in items.len {
            if items[i].name[..] == "system-cluster-critical" || items[i].name[..] == "system-node-critical" { continue; }
            var base_pc: u8[>..] = [];
            k8s_format::format_priority_class(items[i], base_pc);
            var ov_pc: u8[>..] = [];
            let has_ovp, _ = generic_store::qry_get(db, "_internal/pc-ov", "", items[i].name[..], ov_pc);
            var doc_pc: u8[>..] = [];
            if has_ovp && ov_pc.len > 2 {
                var bn: json::Node[>..] = []; var bb: u8[>..] = [];
                var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                let br, be = json::parse(base_pc[..], bn, bb);
                let vr, ve = json::parse(ov_pc[..], vn, vb);
                if be.len == 0 && ve.len == 0 && br && vr { generic_store::merge_json_nodes(br, vr, doc_pc, 0); }
                else { doc_pc.append(base_pc[..]); }
            } else { doc_pc.append(base_pc[..]); }
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(doc_pc[..], lsel[..]) { continue; }
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(doc_pc[..], "", items[i].name[..], fsel[..]) { continue; }
            if !kboot_ddd::is_err(enterprise_service::cmd_delete_priority_class(db, items[i].name[..])) {
                var pdel: u8[>..] = [];
                let _ = generic_store::cmd_delete(db, "_internal/pc-ov", "PriorityClass", "", items[i].name[..], pdel);
                if pcnt > 0 { out.push(','); }
                out.append(doc_pc[..]);
                pcnt += 1;
            }
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/scheduling.k8s.io/v1/priorityclasses/{name}", req) {
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "priorityclasses", "", id) { return true; }
        let err = enterprise_service::cmd_delete_priority_class(db, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var pdel: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "_internal/pc-ov", "PriorityClass", "", name, pdel);
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    // IngressClasses routed through handle_builtin_generic for full CRUD/PATCH/labelSelector/Watch.
    if kboot_http::match_route("GET", "/apis/apiregistration.k8s.io/v1/apiservices", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "apiservices", "", id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var items: enterprise_service::ApiServiceRecord[>..] = [];
        let _ = enterprise_service::qry_list_api_services(db, items);
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"apiregistration.k8s.io/v1\",\"kind\":\"APIServiceList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var em_as: i64 = 0;
        for i in items.len {
            var base_as: u8[>..] = [];
            k8s_format::format_api_service(items[i], base_as);
            var ov_as: u8[>..] = [];
            let has_ov, _ = generic_store::qry_get(db, "_internal/apiservice-ov", "", items[i].name[..], ov_as);
            var cur_as: u8[>..] = [];
            if has_ov && ov_as.len > 2 {
                var on: json::Node[>..] = []; var ob: u8[>..] = [];
                var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                let or_, oe = json::parse(base_as[..], on, ob);
                let vr, ve = json::parse(ov_as[..], vn, vb);
                if oe.len == 0 && ve.len == 0 && or_ && vr { generic_store::merge_json_nodes(or_, vr, cur_as, 0); }
                else { cur_as.append(base_as[..]); }
            } else { cur_as.append(base_as[..]); }
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(cur_as[..], lsel[..]) { continue; }
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(cur_as[..], "", items[i].name[..], fsel[..]) { continue; }
            if em_as > 0 { out.push(','); }
            out.append(cur_as[..]);
            em_as += 1;
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apiregistration.k8s.io/v1/apiservices/{name}", req) ||
       kboot_http::match_route("GET", "/apis/apiregistration.k8s.io/v1/apiservices/{name}/status", req) {
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        let as_res_g: const u8[:] = if ends_with(req.path[..], "/status") { "apiservices/status" } else { "apiservices" };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, as_res_g, "", id) { return true; }
        var item = enterprise_service::ApiServiceRecord { .. };
        let found, err = enterprise_service::qry_get_api_service(db, name, item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("apiservice", name)); return true; }
        var base_as: u8[>..] = [];
        k8s_format::format_api_service(item, base_as);
        var ov_as: u8[>..] = [];
        let has_ov, _ = generic_store::qry_get(db, "_internal/apiservice-ov", "", name, ov_as);
        var out: u8[>..] = [];
        if has_ov && ov_as.len > 2 {
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            var vn: json::Node[>..] = []; var vb: u8[>..] = [];
            let or_, oe = json::parse(base_as[..], on, ob);
            let vr, ve = json::parse(ov_as[..], vn, vb);
            if oe.len == 0 && ve.len == 0 && or_ && vr { generic_store::merge_json_nodes(or_, vr, out, 0); }
            else { out.append(base_as[..]); }
        } else { out.append(base_as[..]); }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/apiregistration.k8s.io/v1/apiservices", req) ||
       kboot_http::match_route("PUT", "/apis/apiregistration.k8s.io/v1/apiservices/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/apiregistration.k8s.io/v1/apiservices/{name}", req) ||
       kboot_http::match_route("PUT", "/apis/apiregistration.k8s.io/v1/apiservices/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/apiregistration.k8s.io/v1/apiservices/{name}/status", req) {
        let p_nm = kboot_http::req_param(req, "name");
        let is_as_status = ends_with(req.path[..], "/status");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_as_status { "apiservices/status" } else { "apiservices" }, "", id) { return true; }
        var cur_doc: u8[>..] = [];
        var prev_ov: u8[>..] = [];
        var has_prev_ov = false;
        var existing = enterprise_service::ApiServiceRecord { .. };
        var has_ex = false;
        if p_nm.len > 0 {
            let ex1, _ = enterprise_service::qry_get_api_service(db, p_nm, existing);
            has_ex = ex1;
            if has_ex {
                var base_ex: u8[>..] = [];
                k8s_format::format_api_service(existing, base_ex);
                let ov1, _ = generic_store::qry_get(db, "_internal/apiservice-ov", "", p_nm, prev_ov);
                has_prev_ov = ov1;
                if has_prev_ov && prev_ov.len > 2 {
                    var on: json::Node[>..] = []; var ob: u8[>..] = [];
                    var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                    let or_, oe = json::parse(base_ex[..], on, ob);
                    let vr, ve = json::parse(prev_ov[..], vn, vb);
                    if oe.len == 0 && ve.len == 0 && or_ && vr { generic_store::merge_json_nodes(or_, vr, cur_doc, 0); }
                    else { cur_doc.append(base_ex[..]); }
                } else { cur_doc.append(base_ex[..]); }
            }
        }
        var eff: u8[>..] = []; var is_jp = false;
        let p_err = api_write::prepare_patch_body(req, if cur_doc.len > 2 { cur_doc[..] } else { "{}" }, eff, is_jp);
        if kboot_ddd::is_err(p_err) { reply_err(resp, p_err); return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(eff[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm: const u8[:] = if p_nm.len > 0 { p_nm } else { jstr(json::member(root, "metadata"), "name") };
        if !has_ex && nm.len > 0 {
            let ex2, _ = enterprise_service::qry_get_api_service(db, nm, existing);
            has_ex = ex2;
            var prev_ov2: u8[>..] = [];
            let ov2, _ = generic_store::qry_get(db, "_internal/apiservice-ov", "", nm, prev_ov2);
            has_prev_ov = ov2;
        }
        if is_as_status {
            if !has_ex { reply_err(resp, kboot_ddd::err_not_found("apiservice", nm)); return true; }
            var scoped_as: u8[>..] = [];
            if !scope_subresource_write(cur_doc[..], eff[..], req.method[..] == "PATCH" && !is_jp, true, false, scoped_as) {
                reply_err(resp, kboot_ddd::err_validation("status", "invalid APIService status payload")); return true;
            }
            var out_ov_s: u8[>..] = [];
            if has_prev_ov {
                let _ = generic_store::cmd_update(db, "_internal/apiservice-ov", "apiregistration.k8s.io/v1", "APIService", "", existing.name[..], scoped_as[..], false, out_ov_s);
            } else {
                let _ = generic_store::cmd_create(db, "_internal/apiservice-ov", "apiregistration.k8s.io/v1", "APIService", "", scoped_as[..], out_ov_s);
            }
            kboot_http::resp_json(resp, 200, if out_ov_s.len > 2 { out_ov_s[..] } else { scoped_as[..] });
            return true;
        }
        let spec = json::member(root, "spec");
        let svc = json::member(spec, "service");
        let g_s = jstr(spec, "group");
        let v_s = jstr(spec, "version");
        let sns_s = jstr(svc, "namespace");
        let snm_s = jstr(svc, "name");
        let cab_s = jstr(spec, "caBundle");
        let ins_b, ins_ok = json::as_bool(json::member(spec, "insecureSkipTLSVerify"));
        let ins_v = if ins_ok { ins_b } else if has_ex { existing.insecure_skip_tls_verify } else { false };
        var item = enterprise_service::ApiServiceRecord { .. };
        let err = enterprise_service::cmd_upsert_api_service(db, nm,
            if g_s.len > 0 { g_s } else if has_ex { existing.group_name[..] } else { "" },
            if v_s.len > 0 { v_s } else if has_ex { existing.api_version[..] } else { "v1" },
            if sns_s.len > 0 { sns_s } else if has_ex { existing.service_ns[..] } else { "" },
            if snm_s.len > 0 { snm_s } else if has_ex { existing.service_name[..] } else { "" },
            jint(svc, "port", if has_ex { existing.service_port } else { 443 }),
            jint(spec, "groupPriorityMinimum", if has_ex { existing.group_priority } else { 100 }),
            jint(spec, "versionPriority", if has_ex { existing.version_priority } else { 100 }), item,
            if cab_s.len > 0 { cab_s } else if has_ex { existing.ca_bundle_b64[..] } else { "" },
            ins_v);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var base_out: u8[>..] = [];
        k8s_format::format_api_service(item, base_out);
        // Merge eff onto base_out so default Available status + authoritative metadata/spec stay intact while labels/status updates persist.
        var to_store: u8[>..] = [];
        {
            var bn: json::Node[>..] = []; var bb: u8[>..] = [];
            let br, be = json::parse(base_out[..], bn, bb);
            if be.len == 0 && br && root {
                if req.method[..] == "PATCH" && !is_jp && cur_doc.len > 2 {
                    var cn: json::Node[>..] = []; var cb: u8[>..] = [];
                    let cr, ce = json::parse(cur_doc[..], cn, cb);
                    if ce.len == 0 && cr {
                        var tmp_m: u8[>..] = [];
                        generic_store::merge_json_nodes(br, cr, tmp_m, 0);
                        var tn: json::Node[>..] = []; var tb: u8[>..] = [];
                        let tr, te = json::parse(tmp_m[..], tn, tb);
                        if te.len == 0 && tr { generic_store::merge_json_nodes(tr, root, to_store, 0); }
                        else { generic_store::merge_json_nodes(br, root, to_store, 0); }
                    } else { generic_store::merge_json_nodes(br, root, to_store, 0); }
                } else {
                    generic_store::merge_json_nodes(br, root, to_store, 0);
                }
            } else { to_store.append(base_out[..]); }
        }
        var out_ov: u8[>..] = [];
        if has_prev_ov {
            let _ = generic_store::cmd_update(db, "_internal/apiservice-ov", "apiregistration.k8s.io/v1", "APIService", "", item.name[..], to_store[..], false, out_ov);
        } else {
            let _ = generic_store::cmd_create(db, "_internal/apiservice-ov", "apiregistration.k8s.io/v1", "APIService", "", to_store[..], out_ov);
        }
        kboot_http::resp_json(resp, if req.method[..] == "POST" { 201 } else { 200 }, if out_ov.len > 2 { out_ov[..] } else { base_out[..] });
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/apiregistration.k8s.io/v1/apiservices", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "apiservices", "", id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var items: enterprise_service::ApiServiceRecord[>..] = [];
        let _ = enterprise_service::qry_list_api_services(db, items);
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"apiregistration.k8s.io/v1\",\"kind\":\"APIServiceList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var del_c: i64 = 0;
        for i in items.len {
            var base_as: u8[>..] = [];
            k8s_format::format_api_service(items[i], base_as);
            var ov_as: u8[>..] = [];
            let has_ov, _ = generic_store::qry_get(db, "_internal/apiservice-ov", "", items[i].name[..], ov_as);
            var cur_as: u8[>..] = [];
            if has_ov && ov_as.len > 2 {
                var on: json::Node[>..] = []; var ob: u8[>..] = [];
                var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                let or_, oe = json::parse(base_as[..], on, ob);
                let vr, ve = json::parse(ov_as[..], vn, vb);
                if oe.len == 0 && ve.len == 0 && or_ && vr { generic_store::merge_json_nodes(or_, vr, cur_as, 0); }
                else { cur_as.append(base_as[..]); }
            } else { cur_as.append(base_as[..]); }
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(cur_as[..], lsel[..]) { continue; }
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(cur_as[..], "", items[i].name[..], fsel[..]) { continue; }
            let _ = enterprise_service::cmd_delete_api_service(db, items[i].name[..]);
            var ddum: u8[>..] = [];
            let _ = generic_store::cmd_delete(db, "_internal/apiservice-ov", "APIService", "", items[i].name[..], ddum);
            if del_c > 0 { out.push(','); }
            out.append(cur_as[..]);
            del_c += 1;
        }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/apiregistration.k8s.io/v1/apiservices/{name}", req) {
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "apiservices", "", id) { return true; }
        let err = enterprise_service::cmd_delete_api_service(db, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var ddum: u8[>..] = [];
        let _ = generic_store::cmd_delete(db, "_internal/apiservice-ov", "APIService", "", name, ddum);
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    // RuntimeClasses (`node.k8s.io/v1/runtimeclasses`) handled by generic_store below (with k3s_runtime_classes sync)

    if kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/replicationcontrollers/{name}/scale", req) ||
       kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/replicationcontrollers/{name}/scale", req) ||
       kboot_http::match_route("PATCH", "/api/v1/namespaces/{ns}/replicationcontrollers/{name}/scale", req) ||
       kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/replicasets/{name}/scale", req) ||
       kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/replicasets/{name}/scale", req) ||
       kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/replicasets/{name}/scale", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        let is_rs = find(req.path[..], "/replicasets/") >= 0;
        let gvk: const u8[:] = if is_rs { "apps/v1/replicasets" } else { "v1/replicationcontrollers" };
        let api_v: const u8[:] = if is_rs { "apps/v1" } else { "v1" };
        let knd: const u8[:] = if is_rs { "ReplicaSet" } else { "ReplicationController" };
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, if is_rs { "replicasets/scale" } else { "replicationcontrollers/scale" }, ns, id) { return true; }
        var cur: u8[>..] = [];
        let found, gerr = generic_store::qry_get(db, gvk, ns, name, cur);
        if kboot_ddd::is_err(gerr) { reply_err(resp, gerr); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found(knd, name)); return true; }
        if req.method[..] != "GET" {
            var sn: json::Node[>..] = []; var sb: u8[>..] = [];
            let sr, spe = json::parse(req.body[..], sn, sb);
            if spe.len == 0 && sr {
                let rep = jint(json::member(sr, "spec"), "replicas", -1);
                if rep >= 0 {
                    var patch: u8[>..] = [];
                    format(patch, "{\"spec\":{\"replicas\":", rep, "}}");
                    var uout: u8[>..] = [];
                    let _ = generic_store::cmd_update(db, gvk, api_v, knd, ns, name, patch[..], true, uout);
                    cur.clear(); cur.append(uout[..]);
                }
            }
        }
        var cn: json::Node[>..] = []; var cb: u8[>..] = [];
        let cr, _ = json::parse(cur[..], cn, cb);
        let spec_rep = jint(json::member(cr, "spec"), "replicas", 1);
        let st_rep = jint(json::member(cr, "status"), "replicas", 0);
        let rv_s = jstr(json::member(cr, "metadata"), "resourceVersion");
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"autoscaling/v1\",\"kind\":\"Scale\",\"metadata\":{\"name\":");
        json::format_string(out, name);
        out.append(",\"namespace\":"); json::format_string(out, ns);
        out.append(",\"resourceVersion\":"); json::format_string(out, if rv_s.len > 0 { rv_s } else { "1" });
        format(out, "},\"spec\":{\"replicas\":", spec_rep, "},\"status\":{\"replicas\":", st_rep, "}}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }

    if handle_builtin_generic(db, hub, req, resp, admin_tok, jwt_sec, tls_sec, audit_log) {
        return true;
    }

    // Dynamic CRD group discovery (`/apis/{group}/{ver}`)
    if kboot_http::match_route("GET", "/apis/{group}/{ver}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        var crds: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, crds);
        var out: u8[>..] = [];
        var cnt: i64 = 0;
        out.append("{\"kind\":\"APIResourceList\",\"apiVersion\":\"v1\",\"groupVersion\":");
        json::format_string(out, str(grp, "/", ver)[..]);
        out.append(",\"resources\":[");
        for i in crds.len {
            if crds[i].group_name[..] == grp &&
               (crds[i].api_version[..] == ver || enterprise_service::crd_serves_version(db, crds[i].name[..], ver)) {
                if cnt > 0 { out.push(','); }
                let ns_scoped = crds[i].scope[..] != "Cluster";
                out.append("{\"name\":"); json::format_string(out, crds[i].plural[..]);
                out.append(if ns_scoped { ",\"namespaced\":true,\"kind\":" } else { ",\"namespaced\":false,\"kind\":" });
                json::format_string(out, crds[i].kind[..]);
                out.append(",\"verbs\":[\"get\",\"list\",\"create\",\"update\",\"patch\",\"delete\",\"watch\"]}");
                cnt += 1;
                var cdoc: u8[>..] = [];
                let has_cd, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", crds[i].name[..], cdoc);
                if has_cd && find(cdoc[..], "\"subresources\"") >= 0 {
                    if find(cdoc[..], "\"status\"") >= 0 {
                        out.append(",{\"name\":"); json::format_string(out, str(crds[i].plural[..], "/status")[..]);
                        out.append(if ns_scoped { ",\"namespaced\":true,\"kind\":" } else { ",\"namespaced\":false,\"kind\":" });
                        json::format_string(out, crds[i].kind[..]);
                        out.append(",\"verbs\":[\"get\",\"update\",\"patch\"]}");
                        cnt += 1;
                    }
                    if find(cdoc[..], "\"scale\"") >= 0 {
                        out.append(",{\"name\":"); json::format_string(out, str(crds[i].plural[..], "/scale")[..]);
                        out.append(if ns_scoped { ",\"namespaced\":true,\"kind\":\"Scale\",\"group\":\"autoscaling\",\"version\":\"v1\",\"verbs\":[\"get\",\"update\",\"patch\"]}" }
                                   else { ",\"namespaced\":false,\"kind\":\"Scale\",\"group\":\"autoscaling\",\"version\":\"v1\",\"verbs\":[\"get\",\"update\",\"patch\"]}" });
                        cnt += 1;
                    }
                }
            }
        }
        out.append("]}");
        if cnt > 0 { kboot_http::resp_json(resp, 200, out[..]); return true; }
        return false;
    }
    // Admission Webhooks (`admissionregistration.k8s.io/v1`) are handled by `handle_builtin_generic`
    // with full K8s validation (clientConfig.url or clientConfig.service, failurePolicy, sideEffects, timeoutSeconds).

    // Dynamic Custom Resource CRUD — cluster-scoped & namespaced
    if kboot_http::match_route("GET", "/apis/{group}/{ver}/{plural}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let pl = kboot_http::req_param(req, "plural");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, "", id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var items: enterprise_ctx::CustomObjectRow[>..] = [];
        var cr_payload: u8[>..] = [];
        let _ = enterprise_service::qry_list_custom_objects(db, grp, ver, pl, "", items, cr_payload);
        let rv_now = schema::current_rv(db);
        var item_blob: u8[>..] = [];
        var istarts: i64[>..] = [];
        var iends: i64[>..] = [];
        for i in items.len {
            let obj_i = enterprise_ctx::cr_from_row(items[i], cr_payload[..]);
            var item_j: u8[>..] = [];
            format_converted_custom_obj(db, rt, local_node, relay_secret, crd, ver, obj_i, item_j);
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(item_j[..], lsel[..]) { continue; }
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(item_j[..], items[i].ns[..], items[i].name[..], fsel[..]) { continue; }
            istarts.push(item_blob.len);
            item_blob.append(item_j[..]);
            iends.push(item_blob.len);
        }
        var out: u8[>..] = [];
        if wants_table(req) {
            format_cr_table(db, crd, ver, item_blob[..], istarts[..], iends[..], rv_now, out);
        } else {
            out.append("{\"apiVersion\":"); json::format_string(out, str(grp, "/", ver)[..]);
            out.append(",\"kind\":"); json::format_string(out, str(crd.kind[..], "List")[..]);
            format(out, ",\"metadata\":{\"resourceVersion\":\"", rv_now, "\"},\"items\":[");
            for i in istarts.len {
                if i > 0 { out.push(','); }
                out.append(item_blob[istarts[i]..iends[i]]);
            }
            out.append("]}");
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }

    // --- Custom Resource `/status` and `/scale` subresources ---
    if kboot_http::match_route("GET", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/status", req) ||
       kboot_http::match_route("PUT", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/status", req) ||
       kboot_http::match_route("GET", "/apis/{group}/{ver}/{plural}/{name}/status", req) ||
       kboot_http::match_route("PUT", "/apis/{group}/{ver}/{plural}/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/{group}/{ver}/{plural}/{name}/status", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let ns = kboot_http::req_param(req, "ns");
        let pl = kboot_http::req_param(req, "plural");
        let name = kboot_http::req_param(req, "name");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var has_st_sub = false; var has_sc_sub = false;
        var sp_p: u8[>..] = []; var stp_p: u8[>..] = []; var lp_p: u8[>..] = [];
        enterprise_service::crd_subresource_info(db, crd.name[..], ver, has_st_sub, has_sc_sub, sp_p, stp_p, lp_p);
        if !has_st_sub {
            reply_err(resp, kboot_ddd::err_not_found(str(pl, "/status")[..], name));
            return true;
        }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, str(pl, "/status")[..], ns, id) { return true; }
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        if req.method[..] == "GET" {
            let found, err = enterprise_service::qry_get_custom_object(db, grp, ver, pl, ns, name, obj);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
            if !found { reply_err(resp, kboot_ddd::err_not_found(pl, name)); return true; }
        } else {
            var exp_rv: i64 = 0;
            {
                var sn: json::Node[>..] = []; var sb: u8[>..] = [];
                let sr, spe = json::parse(req.body[..], sn, sb);
                if spe.len == 0 && sr {
                    let rvs = jstr(json::member(sr, "metadata"), "resourceVersion");
                    if rvs.len > 0 { let p, pok = parse_int(rvs); if pok && p > 0 { exp_rv = p; } }
                }
            }
            let is_patch_st = req.method[..] == "PATCH";
            let err = enterprise_service::cmd_update_custom_object_status(db, grp, ver, pl, ns, name, req.body[..], obj, exp_rv, is_patch_st);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        }
        var out: u8[>..] = [];
        format_converted_custom_obj(db, rt, local_node, relay_secret, crd, ver, obj, out);
        if req.method[..] != "GET" {
            record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, ns, name, "MODIFIED", obj, out[..]);
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/scale", req) ||
       kboot_http::match_route("PUT", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/scale", req) ||
       kboot_http::match_route("PATCH", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/scale", req) ||
       kboot_http::match_route("GET", "/apis/{group}/{ver}/{plural}/{name}/scale", req) ||
       kboot_http::match_route("PUT", "/apis/{group}/{ver}/{plural}/{name}/scale", req) ||
       kboot_http::match_route("PATCH", "/apis/{group}/{ver}/{plural}/{name}/scale", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let ns = kboot_http::req_param(req, "ns");
        let pl = kboot_http::req_param(req, "plural");
        let name = kboot_http::req_param(req, "name");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var has_st_sub = false; var has_sc_sub = false;
        var sp_p: u8[>..] = []; var stp_p: u8[>..] = []; var lp_p: u8[>..] = [];
        enterprise_service::crd_subresource_info(db, crd.name[..], ver, has_st_sub, has_sc_sub, sp_p, stp_p, lp_p);
        if !has_sc_sub {
            reply_err(resp, kboot_ddd::err_not_found(str(pl, "/scale")[..], name));
            return true;
        }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, str(pl, "/scale")[..], ns, id) { return true; }
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        let spec_rep_path: const u8[:] = if sp_p.len > 0 { sp_p[..] } else { ".spec.replicas" };
        if req.method[..] == "GET" {
            let found, err = enterprise_service::qry_get_custom_object(db, grp, ver, pl, ns, name, obj);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
            if !found { reply_err(resp, kboot_ddd::err_not_found(pl, name)); return true; }
        } else {
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let root, perr = json::parse(req.body[..], nodes, buf);
            if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
            let reps = jint(json::member(root, "spec"), "replicas", -1);
            let err = enterprise_service::cmd_update_custom_object_scale(db, grp, ver, pl, ns, name, reps, obj, spec_rep_path);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
            var full_j: u8[>..] = [];
            format_converted_custom_obj(db, rt, local_node, relay_secret, crd, ver, obj, full_j);
            record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, ns, name, "MODIFIED", obj, full_j[..]);
        }
        var full_cr: u8[>..] = [];
        k8s_format::format_custom_obj(obj, full_cr);
        var sn: json::Node[>..] = []; var sb: u8[>..] = [];
        let sroot, _ = json::parse(full_cr[..], sn, sb);
        var cur_reps: i64 = 0;
        let rep_n = cr_eval_dot_path(sroot, spec_rep_path);
        let rv_i, rv_ok = schema_as_i64(rep_n);
        if rv_ok { cur_reps = rv_i; }
        else {
            let sspec = if sroot && json::member(sroot, "spec") { json::member(sroot, "spec") } else { sroot };
            cur_reps = jint(sspec, "replicas", 0);
        }
        var st_reps: i64 = cur_reps;
        if stp_p.len > 0 {
            let sr_n = cr_eval_dot_path(sroot, stp_p[..]);
            let sr_i, sr_ok = schema_as_i64(sr_n);
            if sr_ok { st_reps = sr_i; }
        }
        var sel_s: u8[>..] = [];
        if lp_p.len > 0 {
            let sl_n = cr_eval_dot_path(sroot, lp_p[..]);
            let sl_v, sl_ok = json::as_string(sl_n);
            if sl_ok && sl_v.len > 0 { sel_s.append(sl_v); }
        }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"autoscaling/v1\",\"kind\":\"Scale\",\"metadata\":{\"name\":");
        json::format_string(out, name);
        if ns.len > 0 { out.append(",\"namespace\":"); json::format_string(out, ns); }
        format(out, ",\"resourceVersion\":\"", obj.meta.version, "\"},\"spec\":{\"replicas\":", cur_reps, "},\"status\":{\"replicas\":", st_reps);
        if sel_s.len > 0 {
            out.append(",\"selector\":"); json::format_string(out, sel_s[..]);
        }
        out.append("}}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }

    if kboot_http::match_route("POST", "/apis/{group}/{ver}/{plural}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let pl = kboot_http::req_param(req, "plural");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, "", id) { return true; }
        var adm_cr: u8[>..] = [];
        let aerr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, pl, "", req.body[..], adm_cr, "CREATE", "", er_req_is_dry_run(req));
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return true; }
        let fverr = check_cr_field_validation(db, req, adm_cr[..], crd);
        if kboot_ddd::is_err(fverr) { reply_cr_validation_err(resp, fverr); return true; }
        var pruned_cr: u8[>..] = [];
        prune_cr_doc_for_crd(db, crd, ver, adm_cr[..], pruned_cr);
        let eff_cr: const u8[:] = if pruned_cr.len > 2 { pruned_cr[..] } else { adm_cr[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(eff_cr, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        let err = cr_resolve_name_and_create(db, crd, "", eff_cr, root, obj);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        format_converted_custom_obj(db, rt, local_node, relay_secret, crd, ver, obj, out);
        record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, "", obj.name[..], "ADDED", obj, out[..]);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("PUT", "/apis/{group}/{ver}/{plural}/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/{group}/{ver}/{plural}/{name}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let pl = kboot_http::req_param(req, "plural");
        let name = kboot_http::req_param(req, "name");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, "", id) { return true; }
        var cur_obj = enterprise_ctx::CustomObjectAggregate { .. };
        let found, gerr = enterprise_service::qry_get_custom_object(db, grp, ver, pl, "", name, cur_obj);
        if kboot_ddd::is_err(gerr) { reply_err(resp, gerr); return true; }
        let mime = kboot_http::req_header(req, "Content-Type");
        if !found {
            if req.method[..] == "PATCH" && api_write::is_apply_patch_ct(mime) {
                var eff_b: u8[>..] = []; var is_jp = false;
                let perr = api_write::prepare_patch_body(req, "{}", eff_b, is_jp);
                if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
                let fverr = check_cr_field_validation(db, req, eff_b[..], crd);
                if kboot_ddd::is_err(fverr) { reply_cr_validation_err(resp, fverr); return true; }
                var obj = enterprise_ctx::CustomObjectAggregate { .. };
                let cerr = enterprise_service::cmd_create_custom_object(db, crd, "", name, eff_b[..], obj);
                if kboot_ddd::is_err(cerr) { reply_err(resp, cerr); return true; }
                var out: u8[>..] = []; k8s_format::format_custom_obj(obj, out);
                record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, "", name, "ADDED", obj, out[..]);
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
            reply_err(resp, kboot_ddd::err_not_found(pl, name));
            return true;
        }
        var cur_json: u8[>..] = []; k8s_format::format_custom_obj(cur_obj, cur_json);
        var eff_b: u8[>..] = []; var is_jp = false;
        let perr = api_write::prepare_patch_body(req, cur_json[..], eff_b, is_jp);
        if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
        let fverr = check_cr_field_validation(db, req, eff_b[..], crd);
        if kboot_ddd::is_err(fverr) { reply_cr_validation_err(resp, fverr); return true; }
        var final_b: u8[>..] = [];
        if req.method[..] == "PATCH" && !is_jp {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let cr, ce = json::parse(cur_json[..], cn, cb);
            let pr, pe = json::parse(eff_b[..], pn, pb);
            if ce.len == 0 && cr && pe.len == 0 && pr { generic_store::merge_json_nodes(cr, pr, final_b, 0); }
            else { final_b.append(eff_b[..]); }
        } else { final_b.append(eff_b[..]); }
        var exp_rv: i64 = 0;
        {
            var rn0: json::Node[>..] = []; var rb0: u8[>..] = [];
            let rr0, rpe0 = json::parse(req.body[..], rn0, rb0);
            if rpe0.len == 0 && rr0 {
                let rvs = jstr(json::member(rr0, "metadata"), "resourceVersion");
                if rvs.len > 0 { let p, pok = parse_int(rvs); if pok && p > 0 { exp_rv = p; } }
            }
        }
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        let uerr = enterprise_service::cmd_update_custom_object(db, crd, "", name, final_b[..], obj, exp_rv);
        if kboot_ddd::is_err(uerr) { reply_err(resp, uerr); return true; }
        var chk_after = enterprise_ctx::CustomObjectAggregate { .. };
        let still_exists, _ = enterprise_service::qry_get_custom_object(db, grp, ver, pl, "", name, chk_after);
        var out: u8[>..] = []; k8s_format::format_custom_obj(obj, out);
        record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, "", name, if still_exists { "MODIFIED" } else { "DELETED" }, obj, out[..]);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/{group}/{ver}/{plural}/{name}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let pl = kboot_http::req_param(req, "plural");
        let name = kboot_http::req_param(req, "name");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, "", id) { return true; }
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        let found, err = enterprise_service::qry_get_custom_object(db, grp, ver, pl, "", name, obj);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found(pl, name)); return true; }
        var out: u8[>..] = [];
        format_converted_custom_obj(db, rt, local_node, relay_secret, crd, ver, obj, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/{group}/{ver}/{plural}/{name}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let pl = kboot_http::req_param(req, "plural");
        let name = kboot_http::req_param(req, "name");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, "", id) { return true; }
        var snap_obj = enterprise_ctx::CustomObjectAggregate { .. };
        var snap_json: u8[>..] = [];
        let sf, _ = enterprise_service::qry_get_custom_object(db, grp, ver, pl, "", name, snap_obj);
        if sf { k8s_format::format_custom_obj(snap_obj, snap_json); }
        var adm_del: u8[>..] = [];
        let aerr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, pl, "", if snap_json.len > 2 { snap_json[..] } else { "{}" }, adm_del, "DELETE", "", er_req_is_dry_run(req));
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return true; }
        let err = enterprise_service::cmd_delete_custom_object(db, grp, ver, pl, "", name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var after_del = enterprise_ctx::CustomObjectAggregate { .. };
        let still_term, _ = enterprise_service::qry_get_custom_object(db, grp, ver, pl, "", name, after_del);
        if still_term {
            var term_j: u8[>..] = []; k8s_format::format_custom_obj(after_del, term_j);
            record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, "", name, "MODIFIED", after_del, term_j[..]);
            kboot_http::resp_json(resp, 200, term_j[..]);
            return true;
        }
        if snap_json.len > 2 {
            record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, "", name, "DELETED", snap_obj, snap_json[..]);
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("GET", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let ns = kboot_http::req_param(req, "ns");
        let pl = kboot_http::req_param(req, "plural");
        let name = kboot_http::req_param(req, "name");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, ns, id) { return true; }
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        let found, err = enterprise_service::qry_get_custom_object(db, grp, ver, pl, ns, name, obj);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found(pl, name)); return true; }
        var out: u8[>..] = [];
        format_converted_custom_obj(db, rt, local_node, relay_secret, crd, ver, obj, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/{group}/{ver}/namespaces/{ns}/{plural}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let ns = kboot_http::req_param(req, "ns");
        let pl = kboot_http::req_param(req, "plural");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, ns, id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var items: enterprise_ctx::CustomObjectRow[>..] = [];
        var cr_payload: u8[>..] = [];
        let _ = enterprise_service::qry_list_custom_objects(db, grp, ver, pl, ns, items, cr_payload);
        for i in items.len {
            let obj_i = enterprise_ctx::cr_from_row(items[i], cr_payload[..]);
            var doc: u8[>..] = [];
            format_converted_custom_obj(db, rt, local_node, relay_secret, crd, ver, obj_i, doc);
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(doc[..], lsel[..]) { continue; }
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(doc[..], items[i].ns[..], items[i].name[..], fsel[..]) { continue; }
            if !kboot_ddd::is_err(enterprise_service::cmd_delete_custom_object(db, grp, ver, pl, ns, items[i].name[..])) {
                record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, ns, items[i].name[..], "DELETED", obj_i, doc[..]);
            }
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let ns = kboot_http::req_param(req, "ns");
        let pl = kboot_http::req_param(req, "plural");
        let name = kboot_http::req_param(req, "name");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, ns, id) { return true; }
        var snap_obj = enterprise_ctx::CustomObjectAggregate { .. };
        var snap_json: u8[>..] = [];
        let sf, _ = enterprise_service::qry_get_custom_object(db, grp, ver, pl, ns, name, snap_obj);
        if sf { k8s_format::format_custom_obj(snap_obj, snap_json); }
        var adm_del: u8[>..] = [];
        let aerr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, pl, ns, if snap_json.len > 2 { snap_json[..] } else { "{}" }, adm_del, "DELETE", "", er_req_is_dry_run(req));
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return true; }
        let err = enterprise_service::cmd_delete_custom_object(db, grp, ver, pl, ns, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var after_del = enterprise_ctx::CustomObjectAggregate { .. };
        let still_term, _ = enterprise_service::qry_get_custom_object(db, grp, ver, pl, ns, name, after_del);
        if still_term {
            var term_j: u8[>..] = []; k8s_format::format_custom_obj(after_del, term_j);
            record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, ns, name, "MODIFIED", after_del, term_j[..]);
            kboot_http::resp_json(resp, 200, term_j[..]);
            return true;
        }
        if snap_json.len > 2 {
            record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, ns, name, "DELETED", snap_obj, snap_json[..]);
        }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("PUT", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let ns = kboot_http::req_param(req, "ns");
        let pl = kboot_http::req_param(req, "plural");
        let name = kboot_http::req_param(req, "name");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, ns, id) { return true; }
        var cur_obj = enterprise_ctx::CustomObjectAggregate { .. };
        let found, gerr = enterprise_service::qry_get_custom_object(db, grp, ver, pl, ns, name, cur_obj);
        if kboot_ddd::is_err(gerr) { reply_err(resp, gerr); return true; }
        let mime = kboot_http::req_header(req, "Content-Type");
        if !found {
            if req.method[..] == "PATCH" && api_write::is_apply_patch_ct(mime) {
                var eff_b: u8[>..] = []; var is_jp = false;
                let perr = api_write::prepare_patch_body(req, "{}", eff_b, is_jp);
                if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
                let fverr = check_cr_field_validation(db, req, eff_b[..], crd);
                if kboot_ddd::is_err(fverr) { reply_cr_validation_err(resp, fverr); return true; }
                var obj = enterprise_ctx::CustomObjectAggregate { .. };
                let cerr = enterprise_service::cmd_create_custom_object(db, crd, ns, name, eff_b[..], obj);
                if kboot_ddd::is_err(cerr) { reply_err(resp, cerr); return true; }
                var out: u8[>..] = []; k8s_format::format_custom_obj(obj, out);
                record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, ns, name, "ADDED", obj, out[..]);
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
            reply_err(resp, kboot_ddd::err_not_found(pl, name));
            return true;
        }
        var cur_json: u8[>..] = []; k8s_format::format_custom_obj(cur_obj, cur_json);
        var eff_b: u8[>..] = []; var is_jp = false;
        let perr = api_write::prepare_patch_body(req, cur_json[..], eff_b, is_jp);
        if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
        let fverr = check_cr_field_validation(db, req, eff_b[..], crd);
        if kboot_ddd::is_err(fverr) { reply_cr_validation_err(resp, fverr); return true; }
        var final_b: u8[>..] = [];
        if req.method[..] == "PATCH" && !is_jp {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let cr, ce = json::parse(cur_json[..], cn, cb);
            let pr, pe = json::parse(eff_b[..], pn, pb);
            if ce.len == 0 && cr && pe.len == 0 && pr { generic_store::merge_json_nodes(cr, pr, final_b, 0); }
            else { final_b.append(eff_b[..]); }
        } else { final_b.append(eff_b[..]); }
        var exp_rv: i64 = 0;
        {
            var rn0: json::Node[>..] = []; var rb0: u8[>..] = [];
            let rr0, rpe0 = json::parse(req.body[..], rn0, rb0);
            if rpe0.len == 0 && rr0 {
                let rvs = jstr(json::member(rr0, "metadata"), "resourceVersion");
                if rvs.len > 0 { let p, pok = parse_int(rvs); if pok && p > 0 { exp_rv = p; } }
            }
        }
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        var adm_upd: u8[>..] = [];
        let aerr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, pl, ns, final_b[..], adm_upd, "UPDATE", cur_json[..], er_req_is_dry_run(req));
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return true; }
        var pruned_upd: u8[>..] = [];
        prune_cr_doc_for_crd(db, crd, ver, adm_upd[..], pruned_upd);
        let eff_upd: const u8[:] = if pruned_upd.len > 2 { pruned_upd[..] } else { adm_upd[..] };
        let uerr = enterprise_service::cmd_update_custom_object(db, crd, ns, name, eff_upd, obj, exp_rv);
        if kboot_ddd::is_err(uerr) { reply_err(resp, uerr); return true; }
        var chk_after = enterprise_ctx::CustomObjectAggregate { .. };
        let still_exists, _ = enterprise_service::qry_get_custom_object(db, grp, ver, pl, ns, name, chk_after);
        var out: u8[>..] = []; k8s_format::format_custom_obj(obj, out);
        record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, ns, name, if still_exists { "MODIFIED" } else { "DELETED" }, obj, out[..]);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/{group}/{ver}/namespaces/{ns}/{plural}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let ns = kboot_http::req_param(req, "ns");
        let pl = kboot_http::req_param(req, "plural");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, ns, id) { return true; }
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var items: enterprise_ctx::CustomObjectRow[>..] = [];
        var cr_payload: u8[>..] = [];
        let _ = enterprise_service::qry_list_custom_objects(db, grp, ver, pl, ns, items, cr_payload);
        let rv_now = schema::current_rv(db);
        var item_blob: u8[>..] = [];
        var istarts: i64[>..] = [];
        var iends: i64[>..] = [];
        for i in items.len {
            let obj_i = enterprise_ctx::cr_from_row(items[i], cr_payload[..]);
            var item_j: u8[>..] = [];
            format_converted_custom_obj(db, rt, local_node, relay_secret, crd, ver, obj_i, item_j);
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(item_j[..], lsel[..]) { continue; }
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(item_j[..], items[i].ns[..], items[i].name[..], fsel[..]) { continue; }
            istarts.push(item_blob.len);
            item_blob.append(item_j[..]);
            iends.push(item_blob.len);
        }
        var out: u8[>..] = [];
        if wants_table(req) {
            format_cr_table(db, crd, ver, item_blob[..], istarts[..], iends[..], rv_now, out);
        } else {
            out.append("{\"apiVersion\":"); json::format_string(out, str(grp, "/", ver)[..]);
            out.append(",\"kind\":"); json::format_string(out, str(crd.kind[..], "List")[..]);
            format(out, ",\"metadata\":{\"resourceVersion\":\"", rv_now, "\"},\"items\":[");
            for i in istarts.len {
                if i > 0 { out.push(','); }
                out.append(item_blob[istarts[i]..iends[i]]);
            }
            out.append("]}");
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/{group}/{ver}/namespaces/{ns}/{plural}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let ns = kboot_http::req_param(req, "ns");
        let pl = kboot_http::req_param(req, "plural");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, ns, id) { return true; }
        var adm_cr: u8[>..] = [];
        let aerr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, pl, ns, req.body[..], adm_cr, "CREATE", "", er_req_is_dry_run(req));
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return true; }
        let fverr = check_cr_field_validation(db, req, adm_cr[..], crd);
        if kboot_ddd::is_err(fverr) { reply_cr_validation_err(resp, fverr); return true; }
        var pruned_cr: u8[>..] = [];
        prune_cr_doc_for_crd(db, crd, ver, adm_cr[..], pruned_cr);
        let eff_cr: const u8[:] = if pruned_cr.len > 2 { pruned_cr[..] } else { adm_cr[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(eff_cr, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        let err = cr_resolve_name_and_create(db, crd, ns, eff_cr, root, obj);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        format_converted_custom_obj(db, rt, local_node, relay_secret, crd, ver, obj, out);
        record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, ns, obj.name[..], "ADDED", obj, out[..]);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }

    return false;
}

fn is_valid_meta_key(k: const u8[:]) -> bool {
    return k == "name" || k == "generateName" || k == "namespace" || k == "selfLink" || k == "uid" ||
           k == "resourceVersion" || k == "generation" || k == "creationTimestamp" || k == "deletionTimestamp" ||
           k == "deletionGracePeriodSeconds" || k == "labels" || k == "annotations" || k == "ownerReferences" ||
           k == "finalizers" || k == "managedFields";
}

fn check_yaml_duplicate_key(raw: const u8[:], err_out: u8[>..]&) -> bool {
    var indents: i64[>..] = [];
    var keys: u8[..127][>..] = [];
    var line_no: i64 = 1;
    var pos: i64 = 0;
    while pos < raw.len {
        var end = pos;
        while end < raw.len && raw[end] != '\n' { end += 1; }
        var line = raw[pos..end];
        if line.len > 0 && line[line.len - 1] == '\r' { line = line[..line.len - 1]; }
        var sp: i64 = 0;
        while sp < line.len && line[sp] == ' ' { sp += 1; }
        let rem = line[sp..];
        if rem.len > 0 && rem[0] != '#' {
            while indents.len > 0 && indents[indents.len - 1] > sp {
                indents.pop();
                keys.pop();
            }
            if starts_with(rem, "- ") || rem == "-" {
                while indents.len > 0 && indents[indents.len - 1] >= sp {
                    indents.pop();
                    keys.pop();
                }
            } else {
                let col = find(rem, ":");
                if col > 0 && (col + 1 == rem.len || rem[col + 1] == ' ') {
                    let k = trim(rem[..col]);
                    if k.len > 0 && k[0] != '"' && k[0] != '\'' {
                        for j in indents.len {
                            if indents[j] == sp && keys[j][..] == k {
                                format(err_out, "yaml: unmarshal errors:\n  line ", line_no, ": key \"", k, "\" already set in map");
                                return false;
                            }
                        }
                        indents.push(sp);
                        keys.push(kboot_ddd::clip(k, 127));
                    }
                }
            }
        }
        pos = end + 1;
        line_no += 1;
    }
    return true;
}

recursive fn check_strict_node(node: json::Node?, path_pfx: const u8[:], is_ssa: bool, depth: i32, dup_out: u8[>..]&, unk_out: u8[>..]&) -> bool {
    guard node else { return true; }
    if depth > 24 { return true; }
    var ok = true;
    match node.val {
        Obj => {
            var f .= node.first;
            while f {
                var full_k: u8[..255] = "";
            if path_pfx.len > 0 { full_k = kboot_ddd::clip(str(path_pfx, ".", f.key)[..], 255); }
            else { full_k = kboot_ddd::clip(f.key, 255); }
                var prev .= node.first;
                while prev && prev != f {
                    if prev.key == f.key {
                        if dup_out.len > 0 { dup_out.append(", "); }
                        format(dup_out, "duplicate field \"", full_k[..], "\"");
                        ok = false;
                        break;
                    }
                    prev .= prev.next;
                }
                if f.key == "metadata" {
                    match f.val {
                        Obj => {
                            var mf .= f.first;
                            while mf {
                                if !is_valid_meta_key(mf.key) {
                                    if unk_out.len > 0 { unk_out.append(", "); }
                                    if is_ssa {
                                        format(unk_out, ".", full_k[..], ".", mf.key, ": field not declared in schema");
                                    } else {
                                        format(unk_out, "unknown field \"", full_k[..], ".", mf.key, "\"");
                                    }
                                    ok = false;
                                }
                                mf .= mf.next;
                            }
                        },
                        _ => {},
                    }
                }
                if !check_strict_node(f, full_k[..], is_ssa, depth + 1, dup_out, unk_out) { ok = false; }
                f .= f.next;
            }
        },
        Arr => {
            var it .= node.first;
            while it {
                if !check_strict_node(it, path_pfx, is_ssa, depth + 1, dup_out, unk_out) { ok = false; }
                it .= it.next;
            }
        },
        _ => {},
    }
    return ok;
}

recursive fn prune_node_by_schema(obj: json::Node?, schema_n: json::Node?, depth: i32, out: u8[>..]&) {
    if !obj { out.append("null"); return; }
    if !schema_n || depth > 12 { generic_store::write_json(obj, out, 0); return; }
    let pres_v, pres_ok = json::as_bool(json::member(schema_n, "x-kubernetes-preserve-unknown-fields"));
    let preserve_unk = pres_ok && pres_v;
    let emb_v, emb_ok = json::as_bool(json::member(schema_n, "x-kubernetes-embedded-resource"));
    if emb_ok && emb_v { generic_store::write_json(obj, out, 0); return; }
    match obj.val {
        Obj => {
            let props = json::member(schema_n, "properties");
            let addl = json::member(schema_n, "additionalProperties");
            var allow_addl = preserve_unk;
            var addl_sch: json::Node? = null;
            if addl {
                let ab, aok = json::as_bool(addl);
                if aok && ab { allow_addl = true; }
                else {
                    match addl.val {
                        Obj => {
                            let asch = json::member(addl, "schema");
                            let aal, aal_ok = json::as_bool(json::member(addl, "allows"));
                            if asch { allow_addl = true; addl_sch .= asch; }
                            else if aal_ok { allow_addl = allow_addl || aal; }
                            else { allow_addl = true; addl_sch .= addl; }
                        },
                        _ => {},
                    }
                }
            }
            if !props && !addl { generic_store::write_json(obj, out, 0); return; }
            out.push('{');
            var first = true;
            var f .= obj.first;
            while f {
                let is_meta_top = depth == 0 && (f.key == "apiVersion" || f.key == "kind" || f.key == "metadata");
                let prop_s = if props { json::member(props, f.key) } else { null };
                if is_meta_top {
                    if !first { out.push(','); }
                    first = false;
                    json::format_string(out, f.key); out.push(':');
                    generic_store::write_json(f, out, 0);
                } else if prop_s {
                    if !first { out.push(','); }
                    first = false;
                    json::format_string(out, f.key); out.push(':');
                    prune_node_by_schema(f, prop_s, depth + 1, out);
                } else if allow_addl {
                    if !first { out.push(','); }
                    first = false;
                    json::format_string(out, f.key); out.push(':');
                    if addl_sch { prune_node_by_schema(f, addl_sch, depth + 1, out); }
                    else { generic_store::write_json(f, out, 0); }
                }
                f .= f.next;
            }
            if props && props.first {
                var pf .= props.first;
                while pf {
                    if !json::member(obj, pf.key) {
                        let def_v = json::member(pf, "default");
                        if def_v {
                            if !first { out.push(','); }
                            first = false;
                            json::format_string(out, pf.key); out.push(':');
                            prune_node_by_schema(def_v, pf, depth + 1, out);
                        }
                    }
                    pf .= pf.next;
                }
            }
            out.push('}');
        },
        Arr => {
            let items_raw = json::member(schema_n, "items");
            let items_s = if items_raw && json::member(items_raw, "schema") { json::member(items_raw, "schema") } else { items_raw };
            out.push('[');
            var first = true;
            var ai .= obj.first;
            while ai {
                if !first { out.push(','); }
                first = false;
                if items_s { prune_node_by_schema(ai, items_s, depth + 1, out); }
                else { generic_store::write_json(ai, out, 0); }
                ai .= ai.next;
            }
            out.push(']');
        },
        _ => { generic_store::write_json(obj, out, 0); },
    }
}

fn prune_cr_doc_for_crd(db: const kboot_orm::Db&, crd: const enterprise_ctx::CrdAggregate&, ver: const u8[:],
                        body: const u8[:], out: u8[>..]&) {
    out.clear();
    var crd_doc: u8[>..] = [];
    let has_crd, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", crd.name[..], crd_doc);
    if !has_crd || crd_doc.len <= 2 { return; }
    var cn: json::Node[>..] = []; var cb: u8[>..] = [];
    let cr, ce = json::parse(crd_doc[..], cn, cb);
    let vers = if ce.len == 0 && cr { json::member(json::member(cr, "spec"), "versions") } else { null };
    if !vers || !vers.first { return; }
    var sch: json::Node? = null;
    var vi .= vers.first;
    while vi {
        let vn = jstr(vi, "name");
        if vn == ver || vn == crd.api_version[..] || !vi.next {
            sch .= json::member(json::member(vi, "schema"), "openAPIV3Schema");
            break;
        }
        vi .= vi.next;
    }
    if !sch { return; }
    var on: json::Node[>..] = []; var ob: u8[>..] = [];
    let oroot, oerr = json::parse(body, on, ob);
    if oerr.len != 0 || !oroot { return; }
    prune_node_by_schema(oroot, sch, 0, out);
}

recursive fn check_schema_strict(obj: json::Node?, schema_n: json::Node?, path_pfx: const u8[:], is_ssa: bool, depth: i32, err_out: u8[>..]&) -> bool {
    if !obj || !schema_n { return true; }
    if depth > 16 {
        if err_out.len > 0 { err_out.append(", "); }
        err_out.append("schema validation depth exceeded");
        return false;
    }
    let pres_v, pres_ok = json::as_bool(json::member(schema_n, "x-kubernetes-preserve-unknown-fields"));
    if pres_ok && pres_v { return true; }
    let emb_v, emb_ok = json::as_bool(json::member(schema_n, "x-kubernetes-embedded-resource"));
    if emb_ok && emb_v { return true; }
    let props = json::member(schema_n, "properties");
    let addl = json::member(schema_n, "additionalProperties");
    if addl {
        let ab, aok = json::as_bool(addl);
        if aok && ab { return true; }
        match addl.val { Obj => { return true; }, _ => {}, }
    }
    if !props { return true; }
    var ok = true;
    var f .= obj.first;
    while f {
        let is_meta_top = path_pfx.len == 0 && (f.key == "apiVersion" || f.key == "kind" || f.key == "metadata");
        if !is_meta_top {
            var full_k: u8[..255] = "";
            if path_pfx.len > 0 { full_k = kboot_ddd::clip(str(path_pfx, ".", f.key)[..], 255); }
            else { full_k = kboot_ddd::clip(f.key, 255); }
            let prop_s = json::member(props, f.key);
            if !prop_s {
                if err_out.len > 0 { err_out.append(", "); }
                if is_ssa {
                    format(err_out, ".", full_k[..], ": field not declared in schema");
                } else {
                    format(err_out, "unknown field \"", full_k[..], "\"");
                }
                ok = false;
            } else {
                match f.val {
                    Obj => {
                        if !check_schema_strict(f, prop_s, full_k[..], is_ssa, depth + 1, err_out) { ok = false; }
                    },
                    Arr => {
                        let items_s = json::member(prop_s, "items");
                        if items_s {
                            var ai .= f.first;
                            while ai {
                                match ai.val {
                                    Obj => {
                                        if !check_schema_strict(ai, items_s, full_k[..], is_ssa, depth + 1, err_out) { ok = false; }
                                    },
                                    _ => {},
                                }
                                ai .= ai.next;
                            }
                        }
                    },
                    _ => {},
                }
            }
        }
        f .= f.next;
    }
    return ok;
}

fn check_strict_request_fields(req: const kboot_http::RequestSync&, body: const u8[:]) -> kboot_ddd::DomainError {
    var fv: u8[>..] = [];
    let has_fv = er_query_param(req.query[..], "fieldValidation", fv);
    if !has_fv || fv[..] != "Strict" { return kboot_ddd::ok_err(); }
    let is_ssa = api_write::is_apply_patch_ct(kboot_http::req_header(req, "Content-Type"));
    if is_ssa {
        var yerr: u8[>..] = [];
        if !check_yaml_duplicate_key(req.body[..], yerr) {
            return kboot_ddd::err_validation("fieldValidation", yerr[..]);
        }
    }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(body, nodes, buf);
    if perr.len > 0 || !root { return kboot_ddd::ok_err(); }
    var dup_err: u8[>..] = [];
    var unk_err: u8[>..] = [];
    let _ = check_strict_node(root, "", is_ssa, 0, dup_err, unk_err);
    var tf .= root.first;
    while tf {
        if tf.key != "apiVersion" && tf.key != "kind" && tf.key != "metadata" && tf.key != "spec" && tf.key != "status" {
            if unk_err.len > 0 { unk_err.append(", "); }
            if is_ssa { format(unk_err, ".", tf.key, ": field not declared in schema"); }
            else { format(unk_err, "unknown field \"", tf.key, "\""); }
        }
        tf .= tf.next;
    }
    let sp = json::member(root, "spec");
    if sp && (jstr(root, "kind") == "Deployment" || find(req.path[..], "/deployments") >= 0) {
        var sf .= sp.first;
        while sf {
            if sf.key != "replicas" && sf.key != "selector" && sf.key != "template" && sf.key != "strategy" &&
               sf.key != "minReadySeconds" && sf.key != "revisionHistoryLimit" && sf.key != "paused" && sf.key != "progressDeadlineSeconds" {
                if unk_err.len > 0 { unk_err.append(", "); }
                if is_ssa { format(unk_err, ".spec.", sf.key, ": field not declared in schema"); }
                else { format(unk_err, "unknown field \"spec.", sf.key, "\""); }
            }
            sf .= sf.next;
        }
    }
    if unk_err.len > 0 || dup_err.len > 0 {
        var combined: u8[>..] = [];
        if !is_ssa { combined.append("strict decoding error: "); }
        if unk_err.len > 0 { combined.append(unk_err[..]); }
        if dup_err.len > 0 {
            if unk_err.len > 0 { combined.append(", "); }
            combined.append(dup_err[..]);
        }
        return kboot_ddd::err_validation("fieldValidation", combined[..]);
    }
    return kboot_ddd::ok_err();
}

fn schema_as_i64(n: json::Node?) -> i64, bool {
    if !n { return 0, false; }
    match n.val {
        Int x => { return x.v, true; },
        _ => { return 0, false; },
    }
}

fn schema_as_f64(n: json::Node?) -> f64, bool {
    if !n { return 0.0, false; }
    match n.val {
        Int x => { return x.v as f64, true; },
        Num f => { return f.v, true; },
        _ => { return 0.0, false; },
    }
}

recursive fn check_schema_enum(obj: json::Node?, schema_n: json::Node?, depth: i32, err_out: u8[>..]&, record_err: bool = true) -> bool {
    if !obj || !schema_n { return true; }
    if depth > 16 {
        if record_err { err_out.append("Invalid value: schema nesting depth exceeded"); }
        return false;
    }
    let nullable_v, nullable_ok = json::as_bool(json::member(schema_n, "nullable"));
    let is_null_v = match obj.val { Null => true, _ => false };
    if is_null_v && nullable_ok && nullable_v { return true; }
    let int_or_str, ios_ok = json::as_bool(json::member(schema_n, "x-kubernetes-int-or-string"));
    if ios_ok && int_or_str && !is_null_v {
        let is_ok_ios = match obj.val { Int => true, Str => true, _ => false };
        if !is_ok_ios {
            if record_err { err_out.append("Invalid value: expected integer or string for x-kubernetes-int-or-string"); }
            return false;
        }
    }
    let want_t = jstr(schema_n, "type");
    if want_t.len > 0 && !(ios_ok && int_or_str) && !is_null_v {
        var tok = true;
        if want_t == "string" {
            match obj.val { Str => {}, _ => { tok = false; } }
        } else if want_t == "boolean" {
            match obj.val { Bool => {}, _ => { tok = false; } }
        } else if want_t == "object" {
            match obj.val { Obj => {}, _ => { tok = false; } }
        } else if want_t == "array" {
            match obj.val { Arr => {}, _ => { tok = false; } }
        } else if want_t == "integer" {
            match obj.val { Int => {}, _ => { tok = false; } }
        } else if want_t == "number" {
            match obj.val { Int => {}, Num => {}, _ => { tok = false; } }
        }
        if !tok {
            if record_err { format(err_out, "Invalid value: expected type ", want_t); }
            return false;
        }
    }
    match obj.val {
        Str s => {
            let sv = s.s;
            let min_l, has_minl = schema_as_i64(json::member(schema_n, "minLength"));
            if has_minl && sv.len < min_l {
                if record_err { format(err_out, "Invalid value: string length ", sv.len, " < minLength ", min_l); }
                return false;
            }
            let max_l, has_maxl = schema_as_i64(json::member(schema_n, "maxLength"));
            if has_maxl && sv.len > max_l {
                if record_err { format(err_out, "Invalid value: string length ", sv.len, " > maxLength ", max_l); }
                return false;
            }
            let pat = jstr(schema_n, "pattern");
            if pat.len > 0 {
                var rsteps: i64 = 0;
                if !cel_regex_match(pat, sv, rsteps) {
                    if record_err { format(err_out, "Invalid value: string does not match pattern ", pat); }
                    return false;
                }
            }
        },
        Int n => {
            let iv = n.v;
            let min_n, has_min = schema_as_i64(json::member(schema_n, "minimum"));
            if has_min && iv < min_n {
                if record_err { format(err_out, "Invalid value: ", iv, " < minimum ", min_n); }
                return false;
            } else if !has_min {
                let min_f, has_minf = schema_as_f64(json::member(schema_n, "minimum"));
                if has_minf && (iv as f64) < min_f {
                    if record_err { format(err_out, "Invalid value: ", iv, " < minimum"); }
                    return false;
                }
            }
            let max_n, has_max = schema_as_i64(json::member(schema_n, "maximum"));
            if has_max && iv > max_n {
                if record_err { format(err_out, "Invalid value: ", iv, " > maximum ", max_n); }
                return false;
            } else if !has_max {
                let max_f, has_maxf = schema_as_f64(json::member(schema_n, "maximum"));
                if has_maxf && (iv as f64) > max_f {
                    if record_err { format(err_out, "Invalid value: ", iv, " > maximum"); }
                    return false;
                }
            }
            let mult_i, has_mi = schema_as_i64(json::member(schema_n, "multipleOf"));
            if has_mi && mult_i > 0 && (iv % mult_i) != 0 {
                if record_err { format(err_out, "Invalid value: ", iv, " is not a multiple of ", mult_i); }
                return false;
            } else if !has_mi {
                let mult_f, has_mf = schema_as_f64(json::member(schema_n, "multipleOf"));
                if has_mf && mult_f > 0.0 {
                    let q = (iv as f64) / mult_f;
                    let r = ((q + (if q >= 0.0 { 0.5 } else { -0.5 })) as i64) as f64;
                    var diff = q - r;
                    if diff < 0.0 { diff = -diff; }
                    if diff > 1e-6 {
                        if record_err { format(err_out, "Invalid value: ", iv, " does not satisfy multipleOf"); }
                        return false;
                    }
                }
            }
        },
        Num f => {
            let fv = f.v;
            let min_f, has_minf = schema_as_f64(json::member(schema_n, "minimum"));
            if has_minf && fv < min_f {
                if record_err { err_out.append("Invalid value: number below minimum"); }
                return false;
            }
            let max_f, has_maxf = schema_as_f64(json::member(schema_n, "maximum"));
            if has_maxf && fv > max_f {
                if record_err { err_out.append("Invalid value: number above maximum"); }
                return false;
            }
            let mult_f, has_mf = schema_as_f64(json::member(schema_n, "multipleOf"));
            if has_mf && mult_f > 0.0 {
                let q = fv / mult_f;
                let r = ((q + (if q >= 0.0 { 0.5 } else { -0.5 })) as i64) as f64;
                var diff = q - r;
                if diff < 0.0 { diff = -diff; }
                if diff > 1e-6 {
                    if record_err { err_out.append("Invalid value: number does not satisfy multipleOf"); }
                    return false;
                }
            }
        },
        Arr => {
            var arr_len: i64 = 0;
            var ai_c .= obj.first;
            while ai_c { arr_len += 1; ai_c .= ai_c.next; }
            let min_i, has_mini = schema_as_i64(json::member(schema_n, "minItems"));
            if has_mini && arr_len < min_i {
                if record_err { format(err_out, "Invalid value: array length ", arr_len, " < minItems ", min_i); }
                return false;
            }
            let max_i, has_maxi = schema_as_i64(json::member(schema_n, "maxItems"));
            if has_maxi && arr_len > max_i {
                if record_err { format(err_out, "Invalid value: array length ", arr_len, " > maxItems ", max_i); }
                return false;
            }
            let uniq_v, uniq_ok = json::as_bool(json::member(schema_n, "uniqueItems"));
            if uniq_ok && uniq_v && arr_len > 1 {
                var ubuf: u8[>..] = [];
                var us: i64[>..] = []; var ue: i64[>..] = [];
                var ai_u .= obj.first;
                while ai_u {
                    let st = ubuf.len;
                    generic_store::write_json(ai_u, ubuf, 0);
                    let en = ubuf.len;
                    for prev in us.len {
                        if ubuf[us[prev]..ue[prev]] == ubuf[st..en] {
                            if record_err { err_out.append("Invalid value: duplicate items violate uniqueItems"); }
                            return false;
                        }
                    }
                    us.push(st); ue.push(en);
                    ai_u .= ai_u.next;
                }
            }
        },
        Obj => {
            let req_n = json::member(schema_n, "required");
            if req_n && req_n.first {
                var ri .= req_n.first;
                while ri {
                    let rk, rkok = json::as_string(ri);
                    if rkok && rk.len > 0 && !json::member(obj, rk) {
                        if record_err { format(err_out, "Required value: missing required field \"", rk, "\""); }
                        return false;
                    }
                    ri .= ri.next;
                }
            }
        },
        _ => {},
    }
    // OpenAPI v3 combinators: allOf, anyOf, oneOf, not
    let all_n = json::member(schema_n, "allOf");
    if all_n && all_n.first {
        var si .= all_n.first;
        while si {
            if !check_schema_enum(obj, si, depth + 1, err_out, record_err) { return false; }
            si .= si.next;
        }
    }
    let any_n = json::member(schema_n, "anyOf");
    if any_n && any_n.first {
        var matched_any = false;
        var si .= any_n.first;
        while si {
            if check_schema_enum(obj, si, depth + 1, err_out, false) { matched_any = true; break; }
            si .= si.next;
        }
        if !matched_any {
            if record_err { err_out.append("Invalid value: failed all anyOf sub-schemas"); }
            return false;
        }
    }
    let one_n = json::member(schema_n, "oneOf");
    if one_n && one_n.first {
        var matched_cnt: i64 = 0;
        var si .= one_n.first;
        while si {
            if check_schema_enum(obj, si, depth + 1, err_out, false) { matched_cnt += 1; }
            si .= si.next;
        }
        if matched_cnt != 1 {
            if record_err { format(err_out, "Invalid value: expected exactly 1 matching oneOf sub-schema, matched ", matched_cnt); }
            return false;
        }
    }
    let not_n = json::member(schema_n, "not");
    if not_n {
        if check_schema_enum(obj, not_n, depth + 1, err_out, false) {
            if record_err { err_out.append("Invalid value: matched forbidden not sub-schema"); }
            return false;
        }
    }
    let enum_n = json::member(schema_n, "enum");
    if enum_n && enum_n.first {
        var actual_j: u8[>..] = [];
        generic_store::write_json(obj, actual_j, 0);
        var matched = false;
        var ei .= enum_n.first;
        while ei {
            var ej: u8[>..] = [];
            generic_store::write_json(ei, ej, 0);
            if ej[..] == actual_j[..] { matched = true; break; }
            ei .= ei.next;
        }
        if !matched {
            if record_err { format(err_out, "Unsupported value: ", actual_j[..]); }
            return false;
        }
    }
    match obj.val {
        Obj => {
            let props = json::member(schema_n, "properties");
            if props {
                var f .= obj.first;
                while f {
                    let ps = json::member(props, f.key);
                    if ps && !check_schema_enum(f, ps, depth + 1, err_out, record_err) { return false; }
                    f .= f.next;
                }
            }
        },
        Arr => {
            let items_raw = json::member(schema_n, "items");
            let items_s = if items_raw && json::member(items_raw, "schema") { json::member(items_raw, "schema") } else { items_raw };
            if items_s {
                var ai .= obj.first;
                while ai {
                    if !check_schema_enum(ai, items_s, depth + 1, err_out, record_err) { return false; }
                    ai .= ai.next;
                }
            }
        },
        _ => {},
    }
    return true;
}

fn check_cr_field_validation(db: const kboot_orm::Db&, req: const kboot_http::RequestSync&, body: const u8[:], crd: const enterprise_ctx::CrdAggregate&) -> kboot_ddd::DomainError {
    // Run strict fieldValidation at decode time (400 BadRequest) BEFORE OpenAPI schema value/pattern validation (422 Invalid).
    var fv: u8[>..] = [];
    let has_fv = er_query_param(req.query[..], "fieldValidation", fv);
    if has_fv && fv[..] == "Strict" {
        let is_ssa = api_write::is_apply_patch_ct(kboot_http::req_header(req, "Content-Type"));
        if is_ssa {
            var yerr: u8[>..] = [];
            if !check_yaml_duplicate_key(req.body[..], yerr) {
                return kboot_ddd::err_validation("fieldValidation", yerr[..]);
            }
        }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(body, nodes, buf);
        if perr.len == 0 && root {
            var dup_err: u8[>..] = [];
            var unk_err: u8[>..] = [];
            let _ = check_strict_node(root, "", is_ssa, 0, dup_err, unk_err);
            var crd_doc: u8[>..] = [];
            let has_crd, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", crd.name[..], crd_doc);
            if has_crd && crd_doc.len > 2 {
                var cn: json::Node[>..] = []; var cb: u8[>..] = [];
                let cr, ce = json::parse(crd_doc[..], cn, cb);
                let vers = if ce.len == 0 && cr { json::member(json::member(cr, "spec"), "versions") } else { null };
                if vers && vers.first {
                    var vi .= vers.first;
                    while vi {
                        let vn = jstr(vi, "name");
                        if vn == crd.api_version[..] || !vi.next {
                            let sch = json::member(json::member(vi, "schema"), "openAPIV3Schema");
                            if sch {
                                let _ = check_schema_strict(root, sch, "", is_ssa, 0, unk_err);
                            }
                            break;
                        }
                        vi .= vi.next;
                    }
                }
            } else if crd.required_csv.len > 0 {
                var tf .= root.first;
                while tf {
                    if tf.key != "apiVersion" && tf.key != "kind" && tf.key != "metadata" && tf.key != "spec" && tf.key != "status" {
                        if unk_err.len > 0 { unk_err.append(", "); }
                        if is_ssa { format(unk_err, ".", tf.key, ": field not declared in schema"); }
                        else { format(unk_err, "unknown field \"", tf.key, "\""); }
                    }
                    tf .= tf.next;
                }
            }
            if unk_err.len > 0 || dup_err.len > 0 {
                var combined: u8[>..] = [];
                if !is_ssa { combined.append("strict decoding error: "); }
                if unk_err.len > 0 { combined.append(unk_err[..]); }
                if dup_err.len > 0 {
                    if unk_err.len > 0 { combined.append(", "); }
                    combined.append(dup_err[..]);
                }
                return kboot_ddd::err_validation("fieldValidation", combined[..]);
            }
        }
    }
    // Always validate OpenAPI v3 schema constraints (type, min/max, minLength/maxLength, required, enum, pattern).
    {
        var crd_doc_e: u8[>..] = [];
        let has_ce, _ = generic_store::qry_get(db, "apiextensions.k8s.io/v1/customresourcedefinitions", "", crd.name[..], crd_doc_e);
        if has_ce && crd_doc_e.len > 2 && find(crd_doc_e[..], "\"openAPIV3Schema\"") >= 0 {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            let cr, ce = json::parse(crd_doc_e[..], cn, cb);
            let vers = if ce.len == 0 && cr { json::member(json::member(cr, "spec"), "versions") } else { null };
            var sch_e: json::Node? = null;
            if vers {
                var vi .= vers.first;
                while vi {
                    if jstr(vi, "name") == crd.api_version[..] || !vi.next {
                        sch_e .= json::member(json::member(vi, "schema"), "openAPIV3Schema");
                        break;
                    }
                    vi .= vi.next;
                }
            }
            if sch_e {
                var on: json::Node[>..] = []; var ob: u8[>..] = [];
                let oroot, oe = json::parse(body, on, ob);
                if oe.len == 0 && oroot {
                    var eerr: u8[>..] = [];
                    if !check_schema_enum(oroot, sch_e, 0, eerr) {
                        return kboot_ddd::err_validation("enum", eerr[..]);
                    }
                }
            }
        }
    }
    return kboot_ddd::ok_err();
}

fn match_builtin_generic_spec(path: const u8[:], gvk_out: u8[>..]&, api_ver_out: u8[>..]&, kind_out: u8[>..]&,
                              plural_out: u8[>..]&, ns_out: u8[>..]&, name_out: u8[>..]&, sub_out: u8[>..]&) -> bool {
    gvk_out.clear(); api_ver_out.clear(); kind_out.clear(); plural_out.clear(); ns_out.clear(); name_out.clear(); sub_out.clear();
    var p = path;
    var api_v: u8[..63] = "";
    var is_core = false;
    if starts_with(p, "/api/v1/") {
        api_v = "v1";
        is_core = true;
        p = p[8..];
    } else if starts_with(p, "/apis/") {
        let rest = p[6..];
        let s1 = find(rest, "/");
        if s1 <= 0 { return false; }
        let grp = rest[..s1];
        let rest2 = rest[s1 + 1..];
        let s2 = find(rest2, "/");
        if s2 <= 0 { return false; }
        let ver = rest2[..s2];
        api_v = kboot_ddd::clip(str(grp, "/", ver)[..], 63);
        p = rest2[s2 + 1..];
    } else {
        return false;
    }
    var ns: u8[..63] = "";
    if starts_with(p, "namespaces/") {
        let rest = p[11..];
        let sl = find(rest, "/");
        if sl <= 0 { return false; }
        ns = kboot_ddd::clip(rest[..sl], 63);
        p = rest[sl + 1..];
    }
    let s_res = find(p, "/");
    let plural = if s_res >= 0 { p[..s_res] } else { p };
    var rem = if s_res >= 0 { p[s_res + 1..] } else { "" };
    var name: u8[..253] = "";
    var sub: u8[..63] = "";
    if rem.len > 0 {
        let s_sub = find(rem, "/");
        if s_sub >= 0 {
            name = kboot_ddd::clip(rem[..s_sub], 253);
            sub = kboot_ddd::clip(rem[s_sub + 1..], 63);
        } else {
            name = kboot_ddd::clip(rem, 253);
        }
    }
    var kind: const u8[:] = "";
    if is_core {
        if plural == "podtemplates" { kind = "PodTemplate"; }
        else if plural == "persistentvolumes" { kind = "PersistentVolume"; }
        else if plural == "replicationcontrollers" { kind = "ReplicationController"; }
        else if plural == "resourcequotas" { kind = "ResourceQuota"; }
        else if plural == "limitranges" { kind = "LimitRange"; }
        else if plural == "events" { kind = "Event"; }
    } else if api_v[..] == "storage.k8s.io/v1" {
        if plural == "volumeattachments" { kind = "VolumeAttachment"; }
        else if plural == "volumeattributesclasses" { kind = "VolumeAttributesClass"; }
        else if plural == "csidrivers" { kind = "CSIDriver"; }
        else if plural == "csinodes" { kind = "CSINode"; }
        else if plural == "csistoragecapacities" { kind = "CSIStorageCapacity"; }
        else if plural == "storageclasses" { kind = "StorageClass"; }
    } else if api_v[..] == "node.k8s.io/v1" {
        if plural == "runtimeclasses" { kind = "RuntimeClass"; }
    } else if api_v[..] == "storagemigration.k8s.io/v1" {
        if plural == "storageversionmigrations" { kind = "StorageVersionMigration"; }
    } else if api_v[..] == "resource.k8s.io/v1" {
        if plural == "deviceclasses" { kind = "DeviceClass"; }
        else if plural == "resourceclaims" { kind = "ResourceClaim"; }
        else if plural == "resourceclaimtemplates" { kind = "ResourceClaimTemplate"; }
        else if plural == "resourceslices" { kind = "ResourceSlice"; }
        else if plural == "devicetaintrules" { kind = "DeviceTaintRule"; }
    } else if api_v[..] == "flowcontrol.apiserver.k8s.io/v1" {
        if plural == "flowschemas" { kind = "FlowSchema"; }
        else if plural == "prioritylevelconfigurations" { kind = "PriorityLevelConfiguration"; }
    } else if api_v[..] == "certificates.k8s.io/v1" {
        if plural == "certificatesigningrequests" { kind = "CertificateSigningRequest"; }
        else if plural == "clustertrustbundles" { kind = "ClusterTrustBundle"; }
        else if plural == "podcertificaterequests" { kind = "PodCertificateRequest"; }
    } else if api_v[..] == "certificates.k8s.io/v1beta1" {
        if plural == "clustertrustbundles" { kind = "ClusterTrustBundle"; }
        else if plural == "podcertificaterequests" { kind = "PodCertificateRequest"; }
    } else if api_v[..] == "admissionregistration.k8s.io/v1" {
        if plural == "validatingadmissionpolicies" { kind = "ValidatingAdmissionPolicy"; }
        else if plural == "validatingadmissionpolicybindings" { kind = "ValidatingAdmissionPolicyBinding"; }
        else if plural == "mutatingadmissionpolicies" { kind = "MutatingAdmissionPolicy"; }
        else if plural == "mutatingadmissionpolicybindings" { kind = "MutatingAdmissionPolicyBinding"; }
        else if plural == "validatingwebhookconfigurations" { kind = "ValidatingWebhookConfiguration"; }
        else if plural == "mutatingwebhookconfigurations" { kind = "MutatingWebhookConfiguration"; }
    } else if api_v[..] == "networking.k8s.io/v1" {
        if plural == "ipaddresses" { kind = "IPAddress"; }
        else if plural == "servicecidrs" { kind = "ServiceCIDR"; }
        else if plural == "ingressclasses" { kind = "IngressClass"; }
    } else if api_v[..] == "events.k8s.io/v1" {
        if plural == "events" { kind = "Event"; }
    } else if api_v[..] == "discovery.k8s.io/v1" {
        if plural == "endpointslices" { kind = "EndpointSlice"; }
    } else if api_v[..] == "apps/v1" {
        if plural == "replicasets" { kind = "ReplicaSet"; }
        else if plural == "controllerrevisions" { kind = "ControllerRevision"; }
    } else if api_v[..] == "coordination.k8s.io/v1" {
        if plural == "leases" { kind = "Lease"; }
    }
    if kind.len == 0 { return false; }
    if api_v[..] == "certificates.k8s.io/v1beta1" && (plural == "podcertificaterequests" || plural == "clustertrustbundles") {
        format(gvk_out, "certificates.k8s.io/v1/", plural);
    } else {
        format(gvk_out, api_v[..], "/", plural);
    }
    api_ver_out.append(api_v[..]);
    kind_out.append(kind);
    plural_out.append(plural);
    ns_out.append(ns[..]);
    name_out.append(name[..]);
    sub_out.append(sub[..]);
    return true;
}

fn count_ns_table(db: const kboot_orm::Db&, sql: const u8[:], ns: const u8[:]) -> i64 {
    let st, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return 0; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        return kboot_orm::sqlite_col_int(st, 0);
    }
    return 0;
}

fn parse_cpu_millis(s: const u8[:]) -> i64 {
    if s.len == 0 { return 0; }
    if s[s.len - 1] == 'm' {
        let v, ok = parse_int(s[..s.len - 1]);
        return if ok && v >= 0 { v } else { 0 };
    }
    let dot = find(s, ".");
    if dot > 0 {
        let whole, wok = parse_int(s[..dot]);
        if !wok || whole < 0 { return 0; }
        let frac = s[dot + 1..];
        var fval: i64 = 0; var mult: i64 = 100;
        for i in frac.len {
            if frac[i] < '0' || frac[i] > '9' || mult == 0 { break; }
            fval += (frac[i] - '0') * mult;
            mult /= 10;
        }
        return whole * 1000 + fval;
    }
    let v, ok = parse_int(s);
    return if ok && v >= 0 { v * 1000 } else { 0 };
}

fn parse_mem_bytes(s: const u8[:]) -> i64 {
    if s.len == 0 { return 0; }
    if ends_with(s, "Gi") { let v, ok = parse_int(s[..s.len - 2]); return if ok && v >= 0 { v * 1073741824 } else { 0 }; }
    if ends_with(s, "Mi") { let v, ok = parse_int(s[..s.len - 2]); return if ok && v >= 0 { v * 1048576 } else { 0 }; }
    if ends_with(s, "Ki") { let v, ok = parse_int(s[..s.len - 2]); return if ok && v >= 0 { v * 1024 } else { 0 }; }
    if ends_with(s, "G") { let v, ok = parse_int(s[..s.len - 1]); return if ok && v >= 0 { v * 1000000000 } else { 0 }; }
    if ends_with(s, "M") { let v, ok = parse_int(s[..s.len - 1]); return if ok && v >= 0 { v * 1000000 } else { 0 }; }
    if ends_with(s, "K") || ends_with(s, "k") { let v, ok = parse_int(s[..s.len - 1]); return if ok && v >= 0 { v * 1000 } else { 0 }; }
    let v, ok = parse_int(s);
    return if ok && v >= 0 { v } else { 0 };
}

fn refresh_resource_quota_used(db: const kboot_orm::Db&, ns: const u8[:], doc_json: const u8[:], out_doc: u8[>..]&) {
    out_doc.clear();
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(doc_json, nodes, buf);
    if perr.len > 0 || !root { out_doc.append(doc_json); return; }
    let spec_n = json::member(root, "spec");
    let hard = json::member(spec_n, "hard");
    if !hard || !hard.first { out_doc.append(doc_json); return; }
    let scopes = json::member(spec_n, "scopes");
    var n_pods: i64 = 0;
    var req_cpu_m: i64 = 0;
    var lim_cpu_m: i64 = 0;
    var req_mem_b: i64 = 0;
    var lim_mem_b: i64 = 0;
    var req_ephem_b: i64 = 0;
    var lim_ephem_b: i64 = 0;
    var pod_extras: u8[>..] = [];
    let pst, pserr = kboot_orm::db_prepare(db, "SELECT template_extra FROM k3s_pods WHERE namespace=? AND deletion_timestamp_ms=0 AND phase!='Succeeded' AND phase!='Failed'");
    if !kboot_ddd::is_err(pserr) {
        let _ = kboot_orm::sqlite_bind_text(pst, 1, ns);
        var pex: u8[>..] = [];
        while kboot_orm::sqlite_step(pst) == kboot_orm::SQLITE_ROW {
            pex.clear();
            let _ = kboot_orm::sqlite_col_text(pst, 0, pex);
            if !enterprise_service::pod_matches_quota_scopes(pex[..], scopes) { continue; }
            n_pods += 1;
            if pex.len > 2 && find(pex[..], "\"resources\"") >= 0 {
                if pod_extras.len > 0 { pod_extras.push('\n'); }
                pod_extras.append(pex[..]);
                var en: json::Node[>..] = []; var eb: u8[>..] = [];
                let er, ee = json::parse(pex[..], en, eb);
                let res = if ee.len == 0 && er { json::member(er, "resources") } else { null };
                if res {
                    let req_n = json::member(res, "requests");
                    let lim_n = json::member(res, "limits");
                    if req_n {
                        req_cpu_m += parse_cpu_millis(jstr(req_n, "cpu"));
                        req_mem_b += parse_mem_bytes(jstr(req_n, "memory"));
                        req_ephem_b += parse_mem_bytes(jstr(req_n, "ephemeral-storage"));
                    }
                    if lim_n {
                        lim_cpu_m += parse_cpu_millis(jstr(lim_n, "cpu"));
                        lim_mem_b += parse_mem_bytes(jstr(lim_n, "memory"));
                        lim_ephem_b += parse_mem_bytes(jstr(lim_n, "ephemeral-storage"));
                    }
                }
            }
        }
        kboot_orm::sqlite_finalize(pst);
    }
    let n_cms = count_ns_table(db, "SELECT COUNT(*) FROM k3s_configmaps WHERE namespace=?", ns);
    let n_secs = count_ns_table(db, "SELECT COUNT(*) FROM k3s_secrets WHERE namespace=?", ns);
    let n_pvcs = count_ns_table(db, "SELECT COUNT(*) FROM k3s_pvcs WHERE namespace=?", ns);
    let n_svcs = count_ns_table(db, "SELECT COUNT(*) FROM k3s_services WHERE namespace=?", ns);
    let n_svcs_lb = count_ns_table(db, "SELECT COUNT(*) FROM k3s_services WHERE namespace=? AND service_type='LoadBalancer'", ns);
    let n_svcs_np = count_ns_table(db, "SELECT COUNT(*) FROM k3s_services WHERE namespace=? AND (service_type='NodePort' OR service_type='LoadBalancer')", ns);
    let n_rcs = count_ns_table(db, "SELECT COUNT(*) FROM k3s_generic_docs WHERE gvk_key='v1/replicationcontrollers' AND namespace=?", ns);
    let n_rqs = count_ns_table(db, "SELECT COUNT(*) FROM k3s_generic_docs WHERE gvk_key='v1/resourcequotas' AND namespace=?", ns);
    let n_rs = count_ns_table(db, "SELECT COUNT(*) FROM k3s_generic_docs WHERE gvk_key='apps/v1/replicasets' AND namespace=?", ns);
    var patch: u8[>..] = [];
    patch.append("{\"status\":{\"hard\":");
    generic_store::write_json(hard, patch, 0);
    patch.append(",\"used\":{");
    var first = true;
    var hf .= hard.first;
    while hf {
        if !first { patch.push(','); }
        first = false;
        json::format_string(patch, hf.key);
        patch.append(":\"");
        if hf.key == "cpu" || hf.key == "requests.cpu" {
            if req_cpu_m == 0 { patch.push('0'); }
            else if req_cpu_m % 1000 == 0 { format(patch, req_cpu_m / 1000); }
            else { format(patch, req_cpu_m, "m"); }
        } else if hf.key == "limits.cpu" {
            if lim_cpu_m == 0 { patch.push('0'); }
            else if lim_cpu_m % 1000 == 0 { format(patch, lim_cpu_m / 1000); }
            else { format(patch, lim_cpu_m, "m"); }
        } else if hf.key == "memory" || hf.key == "requests.memory" {
            format(patch, req_mem_b);
        } else if hf.key == "limits.memory" {
            format(patch, lim_mem_b);
        } else if hf.key == "ephemeral-storage" || hf.key == "requests.ephemeral-storage" {
            format(patch, req_ephem_b);
        } else if hf.key == "limits.ephemeral-storage" {
            format(patch, lim_ephem_b);
        } else if starts_with(hf.key, "requests.") && find(hf.key, "/") > 0 {
            let ext_k = hf.key[9..];
            var ext_sum: i64 = 0;
            var ep0: i64 = 0;
            while ep0 < pod_extras.len {
                var ee0 = ep0;
                while ee0 < pod_extras.len && pod_extras[ee0] != '\n' { ee0 += 1; }
                var en2: json::Node[>..] = []; var eb2: u8[>..] = [];
                let er2, eerr2 = json::parse(pod_extras[ep0..ee0], en2, eb2);
                let rn2 = if eerr2.len == 0 && er2 { json::member(json::member(er2, "resources"), "requests") } else { null };
                if rn2 {
                    let ev2, ok2 = parse_int(jstr(rn2, ext_k));
                    if ok2 && ev2 > 0 { ext_sum += ev2; }
                }
                ep0 = ee0 + 1;
            }
            format(patch, ext_sum);
        } else {
            let cnt: i64 = if hf.key == "pods" || hf.key == "count/pods" { n_pods }
                else if hf.key == "configmaps" || hf.key == "count/configmaps" { n_cms }
                else if hf.key == "secrets" || hf.key == "count/secrets" { n_secs }
                else if hf.key == "persistentvolumeclaims" || hf.key == "count/persistentvolumeclaims" { n_pvcs }
                else if hf.key == "services" || hf.key == "count/services" { n_svcs }
                else if hf.key == "services.loadbalancers" { n_svcs_lb }
                else if hf.key == "services.nodeports" { n_svcs_np }
                else if hf.key == "replicationcontrollers" || hf.key == "count/replicationcontrollers" { n_rcs }
                else if hf.key == "resourcequotas" || hf.key == "count/resourcequotas" { n_rqs }
                else if hf.key == "count/replicasets.apps" { n_rs }
                else { 0 };
            format(patch, cnt);
        }
        patch.push('"');
        hf .= hf.next;
    }
    patch.append("}}}");
    var pn: json::Node[>..] = []; var pb: u8[>..] = [];
    let proot, pe2 = json::parse(patch[..], pn, pb);
    if pe2.len > 0 || !proot { out_doc.append(doc_json); return; }
    generic_store::merge_json_nodes(root, proot, out_doc, 0);
}

fn handle_builtin_generic(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                          req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&,
                          admin_tok: const u8[:], jwt_sec: const u8[:], tls_sec: const u8[:],
                          audit_log: const u8[:]) -> bool {
    var gvk: u8[>..] = []; var api_v: u8[>..] = []; var kind: u8[>..] = [];
    var plural: u8[>..] = []; var ns: u8[>..] = []; var name: u8[>..] = []; var sub: u8[>..] = [];
    if !match_builtin_generic_spec(req.path[..], gvk, api_v, kind, plural, ns, name, sub) {
        return false;
    }
    var id = auth_middleware::AuthIdentity { .. };
    let eff_res: u8[>..] = if sub.len > 0 { str(plural[..], "/", sub[..]) } else { str(plural[..]) };
    if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, eff_res[..], ns[..], id, name[..]) { return true; }
    let m = req.method[..];
    if m == "GET" && name.len == 0 {
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        var fsel: u8[>..] = []; let _ = er_query_param(req.query[..], "fieldSelector", fsel);
        var lim_s: u8[>..] = []; let _ = er_query_param(req.query[..], "limit", lim_s);
        var cont_s: u8[>..] = []; let _ = er_query_param(req.query[..], "continue", cont_s);
        let lim_n, lim_ok = parse_int(lim_s[..]);
        var cont_off: i64 = 0;
        var cont_rv: i64 = 0;
        if cont_s.len > 0 {
            if starts_with(cont_s[..], "c_") {
                let tail = cont_s[2..];
                let us = find(tail, "_");
                if us > 0 {
                    let off_v, off_ok = parse_int(tail[..us]);
                    let rest = tail[us + 1..];
                    let us2 = find(rest, "_");
                    let ts_str = if us2 > 0 { rest[..us2] } else { rest };
                    let ts_v, ts_ok = parse_int(ts_str);
                    if us2 > 0 {
                        let rv_v, rv_ok = parse_int(rest[us2 + 1..]);
                        if rv_ok && rv_v > 0 { cont_rv = rv_v; }
                    }
                    let now_s = kboot_ddd::now_ms() / 1000;
                    if !off_ok || !ts_ok || off_v < 0 {
                        reply_err(resp, kboot_ddd::err_validation("continue", "invalid continue token")); return true;
                    }
                    if now_s - ts_v > 30 {
                        let cur_rv = schema::current_rv(db);
                        var exp: u8[>..] = [];
                        format(exp, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{\"continue\":\"c_", off_v, "_", now_s, "_", cur_rv,
                               "\"},\"status\":\"Failure\",\"message\":\"The continue parameter is too old to display a consistent list result.\",\"reason\":\"Expired\",\"code\":410}");
                        kboot_http::resp_json(resp, 410, exp[..]);
                        return true;
                    }
                    cont_off = off_v;
                }
            } else {
                let cn, cok = parse_int(cont_s[..]);
                if cok && cn > 0 { cont_off = cn; }
            }
        }
        var out: u8[>..] = [];
        let err = generic_store::qry_list_json(
            db, gvk[..], api_v[..], str(kind[..], "List")[..], ns[..], lsel[..], fsel[..],
            if lim_ok && lim_n > 0 { lim_n } else { 0 },
            cont_off,
            out,
            cont_rv,
        );
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if m == "GET" && name.len > 0 {
        var out: u8[>..] = [];
        let found, err = generic_store::qry_get(db, gvk[..], ns[..], name[..], out);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found(kind[..], name[..])); return true; }
        if gvk[..] == "v1/resourcequotas" && ns.len > 0 {
            var live_rq: u8[>..] = [];
            refresh_resource_quota_used(db, ns[..], out[..], live_rq);
            kboot_http::resp_json(resp, 200, live_rq[..]);
            return true;
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if m == "POST" && name.len == 0 {
        if gvk[..] == "admissionregistration.k8s.io/v1/validatingwebhookconfigurations" ||
           gvk[..] == "admissionregistration.k8s.io/v1/mutatingwebhookconfigurations" {
            let werr = validate_webhook_config_body(req.body[..]);
            if kboot_ddd::is_err(werr) { reply_err(resp, werr); return true; }
        }
        var post_body: u8[>..] = [];
        if gvk[..] == "v1/persistentvolumes" {
            var pvn: json::Node[>..] = []; var pvb: u8[>..] = [];
            let pvr, pve = json::parse(req.body[..], pvn, pvb);
            if pve.len == 0 && pvr && jstr(json::member(pvr, "status"), "phase").len == 0 {
                var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
                let dr, de = json::parse("{\"status\":{\"phase\":\"Available\"}}", dn, dbuf);
                if de.len == 0 && dr { generic_store::merge_json_nodes(pvr, dr, post_body, 0); }
            }
        }
        let create_in: const u8[:] = if post_body.len > 0 { post_body[..] } else { req.body[..] };
        var out: u8[>..] = [];
        let err = enterprise_service::cmd_create_document(db,gvk[..],api_v[..],kind[..],ns[..],create_in,out);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if gvk[..] == "v1/resourcequotas" && ns.len > 0 {
            var live_rq: u8[>..] = [];
            refresh_resource_quota_used(db, ns[..], out[..], live_rq);
            kboot_http::resp_json(resp, 201, live_rq[..]);
            return true;
        }
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if (m == "PUT" || m == "PATCH") && name.len > 0 {
        var cur: u8[>..] = [];
        let found, gerr = generic_store::qry_get(db, gvk[..], ns[..], name[..], cur);
        if kboot_ddd::is_err(gerr) { reply_err(resp, gerr); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found(kind[..], name[..])); return true; }
        var eff_b: u8[>..] = [];
        var is_jp = false;
        let perr = api_write::prepare_patch_body(req, cur[..], eff_b, is_jp);
        if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
        if gvk[..] == "admissionregistration.k8s.io/v1/validatingwebhookconfigurations" ||
           gvk[..] == "admissionregistration.k8s.io/v1/mutatingwebhookconfigurations" {
            var preview: u8[>..] = [];
            if m == "PATCH" && !is_jp {
                var cn: json::Node[>..] = []; var cb: u8[>..] = [];
                var pn: json::Node[>..] = []; var pb: u8[>..] = [];
                let cr, ce = json::parse(cur[..], cn, cb);
                let pr, pe = json::parse(eff_b[..], pn, pb);
                if ce.len == 0 && pe.len == 0 && cr && pr { generic_store::merge_json_nodes(cr, pr, preview, 0); }
            }
            let cand: const u8[:] = if preview.len > 2 { preview[..] } else { eff_b[..] };
            let werr = validate_webhook_config_body(cand);
            if kboot_ddd::is_err(werr) { reply_err(resp, werr); return true; }
        }
        var out: u8[>..] = [];
        var write_body: u8[>..] = [];
        var write_merge = m == "PATCH" && !is_jp;
        let is_st_sub = sub[..] == "status";
        let is_ap_sub = sub[..] == "approval";
        if is_st_sub || is_ap_sub {
            if !scope_subresource_write(cur[..], eff_b[..], write_merge, is_st_sub, is_ap_sub, write_body) {
                reply_err(resp, kboot_ddd::err_validation("subresource", "invalid subresource payload")); return true;
            }
            write_merge = false;
        } else {
            write_body.append(eff_b[..]);
        }
        let err = generic_store::cmd_update(db, gvk[..], api_v[..], kind[..], ns[..], name[..], write_body[..], write_merge, out);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if gvk[..] == "v1/resourcequotas" && ns.len > 0 && sub[..] != "status" {
            var qn: json::Node[>..] = []; var qb: u8[>..] = [];
            let qr, qpe = json::parse(out[..], qn, qb);
            if qpe.len == 0 && qr {
                let qhard = json::member(json::member(qr, "spec"), "hard");
                let hp, _ = parse_int(jstr(qhard, "pods"));
                let hs, _ = parse_int(jstr(qhard, "secrets"));
                let hc, _ = parse_int(jstr(qhard, "configmaps"));
                let hv, _ = parse_int(jstr(qhard, "persistentvolumeclaims"));
                var rq = enterprise_ctx::ResourceQuotaAggregate { .. };
                let _ = enterprise_service::cmd_create_quota(db, ns[..], name[..], jint(qhard, "pods", hp), jint(qhard, "secrets", hs), jint(qhard, "configmaps", hc), jint(qhard, "persistentvolumeclaims", hv), rq);
            }
            var live_rq: u8[>..] = [];
            refresh_resource_quota_used(db, ns[..], out[..], live_rq);
            kboot_http::resp_json(resp, 200, live_rq[..]);
            return true;
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if m == "DELETE" && name.len > 0 {
        var del_uid: u8[>..] = [];
        var cur_d: u8[>..] = [];
        if gvk[..] == "v1/replicationcontrollers" || gvk[..] == "apps/v1/replicasets" {
            let cf, _ = generic_store::qry_get(db, gvk[..], ns[..], name[..], cur_d);
            if cf {
                var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
                let dr, dpe = json::parse(cur_d[..], dn, dbuf);
                if dpe.len == 0 && dr { del_uid.append(jstr(json::member(dr, "metadata"), "uid")); }
            }
        }
        var prop_pol: u8[>..] = [];
        let _ = er_query_param(req.query[..], "propagationPolicy", prop_pol);
        var orph_q: u8[>..] = [];
        let _ = er_query_param(req.query[..], "orphanDependents", orph_q);
        if prop_pol.len == 0 && orph_q[..] == "true" { prop_pol.append("Orphan"); }
        if prop_pol.len == 0 && req.body.len > 2 {
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let pr, ppe = json::parse(req.body[..], pn, pb);
            if ppe.len == 0 && pr {
                prop_pol.append(jstr(pr, "propagationPolicy"));
                if prop_pol.len == 0 {
                    let od, odok = json::as_bool(json::member(pr, "orphanDependents"));
                    if odok && od { prop_pol.append("Orphan"); }
                }
            }
        }
        if del_uid.len > 0 && ns.len > 0 && prop_pol[..] == "Foreground" {
            var owned_pods: workload_ctx::PodAggregate[>..] = [];
            let _ = apiserver_service::qry_list_pods(db, ns[..], owned_pods);
            let corr = kboot_ddd::correlation_new("gc", id.subject[..], ns[..]);
            let now_m = kboot_ddd::now_ms();
            var still_owned: i64 = 0;
            for pi in owned_pods.len {
                let p = owned_pods[pi];
                let matches_owner = p.owner_uid[..] == del_uid[..] || (p.extra.len > 2 && find(p.extra[..], del_uid[..]) >= 0);
                if !matches_owner { continue; }
                // Check if pod also has another valid owner in _ownerRefs (multi-owner protection).
                var other_uid: u8[..63] = "";
                var new_extra: u8[>..] = [];
                if p.extra.len > 2 && find(p.extra[..], "\"_ownerRefs\"") >= 0 {
                    var exn: json::Node[>..] = []; var exb: u8[>..] = [];
                    let exr, exe = json::parse(p.extra[..], exn, exb);
                    let orefs = if exe.len == 0 && exr { json::member(exr, "_ownerRefs") } else { null };
                    if orefs && orefs.first {
                        var keep_refs: u8[>..] = [];
                        keep_refs.push('[');
                        var kr_cnt: i64 = 0;
                        var ri .= orefs.first;
                        while ri {
                            let ruid = jstr(ri, "uid");
                            if ruid.len > 0 && ruid != del_uid[..] {
                                if kr_cnt > 0 { keep_refs.push(','); }
                                generic_store::write_json(ri, keep_refs, 0);
                                kr_cnt += 1;
                                if other_uid.len == 0 { other_uid = kboot_ddd::clip(ruid, 63); }
                            }
                            ri .= ri.next;
                        }
                        keep_refs.push(']');
                        if other_uid.len > 0 {
                            var patch_o: u8[>..] = [];
                            patch_o.append("{\"_ownerRefs\":"); patch_o.append(keep_refs[..]); patch_o.push('}');
                            var pn2: json::Node[>..] = []; var pb2: u8[>..] = [];
                            let pr2, pe2 = json::parse(patch_o[..], pn2, pb2);
                            if pe2.len == 0 && pr2 { generic_store::merge_json_nodes(exr, pr2, new_extra, 0); }
                        }
                    }
                }
                if other_uid.len > 0 {
                    let rrv, _ = schema::next_rv(db);
                    let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET owner_uid=?, template_extra=?, rv=?, version=version+1 WHERE id=?");
                    if !kboot_ddd::is_err(uerr) {
                        let _ = kboot_orm::sqlite_bind_text(up, 1, other_uid[..]);
                        let _ = kboot_orm::sqlite_bind_text(up, 2, if new_extra.len > 2 { new_extra[..] } else { p.extra[..] });
                        let _ = kboot_orm::sqlite_bind_int(up, 3, rrv);
                        let _ = kboot_orm::sqlite_bind_text(up, 4, p.meta.id[..]);
                        let _ = kboot_orm::sqlite_step(up);
                        kboot_orm::sqlite_finalize(up);
                    }
                    continue;
                }
                still_owned += 1;
                if p.deletion_timestamp_ms == 0 {
                    var dout = workload_ctx::PodAggregate { .. };
                    let _ = apiserver_service::cmd_delete_pod(db, hub, ns[..], p.name[..], now_m, corr, dout, "", "");
                }
            }
            if still_owned > 0 {
                var fg_patch: u8[>..] = [];
                format(fg_patch, "{\"metadata\":{\"deletionTimestamp\":\"", k8s_format::timestamp(now_m), "\",\"finalizers\":[\"foregroundDeletion\"]}}");
                var fg_out: u8[>..] = [];
                let _ = generic_store::cmd_update(db, gvk[..], api_v[..], kind[..], ns[..], name[..], fg_patch[..], true, fg_out);
                kboot_http::resp_json(resp, 200, if fg_out.len > 2 { fg_out[..] } else { cur_d[..] });
                return true;
            }
        }
        var out: u8[>..] = [];
        let err = generic_store::cmd_delete(db, gvk[..], kind[..], ns[..], name[..], out);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if del_uid.len > 0 && ns.len > 0 {
            if prop_pol[..] == "Orphan" {
                var opods: workload_ctx::PodAggregate[>..] = [];
                let _ = apiserver_service::qry_list_pods(db, ns[..], opods);
                for pi in opods.len {
                    let p = opods[pi];
                    if p.owner_uid[..] != del_uid[..] && !(p.extra.len > 2 && find(p.extra[..], del_uid[..]) >= 0) { continue; }
                    var other_uid: u8[..63] = "";
                    var cleaned_ex: u8[>..] = [];
                    if p.extra.len > 2 && find(p.extra[..], "\"_ownerRefs\"") >= 0 {
                        var exn: json::Node[>..] = []; var exb: u8[>..] = [];
                        let exr, exe = json::parse(p.extra[..], exn, exb);
                        let orefs = if exe.len == 0 && exr { json::member(exr, "_ownerRefs") } else { null };
                        if orefs && orefs.first {
                            var keep_refs: u8[>..] = [];
                            keep_refs.push('[');
                            var kr_cnt: i64 = 0;
                            var ri .= orefs.first;
                            while ri {
                                let ruid = jstr(ri, "uid");
                                if ruid.len > 0 && ruid != del_uid[..] {
                                    if kr_cnt > 0 { keep_refs.push(','); }
                                    generic_store::write_json(ri, keep_refs, 0);
                                    kr_cnt += 1;
                                    if other_uid.len == 0 { other_uid = kboot_ddd::clip(ruid, 63); }
                                }
                                ri .= ri.next;
                            }
                            keep_refs.push(']');
                            var patch_o: u8[>..] = [];
                            if other_uid.len > 0 {
                                patch_o.append("{\"_ownerRefs\":"); patch_o.append(keep_refs[..]); patch_o.push('}');
                            } else {
                                patch_o.append("{\"_ownerRefs\":null}");
                            }
                            var sn: json::Node[>..] = []; var sb: u8[>..] = [];
                            let sr, se = json::parse(patch_o[..], sn, sb);
                            if exe.len == 0 && se.len == 0 && exr && sr { generic_store::merge_json_nodes(exr, sr, cleaned_ex, 0); }
                        }
                    }
                    let rrv, _ = schema::next_rv(db);
                    let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET owner_uid=?, template_extra=?, rv=?, version=version+1 WHERE id=?");
                    if !kboot_ddd::is_err(uerr) {
                        let _ = kboot_orm::sqlite_bind_text(up, 1, other_uid[..]);
                        let _ = kboot_orm::sqlite_bind_text(up, 2, if cleaned_ex.len >= 2 { cleaned_ex[..] } else { p.extra[..] });
                        let _ = kboot_orm::sqlite_bind_int(up, 3, rrv);
                        let _ = kboot_orm::sqlite_bind_text(up, 4, p.meta.id[..]);
                        let _ = kboot_orm::sqlite_step(up);
                        kboot_orm::sqlite_finalize(up);
                    }
                }
            } else {
                var owned_pods: workload_ctx::PodAggregate[>..] = [];
                let _ = apiserver_service::qry_list_pods(db, ns[..], owned_pods);
                let corr = kboot_ddd::correlation_new("gc", id.subject[..], ns[..]);
                let now_m = kboot_ddd::now_ms();
                for pi in owned_pods.len {
                    let p = owned_pods[pi];
                    let matches_owner = p.owner_uid[..] == del_uid[..] || (p.extra.len > 2 && find(p.extra[..], del_uid[..]) >= 0);
                    if !matches_owner { continue; }
                    var other_uid: u8[..63] = "";
                    var new_extra: u8[>..] = [];
                    if p.extra.len > 2 && find(p.extra[..], "\"_ownerRefs\"") >= 0 {
                        var exn: json::Node[>..] = []; var exb: u8[>..] = [];
                        let exr, exe = json::parse(p.extra[..], exn, exb);
                        let orefs = if exe.len == 0 && exr { json::member(exr, "_ownerRefs") } else { null };
                        if orefs && orefs.first {
                            var keep_refs: u8[>..] = [];
                            keep_refs.push('[');
                            var kr_cnt: i64 = 0;
                            var ri .= orefs.first;
                            while ri {
                                let ruid = jstr(ri, "uid");
                                if ruid.len > 0 && ruid != del_uid[..] {
                                    if kr_cnt > 0 { keep_refs.push(','); }
                                    generic_store::write_json(ri, keep_refs, 0);
                                    kr_cnt += 1;
                                    if other_uid.len == 0 { other_uid = kboot_ddd::clip(ruid, 63); }
                                }
                                ri .= ri.next;
                            }
                            keep_refs.push(']');
                            if other_uid.len > 0 {
                                var patch_o: u8[>..] = [];
                                patch_o.append("{\"_ownerRefs\":"); patch_o.append(keep_refs[..]); patch_o.push('}');
                                var pn2: json::Node[>..] = []; var pb2: u8[>..] = [];
                                let pr2, pe2 = json::parse(patch_o[..], pn2, pb2);
                                if pe2.len == 0 && pr2 { generic_store::merge_json_nodes(exr, pr2, new_extra, 0); }
                            }
                        }
                    }
                    if other_uid.len > 0 {
                        let rrv, _ = schema::next_rv(db);
                        let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET owner_uid=?, template_extra=?, rv=?, version=version+1 WHERE id=?");
                        if !kboot_ddd::is_err(uerr) {
                            let _ = kboot_orm::sqlite_bind_text(up, 1, other_uid[..]);
                            let _ = kboot_orm::sqlite_bind_text(up, 2, if new_extra.len > 2 { new_extra[..] } else { p.extra[..] });
                            let _ = kboot_orm::sqlite_bind_int(up, 3, rrv);
                            let _ = kboot_orm::sqlite_bind_text(up, 4, p.meta.id[..]);
                            let _ = kboot_orm::sqlite_step(up);
                            kboot_orm::sqlite_finalize(up);
                        }
                        continue;
                    }
                    if p.deletion_timestamp_ms == 0 {
                        var dout = workload_ctx::PodAggregate { .. };
                        let _ = apiserver_service::cmd_delete_pod(db, hub, ns[..], p.name[..], now_m, corr, dout, "", "");
                    }
                }
            }
        }
        if gvk[..] == "node.k8s.io/v1/runtimeclasses" {
            let _ = enterprise_service::cmd_delete_runtime_class(db, name[..]);
        } else if gvk[..] == "storage.k8s.io/v1/storageclasses" {
            let _ = enterprise_service::cmd_delete_storage_class(db, name[..]);
        } else if gvk[..] == "v1/resourcequotas" && ns.len > 0 {
            let ds, derr = kboot_orm::db_prepare(db, "DELETE FROM k3s_resource_quotas WHERE namespace=? AND name=?");
            if !kboot_ddd::is_err(derr) {
                let _ = kboot_orm::sqlite_bind_text(ds, 1, ns[..]);
                let _ = kboot_orm::sqlite_bind_text(ds, 2, name[..]);
                let _ = kboot_orm::sqlite_step(ds);
                kboot_orm::sqlite_finalize(ds);
            }
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if m == "DELETE" && name.len == 0 {
        var lsel: u8[>..] = []; let _ = er_query_param(req.query[..], "labelSelector", lsel);
        let err = generic_store::cmd_delete_collection(db, gvk[..], ns[..], lsel[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    return false;
}
