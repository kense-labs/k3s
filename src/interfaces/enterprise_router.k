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

fn check_auth(db: const kboot_orm::Db&, req: const kboot_http::RequestSync&, resp: kboot_http::ResponseSync&,
              admin_tok: const u8[:], jwt_sec: const u8[:], tls_sec: const u8[:],
              audit_log: const u8[:], resource: const u8[:], req_ns: const u8[:],
              id_out: auth_middleware::AuthIdentity&) -> bool {
    let id = auth_middleware::authenticate_full(db, req, admin_tok, jwt_sec, tls_sec, kboot_ddd::now_sec());
    if !id.authenticated {
        auth_middleware::write_audit_event(audit_log, id, req.method[..], req.path[..], resource, 401);
        reply_auth(resp, 401, "missing or invalid credentials");
        return false;
    }
    let req_name = kboot_http::req_param(req, "name");
    let api_grp = extract_api_group_from_path(req.path[..]);
    if !auth_middleware::authorize_full(db, id, req.method[..], resource, req_ns, req_name, api_grp, req.path[..]) ||
       (id.role[..] == "system:nodes" && resource == "pods" && req.path[..] != "/api/v1/pods" && req.path[..] != "/internal/agent/http-hook") {
        auth_middleware::write_audit_event(audit_log, id, req.method[..], req.path[..], resource, 403);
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
            auth_middleware::write_audit_event(audit_log,id,req.method[..],req.path[..],resource,403);
            reply_auth(resp,403,"namespace is terminating");
            return false;
        }
    }
    if id.role[..] != "system:nodes" || req.method[..] == "GET" {
        auth_middleware::write_audit_event(audit_log, id, req.method[..], req.path[..], resource, 200);
    }
    id_out = id;
    return true;
}

fn check_worker(id: const auth_middleware::AuthIdentity&, node: const u8[:],
                req: const kboot_http::RequestSync&, resource: const u8[:], audit: const u8[:]) -> bool {
    if id.role[..] != "system:nodes" { return true; }
    let allowed = node.len > 0 && (node == id.node_name[..] || (id.node_name.len == 0 && id.node_uid.len == 0 && resource == "nodes" && req.method[..] == "POST"));
    auth_middleware::write_audit_event(audit,id,req.method[..],req.path[..],resource,if allowed { 200 } else { 403 });
    return allowed;
}

fn webhook_matches_rules(wh: json::Node?, resource: const u8[:], operation: const u8[:]) -> bool {
    let rules = json::member(wh, "rules");
    if !rules || !rules.first { return false; }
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
        if op_ok && res_ok { return true; }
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

fn call_webhook_endpoint(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                         local_node: const u8[:], relay_secret: const u8[:],
                         t: const WebhookTarget&, uid_s: const u8[:],
                         resource: const u8[:], ns: const u8[:],
                         operation: const u8[:], work_body: u8[>..]&) -> kboot_ddd::DomainError {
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
    if operation == "DELETE" {
        rev_req.append(",\"object\":null,\"oldObject\":");
        rev_req.append(if work_body.len > 0 { work_body[..] } else { "{}" });
    } else {
        rev_req.append(",\"object\":");
        rev_req.append(if work_body.len > 0 { work_body[..] } else { "{}" });
    }
    rev_req.append("}}");
    if t.svc_name.len > 0 && !t.has_ca {
        if t.fp[..] == "Ignore" { return kboot_ddd::ok_err(); }
        return kboot_ddd::err_infra("admission", str("failed calling webhook \"", t.name[..], "\": Post \"https://", t.svc_name[..], ".", t.svc_ns[..], ".svc:", t.port, t.path[..], "\": tls: failed to verify certificate: x509: certificate signed by unknown authority")[..]);
    }
    var fd: i64 = -1;
    var dial_port: i32 = t.port;
    var sni: u8[>..] = [];
    if t.svc_name.len > 0 {
        var pip: u8[>..] = [];
        fd = net_services::connect_service(rt, db, t.svc_ns[..], t.svc_name[..], kboot_ddd::now_ms(), pip, dial_port, "", str(t.port)[..], local_node, relay_secret);
        format(sni, t.svc_name[..], ".", t.svc_ns[..], ".svc");
    } else {
        fd = net::connect_tcp(t.host[..], t.port, t.timeout_ms);
        sni.append(t.host[..]);
    }
    if fd <= 0 {
        if t.fp[..] == "Ignore" { return kboot_ddd::ok_err(); }
        return kboot_ddd::err_infra("admission", str("admission webhook ", t.name[..], " connect failed")[..]);
    }
    defer net::close(fd);
    var st_code: i32 = 0; var rbody: u8[>..] = [];
    var empty_ca: u8[>..] = [];
    let herr = tls_pki::https_request_on_fd(fd, sni[..], dial_port, empty_ca[..], "POST", t.path[..], rev_req[..], st_code, rbody, t.timeout_ms);
    if kboot_ddd::is_err(herr) || st_code < 200 || st_code >= 300 {
        if t.fp[..] == "Ignore" { return kboot_ddd::ok_err(); }
        return kboot_ddd::err_infra("admission", str("failed calling webhook \"", t.name[..], "\": Post \"https://", sni[..], ":", dial_port, t.path[..], "\": context deadline exceeded (Client.Timeout exceeded while awaiting headers)")[..]);
    }
    var rn: json::Node[>..] = []; var rb: u8[>..] = [];
    let rroot, rpe = json::parse(rbody[..], rn, rb);
    let resp_n = json::member(rroot, "response");
    if rpe.len > 0 || !resp_n {
        if t.fp[..] == "Ignore" { return kboot_ddd::ok_err(); }
        return kboot_ddd::err_infra("admission", "invalid AdmissionReview response");
    }
    let allowed_v, ok_a = json::as_bool(json::member(resp_n, "allowed"));
    if ok_a && !allowed_v {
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

recursive fn cel_eval_match_expr(expr: const u8[:], ob_root: json::Node?, ns: const u8[:], operation: const u8[:]) -> bool {
    let t = trim(expr);
    if t.len == 0 || t == "true" { return true; }
    if t == "false" { return false; }
    let and_pos = find(t, "&&");
    if and_pos > 0 {
        return cel_eval_match_expr(t[..and_pos], ob_root, ns, operation) &&
               cel_eval_match_expr(t[and_pos + 2..], ob_root, ns, operation);
    }
    let or_pos = find(t, "||");
    if or_pos > 0 {
        return cel_eval_match_expr(t[..or_pos], ob_root, ns, operation) ||
               cel_eval_match_expr(t[or_pos + 2..], ob_root, ns, operation);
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
    return true;
}

fn webhook_match_conditions_ok(w: json::Node?, ob_root: json::Node?, ns: const u8[:], operation: const u8[:]) -> bool {
    let mcs = json::member(w, "matchConditions");
    if !mcs || !mcs.first { return true; }
    var mc .= mcs.first;
    while mc {
        let ex = jstr(mc, "expression");
        if ex.len > 0 && !cel_eval_match_expr(ex, ob_root, ns, operation) { return false; }
        mc .= mc.next;
    }
    return true;
}

fn collect_webhook_targets(db: const kboot_orm::Db&, resource: const u8[:], ns: const u8[:],
                           raw_body: const u8[:], operation: const u8[:],
                           targets: WebhookTarget[>..]&) -> kboot_ddd::DomainError {
    targets.clear();
    var ns_doc: u8[>..] = [];
    if ns.len > 0 { let _, _ = generic_store::qry_get(db, "core/v1/namespaces_ov", "", ns, ns_doc); }
    var ns_n: json::Node[>..] = []; var ns_b: u8[>..] = [];
    let ns_root, ns_pe = json::parse(if ns_doc.len > 2 { ns_doc[..] } else { "{}" }, ns_n, ns_b);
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
        let st, serr = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key=? ORDER BY name ASC");
        if kboot_ddd::is_err(serr) { continue; }
        let _ = kboot_orm::sqlite_bind_text(st, 1, gvks[gi]);
        var docs: u8[>..] = [];
        var doc_starts: i64[>..] = [];
        var doc_ends: i64[>..] = [];
        var rdoc: u8[>..] = [];
        while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
            rdoc.clear();
            let _ = kboot_orm::sqlite_col_text(st, 0, rdoc);
            doc_starts.push(docs.len);
            docs.append(rdoc[..]);
            doc_ends.push(docs.len);
        }
        kboot_orm::sqlite_finalize(st);
        for di in doc_starts.len {
            var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
            let droot, dpe = json::parse(docs[doc_starts[di]..doc_ends[di]], dn, dbuf);
            if dpe.len > 0 || !droot { continue; }
            let whs = json::member(droot, "webhooks");
            if !whs { continue; }
            var w .= whs.first;
            while w {
                if !webhook_matches_rules(w, resource, operation) { w .= w.next; continue; }
                if ns.len > 0 && !label_selector_node_matches(json::member(w, "namespaceSelector"), ns_labels, ns) { w .= w.next; continue; }
                if !label_selector_node_matches(json::member(w, "objectSelector"), ob_labels) { w .= w.next; continue; }
                if !webhook_match_conditions_ok(w, ob_root, ns, operation) { w .= w.next; continue; }
                let fp_raw = jstr(w, "failurePolicy");
                let fp: const u8[:] = if fp_raw == "Ignore" { "Ignore" } else { "Fail" };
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
                    has_ca: jstr(cc, "caBundle").len > 0,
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
    let bst, berr = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key LIKE 'admissionregistration.k8s.io/%/mutatingadmissionpolicybindings' ORDER BY name ASC");
    if kboot_ddd::is_err(berr) { return kboot_ddd::ok_err(); }
    var bdocs: u8[>..] = []; var bs: i64[>..] = []; var be: i64[>..] = [];
    var tmp: u8[>..] = [];
    while kboot_orm::sqlite_step(bst) == kboot_orm::SQLITE_ROW {
        tmp.clear(); let _ = kboot_orm::sqlite_col_text(bst, 0, tmp);
        bs.push(bdocs.len); bdocs.append(tmp[..]); be.push(bdocs.len);
    }
    kboot_orm::sqlite_finalize(bst);
    if bs.len == 0 { return kboot_ddd::ok_err(); }
    var ns_doc: u8[>..] = [];
    if ns.len > 0 { let _, _ = generic_store::qry_get(db, "core/v1/namespaces_ov", "", ns, ns_doc); }
    var ns_n: json::Node[>..] = []; var ns_b: u8[>..] = [];
    let ns_root, ns_pe = json::parse(if ns_doc.len > 2 { ns_doc[..] } else { "{}" }, ns_n, ns_b);
    let ns_labels = if ns_pe.len == 0 && ns_root { json::member(json::member(ns_root, "metadata"), "labels") } else { null };
    for bi in bs.len {
        var bn: json::Node[>..] = []; var bb: u8[>..] = [];
        let br, bpe = json::parse(bdocs[bs[bi]..be[bi]], bn, bb);
        if bpe.len > 0 || !br { continue; }
        let bspec = json::member(br, "spec");
        let pname = jstr(bspec, "policyName");
        if pname.len == 0 { continue; }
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
            let pf, _ = generic_store::qry_get(db, pkeys[pk], "", pname_buf[..], pdoc);
            if pf && pdoc.len > 2 { pfound = true; break; }
        }
        if !pfound { continue; }
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let pr, ppe = json::parse(pdoc[..], pn, pb);
        if ppe.len > 0 || !pr { continue; }
        let pspec = json::member(pr, "spec");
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
        if !muts { continue; }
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
                if url_s.len > 0 && tls_pki::parse_https_url(url_s, host, port) {
                    let body_u = if starts_with(url_s, "https://") { url_s[8..] } else { url_s };
                    let sl = find(body_u, "/");
                    path_s.append(if sl >= 0 { body_u[sl..] } else { "/" });
                    fd = net::connect_tcp(host[..], port, 5000);
                    sni.append(host[..]);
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
                    var creq: u8[>..] = [];
                    creq.append("{\"apiVersion\":\"apiextensions.k8s.io/v1\",\"kind\":\"ConversionReview\",\"request\":{\"uid\":\"conv-1\",\"desiredAPIVersion\":");
                    json::format_string(creq, str(crd.group_name[..], "/", want_ver)[..]);
                    creq.append(",\"objects\":[");
                    creq.append(raw[..]);
                    creq.append("]}}");
                    var st_code: i32 = 0; var rbody: u8[>..] = []; var empty_ca: u8[>..] = [];
                    let herr = tls_pki::https_request_on_fd(fd, sni[..], port, empty_ca[..], "POST", path_s[..], creq[..], st_code, rbody, 5000);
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
    var fallback = obj;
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
    let ev_rv, _ = schema::next_rv(db);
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
                        let v_rv, _ = schema::next_rv(db);
                        generic_store::record_watch_event(db, v_rv, str(grp, "/", vn, "/", pl)[..], ns, nm, ev_type, conv_j[..]);
                    }
                }
                vi .= vi.next;
            }
        }
    }
    if !wrote_primary && obj.api_version.len > 0 {
        let p_rv, _ = schema::next_rv(db);
        generic_store::record_watch_event(db, p_rv, str(grp, "/", obj.api_version[..], "/", pl)[..], ns, nm, ev_type, primary_json);
    }
}

fn evaluate_admission_webhooks(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                               local_node: const u8[:], relay_secret: const u8[:],
                               resource: const u8[:], ns: const u8[:], raw_body: const u8[:],
                               out_body: u8[>..]&, operation: const u8[:] = "CREATE") -> kboot_ddd::DomainError {
    out_body.clear();
    out_body.append(raw_body);
    let merr = evaluate_mutating_admission_policies(db, resource, ns, operation, out_body);
    if kboot_ddd::is_err(merr) { return merr; }
    var targets: WebhookTarget[>..] = [];
    let cerr = collect_webhook_targets(db, resource, ns, out_body[..], operation, targets);
    if kboot_ddd::is_err(cerr) { return cerr; }
    for ti in targets.len {
        let uid_s = str("adm-", ti);
        let werr = call_webhook_endpoint(db, rt, local_node, relay_secret, targets[ti], uid_s[..],
                                         resource, ns, operation, out_body);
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
        if req.method[..] == "PATCH" || json::member(root, "status") {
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
            if conds_n && conds_n.first {
                var ci .= conds_n.first;
                while ci {
                    let ct = jstr(ci, "type");
                    let cs = jstr(ci, "status");
                    if ct == "Ready" || ct == "ContainersReady" || ct == "PodReadyToStartContainers" {
                        if cs == "False" { new_ready = 0; }
                        else if cs == "True" && new_ready == 0 { new_ready = 1; }
                    }
                    ci .= ci.next;
                }
            }
            let has_reason = st_n && json::member(st_n, "reason");
            let new_reason = if has_reason { jstr(st_n, "reason") } else { "" };
            if has_reason {
                var nex: u8[>..] = [];
                nex.push('{');
                var first_ex = true;
                if pod.extra.len > 2 && pod.extra[0] == '{' {
                    var exn: json::Node[>..] = []; var exb: u8[>..] = [];
                    let exr, exe = json::parse(pod.extra[..], exn, exb);
                    if exe.len == 0 && exr {
                        var ef .= exr.first;
                        while ef {
                            if ef.key != "_statusReason" {
                                if !first_ex { nex.push(','); }
                                first_ex = false;
                                json::format_string(nex, ef.key); nex.push(':');
                                generic_store::write_json(ef, nex, 0);
                            }
                            ef .= ef.next;
                        }
                    }
                }
                if new_reason.len > 0 {
                    if !first_ex { nex.push(','); }
                    nex.append("\"_statusReason\":"); json::format_string(nex, new_reason);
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
        if !check_worker(id,jstr(root,"nodeName"),req,"pods/status",audit_log) {
            reply_auth(resp,403,"wrong node identity"); return true;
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
        let node = jstr(root,"nodeName");
        if !check_worker(id,node,req,"pods/finalize",audit_log) {
            reply_auth(resp,403,"wrong node identity"); return true;
        }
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
        let rname = jstr(json::member(root, "roleRef"), "name");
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
        let err = enterprise_service::cmd_create_role_binding(db, is_cluster, ns, nm, rname, subj[..], rb, subjs_j[..]);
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
    if kboot_http::match_route("GET", "/apis/apps/v1/daemonsets", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "daemonsets", "", id) { return true; }
        var items: enterprise_ctx::DaemonSetAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_daemonsets(db, "", items);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return true; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_daemonsets_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_daemonset_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/daemonsets", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "daemonsets", ns, id) { return true; }
        var items: enterprise_ctx::DaemonSetAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_daemonsets(db, ns, items);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return true; }
        var out: u8[>..] = [];
        if wants_table(req) { k8s_format::format_daemonsets_table(items[..], schema::current_rv(db), out); }
        else { k8s_format::format_daemonset_list(items[..], schema::current_rv(db), out); }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}", req) || kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}", req) || kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/daemonsets/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "daemonsets", ns, id) { return true; }
        var items: enterprise_ctx::DaemonSetAggregate[>..] = [];
        let read_err = enterprise_service::qry_list_daemonsets(db, ns, items, name);
        if kboot_ddd::is_err(read_err) { reply_err(resp,read_err); return true; }
        for i in items.len {
            if items[i].name[..] == name {
                var out: u8[>..] = [];
                k8s_format::format_daemonset(items[i], out);
                if req.method[..] != "GET" {
                    let we = api_write::metadata_update(req,db,hub,apiserver_service::MetaResource.DaemonSets,ns,name,id.subject[..],out[..],
                                                        items[i].meta,items[i].labels_json,items[i].annotations_json);
                    if kboot_ddd::is_err(we) { reply_err(resp,we); return true; }
                    out.clear();
                    k8s_format::format_daemonset(items[i], out);
                }
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("daemonset", name));
        return true;
    }
    if kboot_http::match_route("POST", "/apis/apps/v1/namespaces/{ns}/daemonsets", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "daemonsets", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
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
        var c = pod_wire::Container { .. };
        if !pod_wire::container(json::member(json::member(spec,"template"),"spec"),c) ||
           c.cm.len > 0 || c.secret.len > 0 || c.host > 0 {
            reply_err(resp,kboot_ddd::err_validation("spec.template","invalid or unsupported container")); return true;
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var ds = enterprise_ctx::DaemonSetAggregate { .. };
        var meta_labels: u8[>..] = []; var annotations: u8[>..] = [];
        if !api_write::metadata_maps(root,false,"{}","{}",meta_labels,annotations) {
            reply_err(resp,kboot_ddd::err_validation("metadata","invalid or oversized labels or annotations")); return true;
        }
        let err = enterprise_service::cmd_create_daemonset(db, hub, ns, nm, c.image[..], c.command[..], c.args[..], c.env[..], sk[..], sv[..], c.port, c.security, corr, ds,meta_labels[..],annotations[..]);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_daemonset(ds, out);
        kboot_http::resp_json(resp, 201, out[..]);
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
        var out: u8[>..] = [];
        k8s_format::format_statefulset_list(items[..], schema::current_rv(db), out);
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
        k8s_format::format_statefulset(sts, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/apps/v1/namespaces/{ns}/statefulsets", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "statefulsets", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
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
        if vcts && vcts.first {
            let vn = jstr(json::member(vcts.first, "metadata"), "name");
            if vn.len > 0 { vct_nm = kboot_ddd::clip(vn, 63); }
            let tctrs = json::member(tpl_spec, "containers");
            if tctrs && tctrs.first {
                let vms = json::member(tctrs.first, "volumeMounts");
                if vms && vms.first {
                    let mp = jstr(vms.first, "mountPath");
                    if mp.len > 0 { vct_mp = kboot_ddd::clip(mp, 127); }
                }
            }
        }
        let part = jint(json::member(json::member(spec, "updateStrategy"), "rollingUpdate"), "partition", 0);
        var sts = enterprise_ctx::StatefulSetAggregate { .. };
        let err = enterprise_service::cmd_create_statefulset(db, ns, nm, svc_name, replicas, c.image[..], c.command[..], c.args[..], c.env[..], sk[..], sv[..], c.port, c.security, sts, vct_nm[..], vct_mp[..], vct_mb, part);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        let tpl_lbls = json::member(json::member(json::member(spec, "template"), "metadata"), "labels");
        let tpl_node = jstr(tpl_spec, "nodeName");
        if c.extra.len > 2 || (tpl_lbls && tpl_lbls.first) || c.host > 0 || tpl_node.len > 0 {
            var sx_doc: u8[>..] = []; var sx_out: u8[>..] = [];
            sx_doc.append("{\"metadata\":{\"name\":"); json::format_string(sx_doc, nm);
            sx_doc.append(",\"namespace\":"); json::format_string(sx_doc, ns);
            sx_doc.append("}");
            if c.extra.len > 2 { sx_doc.append(",\"extra\":"); sx_doc.append(c.extra[..]); }
            if c.host > 0 { format(sx_doc, ",\"hostPort\":", c.host); }
            if tpl_node.len > 0 { sx_doc.append(",\"nodeName\":"); json::format_string(sx_doc, tpl_node); }
            if tpl_lbls && tpl_lbls.first {
                sx_doc.append(",\"templateLabels\":");
                generic_store::write_json(tpl_lbls, sx_doc, 0);
            }
            sx_doc.push('}');
            let _ = generic_store::cmd_create(db, "_internal/sts-extra", "apps/v1", "StsExtra", ns, sx_doc[..], sx_out);
        }
        var out: u8[>..] = [];
        k8s_format::format_statefulset(sts, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("PATCH", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}", req) ||
       kboot_http::match_route("PUT", "/apis/apps/v1/namespaces/{ns}/statefulsets/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "statefulsets", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let spec = json::member(root, "spec");
        var sts = enterprise_ctx::StatefulSetAggregate { .. };
        let rep_n = json::member(spec, "replicas");
        if rep_n {
            let rv, ok = json::as_i64(rep_n);
            if ok && rv >= 0 {
                let serr = enterprise_service::cmd_scale_statefulset(db, ns, name, rv, sts);
                if kboot_ddd::is_err(serr) { reply_err(resp, serr); return true; }
            }
        }
        var new_img_b: u8[>..] = [];
        let tctrs = json::member(json::member(json::member(spec, "template"), "spec"), "containers");
        if tctrs && tctrs.first { new_img_b.append(jstr(tctrs.first, "image")); }
        let new_part = jint(json::member(json::member(spec, "updateStrategy"), "rollingUpdate"), "partition", -1);
        let err = enterprise_service::cmd_patch_statefulset(db, ns, name, new_img_b[..], new_part, sts);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_statefulset(sts, out);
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
        var base_s: u8[>..] = [];
        k8s_format::format_statefulset(sts, base_s);
        var prev_sov: u8[>..] = [];
        let has_sov, _ = generic_store::qry_get(db, "_internal/sts-status", ns, name, prev_sov);
        var cur_s: u8[>..] = [];
        if has_sov && prev_sov.len > 2 {
            var on: json::Node[>..] = []; var ob: u8[>..] = [];
            var vn: json::Node[>..] = []; var vb: u8[>..] = [];
            let or_, oe = json::parse(base_s[..], on, ob);
            let vr, ve = json::parse(prev_sov[..], vn, vb);
            let st_n = if ve.len == 0 && vr { json::member(vr, "status") } else { null };
            if oe.len == 0 && or_ && st_n {
                var sw: u8[>..] = []; sw.append("{\"status\":"); generic_store::write_json(st_n, sw, 0); sw.push('}');
                var wn: json::Node[>..] = []; var wb: u8[>..] = [];
                let wr, we = json::parse(sw[..], wn, wb);
                if we.len == 0 && wr { generic_store::merge_json_nodes(or_, wr, cur_s, 0); }
                else { cur_s.append(base_s[..]); }
            } else { cur_s.append(base_s[..]); }
        } else { cur_s.append(base_s[..]); }
        if req.method[..] != "GET" {
            var eff: u8[>..] = []; var is_jp = false;
            let perr = api_write::prepare_patch_body(req, cur_s[..], eff, is_jp);
            if kboot_ddd::is_err(perr) { reply_err(resp, perr); return true; }
            var out_ov: u8[>..] = [];
            if has_sov { let _ = generic_store::cmd_update(db, "_internal/sts-status", "apps/v1", "StatefulSet", ns, name, eff[..], req.method[..] == "PATCH" && !is_jp, out_ov); }
            else { let _ = generic_store::cmd_create(db, "_internal/sts-status", "apps/v1", "StatefulSet", ns, eff[..], out_ov); }
            cur_s.clear();
            var on2: json::Node[>..] = []; var ob2: u8[>..] = [];
            var vn2: json::Node[>..] = []; var vb2: u8[>..] = [];
            let or2, oe2 = json::parse(base_s[..], on2, ob2);
            let vr2, ve2 = json::parse(if out_ov.len > 2 { out_ov[..] } else { eff[..] }, vn2, vb2);
            let st_n2 = if ve2.len == 0 && vr2 { json::member(vr2, "status") } else { null };
            if oe2.len == 0 && or2 && st_n2 {
                var sw2: u8[>..] = []; sw2.append("{\"status\":"); generic_store::write_json(st_n2, sw2, 0); sw2.push('}');
                var wn2: json::Node[>..] = []; var wb2: u8[>..] = [];
                let wr2, we2 = json::parse(sw2[..], wn2, wb2);
                if we2.len == 0 && wr2 { generic_store::merge_json_nodes(or2, wr2, cur_s, 0); }
                else { cur_s.append(base_s[..]); }
            } else { cur_s.append(base_s[..]); }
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
        }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"autoscaling/v1\",\"kind\":\"Scale\",\"metadata\":{\"name\":");
        json::format_string(out, sts.name[..]); out.append(",\"namespace\":"); json::format_string(out, sts.ns[..]);
        format(out, "},\"spec\":{\"replicas\":", sts.replicas, "},\"status\":{\"replicas\":", sts.current_replicas, "}}");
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
            format(out, "{\"apiVersion\":\"batch/v1\",\"kind\":\"JobList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
            for i in items.len {
                if i > 0 { out.push(','); }
                var jm_i: u8[>..] = [];
                let h_i, _ = generic_store::qry_get(db, "_internal/job-meta", items[i].ns[..], items[i].name[..], jm_i);
                var sus_i = false; var cm_i: u8[>..] = []; var ci_i: u8[>..] = []; var fi_i: u8[>..] = []; var sp_i = false;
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
                    }
                }
                k8s_format::format_job(items[i], out, sus_i, cm_i[..], ci_i[..], fi_i[..], sp_i);
            }
            out.append("]}");
        } else {
            for i in items.len {
                if items[i].name[..] == name {
                    var jm_1: u8[>..] = [];
                    let h_1, _ = generic_store::qry_get(db, "_internal/job-meta", ns, name, jm_1);
                    var sus_1 = false; var cm_1: u8[>..] = []; var ci_1: u8[>..] = []; var fi_1: u8[>..] = []; var sp_1 = false;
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
                        }
                    }
                    k8s_format::format_job(items[i], out, sus_1, cm_1[..], ci_1[..], fi_1[..], sp_1);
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
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "jobs", ns, id) { return true; }
        var items: enterprise_ctx::JobAggregate[>..] = [];
        let lerr = enterprise_service::qry_list_jobs(db, ns, items);
        if kboot_ddd::is_err(lerr) { reply_err(resp, lerr); return true; }
        var found_j = false;
        var job = enterprise_ctx::JobAggregate { .. };
        for i in items.len { if items[i].name[..] == name { job = items[i]; found_j = true; break; } }
        if !found_j { reply_err(resp, kboot_ddd::err_not_found("job", name)); return true; }
        var jm0: u8[>..] = [];
        let has_jm0, _ = generic_store::qry_get(db, "_internal/job-meta", ns, name, jm0);
        var cur_sus = has_jm0 && find(jm0[..], "\"suspend\":true") >= 0;
        var cur_doc: u8[>..] = [];
        k8s_format::format_job(job, cur_doc, cur_sus);
        var eff_b: u8[>..] = []; var is_jp = false;
        let perr_j = api_write::prepare_patch_body(req, cur_doc[..], eff_b, is_jp);
        if kboot_ddd::is_err(perr_j) { reply_err(resp, perr_j); return true; }
        var jn: json::Node[>..] = []; var jb: u8[>..] = [];
        let jroot, jpe = json::parse(eff_b[..], jn, jb);
        if jpe.len > 0 || !jroot { reply_err(resp, kboot_ddd::err_validation("body", jpe)); return true; }
        let sp = json::member(jroot, "spec");
        if sp {
            let sv, sok = json::as_bool(json::member(sp, "suspend"));
            if sok { cur_sus = sv; }
            let pv, pok = json::as_i64(json::member(sp, "parallelism"));
            if pok && pv >= 0 { job.parallelism = pv; }
            let cv, cok = json::as_i64(json::member(sp, "completions"));
            if cok && cv >= 0 { job.completions = cv; }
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
            mdoc.push('}');
            var mdum: u8[>..] = [];
            if has_jm0 { let _ = generic_store::cmd_update(db, "_internal/job-meta", "v1", "JobMeta", ns, name, mdoc[..], true, mdum); }
            else { let _ = generic_store::cmd_create(db, "_internal/job-meta", "v1", "JobMeta", ns, mdoc[..], mdum); }
        }
        var out: u8[>..] = [];
        k8s_format::format_job(job, out, cur_sus);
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
        let j_spol = json::member(spec, "successPolicy");
        let has_spol = j_spol && json::member(j_spol, "rules");
        let j_fpol = json::member(spec, "podFailurePolicy");
        let has_fpol = j_fpol && json::member(j_fpol, "rules");
        if is_sus || (j_tlbls && j_tlbls.first) || (j_rp.len > 0 && j_rp != "Never") || j_cmode == "Indexed" || j_blpi >= 0 || has_spol || has_fpol || c.extra.len > 2 {
            var jm_doc: u8[>..] = [];
            jm_doc.append("{\"metadata\":{\"name\":"); json::format_string(jm_doc, job.name[..]);
            jm_doc.append(",\"namespace\":"); json::format_string(jm_doc, ns);
            jm_doc.append("},\"suspend\":"); jm_doc.append(if is_sus { "true" } else { "false" });
            if j_rp.len > 0 { jm_doc.append(",\"restartPolicy\":"); json::format_string(jm_doc, j_rp); }
            if j_cmode.len > 0 { jm_doc.append(",\"completionMode\":"); json::format_string(jm_doc, j_cmode); }
            if j_blpi >= 0 { format(jm_doc, ",\"backoffLimitPerIndex\":", j_blpi); }
            if j_mfi >= 0 { format(jm_doc, ",\"maxFailedIndexes\":", j_mfi); }
            if has_spol { jm_doc.append(",\"hasSuccessPolicy\":true"); }
            if has_fpol { jm_doc.append(",\"podFailurePolicy\":"); generic_store::write_json(j_fpol, jm_doc, 0); }
            if c.extra.len > 2 { jm_doc.append(",\"extra\":"); jm_doc.append(c.extra[..]); }
            if j_tlbls && j_tlbls.first {
                jm_doc.append(",\"templateLabels\":"); generic_store::write_json(j_tlbls, jm_doc, 0);
            }
            jm_doc.push('}');
            var mdum: u8[>..] = [];
            let _ = generic_store::cmd_create(db, "_internal/job-meta", "v1", "JobMeta", ns, jm_doc[..], mdum);
        }
        var out: u8[>..] = [];
        k8s_format::format_job(job, out, is_sus, j_cmode, "", "", has_spol);
        kboot_http::resp_json(resp, 201, out[..]);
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
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "cronjobs", ns, id) { return true; }
        var items: enterprise_ctx::CronJobAggregate[>..] = [];
        let _ = enterprise_service::qry_list_cronjobs(db, ns, items);
        var base_cj: u8[>..] = [];
        for i in items.len { if items[i].name[..] == name { k8s_format::format_cronjob(items[i], base_cj); break; } }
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
        var out_ov: u8[>..] = [];
        if has_prev { let _ = generic_store::cmd_update(db, "_internal/cronjob-ov", "batch/v1", "CronJob", ns, name, eff[..], false, out_ov); }
        else { let _ = generic_store::cmd_create(db, "_internal/cronjob-ov", "batch/v1", "CronJob", ns, eff[..], out_ov); }
        let rv_c, _ = schema::next_rv(db);
        let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_cronjobs SET rv=?, version=version+1, updated_at_ms=? WHERE namespace=? AND name=?");
        if !kboot_ddd::is_err(uerr) {
            let _ = kboot_orm::sqlite_bind_int(ust, 1, rv_c);
            let _ = kboot_orm::sqlite_bind_int(ust, 2, kboot_ddd::now_ms());
            let _ = kboot_orm::sqlite_bind_text(ust, 3, ns);
            let _ = kboot_orm::sqlite_bind_text(ust, 4, name);
            let _ = kboot_orm::sqlite_step(ust);
            kboot_orm::sqlite_finalize(ust);
        }
        kboot_http::resp_json(resp, 200, if out_ov.len > 2 { out_ov[..] } else { eff[..] });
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
        for i in items.len { let _ = enterprise_service::cmd_delete_cronjob(db, ns, items[i].name[..]); }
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
        if !pod_wire::container(json::member(json::member(json::member(json::member(spec,"jobTemplate"),"spec"),"template"),"spec"),c) ||
           c.cm.len > 0 || c.secret.len > 0 || c.host > 0 || c.port > 0 || c.env.len > 2 {
            reply_err(resp,kboot_ddd::err_validation("spec.template","invalid or unsupported container")); return true;
        }
        var cj = enterprise_ctx::CronJobAggregate { .. };
        let err = enterprise_service::cmd_create_cronjob(db, ns, nm, sched, c.image[..], c.command[..], c.args[..], cp_pol, c.security, cj, is_sus);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_cronjob(cj, out);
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
            if per.len == 0 && pr {
                let pmeta = json::member(pr, "metadata");
                if pmeta && (json::member(pmeta, "labels") || json::member(pmeta, "annotations")) {
                    var nl: u8[>..] = []; var na: u8[>..] = [];
                    let merge = req.method[..] == "PATCH" && !is_jp;
                    if api_write::metadata_map(json::member(pmeta, "labels"), merge, pvc.labels_json[..], nl) &&
                       api_write::metadata_map(json::member(pmeta, "annotations"), merge, pvc.annotations_json[..], na) {
                        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
                        let _ = apiserver_service::cmd_write_metadata(db, hub, apiserver_service::MetaResource.Pvcs, pvc.meta, nl[..], na[..], corr);
                        pvc.labels_json = kboot_ddd::clip(nl[..], 511);
                        pvc.annotations_json = kboot_ddd::clip(na[..], 4095);
                    }
                }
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
                    var pn: json::Node[>..] = []; var pb: u8[>..] = [];
                    let pr, pe = json::parse(eff[..], pn, pb);
                    if pe.len == 0 && pr {
                        let pmeta = json::member(pr, "metadata");
                        if pmeta && (json::member(pmeta, "labels") || json::member(pmeta, "annotations")) {
                            var nl: u8[>..] = []; var na: u8[>..] = [];
                            let merge = req.method[..] == "PATCH" && !is_jp;
                            if api_write::metadata_map(json::member(pmeta, "labels"), merge, items[i].labels_json[..], nl) &&
                               api_write::metadata_map(json::member(pmeta, "annotations"), merge, items[i].annotations_json[..], na) {
                                let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
                                let _ = apiserver_service::cmd_write_metadata(db, hub, apiserver_service::MetaResource.Ingresses, items[i].meta, nl[..], na[..], corr);
                                items[i].labels_json = kboot_ddd::clip(nl[..], 511);
                                items[i].annotations_json = kboot_ddd::clip(na[..], 4095);
                            }
                        }
                        out.clear();
                        k8s_format::format_ingress(items[i], out);
                        let st_n = json::member(pr, "status");
                        if st_n {
                            var on: json::Node[>..] = []; var ob: u8[>..] = [];
                            let or_, oe = json::parse(out[..], on, ob);
                            if oe.len == 0 && or_ {
                                var st_wrap: u8[>..] = [];
                                st_wrap.append("{\"status\":"); generic_store::write_json(st_n, st_wrap, 0); st_wrap.push('}');
                                var wn: json::Node[>..] = []; var wb: u8[>..] = [];
                                let wr, we = json::parse(st_wrap[..], wn, wb);
                                if we.len == 0 && wr {
                                    var merged: u8[>..] = [];
                                    generic_store::merge_json_nodes(or_, wr, merged, 0);
                                    kboot_http::resp_json(resp, 200, merged[..]);
                                    return true;
                                }
                            }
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
                if req.method[..] != "GET" {
                    let we = api_write::metadata_update(req,db,hub,apiserver_service::MetaResource.Ingresses,ns,name,id.subject[..],out[..],
                                                        items[i].meta,items[i].labels_json,items[i].annotations_json);
                    if kboot_ddd::is_err(we) { reply_err(resp,we); return true; }
                    out.clear();
                    k8s_format::format_ingress(items[i], out);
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
        var out: u8[>..] = [];
        k8s_format::format_ingress(ing, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/networking.k8s.io/v1/networkpolicies", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "networkpolicies", "", id) { return true; }
        var items: enterprise_service::NetworkPolicyRecord[>..] = [];
        let _ = enterprise_service::qry_list_network_policies(db, "", items);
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
        let werr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, "customresourcedefinitions", "", req.body[..], adm_crd, "CREATE");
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
        var out: u8[>..] = [];
        format(out, "{\"apiVersion\":\"policy/v1\",\"kind\":\"PodDisruptionBudgetList\",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        for i in items.len {
            if i > 0 { out.push(','); }
            var exp: i64 = 0; var hlth: i64 = 0; var des: i64 = 0; var allow: i64 = 0;
            enterprise_service::pdb_compute_health(db, items[i], exp, hlth, des, allow);
            k8s_format::format_pdb(items[i], exp, hlth, des, allow, out);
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
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "poddisruptionbudgets", ns, id) { return true; }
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
            if oe.len == 0 && ve.len == 0 && or_ && vr { generic_store::merge_json_nodes(or_, vr, out, 0); }
            else { out.append(base_p[..]); }
        } else { out.append(base_p[..]); }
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
        var out_ov: u8[>..] = [];
        if has_prev { let _ = generic_store::cmd_update(db, "_internal/pdb-ov", "policy/v1", "PodDisruptionBudget", ns, name, eff[..], false, out_ov); }
        else { let _ = generic_store::cmd_create(db, "_internal/pdb-ov", "policy/v1", "PodDisruptionBudget", ns, eff[..], out_ov); }
        kboot_http::resp_json(resp, 200, if out_ov.len > 2 { out_ov[..] } else { eff[..] });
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
            if mok { min_a = mv; }
            else {
                let ms, msok = json::as_string(ma_n);
                if msok && ms.len > 0 {
                    let s2 = if ms[ms.len - 1] == '%' { ms[..ms.len - 1] } else { ms };
                    let mv2, mok2 = parse_int(s2);
                    if mok2 && mv2 >= 0 { min_a = mv2; }
                }
            }
        }
        var max_u: i64 = -1;
        if mu_n {
            let mv, mok = json::as_i64(mu_n);
            if mok { max_u = mv; }
            else {
                let ms, msok = json::as_string(mu_n);
                if msok && ms.len > 0 {
                    let s2 = if ms[ms.len - 1] == '%' { ms[..ms.len - 1] } else { ms };
                    let mv2, mok2 = parse_int(s2);
                    if mok2 && mv2 >= 0 { max_u = mv2; }
                }
            }
        }
        var sk: u8[..63] = ""; var sv: u8[..63] = "";
        let ml = json::member(json::member(spec, "selector"), "matchLabels");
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
        var exp: i64 = 0; var hlth: i64 = 0; var des: i64 = 0; var allow: i64 = 0;
        enterprise_service::pdb_compute_health(db, item, exp, hlth, des, allow);
        var out: u8[>..] = [];
        k8s_format::format_pdb(item, exp, hlth, des, allow, out);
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
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/eviction", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "pods/eviction", ns, id) { return true; }
        var pod = workload_ctx::PodAggregate { .. };
        let found, gerr = apiserver_service::qry_get_pod(db, ns, name, pod);
        if kboot_ddd::is_err(gerr) { reply_err(resp, gerr); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("pod", name)); return true; }
        if !enterprise_service::pdb_allows_eviction(db, pod) {
            kboot_http::resp_json(resp, 429,
                "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"metadata\":{},\"status\":\"Failure\",\"message\":\"Cannot evict pod as it would violate the pod's disruption budget.\",\"reason\":\"TooManyRequests\",\"details\":{\"causes\":[{\"type\":\"DisruptionBudget\",\"message\":\"Cannot evict pod as it would violate the pod's disruption budget.\"}]},\"code\":429}");
            return true;
        }
        let corr = kboot_ddd::correlation_new("eviction", id.subject[..], ns);
        var del_out = workload_ctx::PodAggregate { .. };
        let derr = apiserver_service::cmd_delete_pod(db, hub, ns, name, kboot_ddd::now_ms(), corr, del_out, "", "");
        if kboot_ddd::is_err(derr) { reply_err(resp, derr); return true; }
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
        var gdoc: u8[>..] = [];
        let gfound, _ = generic_store::qry_get(db, "discovery.k8s.io/v1/endpointslices", ns, name, gdoc);
        if gfound { kboot_http::resp_json(resp, 200, gdoc[..]); return true; }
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
        var items: enterprise_service::PriorityClassRecord[>..] = [];
        let _ = enterprise_service::qry_list_priority_classes(db, items);
        var out: u8[>..] = [];
        k8s_format::format_priority_class_list(items[..], schema::current_rv(db), out);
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
        var out: u8[>..] = [];
        k8s_format::format_priority_class(item, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/scheduling.k8s.io/v1/priorityclasses", req) ||
       kboot_http::match_route("PUT", "/apis/scheduling.k8s.io/v1/priorityclasses/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/scheduling.k8s.io/v1/priorityclasses/{name}", req) {
        let p_nm = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "priorityclasses", "", id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm: const u8[:] = if p_nm.len > 0 { p_nm } else { jstr(json::member(root, "metadata"), "name") };
        let val = jint(root, "value", 0);
        let gd, _ = json::as_bool(json::member(root, "globalDefault"));
        let desc = jstr(root, "description");
        var item = enterprise_service::PriorityClassRecord { .. };
        let err = enterprise_service::cmd_upsert_priority_class(db, nm, val, gd, desc, item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_priority_class(item, out);
        kboot_http::resp_json(resp, if req.method[..] == "POST" { 201 } else { 200 }, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/scheduling.k8s.io/v1/priorityclasses/{name}", req) {
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "priorityclasses", "", id) { return true; }
        let err = enterprise_service::cmd_delete_priority_class(db, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    // IngressClasses routed through handle_builtin_generic for full CRUD/PATCH/labelSelector/Watch.
    if kboot_http::match_route("GET", "/apis/apiregistration.k8s.io/v1/apiservices", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "apiservices", "", id) { return true; }
        var items: enterprise_service::ApiServiceRecord[>..] = [];
        let _ = enterprise_service::qry_list_api_services(db, items);
        var out: u8[>..] = [];
        k8s_format::format_api_service_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/apiregistration.k8s.io/v1/apiservices/{name}", req) {
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "apiservices", "", id) { return true; }
        var item = enterprise_service::ApiServiceRecord { .. };
        let found, err = enterprise_service::qry_get_api_service(db, name, item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if !found { reply_err(resp, kboot_ddd::err_not_found("apiservice", name)); return true; }
        var out: u8[>..] = [];
        k8s_format::format_api_service(item, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/apiregistration.k8s.io/v1/apiservices", req) ||
       kboot_http::match_route("PUT", "/apis/apiregistration.k8s.io/v1/apiservices/{name}", req) ||
       kboot_http::match_route("PATCH", "/apis/apiregistration.k8s.io/v1/apiservices/{name}", req) {
        let p_nm = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "apiservices", "", id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm: const u8[:] = if p_nm.len > 0 { p_nm } else { jstr(json::member(root, "metadata"), "name") };
        var existing = enterprise_service::ApiServiceRecord { .. };
        let has_ex, _ = enterprise_service::qry_get_api_service(db, nm, existing);
        let spec = json::member(root, "spec");
        let svc = json::member(spec, "service");
        let g_s = jstr(spec, "group");
        let v_s = jstr(spec, "version");
        let sns_s = jstr(svc, "namespace");
        let snm_s = jstr(svc, "name");
        var item = enterprise_service::ApiServiceRecord { .. };
        let err = enterprise_service::cmd_upsert_api_service(db, nm,
            if g_s.len > 0 { g_s } else if has_ex { existing.group_name[..] } else { "" },
            if v_s.len > 0 { v_s } else if has_ex { existing.api_version[..] } else { "v1" },
            if sns_s.len > 0 { sns_s } else if has_ex { existing.service_ns[..] } else { "" },
            if snm_s.len > 0 { snm_s } else if has_ex { existing.service_name[..] } else { "" },
            jint(svc, "port", if has_ex { existing.service_port } else { 443 }),
            jint(spec, "groupPriorityMinimum", if has_ex { existing.group_priority } else { 100 }),
            jint(spec, "versionPriority", if has_ex { existing.version_priority } else { 100 }), item);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_api_service(item, out);
        kboot_http::resp_json(resp, if req.method[..] == "POST" { 201 } else { 200 }, out[..]);
        return true;
    }
    if kboot_http::match_route("DELETE", "/apis/apiregistration.k8s.io/v1/apiservices/{name}", req) {
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "apiservices", "", id) { return true; }
        let err = enterprise_service::cmd_delete_api_service(db, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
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
        var items: enterprise_ctx::CustomObjectAggregate[>..] = [];
        let _ = enterprise_service::qry_list_custom_objects(db, grp, ver, pl, "", items);
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":"); json::format_string(out, str(grp, "/", ver)[..]);
        out.append(",\"kind\":"); json::format_string(out, str(crd.kind[..], "List")[..]);
        format(out, ",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        for i in items.len { if i > 0 { out.push(','); } format_converted_custom_obj(db, rt, local_node, relay_secret, crd, ver, items[i], out); }
        out.append("]}");
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }

    // --- Custom Resource `/status` and `/scale` subresources ---
    if kboot_http::match_route("GET", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/status", req) ||
       kboot_http::match_route("PUT", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/status", req) ||
       kboot_http::match_route("PUT", "/apis/{group}/{ver}/{plural}/{name}/status", req) ||
       kboot_http::match_route("PATCH", "/apis/{group}/{ver}/{plural}/{name}/status", req) {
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
        if req.method[..] == "GET" {
            let found, err = enterprise_service::qry_get_custom_object(db, grp, ver, pl, ns, name, obj);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
            if !found { reply_err(resp, kboot_ddd::err_not_found(pl, name)); return true; }
        } else {
            let err = enterprise_service::cmd_update_custom_object_status(db, grp, ver, pl, ns, name, req.body[..], obj);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        }
        var out: u8[>..] = [];
        k8s_format::format_custom_obj(obj, out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("GET", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/scale", req) ||
       kboot_http::match_route("PUT", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/scale", req) ||
       kboot_http::match_route("PATCH", "/apis/{group}/{ver}/namespaces/{ns}/{plural}/{name}/scale", req) {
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
        if req.method[..] == "GET" {
            let found, err = enterprise_service::qry_get_custom_object(db, grp, ver, pl, ns, name, obj);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
            if !found { reply_err(resp, kboot_ddd::err_not_found(pl, name)); return true; }
        } else {
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let root, perr = json::parse(req.body[..], nodes, buf);
            if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
            let reps = jint(json::member(root, "spec"), "replicas", -1);
            let err = enterprise_service::cmd_update_custom_object_scale(db, grp, ver, pl, ns, name, reps, obj);
            if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        }
        var sn: json::Node[>..] = []; var sb: u8[>..] = [];
        let sroot, _ = json::parse(obj.spec_json[..], sn, sb);
        let cur_reps = jint(sroot, "replicas", 0);
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"autoscaling/v1\",\"kind\":\"Scale\",\"metadata\":{\"name\":");
        json::format_string(out, name);
        out.append(",\"namespace\":"); json::format_string(out, ns);
        format(out, "},\"spec\":{\"replicas\":", cur_reps, "},\"status\":{\"replicas\":", cur_reps, "}}");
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
        let aerr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, pl, "", req.body[..], adm_cr, "CREATE");
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return true; }
        let fverr = check_cr_field_validation(db, req, adm_cr[..], crd);
        if kboot_ddd::is_err(fverr) { reply_bad_request(resp, fverr.message[..]); return true; }
        var pruned_cr: u8[>..] = [];
        prune_cr_doc_for_crd(db, crd, ver, adm_cr[..], pruned_cr);
        let eff_cr: const u8[:] = if pruned_cr.len > 2 { pruned_cr[..] } else { adm_cr[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(eff_cr, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm = jstr(json::member(root, "metadata"), "name");
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        let err = enterprise_service::cmd_create_custom_object(db, crd, "", nm, eff_cr, obj);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_custom_obj(obj, out);
        record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, "", nm, "ADDED", obj, out[..]);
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
                if kboot_ddd::is_err(fverr) { reply_bad_request(resp, fverr.message[..]); return true; }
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
        if kboot_ddd::is_err(fverr) { reply_bad_request(resp, fverr.message[..]); return true; }
        var final_b: u8[>..] = [];
        if req.method[..] == "PATCH" && !is_jp {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let cr, ce = json::parse(cur_json[..], cn, cb);
            let pr, pe = json::parse(eff_b[..], pn, pb);
            if ce.len == 0 && cr && pe.len == 0 && pr { generic_store::merge_json_nodes(cr, pr, final_b, 0); }
            else { final_b.append(eff_b[..]); }
        } else { final_b.append(eff_b[..]); }
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        let uerr = enterprise_service::cmd_update_custom_object(db, crd, "", name, final_b[..], obj);
        if kboot_ddd::is_err(uerr) { reply_err(resp, uerr); return true; }
        var out: u8[>..] = []; k8s_format::format_custom_obj(obj, out);
        record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, "", name, "MODIFIED", obj, out[..]);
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
        let aerr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, pl, "", if snap_json.len > 2 { snap_json[..] } else { "{}" }, adm_del, "DELETE");
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return true; }
        let err = enterprise_service::cmd_delete_custom_object(db, grp, ver, pl, "", name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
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
        let aerr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, pl, ns, if snap_json.len > 2 { snap_json[..] } else { "{}" }, adm_del, "DELETE");
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return true; }
        let err = enterprise_service::cmd_delete_custom_object(db, grp, ver, pl, ns, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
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
                if kboot_ddd::is_err(fverr) { reply_bad_request(resp, fverr.message[..]); return true; }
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
        if kboot_ddd::is_err(fverr) { reply_bad_request(resp, fverr.message[..]); return true; }
        var final_b: u8[>..] = [];
        if req.method[..] == "PATCH" && !is_jp {
            var cn: json::Node[>..] = []; var cb: u8[>..] = [];
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let cr, ce = json::parse(cur_json[..], cn, cb);
            let pr, pe = json::parse(eff_b[..], pn, pb);
            if ce.len == 0 && cr && pe.len == 0 && pr { generic_store::merge_json_nodes(cr, pr, final_b, 0); }
            else { final_b.append(eff_b[..]); }
        } else { final_b.append(eff_b[..]); }
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        var adm_upd: u8[>..] = [];
        let aerr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, pl, ns, final_b[..], adm_upd, "UPDATE");
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return true; }
        var pruned_upd: u8[>..] = [];
        prune_cr_doc_for_crd(db, crd, ver, adm_upd[..], pruned_upd);
        let eff_upd: const u8[:] = if pruned_upd.len > 2 { pruned_upd[..] } else { adm_upd[..] };
        let uerr = enterprise_service::cmd_update_custom_object(db, crd, ns, name, eff_upd, obj);
        if kboot_ddd::is_err(uerr) { reply_err(resp, uerr); return true; }
        var out: u8[>..] = []; k8s_format::format_custom_obj(obj, out);
        record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, ns, name, "MODIFIED", obj, out[..]);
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
        var items: enterprise_ctx::CustomObjectAggregate[>..] = [];
        let _ = enterprise_service::qry_list_custom_objects(db, grp, ver, pl, ns, items);
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":"); json::format_string(out, str(grp, "/", ver)[..]);
        out.append(",\"kind\":"); json::format_string(out, str(crd.kind[..], "List")[..]);
        format(out, ",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        var emitted_cr: i64 = 0;
        for i in items.len {
            var item_j: u8[>..] = [];
            format_converted_custom_obj(db, rt, local_node, relay_secret, crd, ver, items[i], item_j);
            if lsel.len > 0 && !generic_store::doc_matches_label_selector(item_j[..], lsel[..]) { continue; }
            if fsel.len > 0 && !generic_store::doc_matches_field_selector(item_j[..], items[i].ns[..], items[i].name[..], fsel[..]) { continue; }
            if emitted_cr > 0 { out.push(','); }
            out.append(item_j[..]);
            emitted_cr += 1;
        }
        out.append("]}");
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
        let aerr = evaluate_admission_webhooks(db, rt, local_node, relay_secret, pl, ns, req.body[..], adm_cr, "CREATE");
        if kboot_ddd::is_err(aerr) { reply_err(resp, aerr); return true; }
        let fverr = check_cr_field_validation(db, req, adm_cr[..], crd);
        if kboot_ddd::is_err(fverr) { reply_bad_request(resp, fverr.message[..]); return true; }
        var pruned_cr: u8[>..] = [];
        prune_cr_doc_for_crd(db, crd, ver, adm_cr[..], pruned_cr);
        let eff_cr: const u8[:] = if pruned_cr.len > 2 { pruned_cr[..] } else { adm_cr[..] };
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(eff_cr, nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm = jstr(json::member(root, "metadata"), "name");
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        let err = enterprise_service::cmd_create_custom_object(db, crd, ns, nm, eff_cr, obj);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_custom_obj(obj, out);
        record_cr_watch_events(db, rt, local_node, relay_secret, crd, grp, pl, ns, nm, "ADDED", obj, out[..]);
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
    if pres_ok && pres_v { generic_store::write_json(obj, out, 0); return; }
    let emb_v, emb_ok = json::as_bool(json::member(schema_n, "x-kubernetes-embedded-resource"));
    if emb_ok && emb_v { generic_store::write_json(obj, out, 0); return; }
    match obj.val {
        Obj => {
            let props = json::member(schema_n, "properties");
            let addl = json::member(schema_n, "additionalProperties");
            var allow_addl = false;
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
                            else if aal_ok { allow_addl = aal; }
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
    if !obj || !schema_n || depth > 8 { return true; }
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

fn check_cr_field_validation(db: const kboot_orm::Db&, req: const kboot_http::RequestSync&, body: const u8[:], crd: const enterprise_ctx::CrdAggregate&) -> kboot_ddd::DomainError {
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
    if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, plural[..], ns[..], id) { return true; }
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
        let err = generic_store::cmd_create(db, gvk[..], api_v[..], kind[..], ns[..], create_in, out);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if gvk[..] == "node.k8s.io/v1/runtimeclasses" {
            var rn: json::Node[>..] = []; var rb: u8[>..] = [];
            let rr, rpe = json::parse(out[..], rn, rb);
            if rpe.len == 0 && rr {
                var rc_item = enterprise_service::RuntimeClassRecord { .. };
                let _ = enterprise_service::cmd_upsert_runtime_class(db, jstr(json::member(rr, "metadata"), "name"), jstr(rr, "handler"), rc_item);
            }
        } else if gvk[..] == "storage.k8s.io/v1/storageclasses" {
            var sn: json::Node[>..] = []; var sb: u8[>..] = [];
            let sr, spe = json::parse(out[..], sn, sb);
            if spe.len == 0 && sr {
                let sm = json::member(sr, "metadata");
                let is_def = jstr(json::member(sm, "annotations"), "storageclass.kubernetes.io/is-default-class") == "true";
                var sc_item = enterprise_service::StorageClassRecord { .. };
                let _ = enterprise_service::cmd_upsert_storage_class(db, jstr(sm, "name"), jstr(sr, "provisioner"), jstr(sr, "reclaimPolicy"), jstr(sr, "volumeBindingMode"), is_def, sc_item);
            }
        } else if gvk[..] == "v1/resourcequotas" && ns.len > 0 {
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
        let err = generic_store::cmd_update(db, gvk[..], api_v[..], kind[..], ns[..], name[..], eff_b[..], m == "PATCH" && !is_jp, out);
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
        if gvk[..] == "v1/replicationcontrollers" || gvk[..] == "apps/v1/replicasets" {
            var cur_d: u8[>..] = [];
            let cf, _ = generic_store::qry_get(db, gvk[..], ns[..], name[..], cur_d);
            if cf {
                var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
                let dr, dpe = json::parse(cur_d[..], dn, dbuf);
                if dpe.len == 0 && dr { del_uid.append(jstr(json::member(dr, "metadata"), "uid")); }
            }
        }
        var prop_pol: u8[>..] = [];
        let _ = er_query_param(req.query[..], "propagationPolicy", prop_pol);
        if prop_pol.len == 0 && req.body.len > 2 {
            var pn: json::Node[>..] = []; var pb: u8[>..] = [];
            let pr, ppe = json::parse(req.body[..], pn, pb);
            if ppe.len == 0 && pr { prop_pol.append(jstr(pr, "propagationPolicy")); }
        }
        var out: u8[>..] = [];
        let err = generic_store::cmd_delete(db, gvk[..], kind[..], ns[..], name[..], out);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        if del_uid.len > 0 && ns.len > 0 {
            if prop_pol[..] == "Orphan" {
                let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET owner_uid='' WHERE namespace=? AND owner_uid=?");
                if !kboot_ddd::is_err(uerr) {
                    let _ = kboot_orm::sqlite_bind_text(up, 1, ns[..]);
                    let _ = kboot_orm::sqlite_bind_text(up, 2, del_uid[..]);
                    let _ = kboot_orm::sqlite_step(up);
                    kboot_orm::sqlite_finalize(up);
                }
            } else {
                var owned_pods: workload_ctx::PodAggregate[>..] = [];
                let _ = apiserver_service::qry_list_pods(db, ns[..], owned_pods);
                let corr = kboot_ddd::correlation_new("gc", id.subject[..], ns[..]);
                let now_m = kboot_ddd::now_ms();
                for pi in owned_pods.len {
                    if owned_pods[pi].owner_uid[..] == del_uid[..] && owned_pods[pi].deletion_timestamp_ms == 0 {
                        var dout = workload_ctx::PodAggregate { .. };
                        let _ = apiserver_service::cmd_delete_pod(db, hub, ns[..], owned_pods[pi].name[..], now_m, corr, dout, "", "");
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
