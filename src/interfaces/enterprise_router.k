// Interfaces Layer: Enterprise Kubernetes API Router
// Handles DaemonSets, Jobs, CronJobs, PVCs, Ingresses, ServiceAccounts + TokenRequest,
// Dynamic RBAC, ResourceQuotas, Events, CRDs + Dynamic Custom Resources, and Remote Agent Pod Status/Finalize.

namespace enterprise_router;

import std;
import json;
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
import src.application.apiserver_service;
import src.application.controller_service;
import src.application.enterprise_service;
import src.interfaces.k8s_format;
import src.interfaces.api_write;
import src.interfaces.auth_middleware;

fn jstr(node: json::Node?, key: const u8[:]) -> const u8[:] {
    let v, ok = json::as_string(json::member(node, key));
    return if ok { v } else { "" };
}

fn jint(node: json::Node?, key: const u8[:], defv: i64) -> i64 {
    let v, ok = json::as_i64(json::member(node, key));
    return if ok { v } else { defv };
}

fn reply_err(resp: kboot_http::Response&, err: kboot_ddd::DomainError) {
    var out: u8[>..] = [];
    let code = k8s_format::format_domain_status(err, out);
    kboot_http::resp_json(resp, code, out[..]);
}

fn reply_auth(resp: kboot_http::Response&, code: i32, msg: const u8[:]) {
    var out: u8[>..] = [];
    k8s_format::format_k8s_status(code, if code == 401 { "Unauthorized" } else { "Forbidden" }, msg, out);
    kboot_http::resp_json(resp, code, out[..]);
}

fn check_auth(db: const kboot_orm::Db&, req: const kboot_http::Request&, resp: kboot_http::Response&,
              admin_tok: const u8[:], jwt_sec: const u8[:], tls_sec: const u8[:],
              audit_log: const u8[:], resource: const u8[:], req_ns: const u8[:],
              id_out: auth_middleware::AuthIdentity&) -> bool {
    let id = auth_middleware::authenticate_full(db, req, admin_tok, jwt_sec, tls_sec, kboot_ddd::now_sec());
    if !id.authenticated {
        auth_middleware::write_audit_event(audit_log, id, req.method[..], req.path[..], resource, 401);
        reply_auth(resp, 401, "missing or invalid credentials");
        return false;
    }
    if !auth_middleware::authorize_full(db, id, req.method[..], resource, req_ns) ||
       (id.role[..] == "system:nodes" && resource == "pods" && req.path[..] != "/api/v1/pods") {
        auth_middleware::write_audit_event(audit_log, id, req.method[..], req.path[..], resource, 403);
        reply_auth(resp, 403, "RBAC policy denied access to resource");
        return false;
    }
    // A terminating namespace still accepts finalizer acknowledgements.
    if req_ns.len > 0 && resource != "pods/finalize" &&
       (req.method[..] == "POST" || req.method[..] == "PUT" || req.method[..] == "PATCH") {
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
                req: const kboot_http::Request&, resource: const u8[:], audit: const u8[:]) -> bool {
    if id.role[..] != "system:nodes" { return true; }
    let allowed = node.len > 0 && node == id.node_name[..];
    auth_middleware::write_audit_event(audit,id,req.method[..],req.path[..],resource,if allowed { 200 } else { 403 });
    return allowed;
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

fn wants_table(req: const kboot_http::Request&) -> bool {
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

// Returns true if handled, false to fall through.
fn dispatch_enterprise(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                       admin_tok: const u8[:], jwt_sec: const u8[:], tls_sec: const u8[:],
                       audit_log: const u8[:],
                       req: kboot_http::Request&, resp: kboot_http::Response&) -> bool {
    // 1. Remote `k3s agent` Pod status & finalizer endpoints
    if kboot_http::match_route("PUT", "/api/v1/namespaces/{ns}/pods/{name}/status", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "pods/status", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        if !check_worker(id,jstr(root,"nodeName"),req,"pods/status",audit_log) {
            reply_auth(resp,403,"wrong node identity"); return true;
        }
        let ph = jstr(root, "phase");
        let cid = jstr(root, "containerID");
        let ip_field = json::member(root,"podIP");
        let pip, is_ip = json::as_string(ip_field);
        var octets: u8[4] = [0;4];
        if cid.len > 0 && !cri_runtime::is_safe_container_id(cid) {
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
        let err = apiserver_service::cmd_update_pod_status(db, hub, ns, name, ph, cid, pip, ec, msg, exp_v, jstr(root,"uid"), jstr(root,"nodeName"), updated,
            if id.role[..] == "system:nodes" { id.node_uid[..] } else { jstr(root,"nodeUID") },corr);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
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
        var out: u8[>..] = [];
        k8s_format::format_sa_list(items[..], schema::current_rv(db), out);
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
                var out: u8[>..] = [];
                k8s_format::format_sa(items[i], out);
                kboot_http::resp_json(resp, 200, out[..]);
                return true;
            }
        }
        reply_err(resp, kboot_ddd::err_not_found("serviceaccount", name));
        return true;
    }
    if kboot_http::match_route("DELETE", "/api/v1/namespaces/{ns}/serviceaccounts/{name}", req) {
        let ns = kboot_http::req_param(req, "ns");
        let name = kboot_http::req_param(req, "name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "serviceaccounts", ns, id) { return true; }
        let err = enterprise_service::cmd_delete_sa(db, ns, name);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        kboot_http::resp_json(resp, 200, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Success\"}");
        return true;
    }
    if kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/serviceaccounts", req) {
        let ns = kboot_http::req_param(req, "ns");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "serviceaccounts", ns, id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        var nm = jstr(json::member(root, "metadata"), "name");
        if nm.len == 0 { nm = jstr(root, "name"); }
        var sa = enterprise_ctx::ServiceAccountAggregate { .. };
        let err = enterprise_service::cmd_create_service_account(db, ns, nm, sa);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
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
        if req.body.len >= 2 {
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let root, perr = json::parse(req.body[..], nodes, buf);
            if perr.len == 0 { ttl = jint(json::member(root, "spec"), "expirationSeconds", 3600); }
        }
        var tok: u8[>..] = [];
        let err = enterprise_service::cmd_mint_sa_token(db, jwt_sec, ns, name, ttl, tok);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"authentication.k8s.io/v1\",\"kind\":\"TokenRequest\",\"status\":{\"token\":");
        json::format_string(out, tok[..]);
        out.append(",\"expirationTimestamp\":\"2027-01-01T00:00:00Z\"}}");
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }

    // 3. Dynamic RBAC (`roles`, `clusterroles`, `rolebindings`, `clusterrolebindings`)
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
        var verbs: u8[>..] = []; var rescs: u8[>..] = [];
        let rules = json::member(root, "rules");
        if rules {
            var r0 .= rules.first;
            if r0 {
                extract_csv_array(json::member(r0, "verbs"), verbs);
                extract_csv_array(json::member(r0, "resources"), rescs);
            }
        }
        var role = enterprise_ctx::RbacRoleAggregate { .. };
        let err = enterprise_service::cmd_create_role(db, is_cluster, ns, nm, verbs[..], rescs[..], role);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":");
        json::format_string(out, if is_cluster { "ClusterRole" } else { "Role" });
        out.append(",\"metadata\":{\"name\":"); json::format_string(out, role.name[..]);
        out.append("}}");
        kboot_http::resp_json(resp, 201, out[..]);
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
        var subj: u8[>..] = [];
        let subjs = json::member(root, "subjects");
        if subjs {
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
        let err = enterprise_service::cmd_create_role_binding(db, is_cluster, ns, nm, rname, subj[..], rb);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":");
        json::format_string(out, if is_cluster { "ClusterRoleBinding" } else { "RoleBinding" });
        out.append(",\"metadata\":{\"name\":"); json::format_string(out, rb.name[..]);
        out.append("}}");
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
        let nm = jstr(json::member(root, "metadata"), "name");
        let hard = json::member(json::member(root, "spec"), "hard");
        let hp_s = jstr(hard, "pods"); let hp, _ = parse_int(hp_s);
        let hs_s = jstr(hard, "secrets"); let hs, _ = parse_int(hs_s);
        let hc_s = jstr(hard, "configmaps"); let hc, _ = parse_int(hc_s);
        let hv_s = jstr(hard, "persistentvolumeclaims"); let hv, _ = parse_int(hv_s);
        var q = enterprise_ctx::ResourceQuotaAggregate { .. };
        let err = enterprise_service::cmd_create_quota(db, ns, nm, jint(hard, "pods", hp), jint(hard, "secrets", hs), jint(hard, "configmaps", hc), jint(hard, "persistentvolumeclaims", hv), q);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":\"v1\",\"kind\":\"ResourceQuota\",\"metadata\":{\"name\":");
        json::format_string(out, q.name[..]); out.append("}}");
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

    // 6. Jobs & CronJobs (`batch/v1`)
    if kboot_http::match_route("GET", "/apis/batch/v1/namespaces/{ns}/jobs", req) ||
       kboot_http::match_route("GET", "/apis/batch/v1/namespaces/{ns}/jobs/{name}", req) {
        let ns = kboot_http::req_param(req,"ns");
        let name = kboot_http::req_param(req,"name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db,req,resp,admin_tok,jwt_sec,tls_sec,audit_log,"jobs",ns,id) { return true; }
        var items: enterprise_ctx::JobAggregate[>..] = [];
        let err = enterprise_service::qry_list_jobs(db,ns,items);
        if kboot_ddd::is_err(err) { reply_err(resp,err); return true; }
        var out: u8[>..] = [];
        if name.len == 0 {
            k8s_format::format_job_list(items[..],schema::current_rv(db),out);
        } else {
            for i in items.len {
                if items[i].name[..] == name { k8s_format::format_job(items[i],out); break; }
            }
            if out.len == 0 { reply_err(resp,kboot_ddd::err_not_found("job",name)); return true; }
        }
        kboot_http::resp_json(resp,200,out[..]);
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
        var c = pod_wire::Container { .. };
        if !pod_wire::container(json::member(json::member(spec,"template"),"spec"),c) ||
           c.cm.len > 0 || c.secret.len > 0 || c.host > 0 || c.port > 0 {
            reply_err(resp,kboot_ddd::err_validation("spec.template","invalid or unsupported container")); return true;
        }
        let corr = kboot_ddd::correlation_new("user", id.subject[..], ns);
        var job = enterprise_ctx::JobAggregate { .. };
        let err = enterprise_service::cmd_create_job(db, hub, ns, nm, c.image[..], c.command[..], c.args[..], c.env[..], comp, para, bl, c.security, corr, job);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_job(job, out);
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
    if kboot_http::match_route("GET", "/apis/batch/v1/namespaces/{ns}/cronjobs", req) ||
       kboot_http::match_route("GET", "/apis/batch/v1/namespaces/{ns}/cronjobs/{name}", req) {
        let ns = kboot_http::req_param(req,"ns");
        let name = kboot_http::req_param(req,"name");
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db,req,resp,admin_tok,jwt_sec,tls_sec,audit_log,"cronjobs",ns,id) { return true; }
        var items: enterprise_ctx::CronJobAggregate[>..] = [];
        let err = enterprise_service::qry_list_cronjobs(db,ns,items);
        if kboot_ddd::is_err(err) { reply_err(resp,err); return true; }
        var out: u8[>..] = [];
        if name.len == 0 {
            k8s_format::format_cronjob_list(items[..],schema::current_rv(db),out);
        } else {
            for i in items.len {
                if items[i].name[..] == name { k8s_format::format_cronjob(items[i],out); break; }
            }
            if out.len == 0 { reply_err(resp,kboot_ddd::err_not_found("cronjob",name)); return true; }
        }
        kboot_http::resp_json(resp,200,out[..]);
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
        var c = pod_wire::Container { .. };
        if !pod_wire::container(json::member(json::member(json::member(json::member(spec,"jobTemplate"),"spec"),"template"),"spec"),c) ||
           c.cm.len > 0 || c.secret.len > 0 || c.host > 0 || c.port > 0 || c.env.len > 2 {
            reply_err(resp,kboot_ddd::err_validation("spec.template","invalid or unsupported container")); return true;
        }
        var cj = enterprise_ctx::CronJobAggregate { .. };
        let err = enterprise_service::cmd_create_cronjob(db, ns, nm, sched, c.image[..], c.command[..], c.args[..], cp_pol, c.security, cj);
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
        let nm = jstr(json::member(root, "metadata"), "name");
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
        let nm = jstr(json::member(root, "metadata"), "name");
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
                    if merge && kboot_http::req_header(req,"Content-Type") != "application/merge-patch+json" {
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
        }
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }

    // 10. CRDs (`apiextensions.k8s.io/v1`) & Dynamic Custom Resources (`/apis/{group}/{ver}/namespaces/{ns}/{plural}`)
    if kboot_http::match_route("GET", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "customresourcedefinitions", "", id) { return true; }
        var items: enterprise_ctx::CrdAggregate[>..] = [];
        let _ = enterprise_service::qry_list_crds(db, items);
        var out: u8[>..] = [];
        k8s_format::format_crd_list(items[..], schema::current_rv(db), out);
        kboot_http::resp_json(resp, 200, out[..]);
        return true;
    }
    if kboot_http::match_route("POST", "/apis/apiextensions.k8s.io/v1/customresourcedefinitions", req) {
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, "customresourcedefinitions", "", id) { return true; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let spec = json::member(root, "spec");
        let grp = jstr(spec, "group");
        let sc = jstr(spec, "scope");
        let names = json::member(spec, "names");
        let pl = jstr(names, "plural");
        let knd = jstr(names, "kind");
        var ver: u8[..31] = "v1";
        let vers = json::member(spec, "versions");
        if vers { var v0 .= vers.first; if v0 { let vn = jstr(v0, "name"); if vn.len > 0 { ver = kboot_ddd::clip(vn, 31); } } }
        var crd = enterprise_ctx::CrdAggregate { .. };
        let err = enterprise_service::cmd_create_crd(db, grp, ver[..], pl, knd, sc, crd);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_crd(crd, out);
        kboot_http::resp_json(resp, 201, out[..]);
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
            if crds[i].group_name[..] == grp && crds[i].api_version[..] == ver {
                if cnt > 0 { out.push(','); }
                out.append("{\"name\":"); json::format_string(out, crds[i].plural[..]);
                out.append(",\"namespaced\":true,\"kind\":"); json::format_string(out, crds[i].kind[..]);
                out.append(",\"verbs\":[\"get\",\"list\",\"create\",\"delete\"]}");
                cnt += 1;
            }
        }
        out.append("]}");
        if cnt > 0 { kboot_http::resp_json(resp, 200, out[..]); return true; }
        return false;
    }
    // Dynamic Custom Resource CRUD (`/apis/{group}/{ver}/namespaces/{ns}/{plural}`)
    if kboot_http::match_route("GET", "/apis/{group}/{ver}/namespaces/{ns}/{plural}", req) {
        let grp = kboot_http::req_param(req, "group");
        let ver = kboot_http::req_param(req, "ver");
        let ns = kboot_http::req_param(req, "ns");
        let pl = kboot_http::req_param(req, "plural");
        var crd = enterprise_ctx::CrdAggregate { .. };
        if !enterprise_service::qry_find_crd(db, grp, ver, pl, crd) { return false; }
        var id = auth_middleware::AuthIdentity { .. };
        if !check_auth(db, req, resp, admin_tok, jwt_sec, tls_sec, audit_log, pl, ns, id) { return true; }
        var items: enterprise_ctx::CustomObjectAggregate[>..] = [];
        let _ = enterprise_service::qry_list_custom_objects(db, grp, ver, pl, ns, items);
        var out: u8[>..] = [];
        out.append("{\"apiVersion\":"); json::format_string(out, str(grp, "/", ver)[..]);
        out.append(",\"kind\":"); json::format_string(out, str(crd.kind[..], "List")[..]);
        format(out, ",\"metadata\":{\"resourceVersion\":\"", schema::current_rv(db), "\"},\"items\":[");
        for i in items.len { if i > 0 { out.push(','); } k8s_format::format_custom_obj(items[i], out); }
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
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(req.body[..], nodes, buf);
        if perr.len > 0 { reply_err(resp, kboot_ddd::err_validation("body", perr)); return true; }
        let nm = jstr(json::member(root, "metadata"), "name");
        var obj = enterprise_ctx::CustomObjectAggregate { .. };
        let err = enterprise_service::cmd_create_custom_object(db, crd, ns, nm, req.body[..], obj);
        if kboot_ddd::is_err(err) { reply_err(resp, err); return true; }
        var out: u8[>..] = [];
        k8s_format::format_custom_obj(obj, out);
        kboot_http::resp_json(resp, 201, out[..]);
        return true;
    }

    return false;
}
