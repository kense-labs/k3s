// Interfaces Layer: Enterprise Auth (Native mTLS, Bearer Token, Join Token, ServiceAccount JWT),
// Dynamic RBAC Evaluation, Kubeconfig Rendering & Immutable Audit Logging

namespace auth_middleware;

import std;
import src.application.pod_identity;
import json;
import kboot_ddd;
import kboot_auth;
import kboot_http;
import kboot_orm;
import src.domain.cluster_ctx;
import src.domain.config_ctx;
import src.domain.enterprise_ctx;
import src.infrastructure.tls_pki;
import src.application.apiserver_service;
import src.application.enterprise_service;

struct AuthIdentity {
    authenticated: bool = false,
    impersonation_denied: bool = false,
    subject: u8[..127] = "",
    node_name: u8[..63] = "",
    node_uid: u8[..63] = "",
    worker_grant: u8[..63] = "",
    role: u8[..63] = "",
    method: u8[..31] = "", // mtls | token | join-token | jwt
}

fn ct_str_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var diff: u8 = 0;
    for i in a.len { diff |= a[i] ^ b[i]; }
    return diff == 0;
}

fn is_bootstrap_token_part(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for i in s.len {
        let c = s[i];
        if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z')) { return false; }
    }
    return true;
}

fn verify_bootstrap_secret(db: const kboot_orm::Db&, tok: const u8[:], id_out: u8[>..]&) -> bool {
    if tok.len != 23 || tok[6] != '.' { return false; }
    let tid = tok[0..6];
    let tsec = tok[7..23];
    if !is_bootstrap_token_part(tid) || !is_bootstrap_token_part(tsec) { return false; }
    var sec = config_ctx::SecretAggregate { .. };
    var plain: u8[>..] = [];
    let found, err = apiserver_service::qry_get_secret_decrypted(db, "kube-system", str("bootstrap-token-", tid)[..], sec, plain);
    if !found || kboot_ddd::is_err(err) || sec.secret_type[..] != "bootstrap.kubernetes.io/token" { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(plain[..], nodes, buf);
    if perr.len > 0 || !root { return false; }
    let sid, ok1 = json::as_string(json::member(root, "token-id"));
    let ssec, ok2 = json::as_string(json::member(root, "token-secret"));
    let auth, ok3 = json::as_string(json::member(root, "usage-bootstrap-authentication"));
    if !ok1 || !ok2 || !ok3 || sid != tid || auth != "true" || !ct_str_eq(ssec, tsec) { return false; }
    id_out.clear(); id_out.append(tid);
    return true;
}

fn authenticate_full(db: const kboot_orm::Db&, req: const kboot_http::RequestSync&,
                     admin_token: const u8[:], jwt_secret: const u8[:],
                     tls_internal_secret: const u8[:], now_sec: i64) -> AuthIdentity {
    // 1. Native TLS 1.3 mTLS Client Certificate (trusted ONLY with matching internal TLS secret!)
    if tls_internal_secret.len > 0 {
        let sec_hdr = trim(kboot_http::req_header(req, "X-K3s-TLS-Secret"));
        if sec_hdr.len > 0 && ct_str_eq(sec_hdr, tls_internal_secret) {
            let cn = trim(kboot_http::req_header(req, "X-K3s-Client-CN"));
            let org = trim(kboot_http::req_header(req, "X-K3s-Client-Org"));
            if cn.len > 0 {
                var mid = AuthIdentity {
                    authenticated: true,
                    subject: kboot_ddd::clip(cn, 127),
                    role: kboot_ddd::clip(if org.len > 0 { org } else { "viewer" }, 63),
                    method: "mtls",
                };
                apply_impersonation(db, req, mid);
                return mid;
            }
        }
    }

    // 1b. Raft Follower-forwarded mTLS identity authenticated by cluster_secret HMAC (never escalated to system:masters).
    if admin_token.len > 0 && kboot_http::req_header(req, "X-Raft-Forwarded") == "1" {
        let fmac = trim(kboot_http::req_header(req, "X-Raft-Fwd-Mac"));
        if fmac.len > 0 {
            let fcn = trim(kboot_http::req_header(req, "X-Raft-Client-CN"));
            let forg = trim(kboot_http::req_header(req, "X-Raft-Client-Org"));
            var full_target: u8[>..] = [];
            full_target.append(req.path[..]);
            if req.query.len > 0 { full_target.push('?'); full_target.append(req.query[..]); }
            var mac_in: u8[>..] = [];
            format(mac_in, "k3s-raft-fwd-v1\n", req.method[..], "\n", full_target[..], "\n", fcn, "\n", forg);
            var expected_mac: u8[>..] = [];
            kboot_auth::hmac_sha256_hex(admin_token, mac_in[..], expected_mac);
            if fcn.len > 0 && ct_str_eq(fmac, expected_mac[..]) {
                var fmid = AuthIdentity {
                    authenticated: true,
                    subject: kboot_ddd::clip(fcn, 127),
                    role: kboot_ddd::clip(if forg.len > 0 { forg } else { "viewer" }, 63),
                    method: "mtls",
                };
                apply_impersonation(db, req, fmid);
                return fmid;
            }
            return AuthIdentity { .. };
        }
    }

    let tok = kboot_http::req_bearer(req);
    if tok.len == 0 {
        return AuthIdentity { .. };
    }
    // 2. Static K3s admin bearer token (constant-time compare)
    if admin_token.len > 0 && ct_str_eq(tok, admin_token) {
        var aid = AuthIdentity { authenticated: true, subject: "system:admin", role: "system:masters", method: "token" };
        apply_impersonation(db, req, aid);
        return aid;
    }
    // 3. Cluster Join Token (hashed in k3s_join_tokens — grants system:nodes for `k3s agent`!)
    var grant = enterprise_service::JoinTokenRecord { .. };
    if enterprise_service::qry_verify_join_token(db,tok,kboot_ddd::now_ms(),grant) {
        let node = grant.node_name;
        let subject = if node.len > 0 { str("system:node:",node[..]) } else { str("system:node-bootstrapper") };
        return AuthIdentity {
            authenticated: true,
            subject: kboot_ddd::clip(subject[..],127),
            node_name: node, node_uid: grant.node_uid,
            worker_grant: grant.id,
            role: grant.role,
            method: "join-token",
        };
    }
    // 3b. Kubernetes Bootstrap Token Secret (`kube-system/bootstrap-token-<id>`, type `bootstrap.kubernetes.io/token`)
    var btid: u8[>..] = [];
    if verify_bootstrap_secret(db, tok, btid) {
        return AuthIdentity {
            authenticated: true,
            subject: kboot_ddd::clip(str("system:bootstrap:", btid[..])[..], 127),
            role: "system:bootstrappers",
            method: "bootstrap-token",
        };
    }
    // 4. HS256 JWT (including Kubernetes ServiceAccount TokenRequest JWTs!)
    if jwt_secret.len > 0 {
        var claims: u8[>..] = [];
        if kboot_auth::jwt_verify_hs256(tok, jwt_secret, now_sec, claims) {
            var nodes: json::Node[>..] = [];
            var buf: u8[>..] = [];
            let root, err = json::parse(claims[..], nodes, buf);
            if err.len == 0 {
                let sub, _ = json::as_string(json::member(root, "sub"));
                let role, _ = json::as_string(json::member(root, "role"));
                if pod_identity::field(root,"iss") == "k3s/pod" && !pod_identity::valid_token(db,root) {
                    return AuthIdentity { .. };
                }
                var jid = AuthIdentity {
                    authenticated: true,
                    subject: kboot_ddd::clip(if sub.len > 0 { sub } else { "jwt-user" }, 127),
                    role: kboot_ddd::clip(if role.len > 0 { role } else { "viewer" }, 63),
                    method: "jwt",
                };
                apply_impersonation(db, req, jid);
                return jid;
            }
        }
    }
    return AuthIdentity { .. };
}

fn apply_impersonation(db: const kboot_orm::Db&, req: const kboot_http::RequestSync&, id: AuthIdentity&) {
    let imp_u = trim(kboot_http::req_header(req, "Impersonate-User"));
    let imp_g = trim(kboot_http::req_header(req, "Impersonate-Group"));
    if (imp_u.len == 0 && imp_g.len == 0) || !id.authenticated { return; }
    let is_adm = id.role[..] == "system:masters" || id.role[..] == "admin";
    let user_ok = imp_u.len > 0 && (is_adm ||
        enterprise_service::authorize_dynamic_rbac(db, id.subject[..], "IMPERSONATE", "users", "", id.role[..], imp_u, "", ""));
    let group_ok = imp_g.len == 0 || is_adm ||
        enterprise_service::authorize_dynamic_rbac(db, id.subject[..], "IMPERSONATE", "groups", "", id.role[..], imp_g, "", "");
    if !enterprise_ctx::impersonation_allowed(is_adm, imp_u.len > 0, user_ok, imp_g.len > 0, group_ok) {
        id.impersonation_denied = true;
        return;
    }
    id.subject = kboot_ddd::clip(imp_u, 127);
    id.role = kboot_ddd::clip(if imp_g.len > 0 { imp_g } else { "impersonated" }, 63);
    id.method = "impersonate";
}

// Authorize using static cluster roles + `system:nodes` + dynamic SQLite RBAC Role/RoleBinding!
fn authorize_full(db: const kboot_orm::Db&, id: const AuthIdentity&,
                  method: const u8[:], resource: const u8[:], req_ns: const u8[:],
                  req_name: const u8[:] = "", api_group: const u8[:] = "",
                  req_path: const u8[:] = "") -> bool {
    if !id.authenticated || id.impersonation_denied { return false; }
    // Built-in `system:nodes` role for multi-node `k3s agent` workers (least-privilege)
    if id.role[..] == "system:nodes" {
        if id.worker_grant.len == 0 { return false; }
        if resource == "nodes" && method == "POST" { return true; }
        if id.node_name.len == 0 || id.node_uid.len == 0 { return false; }
        if resource == "pods" && method == "GET" { return true; }
        if resource == "pods" && method == "POST" && (req_path == "/internal/agent/http-hook" || req_path == "/_k3s/overlay/allow") { return true; }
        if resource == "pods/status" && method == "PUT" { return true; }
        if (resource == "pods/finalize" || resource == "pods/environment" || resource == "pods/volume-source" || resource == "pods/identity" || resource == "pods/certificate") && method == "POST" { return true; }
        return false;
    }
    if resource == "pods/volume-source" || resource == "pods/certificate" { return false; }
    if resource == "pods/identity" {
        return id.method[..] == "token" && id.role[..] == "system:masters" && method == "POST";
    }
    if resource == "pods/environment" {
        return id.role[..] == "system:masters" || id.role[..] == "admin";
    }
    if resource == "pods/finalize" {
        return id.role[..] == "system:masters" || id.role[..] == "admin";
    }
    if resource == "pods/status" || (resource == "nodes" && method != "GET") {
        if id.role[..] == "system:masters" || id.role[..] == "admin" { return true; }
        return enterprise_service::authorize_dynamic_rbac(db, id.subject[..], method, resource, req_ns, id.role[..], req_name, api_group, req_path);
    }
    // Static policy (`system:masters`, `viewer`, `editor`)
    if cluster_ctx::policy_can_access(id.role[..], method, resource) {
        return true;
    }
    // Dynamic SQLite RBAC (`Role`/`ClusterRole` + `RoleBinding`/`ClusterRoleBinding`)
    return enterprise_service::authorize_dynamic_rbac(db, id.subject[..], method, resource, req_ns, id.role[..], req_name, api_group, req_path);
}

fn write_audit_event(audit_path: const u8[:], id: const AuthIdentity&,
                     method: const u8[:], path: const u8[:], resource: const u8[:],
                     code: i32) -> bool {
    if audit_path.len == 0 { return true; }
    var line: u8[>..] = [];
    format(line, "{\"kind\":\"Event\",\"apiVersion\":\"audit.k8s.io/v1\",\"stage\":\"ResponseComplete\",\"timestampMs\":", kboot_ddd::now_ms(), ",\"user\":");
    json::format_string(line, if id.authenticated { id.subject[..] } else { "system:anonymous" });
    line.append(",\"authMethod\":");
    json::format_string(line, id.method[..]);
    line.append(",\"verb\":");
    json::format_string(line, method);
    line.append(",\"resource\":");
    json::format_string(line, resource);
    line.append(",\"requestURI\":");
    json::format_string(line, path);
    format(line, ",\"responseStatus\":{\"code\":", code, "}}\n");
    if tls_pki::append_file_text(audit_path,line[..]) { return true; }
    write_stderr("k3s: audit append failed\n");
    return false;
}

fn render_kubeconfig(server_url: const u8[:], token: const u8[:], ca_data: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    server: ", server_url);
    if ca_data.len > 0 {
        format(out, "\n    certificate-authority-data: ", ca_data);
    }
    format(out, "\n  name: k3s\ncontexts:\n- context:\n    cluster: k3s\n    user: k3s-admin\n  name: k3s\ncurrent-context: k3s\nusers:\n- name: k3s-admin\n  user:\n    token: ");
    json::format_string(out, token);
    out.push('\n');
}

fn render_kubeconfig_mtls(server_url: const u8[:], ca_data: const u8[:],
                          client_cert_data: const u8[:], client_key_data: const u8[:],
                          out: u8[>..]&) {
    out.clear();
    format(out, "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    server: ", server_url,
           "\n    certificate-authority-data: ", ca_data,
           "\n  name: k3s\ncontexts:\n- context:\n    cluster: k3s\n    user: k3s-admin-mtls\n  name: k3s\ncurrent-context: k3s\nusers:\n- name: k3s-admin-mtls\n  user:\n    client-certificate-data: ",
           client_cert_data, "\n    client-key-data: ", client_key_data, "\n");
}
