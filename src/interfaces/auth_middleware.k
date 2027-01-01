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

fn calendar_day_valid(month: i64, day: i64, leap: bool) -> bool
    ensures valid_day_bounds: !result || (day >= 1 && day <= 31)
{
    if month < 1 || month > 12 || day < 1 { return false; }
    let max_day = if month == 2 { if leap { 29 } else { 28 } }
        else if month == 4 || month == 6 || month == 9 || month == 11 { 30 }
        else { 31 };
    return day <= max_day;
}

fn parse_rfc3339_utc_sec(ts: const u8[:], out_sec: i64&) -> bool {
    // Bootstrap Secret expiration is stored in the canonical UTC form
    // YYYY-MM-DDTHH:MM:SSZ. Reject extra suffixes instead of silently
    // accepting malformed dates with an ignored timezone or fractional tail.
    out_sec = 0;
    if ts.len != 20 || ts[4] != '-' || ts[7] != '-' || (ts[10] != 'T' && ts[10] != 't') || ts[13] != ':' || ts[16] != ':' || (ts[19] != 'Z' && ts[19] != 'z') { return false; }
    let yr, ok1 = parse_int(ts[0..4]);
    let mo, ok2 = parse_int(ts[5..7]);
    let dy, ok3 = parse_int(ts[8..10]);
    let hr, ok4 = parse_int(ts[11..13]);
    let mn, ok5 = parse_int(ts[14..16]);
    let sc, ok6 = parse_int(ts[17..19]);
    if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || yr < 1970 || mo < 1 || mo > 12 || dy < 1 || dy > 31 || hr < 0 || hr > 23 || mn < 0 || mn > 59 || sc < 0 || sc > 60 {
        return false;
    }
    var days: i64 = 0;
    for y in 1970..yr {
        let leap = (y % 4 == 0 && (y % 100 != 0 || y % 400 == 0));
        days += if leap { 366 } else { 365 };
    }
    let mdays: i64[12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let cur_leap = (yr % 4 == 0 && (yr % 100 != 0 || yr % 400 == 0));
    if !calendar_day_valid(mo, dy, cur_leap) { return false; }
    for m in 1..mo {
        days += mdays[m - 1];
        if m == 2 && cur_leap { days += 1; }
    }
    days += dy - 1;
    out_sec = days * 86400 + hr * 3600 + mn * 60 + sc;
    return true;
}

fn verify_bootstrap_secret(db: const kboot_orm::Db&, tok: const u8[:], now_sec: i64, id_out: u8[>..]&) -> bool {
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
    let is_b64 = apiserver_service::secret_plain_is_b64(plain[..]);
    let sid_raw, ok1 = json::as_string(json::member(root, "token-id"));
    let ssec_raw, ok2 = json::as_string(json::member(root, "token-secret"));
    let auth_raw, ok3 = json::as_string(json::member(root, "usage-bootstrap-authentication"));
    var sid: u8[>..] = []; var ssec: u8[>..] = []; var auth: u8[>..] = [];
    if !ok1 || !ok2 || !ok3 ||
       !apiserver_service::decode_secret_map_value(is_b64, sid_raw, sid) ||
       !apiserver_service::decode_secret_map_value(is_b64, ssec_raw, ssec) ||
       !apiserver_service::decode_secret_map_value(is_b64, auth_raw, auth) ||
       sid[..] != tid || auth[..] != "true" || !ct_str_eq(ssec[..], tsec) { return false; }
    let exp_raw, has_exp = json::as_string(json::member(root, "expiration"));
    if has_exp && exp_raw.len > 0 {
        var exp_s: u8[>..] = [];
        if !apiserver_service::decode_secret_map_value(is_b64, exp_raw, exp_s) { return false; }
        var exp_sec: i64 = 0;
        if exp_s.len > 0 && (!parse_rfc3339_utc_sec(exp_s[..], exp_sec) || exp_sec <= now_sec) { return false; }
    }
    id_out.clear(); id_out.append(tid);
    return true;
}

fn verify_raft_fwd_mac(admin_token: const u8[:], req: const kboot_http::RequestSync&, now_sec: i64) -> bool {
    if admin_token.len == 0 || kboot_http::req_header(req, "X-Raft-Forwarded") != "1" { return false; }
    let fmac = trim(kboot_http::req_header(req, "X-Raft-Fwd-Mac"));
    let fts_s = trim(kboot_http::req_header(req, "X-Raft-Fwd-Ts"));
    let fts, ts_ok = parse_int(fts_s);
    if fmac.len == 0 || !ts_ok || now_sec - fts < -30 || now_sec - fts > 30 { return false; }
    let fcn = trim(kboot_http::req_header(req, "X-Raft-Client-CN"));
    let forg = trim(kboot_http::req_header(req, "X-Raft-Client-Org"));
    let fimp_u = trim(kboot_http::req_header(req, "Impersonate-User"));
    let fimp_g = trim(kboot_http::req_header(req, "Impersonate-Group"));
    let eff_q: const u8[:] = if req.long_query.len > 0 { req.long_query[..] } else { req.query[..] };
    var full_target: u8[>..] = [];
    full_target.append(req.path[..]);
    if eff_q.len > 0 { full_target.push('?'); full_target.append(eff_q); }
    var bhash: u8[>..] = [];
    kboot_auth::sha256_hex(req.body[..], bhash);
    var mac_in: u8[>..] = [];
    format(mac_in, "k3s-raft-fwd-v2\n", fts, "\n", req.method[..], "\n", full_target[..], "\n", bhash[..], "\n", fcn, "\n", forg, "\n", fimp_u, "\n", fimp_g);
    var expected_mac: u8[>..] = [];
    kboot_auth::hmac_sha256_hex(admin_token, mac_in[..], expected_mac);
    return ct_str_eq(fmac, expected_mac[..]);
}

fn is_api_audience(aud: const u8[:]) -> bool {
    return aud == "https://kubernetes.default.svc.cluster.local" ||
           aud == "https://kubernetes.default.svc" ||
           aud == "kubernetes" || aud == "k3s";
}

fn jwt_audience_matches_api(root: json::Node?, has_aud_out: bool&) -> bool {
    has_aud_out = false;
    let an = json::member(root, "aud");
    if !an { return true; }
    has_aud_out = true;
    let s, sok = json::as_string(an);
    if sok { return is_api_audience(s); }
    var it .= an.first;
    while it {
        let av, aok = json::as_string(it);
        if aok && is_api_audience(av) { return true; }
        it .= it.next;
    }
    return false;
}

fn has_unsupported_impersonate_header(req: const kboot_http::RequestSync&) -> bool {
    if trim(kboot_http::req_header(req, "Impersonate-Uid")).len > 0 { return true; }
    var p: i64 = 0;
    let raw = req.raw_hdrs[..];
    while p < raw.len {
        var e = p;
        while e < raw.len && raw[e] != '\n' { e += 1; }
        let line = raw[p..e];
        let col = find(line, ":");
        if col >= 18 {
            var low: u8[>..] = [];
            for i in 18 {
                let c = line[i];
                low.push(if c >= 'A' && c <= 'Z' { (c + 32) as! u8 } else { c });
            }
            if low[..] == "impersonate-extra-" { return true; }
        }
        p = e + 1;
    }
    return false;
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
                    role: kboot_ddd::clip(org, 63),
                    method: "mtls",
                };
                apply_impersonation(db, req, mid);
                return mid;
            }
        }
    }

    // 1b. Raft Follower-forwarded mTLS identity authenticated by cluster_secret v2 HMAC (ts + body SHA-256 + impersonation).
    if admin_token.len > 0 && kboot_http::req_header(req, "X-Raft-Forwarded") == "1" {
        let fcn = trim(kboot_http::req_header(req, "X-Raft-Client-CN"));
        if fcn.len > 0 {
            let forg = trim(kboot_http::req_header(req, "X-Raft-Client-Org"));
            if verify_raft_fwd_mac(admin_token, req, now_sec) {
                var fmid = AuthIdentity {
                    authenticated: true,
                    subject: kboot_ddd::clip(fcn, 127),
                    role: kboot_ddd::clip(forg, 63),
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
    if verify_bootstrap_secret(db, tok, now_sec, btid) {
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
            if err.len == 0 && root {
                let exp_v, has_exp = json::as_i64(json::member(root, "exp"));
                if !has_exp || exp_v <= now_sec { return AuthIdentity { .. }; }
                let sub, _ = json::as_string(json::member(root, "sub"));
                let role, _ = json::as_string(json::member(root, "role"));
                let iss = pod_identity::field(root, "iss");
                if iss == "k3s/pod" && !pod_identity::valid_token(db,root) {
                    return AuthIdentity { .. };
                }
                if iss == "k8s/sa" {
                    // Verify ServiceAccount UID, API audience, and optional bound Pod UID to enforce revocation on recreate/delete.
                    let sa_ns = pod_identity::field(root, "ns");
                    if sa_ns.len == 0 || !starts_with(sub, "system:serviceaccount:") { return AuthIdentity { .. }; }
                    let pfx = str("system:serviceaccount:", sa_ns, ":");
                    if !starts_with(sub, pfx[..]) || sub.len <= pfx.len { return AuthIdentity { .. }; }
                    let sa_nm = sub[pfx.len..];
                    let st_sa, es = kboot_orm::db_prepare(db, "SELECT id FROM k3s_service_accounts WHERE namespace=? AND name=?");
                    if kboot_ddd::is_err(es) { return AuthIdentity { .. }; }
                    let _ = kboot_orm::sqlite_bind_text(st_sa, 1, sa_ns);
                    let _ = kboot_orm::sqlite_bind_text(st_sa, 2, sa_nm);
                    var db_sa_id: u8[>..] = [];
                    var sa_ok = false;
                    if kboot_orm::sqlite_step(st_sa) == kboot_orm::SQLITE_ROW {
                        sa_ok = true;
                        let _ = kboot_orm::sqlite_col_text(st_sa, 0, db_sa_id);
                    }
                    kboot_orm::sqlite_finalize(st_sa);
                    if !sa_ok { return AuthIdentity { .. }; }
                    let tok_sau = pod_identity::field(root, "saUID");
                    var has_aud = false;
                    let aud_ok = jwt_audience_matches_api(root, has_aud);
                    if !enterprise_ctx::sa_token_audience_ok(has_aud, aud_ok, tok_sau.len > 0, tok_sau == db_sa_id[..]) {
                        return AuthIdentity { .. };
                    }
                    let bound_pu = pod_identity::field(root, "pu");
                    if bound_pu.len > 0 {
                        let st_p, ep = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_pods WHERE id=? AND deletion_timestamp_ms=0");
                        if kboot_ddd::is_err(ep) { return AuthIdentity { .. }; }
                        let _ = kboot_orm::sqlite_bind_text(st_p, 1, bound_pu);
                        let p_ok = kboot_orm::sqlite_step(st_p) == kboot_orm::SQLITE_ROW;
                        kboot_orm::sqlite_finalize(st_p);
                        if !p_ok { return AuthIdentity { .. }; }
                    }
                }
                var jid = AuthIdentity {
                    authenticated: true,
                    subject: kboot_ddd::clip(if sub.len > 0 { sub } else { "jwt-user" }, 127),
                    role: kboot_ddd::clip(role, 63),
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
    if !id.authenticated { return; }
    if has_unsupported_impersonate_header(req) {
        id.impersonation_denied = true;
        return;
    }
    let imp_u = trim(kboot_http::req_header(req, "Impersonate-User"));
    let imp_g = trim(kboot_http::req_header(req, "Impersonate-Group"));
    if imp_u.len == 0 && imp_g.len == 0 { return; }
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
    if resource == "pods/volume-source" || resource == "pods/certificate" || resource == "pods/identity" {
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
    // Audit policy level via K3S_AUDIT_LEVEL: none (0), writes (1), metadata/all (2, default).
    var pol_level: i64 = 2;
    var lvl_env: u8[>..] = [];
    if env("K3S_AUDIT_LEVEL", lvl_env) && lvl_env.len > 0 {
        if lvl_env[..] == "none" || lvl_env[..] == "None" { pol_level = 0; }
        else if lvl_env[..] == "writes" || lvl_env[..] == "WritesOnly" { pol_level = 1; }
    }
    let is_write = method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE";
    if !enterprise_ctx::audit_level_allows(pol_level, is_write) { return true; }
    // Rotate audit log when file exceeds K3S_AUDIT_MAX_BYTES (default 50 MiB) to prevent disk exhaustion.
    var max_bytes: i64 = 52428800;
    var max_env: u8[>..] = [];
    if env("K3S_AUDIT_MAX_BYTES", max_env) && max_env.len > 0 {
        let parsed, ok = parse_int(max_env[..], 10);
        if ok && parsed >= 65536 { max_bytes = parsed; }
    }
    let cur_sz = stat_size(audit_path, false);
    if cur_sz >= max_bytes {
        var rot: u8[>..] = [];
        format(rot, audit_path, ".1");
        let _ = rename_file(audit_path, rot[..]);
    }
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
