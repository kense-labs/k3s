// Interfaces Layer: Bearer Token / HS256 JWT Auth, RBAC Gate & Kubeconfig Generator

namespace auth_middleware;

import std;
import json;
import kboot_ddd;
import kboot_auth;
import kboot_http;
import src.domain.cluster_ctx;

struct AuthIdentity {
    authenticated: bool = false,
    subject: u8[..63] = "",
    role: u8[..63] = "",
}

fn ct_str_eq(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    var diff: u8 = 0;
    for i in a.len { diff |= a[i] ^ b[i]; }
    return diff == 0;
}

fn authenticate(req: const kboot_http::Request&, admin_token: const u8[:],
                jwt_secret: const u8[:], now_sec: i64) -> AuthIdentity {
    let tok = kboot_http::req_bearer(req);
    if tok.len == 0 {
        return AuthIdentity { .. };
    }
    // 1. Static K3s admin bearer token (constant-time compare)
    if admin_token.len > 0 && ct_str_eq(tok, admin_token) {
        return AuthIdentity { authenticated: true, subject: "system:admin", role: "system:masters" };
    }
    // 2. HS256 JWT signed with cluster jwt_secret
    if jwt_secret.len > 0 {
        var claims: u8[>..] = [];
        if kboot_auth::jwt_verify_hs256(tok, jwt_secret, now_sec, claims) {
            var nodes: json::Node[>..] = [];
            var buf: u8[>..] = [];
            let root, err = json::parse(claims[..], nodes, buf);
            if err.len == 0 {
                let sub, _ = json::as_string(json::member(root, "sub"));
                let role, _ = json::as_string(json::member(root, "role"));
                return AuthIdentity {
                    authenticated: true,
                    subject: kboot_ddd::clip(if sub.len > 0 { sub } else { "jwt-user" }, 63),
                    role: kboot_ddd::clip(if role.len > 0 { role } else { "viewer" }, 63),
                };
            }
        }
    }
    return AuthIdentity { .. };
}

fn authorize(id: const AuthIdentity&, method: const u8[:], resource: const u8[:]) -> bool {
    if !id.authenticated { return false; }
    return cluster_ctx::policy_can_access(id.role[..], method, resource);
}

fn render_kubeconfig(server_url: const u8[:], token: const u8[:], ca_data: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    server: ", server_url);
    if ca_data.len > 0 {
        format(out, "\n    certificate-authority-data: ", ca_data);
    }
    format(out, "\n  name: kk3s\ncontexts:\n- context:\n    cluster: kk3s\n    user: kk3s-admin\n  name: kk3s\ncurrent-context: kk3s\nusers:\n- name: kk3s-admin\n  user:\n    token: ",
           token, "\n");
}
