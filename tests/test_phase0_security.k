// Phase 0 Security Unit & Adversarial Regression Tests (SEC-04, SEC-05, SEC-07, SEC-08, SEC-09, SEC-10)
import std;
import net;
import crypto_tls;
import k3s from "..";
import k3s.src.domain.enterprise_ctx;
import k3s.src.domain.workload_ctx;
import k3s.src.infrastructure.tls_pki;
import k3s.src.infrastructure.node_relay;
import k3s.src.infrastructure.cri_runtime;

fn test_rbac_core_group_isolation() {
    // SEC-05: Non-core wildcard role must NEVER grant access to core v1 resources (api_group == "").
    let crd_only = enterprise_ctx::RbacRoleAggregate {
        cluster_scoped: true,
        name: "crd-operator",
        rules_json: "[{\"apiGroups\":[\"example.com\"],\"resources\":[\"*\"],\"verbs\":[\"*\"]}]",
        ..
    };
    assert(enterprise_ctx::rbac_role_allows(crd_only, "GET", "widgets", "default", "", "example.com"));
    assert(!enterprise_ctx::rbac_role_allows(crd_only, "GET", "secrets", "default", "", ""));
    assert(!enterprise_ctx::rbac_role_allows(crd_only, "GET", "pods", "default", "", ""));
    assert(!enterprise_ctx::rbac_role_allows(crd_only, "POST", "configmaps", "default", "", ""));

    // Explicit core group "" or wildcard "*" MUST still work.
    let core_role = enterprise_ctx::RbacRoleAggregate {
        cluster_scoped: true,
        name: "core-cm-reader",
        rules_json: "[{\"apiGroups\":[\"\"],\"resources\":[\"configmaps\"],\"verbs\":[\"get\",\"list\"]}]",
        ..
    };
    assert(enterprise_ctx::rbac_role_allows(core_role, "GET", "configmaps", "default", "", ""));
    assert(!enterprise_ctx::rbac_role_allows(core_role, "GET", "configmaps", "default", "", "apps"));
    assert(!enterprise_ctx::rbac_role_allows(core_role, "GET", "secrets", "default", "", ""));

    // SEC-04: Impersonation verb check ("IMPERSONATE" -> "impersonate", NOT "create").
    let create_users_only = enterprise_ctx::RbacRoleAggregate {
        cluster_scoped: true,
        name: "create-users-only",
        rules_json: "[{\"apiGroups\":[\"\"],\"resources\":[\"users\"],\"verbs\":[\"create\"]}]",
        ..
    };
    assert(!enterprise_ctx::rbac_role_allows(create_users_only, "IMPERSONATE", "users", "", "bob", ""));
    let imp_users_only = enterprise_ctx::RbacRoleAggregate {
        cluster_scoped: true,
        name: "imp-users-only",
        rules_json: "[{\"apiGroups\":[\"\"],\"resources\":[\"users\"],\"verbs\":[\"impersonate\"],\"resourceNames\":[\"bob\"]}]",
        ..
    };
    assert(enterprise_ctx::rbac_role_allows(imp_users_only, "IMPERSONATE", "users", "", "bob", ""));
    assert(!enterprise_ctx::rbac_role_allows(imp_users_only, "IMPERSONATE", "groups", "", "system:masters", ""));
    assert(!enterprise_ctx::impersonation_allowed(false, true, true, true, false));
    assert(!enterprise_ctx::impersonation_allowed(false, false, true, true, true));
    assert(enterprise_ctx::impersonation_allowed(false, true, true, false, false));
    assert(enterprise_ctx::impersonation_allowed(false, true, true, true, true));
}

fn test_basic_constraints_and_chain_verification() {
    // SEC-09: BasicConstraints: critical, CA:FALSE (06 03 55 1d 13 | 01 01 ff | 04 02 | 30 00) MUST return false!
    let bc_leaf_critical: u8[12] = [0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00];
    assert(!tls_pki::has_basic_constraints_ca(bc_leaf_critical[..]));

    // BasicConstraints: critical, CA:TRUE (06 03 55 1d 13 | 01 01 ff | 04 05 | 30 03 01 01 ff) MUST return true!
    let bc_ca_critical: u8[15] = [0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff];
    assert(tls_pki::has_basic_constraints_ca(bc_ca_critical[..]));

    // BasicConstraints: non-critical, CA:TRUE (06 03 55 1d 13 | 04 05 | 30 03 01 01 ff) MUST return true!
    let bc_ca_noncrit: u8[12] = [0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff];
    assert(tls_pki::has_basic_constraints_ca(bc_ca_noncrit[..]));

    // BasicConstraints: critical, CA:FALSE explicit (06 03 55 1d 13 | 01 01 ff | 04 05 | 30 03 01 01 00) MUST return false!
    let bc_leaf_explicit_false: u8[15] = [0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0x00];
    assert(!tls_pki::has_basic_constraints_ca(bc_leaf_explicit_false[..]));
}

fn test_host_path_containment() {
    // SEC-08: Sensitive host and control-plane paths must be denied.
    assert(!workload_ctx::host_path_allowed("/"));
    assert(!workload_ctx::host_path_allowed("relative/path"));
    assert(!workload_ctx::host_path_allowed("/tmp/../etc/passwd"));
    assert(!workload_ctx::host_path_allowed("/var/lib/rancher/k3s"));
    assert(!workload_ctx::host_path_allowed("/var/lib/rancher/k3s/state.db"));
    assert(!workload_ctx::host_path_allowed("/etc/rancher/k3s/config.yaml"));
    assert(!workload_ctx::host_path_allowed("/proc/self/environ"));
    assert(!workload_ctx::host_path_allowed("/sys/fs/cgroup"));
    assert(!workload_ctx::host_path_allowed("/dev/sda"));
    assert(!workload_ctx::host_path_allowed("/root/.ssh"));
    assert(!workload_ctx::host_path_allowed("/etc/shadow"));
    assert(!workload_ctx::host_path_allowed("/tmp/k3s-data/state.db", "/tmp/k3s-data"));
    assert(workload_ctx::host_path_allowed("/tmp/app-workload-dir", "/tmp/k3s-data"));
}

fn test_network_policy_selectors_and_spoofing() {
    // SEC-10: namespaceSelector with custom label must fail closed when namespace lacks label.
    let spec_custom_ns = "{\"podSelector\":{},\"policyTypes\":[\"Ingress\"],\"ingress\":[{\"from\":[{\"namespaceSelector\":{\"matchLabels\":{\"env\":\"prod\"}}}]}]}";
    var sel = false; var valid = false;
    assert(!enterprise_ctx::netpol_eval_spec(spec_custom_ns, "{}", 8080, "default", sel, valid, false, "10.42.0.5", "{}", false, "{\"metadata\":{\"labels\":{\"env\":\"dev\"}}}"));
    assert(sel && valid);
    assert(enterprise_ctx::netpol_eval_spec(spec_custom_ns, "{}", 8080, "prod-ns", sel, valid, false, "10.42.0.5", "{}", false, "{\"metadata\":{\"labels\":{\"env\":\"prod\"}}}"));
    assert(sel && valid);

    // External (empty peer_ns) must NEVER match namespaceSelector: {} or kube-system selector.
    let spec_any_ns = "{\"podSelector\":{},\"policyTypes\":[\"Ingress\"],\"ingress\":[{\"from\":[{\"namespaceSelector\":{}}]}]}";
    assert(!enterprise_ctx::netpol_eval_spec(spec_any_ns, "{}", 8080, "", sel, valid, false, "192.0.2.99", "{}", false, "{}"));
    assert(enterprise_ctx::netpol_eval_spec(spec_any_ns, "{}", 8080, "default", sel, valid, false, "10.42.0.5", "{}", false, "{}"));

    // matchExpressions on namespaceSelector & podSelector must be enforced and unknown ops fail closed.
    let spec_expr = "{\"podSelector\":{},\"policyTypes\":[\"Ingress\"],\"ingress\":[{\"from\":[{\"podSelector\":{\"matchExpressions\":[{\"key\":\"role\",\"operator\":\"In\",\"values\":[\"frontend\"]}]}}]}]}";
    assert(!enterprise_ctx::netpol_eval_spec(spec_expr, "{}", 8080, "default", sel, valid, false, "10.42.0.5", "{\"role\":\"backend\"}", false, "{}", "default"));
    assert(enterprise_ctx::netpol_eval_spec(spec_expr, "{}", 8080, "default", sel, valid, false, "10.42.0.5", "{\"role\":\"frontend\"}", false, "{}", "default"));
    // Wave B: podSelector-only peer MUST NOT match across namespaces (peer_ns != policy_ns).
    assert(!enterprise_ctx::netpol_eval_spec(spec_expr, "{}", 8080, "default", sel, valid, false, "10.42.0.5", "{\"role\":\"frontend\"}", false, "{}", "other-ns"));
}

fn test_encrypted_node_relay_and_no_udp_ssrf() {
    // SEC-07: node_relay must reject plaintext commands, reject wrong secret, authenticate via X25519+HMAC, and reject removed UDP op.
    let rt = cri_runtime::RuntimeClient { .. };
    var pool = node_relay::RelayPool { .. };
    let lfd = net::listen_tcp("127.0.0.1", 0);
    assert(lfd > 0);
    let port = net::local_port(lfd);
    let secret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    node_relay::start_relay_pool(lfd, rt, secret, pool);
    defer node_relay::stop_relay_pool(pool);

    // 1. Plaintext legacy command MUST fail (server closes without returning OK).
    let pfd = net::connect_tcp("127.0.0.1", port, 1000);
    assert(pfd > 0);
    let _ = net::set_timeout(pfd, 1000, 1000);
    let _ = net::write_all(pfd, str("UDP ", secret, " 127.0.0.1 53 QQ==\n")[..]);
    var pline: u8[>..] = [];
    assert(!node_relay::read_line(pfd, pline, 256));
    net::close(pfd);

    // 2. Wrong secret handshake MUST fail.
    let wfd = net::connect_tcp("127.0.0.1", port, 1000);
    assert(wfd > 0);
    let _ = net::set_timeout(wfd, 1000, 1000);
    var wch = crypto_tls::Channel { .. };
    assert(!node_relay::relay_client_handshake(wfd, "wrong-secret-00000000000000000000000000000000000000000000000000", wch));
    net::close(wfd);

    // 3. Valid encrypted handshake succeeds, AND removed arbitrary `UDP` SSRF op returns `ERR unknown_op`.
    let efd = net::connect_tcp("127.0.0.1", port, 1000);
    assert(efd > 0);
    let _ = net::set_timeout(efd, 2000, 2000);
    var ech = crypto_tls::Channel { .. };
    assert(node_relay::relay_client_handshake(efd, secret, ech));
    assert(node_relay::enc_write_all(efd, ech, "UDP 127.0.0.1 53 QQ==\n"));
    var rbuf: u8[>..] = [];
    var resp: u8[>..] = [];
    assert(node_relay::enc_read_line(efd, ech, rbuf, resp, 256));
    assert(resp[..] == "ERR unknown_op");
    net::close(efd);
}

fn test_image_pull_secret_registry_isolation() {
    // RUN-04: imagePullSecrets must match exact registry host; never fall back to auths.first or substring match.
    let dcfg = "{\"auths\":{\"https://ghcr.io/v2/\":{\"username\":\"privuser\",\"password\":\"privpass\"}}}";
    var pb: u8[>..] = [];
    // Different registry (Docker Hub bare image) MUST NOT get ghcr.io credentials!
    assert(!cri_runtime::encode_dockerconfig_auth(dcfg, "nginx:latest", pb));
    assert(pb.len == 0);
    // Spoofed registry containing ghcr.io as path/subdomain MUST NOT match!
    assert(!cri_runtime::encode_dockerconfig_auth(dcfg, "evil.ghcr.io/org/app:v1", pb));
    assert(pb.len == 0);
    // Exact registry host MUST match!
    assert(cri_runtime::encode_dockerconfig_auth(dcfg, "ghcr.io/org/app:v1", pb));
    assert(pb.len > 0 && find(pb[..], "privpass") >= 0);
}

fn main() {
    test_rbac_core_group_isolation();
    test_basic_constraints_and_chain_verification();
    test_host_path_containment();
    test_network_policy_selectors_and_spoofing();
    test_encrypted_node_relay_and_no_udp_ssrf();
    test_image_pull_secret_registry_isolation();
    print("PASS all Phase 0 security unit regressions\n");
}
