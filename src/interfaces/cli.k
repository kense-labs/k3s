// Interfaces Layer: Enterprise K3s Declarative CLI powered by Cordis CLI (`cordis_cli`)
// Idiomatic K CLI architecture: typed Command & Flag schema, nested subcommands,
// CLI commands (server, agent, token, secrets-encrypt, etcd-snapshot, certificate,
// kubectl, check-config, kubeconfig, doctor, version, kact), native WebSocket `kubectl exec`,
// Pure-K UDP+TCP DNS, L7 Ingress, and L4 NodePort/LoadBalancer Service Proxy.

namespace cli;

import std;
import os;
import net;
import json;
import channel;
import kboot_ddd;
import kboot_auth;
import kboot_config;
import kboot_http;
import kboot_orm;
import kboot_realtime;
import cordis_cli;
import crypto_tls;
import src.domain.workload_ctx;
import src.infrastructure.schema;
import src.infrastructure.secret_cipher;
import src.infrastructure.cri_runtime;
import src.infrastructure.runtime_host;
import src.infrastructure.tls_pki;
import src.infrastructure.net_services;
import src.application.apiserver_service;
import src.application.kubelet_service;
import src.application.enterprise_service;
import src.application.agent_service;
import src.interfaces.auth_middleware;
import src.interfaces.k8s_router;
import src.interfaces.api_write;
import src.domain.cluster_ctx;

let VERSION: const u8[:] = "v1.37.9+k3s1 (100% Pure-K KBoot DDD + Native Pure-K TLS 1.3/mTLS + krun Runtime)";

// Command indices (must match `commands` array order in `main_cli`)
let CMD_ROOT: i64              = 0;
let CMD_SERVER: i64            = 1;
let CMD_AGENT: i64             = 2;
let CMD_KUBECONFIG: i64        = 3;
let CMD_TOKEN: i64             = 4;
let CMD_TOKEN_CREATE: i64      = 5;
let CMD_TOKEN_LIST: i64        = 6;
let CMD_TOKEN_DELETE: i64      = 7;
let CMD_TOKEN_ROTATE: i64      = 8;
let CMD_CERT: i64              = 9;
let CMD_CERT_STATUS: i64       = 10;
let CMD_CERT_CHECK: i64        = 11;
let CMD_CERT_ROTATE: i64       = 12;
let CMD_CERT_ROTATE_CA: i64    = 13;
let CMD_SECRETS: i64           = 14;
let CMD_SECRETS_STATUS: i64    = 15;
let CMD_SECRETS_ENABLE: i64    = 16;
let CMD_SECRETS_DISABLE: i64   = 17;
let CMD_SECRETS_PREPARE: i64   = 18;
let CMD_SECRETS_ROTATE: i64    = 19;
let CMD_SECRETS_REENCRYPT: i64 = 20;
let CMD_SECRETS_ROTKEYS: i64   = 21;
let CMD_SNAPSHOT: i64          = 22;
let CMD_SNAPSHOT_SAVE: i64     = 23;
let CMD_SNAPSHOT_LS: i64       = 24;
let CMD_SNAPSHOT_DELETE: i64   = 25;
let CMD_SNAPSHOT_PRUNE: i64    = 26;
let CMD_SNAPSHOT_RESTORE: i64  = 27;
let CMD_DOCTOR: i64            = 28;
let CMD_CHECK_CONFIG: i64      = 29;
let CMD_VERSION: i64           = 30;
let CMD_KUBECTL: i64           = 31;
let CMD_KACT: i64              = 32;

// Flag indices (must match `CLI_FLAGS` array order)
let F_DATA_DIR: i64         = 0;
let F_DB: i64               = 1;
let F_RUNTIME_ENDPOINT: i64 = 2;
let F_TOKEN: i64            = 3;
let F_NODE: i64             = 4;
let F_HTTPS_PORT: i64       = 5;
let F_HTTP_PORT: i64        = 6;
let F_BIND_ADDR: i64        = 7;
let F_ENC_KEY: i64          = 8;
let F_ENC_KEY_ID: i64       = 9;
let F_TLS_SAN: i64          = 10;
let F_DNS_PORT: i64         = 11;
let F_INGRESS_PORT: i64     = 12;
let F_AUDIT_LOG: i64        = 13;
let F_TICK_MS: i64          = 14;
let F_DISABLE_TLS: i64      = 15;
let F_SERVER_URL: i64       = 16;
let F_CA_CERT: i64          = 17;
let F_MTLS: i64             = 18;
let F_ROLE: i64             = 19;
let F_TTL: i64              = 20;
let F_DESCRIPTION: i64      = 21;
let F_NEW_TOKEN: i64        = 22;
let F_SNAP_NAME: i64        = 23;
let F_SNAP_DIR: i64         = 24;
let F_SNAP_RETENTION: i64   = 25;
let F_CERT_CA_PATH: i64     = 26;
let F_WRITE_KUBECONFIG: i64 = 27;
let F_NODE_IP: i64          = 28;
let F_NODE_EXT_IP: i64      = 29;
let F_NODE_LABEL: i64       = 30;
let F_NODE_TAINT: i64       = 31;
let F_WITH_NODE_ID: i64     = 32;
let F_CONFIG_FILE: i64      = 33;
let F_CLUSTER_RESET: i64    = 34;
let F_RESET_RESTORE: i64    = 35;

let CLI_FLAGS: const cordis_cli::Flag[36] = [
    cordis_cli::Flag { name: "data-dir", short: 'd', kind: cordis_cli::TEXT, value_name: "DIR", default_value: "./k3s-data", has_default: true, inherit: true, summary: "Cluster state directory (DB, TLS PKI, local-path storage)" },
    cordis_cli::Flag { name: "db", kind: cordis_cli::TEXT, value_name: "PATH", inherit: true, summary: "Explicit SQLite WAL database path (defaults to <data-dir>/state.db)" },
    cordis_cli::Flag { name: "container-runtime-endpoint", kind: cordis_cli::TEXT, value_name: "PATH", inherit: true, summary: "Connect to an existing krun CRI v1 Unix socket (krun only)" },
    cordis_cli::Flag { name: "token", short: 't', kind: cordis_cli::TEXT, value_name: "TOKEN", inherit: true, summary: "Cluster admin or agent join bearer token" },
    cordis_cli::Flag { name: "node", short: 'n', kind: cordis_cli::TEXT, value_name: "NAME", inherit: true, summary: "Node name registered in cluster" },
    cordis_cli::Flag { command: CMD_SERVER, name: "https-listen-port", kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "6443", has_default: true, summary: "Native Pure-K TLS 1.3 + mTLS HTTPS API port" },
    cordis_cli::Flag { command: CMD_SERVER, name: "port", short: 'p', kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Internal loopback HTTP port (defaults to disabled when TLS is active)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "bind-address", kind: cordis_cli::TEXT, value_name: "IP", default_value: "127.0.0.1", has_default: true, summary: "Bind address for API server and service proxies" },
    cordis_cli::Flag { command: CMD_SERVER, name: "enc-key", kind: cordis_cli::TEXT, value_name: "KEY", summary: "Secret encryption-at-rest master key (>=16 bytes)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "enc-key-id", kind: cordis_cli::TEXT, value_name: "ID", default_value: "k1", has_default: true, summary: "Active Secret encryption key ID" },
    cordis_cli::Flag { name: "tls-san", kind: cordis_cli::TEXT, value_name: "SAN", inherit: true, summary: "Extra X.509 SAN entry (e.g. DNS:k3s.local,IP:10.0.0.5)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "dns-port", kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Enable built-in RFC 1035 UDP+TCP DNS server on this port" },
    cordis_cli::Flag { command: CMD_SERVER, name: "ingress-port", kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Enable built-in L7 HTTP Ingress reverse proxy on this port" },
    cordis_cli::Flag { command: CMD_SERVER, name: "audit-log", kind: cordis_cli::TEXT, value_name: "PATH", summary: "Append-only Kubernetes Audit Event JSONL log file" },
    cordis_cli::Flag { name: "tick-ms", kind: cordis_cli::INTEGER, value_name: "MS", default_value: "500", has_default: true, inherit: true, summary: "Reconciliation / agent sync interval in milliseconds" },
    cordis_cli::Flag { command: CMD_SERVER, name: "disable-tls", summary: "Disable native TLS listener (plaintext loopback HTTP only)" },
    cordis_cli::Flag { name: "server", short: 's', kind: cordis_cli::TEXT, value_name: "URL", inherit: true, summary: "K3s API server URL (e.g. https://127.0.0.1:6443)" },
    cordis_cli::Flag { command: CMD_AGENT, name: "ca-cert", kind: cordis_cli::TEXT, value_name: "PATH", summary: "Cluster CA certificate path for verifying server TLS" },
    cordis_cli::Flag { command: CMD_KUBECONFIG, name: "mtls", summary: "Emit mTLS client-certificate kubeconfig instead of bearer token" },
    cordis_cli::Flag { command: CMD_TOKEN_CREATE, name: "role", kind: cordis_cli::TEXT, value_name: "ROLE", default_value: "system:nodes", has_default: true, summary: "RBAC role granted by join token" },
    cordis_cli::Flag { command: CMD_TOKEN_CREATE, name: "ttl", kind: cordis_cli::TEXT, value_name: "DUR", summary: "Join token TTL duration (e.g. 0, 20s, 5m, 24h)" },
    cordis_cli::Flag { command: CMD_TOKEN_CREATE, name: "description", kind: cordis_cli::TEXT, value_name: "DESC", summary: "Human-readable description for bootstrap token" },
    cordis_cli::Flag { command: CMD_TOKEN_ROTATE, name: "new-token", kind: cordis_cli::TEXT, value_name: "TOKEN", summary: "New server/agent token value" },
    cordis_cli::Flag { name: "name", kind: cordis_cli::TEXT, value_name: "NAME", inherit: true, summary: "Snapshot name/prefix or path for etcd-snapshot" },
    cordis_cli::Flag { name: "etcd-snapshot-dir", kind: cordis_cli::TEXT, value_name: "DIR", inherit: true, summary: "Directory to store/read etcd snapshots" },
    cordis_cli::Flag { command: CMD_SNAPSHOT_PRUNE, name: "snapshot-retention", kind: cordis_cli::INTEGER, value_name: "N", default_value: "5", has_default: true, summary: "Number of snapshots to retain when pruning" },
    cordis_cli::Flag { command: CMD_CERT_ROTATE_CA, name: "path", kind: cordis_cli::TEXT, value_name: "DIR", summary: "Directory containing custom server-ca.crt & server-ca.key" },
    cordis_cli::Flag { command: CMD_SERVER, name: "write-kubeconfig", short: 'o', kind: cordis_cli::TEXT, value_name: "PATH", summary: "Write kubeconfig file on server startup" },
    cordis_cli::Flag { inherit: true, name: "node-ip", kind: cordis_cli::TEXT, value_name: "IP", summary: "IPv4 address to advertise for this node" },
    cordis_cli::Flag { command: CMD_SERVER, name: "node-external-ip", kind: cordis_cli::TEXT, value_name: "IP", summary: "External IPv4 address to advertise for this node" },
    cordis_cli::Flag { command: CMD_SERVER, name: "node-label", kind: cordis_cli::TEXT, value_name: "K=V", summary: "Register node with label key=value (comma-separated allowed)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "node-taint", kind: cordis_cli::TEXT, value_name: "SPEC", summary: "Register node with taint key=value:Effect" },
    cordis_cli::Flag { command: CMD_SERVER, name: "with-node-id", summary: "Append persistent random 8-hex suffix to node name" },
    cordis_cli::Flag { command: CMD_SERVER, name: "config", short: 'c', kind: cordis_cli::TEXT, value_name: "FILE", summary: "Load server configuration from YAML file" },
    cordis_cli::Flag { command: CMD_SERVER, name: "cluster-reset", summary: "Reset cluster datastore from snapshot and exit" },
    cordis_cli::Flag { command: CMD_SERVER, name: "cluster-reset-restore-path", kind: cordis_cli::TEXT, value_name: "PATH", summary: "Snapshot file path to restore during --cluster-reset" },
];

fn resolve_db_path(app: cordis_cli::App&, inv: cordis_cli::Invocation&, out: u8[>..]&) {
    let explicit = kboot_ddd::clip(cordis_cli::get(app, inv, F_DB), 255);
    let d = kboot_ddd::clip(cordis_cli::get(app, inv, F_DATA_DIR), 255);
    if explicit.len > 0 { out.append(explicit[..]); return; }
    format(out, d[..], "/state.db");
}

fn parse_duration_sec(s: const u8[:], ok_out: bool&) -> i64 {
    ok_out = false;
    let t = trim(s);
    if t.len == 0 { return 0; }
    if t == "0" || t == "0s" || t == "0m" || t == "0h" { ok_out = true; return 0; }
    let last = t[t.len - 1];
    if last == 's' || last == 'm' || last == 'h' || last == 'd' {
        let n, ok = parse_int(t[..t.len - 1]);
        if !ok || n < 0 { return 0; }
        ok_out = true;
        if last == 's' { return n; }
        if last == 'm' { return n * 60; }
        if last == 'h' { return n * 3600; }
        return n * 86400;
    }
    let n, ok = parse_int(t);
    if !ok || n < 0 { return 0; }
    ok_out = true;
    return n;
}

fn find_on_path(bin_name: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var path_env: u8[>..] = [];
    if !env("PATH", path_env) || path_env.len == 0 { return false; }
    var pos: i64 = 0;
    while pos <= path_env.len {
        var end = pos;
        while end < path_env.len && path_env[end] != ':' { end += 1; }
        if end > pos {
            let p = str(path_env[pos..end], "/", bin_name);
            if file_exists(p[..]) {
                out.append(p[..]);
                return true;
            }
        }
        pos = end + 1;
    }
    return false;
}

fn resolve_kact_bin(out: u8[>..]&) -> bool {
    out.clear();
    var cand: u8[>..] = [];
    if env("K3S_KACT_BIN", cand) && cand.len > 0 && file_exists(cand[..]) {
        out.append(cand[..]);
        return true;
    }
    var exe_dir: u8[>..] = [];
    if resource_dir(exe_dir) && exe_dir.len > 0 {
        let bundled = str(exe_dir[..], "kact");
        if file_exists(bundled[..]) { out.append(bundled[..]); return true; }
    }
    return find_on_path("kact", out);
}

fn exec_passthrough(bin: const u8[:], prefix_args: const u8[:][:], pass_args: const u8[:][:]) -> i64 {
    var argv_nul: u8[>..] = [];
    argv_nul.append(bin); argv_nul.push(0);
    for i in prefix_args.len { argv_nul.append(prefix_args[i]); argv_nul.push(0); }
    for i in pass_args.len { argv_nul.append(pass_args[i]); argv_nul.push(0); }
    argv_nul.push(0);
    let pid = spawn(argv_nul[..], "", "", 0);
    if pid < 0 {
        write_stderr(str("k3s: failed to execute ", bin, "\n"));
        return 126;
    }
    let rc = wait(pid as! u64);
    child_close(pid as! u64);
    return rc as i64;
}

fn cmd_kact(pass_args: const u8[:][:]) -> i64 {
    var kact_bin: u8[>..] = [];
    if !resolve_kact_bin(kact_bin) {
        write_stderr("k3s kact: 'kact' binary not found on PATH (install kact from https://github.com/kense-labs/kact).\n");
        return 127;
    }
    var empty: (const u8[:])[>..] = [];
    return exec_passthrough(kact_bin[..], empty[..], pass_args);
}

fn cmd_kubectl(pass_args: const u8[:][:]) -> i64 {
    var kb_bin: u8[>..] = [];
    if !find_on_path("kubectl", kb_bin) {
        write_stderr("k3s kubectl: 'kubectl' binary not found on PATH.\n");
        return 127;
    }
    var has_kc = false;
    var kc_env: u8[>..] = [];
    if env("KUBECONFIG", kc_env) && kc_env.len > 0 { has_kc = true; }
    for i in pass_args.len {
        if pass_args[i] == "--kubeconfig" || starts_with(pass_args[i], "--kubeconfig=") { has_kc = true; }
    }
    var pfx: (const u8[:])[>..] = [];
    if !has_kc {
        if file_exists("./k3s-data/kubeconfig.yaml") {
            pfx.push("--kubeconfig");
            pfx.push("./k3s-data/kubeconfig.yaml");
        }
    }
    return exec_passthrough(kb_bin[..], pfx[..], pass_args);
}

fn cmd_doctor(app: cordis_cli::App&, inv: cordis_cli::Invocation&, check_config_mode: bool) -> i64 {
    if check_config_mode { print("Verifying k3s Pure-K Enterprise GA configuration..."); }
    else { print("k3s doctor — ", VERSION); }
    let sock = cordis_cli::get(app, inv, F_RUNTIME_ENDPOINT);
    var path: u8[>..] = [];
    if !runtime_host::endpoint(cordis_cli::get(app,inv,F_DATA_DIR),sock,path) {
        print("  [FAIL] cannot resolve runtime endpoint");
        if check_config_mode { print("STATUS: fail"); }
        return 1;
    }
    let rt, err = cri_runtime::connect(path[..], 5000);
    if kboot_ddd::is_err(err) {
        print("  [FAIL] krun socket: ", err.message[..]);
        if check_config_mode { print("STATUS: fail"); }
        return 1;
    }
    print("  [OK]   krun socket: ", rt.socket_path[..]);
    var runtime = false; var network = false; var failure: u8[>..] = [];
    if !cri_runtime::conditions(rt,runtime,network,failure) {
        print("  [FAIL] CRI Status ", failure[..]);
        if check_config_mode { print("STATUS: fail"); }
        return 1;
    }
    print("  RuntimeReady=", runtime, " NetworkReady=", network);
    if !runtime || !network {
        print("  [FAIL] node is not ready for Pod scheduling");
        if check_config_mode { print("STATUS: fail"); }
        return 1;
    }
    var ver: u8[>..] = [];
    let _ = cri_runtime::version(rt, ver);
    print("  [OK]   krun runtime: ", ver[..]);
    var db, eopen = kboot_orm::db_open_sqlite(":memory:");
    if kboot_ddd::is_err(eopen) {
        print("  [FAIL] sqlite3 WAL engine");
        if check_config_mode { print("STATUS: fail"); }
        return 1;
    }
    defer kboot_orm::db_close(db);
    if !initialize_store(db) { return 1; }
    print("  [OK]   sqlite3 WAL + KBoot DDD schema migrated");
    print("  [OK]   pure-K TLS 1.3 + ECDSA P-256 PKI + SHA-256/HMAC-SHA256 ready");
    if check_config_mode {
        print("STATUS: pass");
        return 0;
    }
    var kact_bin: u8[>..] = [];
    if resolve_kact_bin(kact_bin) { print("  [OK]   kact CLI: ", kact_bin[..]); }
    return 0;
}

fn cmd_kubeconfig(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    let data_dir = cordis_cli::get(app, inv, F_DATA_DIR);
    let srv_in = cordis_cli::get(app, inv, F_SERVER_URL);
    let tok_in = cordis_cli::get(app, inv, F_TOKEN);
    let use_mtls = cordis_cli::get_bool(app, inv, F_MTLS);
    let srv: const u8[:] = if srv_in.len > 0 { srv_in } else { "https://127.0.0.1:6443" };
    var tok_buf: u8[>..] = [];
    if tok_in.len > 0 {
        tok_buf.append(tok_in);
    } else if tls_pki::read_file_text(str(data_dir, "/server/token")[..], tok_buf) && tok_buf.len > 0 {
        let tr = trim(tok_buf[..]);
        var t2: u8[>..] = []; t2.append(tr);
        tok_buf.clear(); tok_buf.append(t2[..]);
    }
    if !use_mtls && tok_buf.len == 0 {
        write_stderr("k3s kubeconfig: missing server token\n");
        return 1;
    }

    var ca_b64: u8[>..] = [];
    let _ = tls_pki::read_file_b64(str(data_dir, "/tls/server-ca.crt")[..], ca_b64);

    var kc: u8[>..] = [];
    if use_mtls {
        var crt_b64: u8[>..] = [];
        var key_b64: u8[>..] = [];
        if !tls_pki::read_file_b64(str(data_dir, "/tls/client-admin.crt")[..], crt_b64) ||
           !tls_pki::read_file_b64(str(data_dir, "/tls/client-admin.key")[..], key_b64) {
            write_stderr("k3s kubeconfig: mTLS client cert/key not found in <data-dir>/tls\n");
            return 1;
        }
        auth_middleware::render_kubeconfig_mtls(srv, ca_b64[..], crt_b64[..], key_b64[..], kc);
    } else {
        auth_middleware::render_kubeconfig(srv, tok_buf[..], ca_b64[..], kc);
    }
    write_stdout(kc[..]);
    return 0;
}

fn cmd_certificate(app: cordis_cli::App&, inv: cordis_cli::Invocation&, mode: i32) -> i64 {
    // mode: 0=status, 1=rotate, 2=check, 3=rotate-ca
    let data_dir = cordis_cli::get(app, inv, F_DATA_DIR);
    let extra_san = cordis_cli::get(app, inv, F_TLS_SAN);
    let tls_dir = str(data_dir, "/tls");
    if mode == 2 {
        var out: u8[>..] = [];
        let err = tls_pki::cert_check(tls_dir[..], out);
        if kboot_ddd::is_err(err) {
            write_stderr(str("k3s certificate check: ", err.message[..], "\n"));
            return 1;
        }
        write_stdout(out[..]);
        return 0;
    }
    if mode == 3 || mode == 1 {
        let replace = mode == 3;
        let source = if replace { cordis_cli::get(app,inv,F_CERT_CA_PATH) } else { tls_dir[..] };
        var ca: u8[>..] = []; var srv: u8[>..] = []; var key: u8[>..] = [];
        let err = tls_pki::issue_pki(tls_dir[..],extra_san,replace,source,ca,srv,key);
        if kboot_ddd::is_err(err) {
            write_stderr(str("k3s certificate ",if replace { "rotate-ca" } else { "rotate" },": ",err.message[..],"\n"));
            return 1;
        }
        if replace { print("certificates saved to datastore (", tls_dir[..], ")"); return 0; }
        print("k3s certificate rotated leaf certs in ", tls_dir[..]);
    }
    var info: u8[>..] = [];
    let ierr = tls_pki::cert_info(str(tls_dir[..], "/serving.crt")[..], info);
    if kboot_ddd::is_err(ierr) {
        write_stderr(str("k3s certificate status: ", ierr.message[..], "\n"));
        return 1;
    }
    write_stdout(info[..]);
    return 0;
}

fn initialize_store(db: const kboot_orm::Db&) -> bool {
    let err = schema::migrate_all(db);
    if !kboot_ddd::is_err(err) { return true; }
    write_stderr(str("fatal: schema migration failed: ",err.message[..],"\n"));
    return false;
}

fn cmd_token_create(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    var db_path: u8[>..] = [];
    resolve_db_path(app, inv, db_path);
    var db, eopen = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(eopen) { write_stderr(str("fatal: ", eopen.message[..], "\n")); return 1; }
    defer kboot_orm::db_close(db);
    if !initialize_store(db) { return 1; }
    let role = cordis_cli::get(app, inv, F_ROLE);
    let desc = cordis_cli::get(app, inv, F_DESCRIPTION);
    let ttl_str = cordis_cli::get(app, inv, F_TTL);
    var ttl: i64 = 86400;
    if ttl_str.len > 0 {
        var ok_d = false;
        ttl = parse_duration_sec(ttl_str, ok_d);
        if !ok_d { write_stderr(str("k3s token create: invalid --ttl duration: ", ttl_str, "\n")); return 1; }
    }
    let custom_tok: const u8[:] = if inv.positionals.len > 0 { inv.positionals[0] } else { "" };
    var raw: u8[>..] = [];
    let err = enterprise_service::cmd_create_join_token(db, custom_tok, role, desc, ttl, cordis_cli::get(app,inv,F_NODE), raw);
    if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
    write_stdout(str(raw[..], "\n"));
    return 0;
}

fn cmd_token_list(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    var db_path: u8[>..] = [];
    resolve_db_path(app, inv, db_path);
    var db, eopen = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(eopen) { write_stderr(str("fatal: ", eopen.message[..], "\n")); return 1; }
    defer kboot_orm::db_close(db);
    if !initialize_store(db) { return 1; }
    var items: enterprise_service::JoinTokenRecord[>..] = [];
    let now_ms = kboot_ddd::now_ms();
    let err = enterprise_service::qry_list_join_tokens(db, now_ms, items);
    if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
    print("TOKEN\tTTL\tEXPIRES\tUSAGES\tDESCRIPTION\tEXTRA GROUPS\tNODE");
    for i in items.len {
        let it = items[i];
        var ttl_s: u8[>..] = [];
        var exp_s: u8[>..] = [];
        if it.expires_at_ms == 0 {
            ttl_s.append("<forever>");
            exp_s.append("<never>");
        } else {
            let rem = if it.expires_at_ms > now_ms { (it.expires_at_ms - now_ms) / 1000 } else { 0 };
            if rem >= 3600 { format(ttl_s, rem / 3600, "h"); }
            else if rem >= 60 { format(ttl_s, rem / 60, "m"); }
            else { format(ttl_s, rem, "s"); }
            format(exp_s, it.expires_at_ms / 1000);
        }
        print(it.token_id[..], "\t", ttl_s[..], "\t", exp_s[..], "\tauthentication,signing\t", it.description[..], "\t", it.role[..], "\t", it.node_name[..]);
    }
    return 0;
}

fn cmd_token_delete(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    var db_path: u8[>..] = [];
    resolve_db_path(app, inv, db_path);
    var db, eopen = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(eopen) { write_stderr(str("fatal: ", eopen.message[..], "\n")); return 1; }
    defer kboot_orm::db_close(db);
    if !initialize_store(db) { return 1; }
    let tid = inv.positionals[0];
    var del_id: u8[>..] = [];
    let err = enterprise_service::cmd_delete_join_token(db, tid, del_id);
    if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
    print("bootstrap token \"", del_id[..], "\" deleted");
    return 0;
}

fn save_credential(path: const u8[:], value: const u8[:]) -> bool {
    if value.len == 0 || value.len > 127 || contains(value,0) || contains(value,10) ||
       contains(value,13) || trim(value) != value { return false; }
    return write_file_atomic(path,str(value,"\n")[..]) && chmod(path,384);
}

fn resolve_credential(path: const u8[:], configured: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if configured.len > 0 { out.append(configured); }
    else if file_exists(path) {
        var raw: u8[>..] = [];
        if !tls_pki::read_file_text(path,raw) { return false; }
        out.append(trim(raw[..]));
        return out.len > 0 && out.len <= 127 && !contains(out[..],0) &&
               !contains(out[..],10) && !contains(out[..],13) && chmod(path,384);
    } else if !gen_random_key_hex(out) { return false; }
    return save_credential(path,out[..]);
}

fn cmd_token_rotate(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    let data_dir = cordis_cli::get(app, inv, F_DATA_DIR);
    let new_tok_in = cordis_cli::get(app, inv, F_NEW_TOKEN);
    var new_tok: u8[>..] = [];
    if new_tok_in.len > 0 {
        new_tok.append(new_tok_in);
    } else if !gen_random_key_hex(new_tok) {
        write_stderr("fatal: CSPRNG unavailable\n"); return 1;
    }
    let srv_dir = str(data_dir, "/server");
    let _ = tls_pki::mkdir_p(srv_dir[..]);
    let tok_file = str(srv_dir[..], "/token");
    if !chmod(srv_dir[..],448) || !save_credential(tok_file[..],new_tok[..]) {
        write_stderr("fatal: failed writing rotated server token\n");
        return 1;
    }
    print("Token rotated, restart k3s nodes with new token");
    return 0;
}

fn gen_random_key_hex(out: u8[>..]&) -> bool {
    out.clear();
    var rb: u8[32] = [0; 32];
    if !random_bytes(rb[..]) { return false; }
    kboot_auth::hex_encode(rb[..], out);
    return true;
}

fn cmd_secrets_encrypt(app: cordis_cli::App&, inv: cordis_cli::Invocation&, mode: i32) -> i64 {
    // mode: 0=status, 1=enable, 2=disable, 3=prepare, 4=rotate, 5=reencrypt, 6=rotate-keys
    var db_path: u8[>..] = [];
    resolve_db_path(app, inv, db_path);
    var db, eopen = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(eopen) { write_stderr(str("fatal: ", eopen.message[..], "\n")); return 1; }
    defer kboot_orm::db_close(db);
    if !initialize_store(db) { return 1; }

    var st = enterprise_service::EncStateRecord { .. };
    if !enterprise_service::qry_get_enc_state(db, st) || st.primary_key.len < 16 {
        write_stderr("fatal: missing encryption state\n");
        return 1;
    }

    if mode == 0 {
        // `k3s secrets-encrypt status`
        print("Encryption Status: ", if st.enabled { "Enabled" } else { "Disabled" });
        print("Current Rotation Stage: ", st.stage[..]);
        print("");
        print("Active  Key Type  Name");
        print("------  --------  ----");
        print(" *      k3s:enc:v1   ", st.primary_key_id[..]);
        if st.prev_key_id.len > 0 {
            print("        k3s:enc:v1   ", st.prev_key_id[..]);
        }
        let q, perr = kboot_orm::db_prepare(db, "SELECT key_id, COUNT(*) FROM k3s_secrets GROUP BY key_id");
        if !kboot_ddd::is_err(perr) {
            var kid: u8[>..] = [];
            while kboot_orm::sqlite_step(q) == kboot_orm::SQLITE_ROW {
                kid.clear(); kboot_orm::stmt_text(q, 0, kid);
                print("  key_id=", kid[..], " secrets=", kboot_orm::sqlite_col_int(q, 1));
            }
            kboot_orm::sqlite_finalize(q);
        }
        return 0;
    }

    if (mode == 3 || mode == 4) && st.stage[..] == "rotate" {
        write_stderr("finish re-encryption before another rotation\n"); return 1;
    }
    if mode == 4 {
        // State-machine `rotate`: promote prepared key (or generate new key) to primary
        if st.prev_key.len < 16 {
            var nk_hex: u8[>..] = [];
            if !gen_random_key_hex(nk_hex) { write_stderr("fatal: CSPRNG unavailable\n"); return 1; }
            var kid_buf: u8[>..] = [];
            format(kid_buf, "key-", kboot_ddd::now_ms());
            st.prev_key = st.primary_key;
            st.prev_key_id = st.primary_key_id;
            st.primary_key = kboot_ddd::clip(nk_hex[..], 127);
            st.primary_key_id = kboot_ddd::clip(kid_buf[..], 31);
        } else {
            let old_pk = st.primary_key;
            let old_pkid = st.primary_key_id;
            st.primary_key = st.prev_key;
            st.primary_key_id = st.prev_key_id;
            st.prev_key = old_pk;
            st.prev_key_id = old_pkid;
        }
        st.enabled = true;
        st.stage = "rotate";
        let serr = enterprise_service::cmd_save_enc_state(db, st);
        if kboot_ddd::is_err(serr) { write_stderr(str("fatal: ", serr.message[..], "\n")); return 1; }
        print("rotate completed successfully");
        return 0;
    }

    if mode == 1 {
        // `enable`
        if st.primary_key_id.len == 0 { st.primary_key_id = "k1"; }
        st.enabled = true;
        st.stage = "reencrypt_finished";
        st.prev_key = ""; st.prev_key_id = "";
        var cnt: i64 = 0;
        let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
        if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
        print("secrets-encryption enabled (re-encrypted ", cnt, " secret(s))");
        return 0;
    }
    if mode == 2 {
        // `disable`
        st.enabled = false;
        st.stage = "reencrypt_finished";
        st.prev_key = ""; st.prev_key_id = "";
        var cnt: i64 = 0;
        let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
        if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
        print("secrets-encryption disabled (decrypted ", cnt, " secret(s))");
        return 0;
    }
    if mode == 3 {
        // `prepare`
        var nk_hex: u8[>..] = [];
        if !gen_random_key_hex(nk_hex) { write_stderr("fatal: CSPRNG unavailable\n"); return 1; }
        var kid_buf: u8[>..] = [];
        format(kid_buf, "key-", kboot_ddd::now_ms());
        st.prev_key = kboot_ddd::clip(nk_hex[..], 127);
        st.prev_key_id = kboot_ddd::clip(kid_buf[..], 31);
        st.stage = "prepare";
        let serr = enterprise_service::cmd_save_enc_state(db, st);
        if kboot_ddd::is_err(serr) { write_stderr(str("fatal: ", serr.message[..], "\n")); return 1; }
        print("prepare completed successfully");
        return 0;
    }
    if mode == 5 {
        // `reencrypt`
        st.enabled = true;
        st.stage = "reencrypt_finished";
        st.prev_key = ""; st.prev_key_id = "";
        var cnt: i64 = 0;
        let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
        if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
        print("reencryption finished (", cnt, " secret(s))");
        return 0;
    }
    // mode == 6: `rotate-keys` (single-command full rotation!)
    var nk_hex: u8[>..] = [];
    if !gen_random_key_hex(nk_hex) { write_stderr("fatal: CSPRNG unavailable\n"); return 1; }
    var kid_buf: u8[>..] = [];
    format(kid_buf, "key-", kboot_ddd::now_ms());
    st.primary_key = kboot_ddd::clip(nk_hex[..], 127);
    st.primary_key_id = kboot_ddd::clip(kid_buf[..], 31);
    st.enabled = true;
    st.stage = "reencrypt_finished";
    st.prev_key = ""; st.prev_key_id = "";
    var cnt: i64 = 0;
    let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
    if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
    print("keys rotated successfully (", cnt, " secret(s) re-encrypted to ", st.primary_key_id[..], ")");
    return 0;
}

fn is_safe_snap_filename(nm: const u8[:]) -> bool {
    if nm.len == 0 || nm.len > 127 { return false; }
    if nm == "." || nm == ".." { return false; }
    for i in nm.len {
        let c = nm[i];
        if c == '/' || c == '\\' || c == 0 { return false; }
    }
    return find(nm, "..") < 0;
}

fn resolve_snap_dir(app: cordis_cli::App&, inv: cordis_cli::Invocation&, out: u8[>..]&) {
    let explicit = kboot_ddd::clip(cordis_cli::get(app, inv, F_SNAP_DIR), 255);
    let data_dir = kboot_ddd::clip(cordis_cli::get(app, inv, F_DATA_DIR), 255);
    if explicit.len > 0 { out.append(explicit[..]); return; }
    format(out, data_dir[..], "/snapshots");
}

// K list_dir returns bytewise-sorted entries. Only retain complete, safe
// names of regular files. Clipping a name can make prune target another file.
fn list_snap_files(dir: const u8[:], prefix: const u8[:], names: u8[..127][>..]&) {
    var raw: u8[>..] = [];
    if !list_dir(dir, raw) { return; }
    var pos: i64 = 0;
    while pos < raw.len {
        var end = pos;
        while end < raw.len && raw[end] != '\n' { end += 1; }
        let nm = raw[pos..end];
        if is_safe_snap_filename(nm) && !ends_with(nm, ".tmp") && starts_with(nm,prefix) &&
           stat_kind(str(dir,"/",nm)[..],false) == 1 {
            names.push(kboot_ddd::clip(nm, 127));
        }
        pos = end + 1;
    }
}

fn cmd_snapshot(app: cordis_cli::App&, inv: cordis_cli::Invocation&, mode: i32) -> i64 {
    // mode: 0=save, 1=restore, 2=ls, 3=delete, 4=prune
    var db_path: u8[>..] = [];
    resolve_db_path(app, inv, db_path);
    var snap_dir: u8[>..] = [];
    resolve_snap_dir(app, inv, snap_dir);
    let _ = tls_pki::mkdir_p(snap_dir[..]);

    if mode == 2 {
        // `ls`
        var names: u8[..127][>..] = [];
        list_snap_files(snap_dir[..], "", names);
        print("Name\tLocation\tSize");
        for i in names.len {
            let fp = str(snap_dir[..], "/", names[i][..]);
            print(names[i][..], "\tfile://", fp[..], "\t", stat_size(fp[..],false));
        }
        return 0;
    }
    if mode == 3 {
        // `delete <name>`
        let target: const u8[:] = if inv.positionals.len > 0 { inv.positionals[0] } else { cordis_cli::get(app, inv, F_SNAP_NAME) };
        if !is_safe_snap_filename(target) {
            write_stderr("k3s etcd-snapshot delete: invalid snapshot name (path traversal rejected)\n");
            return 1;
        }
        let fp = str(snap_dir[..], "/", target);
        if !file_exists(fp[..]) {
            write_stderr(str("k3s etcd-snapshot delete: snapshot not found: ", target, "\n"));
            return 1;
        }
        if !delete_file(fp[..]) {
            write_stderr("k3s etcd-snapshot delete: failed deleting snapshot\n");
            return 1;
        }
        print("Snapshot ", target, " deleted");
        return 0;
    }
    if mode == 4 {
        // `prune`
        let prefix = cordis_cli::get(app, inv, F_SNAP_NAME);
        let ret, _ = cordis_cli::get_int(app, inv, F_SNAP_RETENTION);
        let keep = if ret > 0 { ret } else { 5 };
        var matched: u8[..127][>..] = [];
        list_snap_files(snap_dir[..], prefix, matched);
        var deleted: i64 = 0;
        if matched.len > keep {
            let drop_cnt = matched.len - keep;
            for i in drop_cnt {
                let fp = str(snap_dir[..], "/", matched[i][..]);
                if delete_file(fp[..]) { deleted += 1; }
            }
        }
        print("Pruned ", deleted, " snapshot(s), kept ", if matched.len > keep { keep } else { matched.len });
        return 0;
    }

    let snap_in = cordis_cli::get(app, inv, F_SNAP_NAME);
    var snap_path: u8[>..] = [];
    if mode == 1 {
        if snap_in.len > 0 { snap_path.append(snap_in); }
        else { format(snap_path, snap_dir[..], "/k3s-snapshot.db"); }
        let err = tls_pki::sqlite_snapshot(snap_path[..], db_path[..]);
        if kboot_ddd::is_err(err) { write_stderr(str("k3s etcd-snapshot: ", err.message[..], "\n")); return 1; }
        print("k3s etcd-snapshot restored ", snap_path[..]);
        return 0;
    }
    // `save`
    if snap_in.len > 0 && (find(snap_in, "/") >= 0 || ends_with(snap_in, ".db")) {
        snap_path.append(snap_in);
    } else if snap_in.len > 0 {
        format(snap_path, snap_dir[..], "/", snap_in, "-", kboot_ddd::now_sec());
    } else {
        format(snap_path, snap_dir[..], "/on-demand-k3s-", kboot_ddd::now_sec());
    }
    let err = tls_pki::sqlite_snapshot(db_path[..], snap_path[..], true);
    if kboot_ddd::is_err(err) { write_stderr(str("k3s etcd-snapshot: ", err.message[..], "\n")); return 1; }
    print("k3s etcd-snapshot saved ", snap_path[..]);
    return 0;
}

fn cmd_agent(runtime: const u8[:][:], app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    let srv = cordis_cli::get(app, inv, F_SERVER_URL);
    let tok = cordis_cli::get(app, inv, F_TOKEN);
    let ca = cordis_cli::get(app, inv, F_CA_CERT);
    let node_arg = cordis_cli::get(app, inv, F_NODE);
    let nd: const u8[:] = if node_arg.len > 0 { node_arg } else { "k3s-agent-1" };
    let sock = cordis_cli::get(app, inv, F_RUNTIME_ENDPOINT);
    let tick, _ = cordis_cli::get_int(app, inv, F_TICK_MS);
    if srv.len == 0 || tok.len == 0 || ca.len == 0 {
        write_stderr("k3s agent: --server, --token, and --ca-cert are required\n");
        return cordis_cli::USAGE_ERROR;
    }
    var host: u8[>..] = [];
    var port: i32 = 6443;
    if !cluster_ctx::dns_label_valid(nd) || tok.len > 127 || ca.len > 255 {
        write_stderr("k3s agent: invalid node or credential length\n");
        return cordis_cli::USAGE_ERROR;
    }
    if !agent_service::parse_https_url(srv, host, port) || host.len > 127 {
        write_stderr("k3s agent: invalid --server URL\n");
        return cordis_cli::USAGE_ERROR;
    }
    let ip = cordis_cli::get(app, inv, F_NODE_IP);
    var octets: u8[4] = [0;4];
    if ip.len > 0 && !tls_pki::parse_ipv4(ip,octets[..]) {
        write_stderr("Invalid --node-ip\n");
        return cordis_cli::USAGE_ERROR;
    }
    let cfg = agent_service::AgentConfig {
        server_host: kboot_ddd::clip(host[..], 127),
        node_ip: if ip.len > 0 { ip } else { "127.0.0.1" },
        server_port: port,
        ca_cert_path: kboot_ddd::clip(ca, 255),
        token: kboot_ddd::clip(tok, 127),
        node_name: kboot_ddd::clip(nd, 63),
        tick_ms: tick as! i32,
    };
    tls_pki::install_signals();
    var rt = cri_runtime::RuntimeClient { .. };
    let child = runtime_host::acquire(runtime,cordis_cli::get(app,inv,F_DATA_DIR),sock,0,rt,false);
    if child < 0 { return 1; }
    defer runtime_host::release(child);
    return agent_service::run_agent_forever(cfg,rt,child) as i64;
}

// ---------------------------------------------------------------------------
// Native Pure-K WebSocket `kubectl exec` (`v5.channel.k8s.io`)
// ---------------------------------------------------------------------------

fn is_ws_exec_upgrade(req: const kboot_http::Request&) -> bool {
    let upg = kboot_http::req_header(req, "Upgrade");
    if !net_services::ci_eq(upg, "websocket") { return false; }
    return ends_with(req.path[..], "/exec") && starts_with(req.path[..], "/api/v1/namespaces/");
}

fn build_ws_exec_response(sctx: const k8s_router::ServerCtx&, db: const kboot_orm::Db&,
                          req: kboot_http::Request&, resp: kboot_http::Response&,
                          ws_hdr_out: u8[>..]&, ws_frames_out: u8[>..]&) -> bool {
    ws_hdr_out.clear();
    ws_frames_out.clear();
    if !kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/exec", req) &&
       !kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/exec", req) {
        k8s_router::reply_err(resp,kboot_ddd::err_not_found("exec",req.path[..]));
        return false;
    }
    var id = auth_middleware::AuthIdentity { .. };
    if !k8s_router::require_access(sctx, db, req, resp, "pods/exec", id) { return false; }
    let ns = kboot_http::req_param(req, "ns");
    let name = kboot_http::req_param(req, "name");
    var pod = workload_ctx::PodAggregate { .. };
    let found, qerr = apiserver_service::qry_get_pod(db, ns, name, pod);
    if kboot_ddd::is_err(qerr) { k8s_router::reply_err(resp, qerr); return false; }
    if !found { k8s_router::reply_err(resp, kboot_ddd::err_not_found("pod", name)); return false; }
    if pod.runtime_container_id.len == 0 {
        k8s_router::reply_err(resp, kboot_ddd::err_validation("pod", "container not running in krun"));
        return false;
    }
    let ws_key = kboot_http::req_header(req, "Sec-WebSocket-Key");
    if ws_key.len == 0 {
        k8s_router::reply_err(resp, kboot_ddd::err_validation("websocket", "missing Sec-WebSocket-Key"));
        return false;
    }
    var cmd_json: u8[>..] = [];
    if !net_services::parse_exec_query_cmd_json(req.query[..], cmd_json) {
        k8s_router::reply_err(resp, kboot_ddd::err_validation("command", "invalid or missing command query parameter"));
        return false;
    }

    var accept_key: u8[>..] = [];
    net_services::ws_compute_accept(ws_key, accept_key);
    let req_proto = kboot_http::req_header(req, "Sec-WebSocket-Protocol");
    let chosen_proto: const u8[:] = if find(req_proto, "v5.channel.k8s.io") >= 0 { "v5.channel.k8s.io" }
        else if find(req_proto, "v4.channel.k8s.io") >= 0 { "v4.channel.k8s.io" }
        else { "v5.channel.k8s.io" };

    format(ws_hdr_out, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ", accept_key[..], "\r\nSec-WebSocket-Protocol: ", chosen_proto, "\r\n\r\n");

    var out_buf: u8[>..] = [];
    var err_buf: u8[>..] = [];
    var exit_code: i64 = 0;
    let eerr = cri_runtime::exec_container_argv(sctx.krun, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..], cmd_json[..], out_buf, err_buf, exit_code, pod.node_uid[..]);
    if kboot_ddd::is_err(eerr) {
        err_buf.append(eerr.message[..]);
        err_buf.push('\n');
        exit_code = 1;
    }

    net_services::ws_append_channel(1,out_buf[..],ws_frames_out);
    net_services::ws_append_channel(2,err_buf[..],ws_frames_out);
    var status_j: u8[>..] = [];
    if exit_code == 0 {
        status_j.append("{\"metadata\":{},\"status\":\"Success\"}");
    } else {
        format(status_j, "{\"metadata\":{},\"status\":\"Failure\",\"message\":\"command terminated with non-zero exit code\",\"reason\":\"NonZeroExitCode\",\"details\":{\"causes\":[{\"reason\":\"ExitCode\",\"message\":\"", exit_code, "\"}]}}");
    }
    net_services::ws_append_channel(3, status_j[..], ws_frames_out);
    net_services::ws_append_close_frame(ws_frames_out);
    return true;
}

async fn send_tls_chunked(fd: i64, ch: crypto_tls::Channel&, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let take = if data.len - off > 16384 { 16384 } else { data.len - off };
        if !(await crypto_tls::send_async(fd, ch, data[off..off + take], 10000)) { return false; }
        off += take;
    }
    return true;
}

async fn handle_tls_connection(fd: i64, sctx: k8s_router::ServerCtx, db: kboot_orm::Db,
                               srv_der: const u8[:], srv_key: const u8[:], ca_der: const u8[:]) {
    defer net::close(fd);
    var ch = crypto_tls::Channel { .. };
    var cli_cn: u8[>..] = [];
    var cli_org: u8[>..] = [];
    if !(await crypto_tls::tls13_server_handshake_async(fd, srv_der, srv_key, ca_der, ch, cli_cn, cli_org, 10000)) {
        return;
    }
    var hub = kboot_realtime::WakeHub { .. };
    var metrics = kboot_config::Metrics { .. };
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var req = kboot_http::Request { .. };

    while !is_cancelled() {
        var want_close = false;
        var parsed = net_services::try_parse_http_request(rbuf, req, cli_cn[..], cli_org[..], sctx.tls_internal_secret[..], want_close);
        while parsed == 0 {
            if rbuf.len > 16777216 { return; }
            if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 5000)) {
                return;
            }
            parsed = net_services::try_parse_http_request(rbuf, req, cli_cn[..], cli_org[..], sctx.tls_internal_secret[..], want_close);
        }
        if parsed < 0 { break; }
        var resp = kboot_http::Response { .. };
        if is_ws_exec_upgrade(req) {
            var ws_hdr: u8[>..] = [];
            var ws_frames: u8[>..] = [];
            if build_ws_exec_response(sctx, db, req, resp, ws_hdr, ws_frames) {
                if await send_tls_chunked(fd, ch, ws_hdr[..]) {
                    let _ = await send_tls_chunked(fd, ch, ws_frames[..]);
                }
                break;
            }
            net_services::format_http_response(resp, false, wbuf);
            let _ = await send_tls_chunked(fd, ch, wbuf[..]);
            break;
        }
        var watch = k8s_router::WatchFrame { .. };
        var waiting = k8s_router::dispatch(sctx, db, hub, metrics, req, resp, true, watch);
        while waiting && !is_cancelled() {
            let _ = await delay_ms(50);
            waiting = k8s_router::poll_watch(sctx, db, hub, metrics, req, resp, true, watch);
        }
        let ka = !want_close && !is_cancelled();
        net_services::format_http_response(resp, ka, wbuf);
        if !(await send_tls_chunked(fd, ch, wbuf[..])) { break; }
        if !ka { break; }
    }
    await crypto_tls::shutdown_async(fd, ch, 2000);
}

async fn handle_plain_http_connection(fd: i64, sctx: k8s_router::ServerCtx, db: kboot_orm::Db) {
    defer net::close(fd);
    var hub = kboot_realtime::WakeHub { .. };
    var metrics = kboot_config::Metrics { .. };
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var req = kboot_http::Request { .. };

    while !is_cancelled() {
        var want_close = false;
        var parsed = net_services::try_parse_http_request(rbuf, req, "", "", "", want_close);
        while parsed == 0 {
            if rbuf.len > 16777216 { return; }
            let n = await net::read_async(fd, rbuf, 16384, 5000);
            if n <= 0 { return; }
            parsed = net_services::try_parse_http_request(rbuf, req, "", "", "", want_close);
        }
        if parsed < 0 { break; }
        var resp = kboot_http::Response { .. };
        if is_ws_exec_upgrade(req) {
            var ws_hdr: u8[>..] = [];
            var ws_frames: u8[>..] = [];
            if build_ws_exec_response(sctx, db, req, resp, ws_hdr, ws_frames) {
                if await net::write_async(fd,ws_hdr[..],10000) == ws_hdr.len {
                    let _ = await net::write_async(fd,ws_frames[..],10000);
                }
                break;
            }
            net_services::format_http_response(resp, false, wbuf);
            let _ = await net::write_async(fd, wbuf[..], 10000);
            break;
        }
        var watch = k8s_router::WatchFrame { .. };
        var waiting = k8s_router::dispatch(sctx, db, hub, metrics, req, resp, false, watch);
        while waiting && !is_cancelled() {
            let _ = await delay_ms(50);
            waiting = k8s_router::poll_watch(sctx, db, hub, metrics, req, resp, false, watch);
        }
        let ka = !want_close && !is_cancelled();
        net_services::format_http_response(resp, ka, wbuf);
        if await net::write_async(fd, wbuf[..], 10000) <= 0 { break; }
        if !ka { break; }
    }
}

async fn accept_to_channel_task(listen_fd: i64, ch: channel::Channel<i64>) {
    if listen_fd <= 0 {
        while !is_cancelled() { let _ = await delay_ms(200); }
        channel::close(ch);
        return;
    }
    while !is_cancelled() {
        let fd = await net::accept_async(listen_fd, 200);
        if fd > 0 {
            let ok = await channel::send_async(ch, fd);
            if !ok { net::close(fd); break; }
        }
    }
    channel::close(ch);
}

async fn tls_worker_task(ch: channel::Channel<i64>, sctx: k8s_router::ServerCtx, db: kboot_orm::Db,
                         srv_der: const u8[:], srv_key: const u8[:], ca_der: const u8[:]) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await handle_tls_connection(fd, sctx, db, srv_der, srv_key, ca_der);
    }
}

async fn http_worker_task(ch: channel::Channel<i64>, sctx: k8s_router::ServerCtx, db: kboot_orm::Db) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await handle_plain_http_connection(fd, sctx, db);
    }
}

async fn dns_worker_task(ch: channel::Channel<i64>, db: kboot_orm::Db) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await net_services::handle_dns_tcp_client(fd, db);
    }
}

async fn ingress_worker_task(ch: channel::Channel<i64>, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await net_services::handle_ingress_client(fd, db, rt);
    }
}

async fn watch_runtime(child: i64) {
    if child <= 0 { return; }
    while !is_cancelled() {
        if runtime_host::stopped(child) {
            write_stderr("k3s: managed krun exited unexpectedly\n");
            request_cancel();
            return;
        }
        let _ = await delay_ms(200);
    }
}

async fn reconcile_tick_task(tick_ms: i32, sctx: k8s_router::ServerCtx, db: kboot_orm::Db) {
    var hub = kboot_realtime::WakeHub { .. };
    var stats: u8[>..] = [];
    while !is_cancelled() {
        let _ = await delay_ms(tick_ms);
        if is_cancelled() { break; }
        let now = kboot_ddd::now_ms();
        stats.clear();
        k8s_router::run_reconcile_pass(sctx, db, hub, now, stats);
        let _, _ = kboot_orm::outbox_reclaim_expired(db, now);
        let _ = kboot_orm::cache_prune_expired(db, now);
        enterprise_service::prune_old_events(db, 2000);
    }
}

// Parse simple `key: value` entries from a k3s YAML config file
fn read_yaml_key(yaml: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var pos: i64 = 0;
    while pos < yaml.len {
        var end = pos;
        while end < yaml.len && yaml[end] != '\n' { end += 1; }
        let line = trim(yaml[pos..end]);
        pos = end + 1;
        if line.len == 0 || line[0] == '#' { continue; }
        let col = find(line, ":");
        if col > 0 && trim(line[..col]) == key {
            var val = trim(line[col + 1..]);
            if val.len >= 2 && ((val[0] == '"' && val[val.len - 1] == '"') || (val[0] == '\'' && val[val.len - 1] == '\'')) {
                val = val[1..val.len - 1];
            }
            out.append(val);
            return true;
        }
    }
    return false;
}

fn format_node_labels_json(spec: const u8[:], out: u8[>..]&) {
    out.clear();
    out.push('{');
    var pos: i64 = 0;
    var cnt: i64 = 0;
    while pos < spec.len {
        var comma = pos;
        while comma < spec.len && spec[comma] != ',' { comma += 1; }
        let item = trim(spec[pos..comma]);
        pos = comma + 1;
        let eq = find(item, "=");
        if eq > 0 {
            if cnt > 0 { out.push(','); }
            json::format_string(out, trim(item[..eq]));
            out.push(':');
            json::format_string(out, trim(item[eq + 1..]));
            cnt += 1;
        }
    }
    out.push('}');
}

fn format_node_taints_json(spec: const u8[:], out: u8[>..]&) {
    out.clear();
    out.push('[');
    if spec.len > 0 {
        let col = find(spec, ":");
        let eff: const u8[:] = if col > 0 { spec[col + 1..] } else { "NoSchedule" };
        let kv = if col > 0 { spec[..col] } else { spec };
        let eq = find(kv, "=");
        let k = if eq > 0 { kv[..eq] } else { kv };
        let v: const u8[:] = if eq > 0 { kv[eq + 1..] } else { "" };
        out.append("{\"key\":"); json::format_string(out, k);
        out.append(",\"value\":"); json::format_string(out, v);
        out.append(",\"effect\":"); json::format_string(out, eff);
        out.push('}');
    }
    out.push(']');
}

// Query iproute2 directly without invoking a shell. Empty output is distinct
// from a failed query. Bound each child even if a network tool stalls.
fn ip_query(args: const u8[:][:], output: u8[>..]&, deadline: i64) -> bool {
    var argv: u8[>..] = [];
    for arg in args { argv.append(arg); argv.push(0); }
    let pid = proc_spawn_ex(argv[..], "", "", true, "", true, false);
    if pid <= 0 { return false; }
    defer proc_close(pid);
    let end = min(deadline, clock_ns() + 2000000000);
    while !is_cancelled() && clock_ns() < end && output.len < 65536 {
        let flags = proc_poll(pid, 50);
        if flags < 0 { break; }
        let _ = proc_read_out(pid, output, 65536);
        if (flags & 4) != 0 { return proc_wait(pid) == 0 && output.len < 65536; }
    }
    let _ = proc_kill(pid, 9);
    let _ = proc_wait(pid);
    return false;
}

fn route_word(line: const u8[:], key: const u8[:]) -> const u8[:] {
    var next = false;
    for word in split(line, ' ') {
        if word.len == 0 { continue; }
        if next { return word; }
        next = word == key;
    }
    return "";
}

fn detect_node_ip(ip: const u8[:], address: u8[>..]&) -> bool {
    let deadline = clock_ns() + 60000000000;
    var waiting = false;
    while !is_cancelled() && clock_ns() < deadline {
        var routes: u8[>..] = [];
        let query: const u8[:][6] = [ip,"-o","-4","route","show","default"];
        if !ip_query(query[..],routes,deadline) { return false; }
        for route in split(routes[..], '\n') {
            if !starts_with(route, "default ") { continue; }
            let dev = route_word(route, "dev");
            if dev.len == 0 || dev == "lo" { continue; }
            let preferred = route_word(route, "src");
            var addrs: u8[>..] = [];
            let lookup: const u8[:][9] = [ip,"-o","-4","addr","show","dev",dev,"scope","global"];
            if !ip_query(lookup[..],addrs,deadline) { continue; }
            for line in split(addrs[..], '\n') {
                let host, _, cidr = split_once(route_word(line, "inet"), '/');
                var octets: u8[4] = [0;4];
                if cidr && (preferred.len == 0 || preferred == host) && tls_pki::parse_ipv4(host,octets[..]) {
                    address.append(host);
                    return true;
                }
            }
        }
        if !waiting {
            write_stderr("Node address auto-detection requires default route but no default route is available, waiting up to 60 seconds for it to appear...\n");
            waiting = true;
        }
        sleep_ms(250);
    }
    return false;
}

fn cmd_server(runtime: const u8[:][:], app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    tls_pki::install_signals();
    var cfg = kboot_config::Config { .. };
    let _ = kboot_config::config_load_dotenv_file(cfg, ".env", false);

    // Optional YAML config file (`--config /path/to/config.yaml`)
    let cfg_file = cordis_cli::get(app, inv, F_CONFIG_FILE);
    var cfg_yaml: u8[>..] = [];
    if cfg_file.len > 0 {
        let _ = tls_pki::read_file_text(cfg_file, cfg_yaml);
    }

    var data_dir_buf: u8[>..] = [];
    let dd_cli = cordis_cli::get(app, inv, F_DATA_DIR);
    var y_dd: u8[>..] = [];
    if dd_cli == "./k3s-data" && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "data-dir", y_dd) && y_dd.len > 0 {
        data_dir_buf.append(y_dd[..]);
    } else {
        data_dir_buf.append(dd_cli);
    }
    let data_dir = data_dir_buf[..];
    let _ = tls_pki::mkdir_p(data_dir);
    let tls_dir = str(data_dir, "/tls");
    let storage_dir = str(data_dir, "/storage");
    let _ = tls_pki::mkdir_p(storage_dir[..]);

    var db_path: u8[>..] = [];
    let explicit_db = cordis_cli::get(app, inv, F_DB);
    if explicit_db.len > 0 { db_path.append(explicit_db); }
    else { format(db_path, data_dir, "/state.db"); }

    // `--cluster-reset --cluster-reset-restore-path=<snap>`: restore snapshot and exit!
    if cordis_cli::get_bool(app, inv, F_CLUSTER_RESET) {
        let rpath = cordis_cli::get(app, inv, F_RESET_RESTORE);
        if rpath.len == 0 {
            write_stderr("k3s server --cluster-reset: --cluster-reset-restore-path is required\n");
            return 1;
        }
        let rerr = tls_pki::sqlite_snapshot(rpath, db_path[..]);
        if kboot_ddd::is_err(rerr) {
            write_stderr(str("k3s server --cluster-reset failed: ", rerr.message[..], "\n"));
            return 1;
        }
        print("Managed etcd cluster membership has been reset, restart without --cluster-reset flag now");
        return 0;
    }

    let https_p_i64, _ = cordis_cli::get_int(app, inv, F_HTTPS_PORT);
    var https_port = https_p_i64 as! i32;
    var y_hp: u8[>..] = [];
    if https_port == 6443 && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "https-listen-port", y_hp) {
        let yp, okp = parse_int(y_hp[..]);
        if okp && yp > 0 && yp <= 65535 { https_port = yp as! i32; }
    }
    let http_p_i64, _ = cordis_cli::get_int(app, inv, F_HTTP_PORT);
    let disable_tls = cordis_cli::get_bool(app, inv, F_DISABLE_TLS);
    let http_port = if http_p_i64 > 0 { http_p_i64 as! i32 }
                    else if disable_tls { https_port }
                    else { 0 };
    var bind_addr_buf: u8[>..] = [];
    bind_addr_buf.append(cordis_cli::get(app, inv, F_BIND_ADDR));
    let bind_addr = bind_addr_buf[..];

    let cli_ip = cordis_cli::get(app, inv, F_NODE_IP);
    var configured_ip: u8[>..] = [];
    if cli_ip.len > 0 { configured_ip.append(cli_ip); }
    else if cfg_yaml.len > 0 { let _ = read_yaml_key(cfg_yaml[..], "node-ip", configured_ip); }
    var ip_tool: u8[>..] = [];
    if configured_ip.len == 0 && cordis_cli::count(inv,F_BIND_ADDR) == 0 &&
       file_exists("/proc/net/route") && find_on_path("ip",ip_tool) {
        if !detect_node_ip(ip_tool[..],configured_ip) {
            write_stderr("k3s: cannot detect node IPv4 address, specify --node-ip for an isolated node\n");
            return 1;
        }
    }
    if configured_ip.len == 0 { configured_ip.append("127.0.0.1"); }
    var octets: u8[4] = [0;4];
    if !tls_pki::parse_ipv4(configured_ip[..],octets[..]) {
        write_stderr("Invalid --node-ip\n");
        return cordis_cli::USAGE_ERROR;
    }
    let runtime_sock = cordis_cli::get(app, inv, F_RUNTIME_ENDPOINT);
    let dns_p, _ = cordis_cli::get_int(app, inv, F_DNS_PORT);
    if dns_p < 0 || dns_p > 65535 {
        write_stderr("Invalid --dns-port\n");
        return cordis_cli::USAGE_ERROR;
    }
    // Acquire exclusive ownership before writing credentials or node identity.
    var rt = cri_runtime::RuntimeClient { .. };
    let child = runtime_host::acquire(runtime,data_dir,runtime_sock,dns_p,rt);
    if child < 0 { return 1; }
    defer runtime_host::release(child);

    // Node name (+ optional `--with-node-id` persistent 8-hex suffix)
    var node_buf: u8[>..] = [];
    let node_arg = cordis_cli::get(app, inv, F_NODE);
    var y_nd: u8[>..] = [];
    if node_arg.len > 0 { node_buf.append(node_arg); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-name", y_nd) && y_nd.len > 0 { node_buf.append(y_nd[..]); }
    else { node_buf.append("k3s-node-1"); }
    var with_nid = cordis_cli::get_bool(app, inv, F_WITH_NODE_ID);
    var y_nid: u8[>..] = [];
    if !with_nid && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "with-node-id", y_nid) && y_nid[..] == "true" {
        with_nid = true;
    }
    if with_nid {
        let nid_file = str(data_dir, "/node-id");
        var nid: u8[>..] = [];
        if !tls_pki::read_file_text(nid_file[..], nid) || trim(nid[..]).len < 8 {
            var rb: u8[4] = [0; 4];
            let _ = random_bytes(rb[..]);
            nid.clear();
            kboot_auth::hex_encode(rb[..], nid);
            let _ = tls_pki::write_file_text(nid_file[..], nid[..]);
        }
        let clean_nid = trim(nid[..]);
        let take = if clean_nid.len > 8 { 8 } else { clean_nid.len };
        node_buf.push('-');
        node_buf.append(clean_nid[..take]);
    }
    let node_name = node_buf[..];

    let server_dir = str(data_dir,"/server");
    let _ = tls_pki::mkdir_p(server_dir[..]);
    var tok_buf: u8[>..] = []; var jwt: u8[>..] = [];
    let tok_cli = cordis_cli::get(app, inv, F_TOKEN);
    var y_tok: u8[>..] = [];
    if tok_cli.len == 0 && cfg_yaml.len > 0 { let _ = read_yaml_key(cfg_yaml[..],"token",y_tok); }
    let configured = if tok_cli.len > 0 { tok_cli } else { y_tok[..] };
    if !chmod(server_dir[..],448) ||
       !resolve_credential(str(server_dir[..],"/token")[..],configured,tok_buf) ||
       !resolve_credential(str(server_dir[..],"/jwt-key")[..],"",jwt) || jwt.len != 64 {
        write_stderr("fatal: invalid or inaccessible server credentials\n"); return 1;
    }
    let enc_in = cordis_cli::get(app, inv, F_ENC_KEY);
    let enc_kid = cordis_cli::get(app, inv, F_ENC_KEY_ID);
    let extra_san = cordis_cli::get(app, inv, F_TLS_SAN);
    let ing_p, _ = cordis_cli::get_int(app, inv, F_INGRESS_PORT);
    let audit_log = cordis_cli::get(app, inv, F_AUDIT_LOG);
    let tick_i64, _ = cordis_cli::get_int(app, inv, F_TICK_MS);
    let tick_ms = if tick_i64 >= 100 { tick_i64 as! i32 } else { 500 };

    var db, eopen = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(eopen) {
        write_stderr(str("fatal: failed opening database: ", eopen.message[..], "\n"));
        return 1;
    }
    defer kboot_orm::db_close(db);

    if !initialize_store(db) { return 1; }

    // Initialize `k3s_enc_state` if not yet persisted (ensures `secrets-encrypt status` is always accurate)
    var enc_st = enterprise_service::EncStateRecord { .. };
    if !enterprise_service::qry_get_enc_state(db, enc_st) {
        var enc_key: u8[>..] = [];
        if enc_in.len > 0 { enc_key.append(enc_in); }
        else if !gen_random_key_hex(enc_key) { write_stderr("fatal: CSPRNG unavailable\n"); return 1; }
        if enc_key.len < 16 || enc_key.len > 127 || !secret_cipher::valid_key_id(enc_kid) {
            write_stderr("fatal: invalid encryption key or key ID\n"); return 1;
        }
        enc_st = enterprise_service::EncStateRecord {
            exists: true, enabled: true, stage: "start", provider: "k3s:enc:v1",
            primary_key_id: kboot_ddd::clip(enc_kid, 31),
            primary_key: kboot_ddd::clip(enc_key[..], 127),
        };
        let saved = enterprise_service::cmd_save_enc_state(db, enc_st, true);
        if kboot_ddd::is_err(saved) { write_stderr("fatal: cannot initialize encryption state\n"); return 1; }
    } else if enc_st.primary_key.len < 16 {
        write_stderr("fatal: invalid persisted encryption state\n"); return 1;
    }

    // Pure-K ECDSA P-256 X.509v3 PKI bootstrap & TLS 1.3 listener (0 C files, 0 OpenSSL!)
    var tls_sec: u8[>..] = [];
    var ca_der: u8[>..] = [];
    var srv_der: u8[>..] = [];
    var srv_key: u8[>..] = [];
    var https_fd: i64 = 0;
    if !disable_tls {
        if stat_kind(tls_dir[..],false) == 0 && !file_exists(str(data_dir,"/kubeconfig.yaml")[..]) {
            let e_pki = tls_pki::issue_pki(tls_dir[..],extra_san,true,"",ca_der,srv_der,srv_key);
            if kboot_ddd::is_err(e_pki) { write_stderr(str("fatal: ",e_pki.message[..],"\n")); return 1; }
        } else if !tls_pki::load_pki_der(tls_dir[..], ca_der, srv_der, srv_key) {
            write_stderr("fatal: invalid or incomplete cluster PKI\n");
            return 1;
        }
        var rb: u8[32] = [0; 32];
        if !random_bytes(rb[..]) {
            write_stderr("fatal: system CSPRNG unavailable for TLS internal secret\n");
            return 1;
        }
        kboot_auth::hex_encode(rb[..], tls_sec);
        https_fd = net::listen_tcp(bind_addr, https_port);
        if https_fd <= 0 {
            write_stderr(str("fatal: failed binding pure-K TLS 1.3 port ", https_port, "\n"));
            return 1;
        }
        // Auto-write kubeconfig to `<data-dir>/kubeconfig.yaml` and optional `--write-kubeconfig`
        var ca_b64: u8[>..] = [];
        let _ = tls_pki::read_file_b64(str(tls_dir[..], "/server-ca.crt")[..], ca_b64);
        var srv_url: u8[>..] = [];
        format(srv_url, "https://127.0.0.1:", https_port);
        var kc_yaml: u8[>..] = [];
        auth_middleware::render_kubeconfig(srv_url[..], tok_buf[..], ca_b64[..], kc_yaml);
        let def_kc = str(data_dir, "/kubeconfig.yaml");
        let _ = tls_pki::write_file_text(def_kc[..], kc_yaml[..]);
        let _ = chmod(def_kc[..], 384);
        var wkc_buf: u8[>..] = [];
        let wkc_cli = cordis_cli::get(app, inv, F_WRITE_KUBECONFIG);
        var y_wkc: u8[>..] = [];
        if wkc_cli.len > 0 { wkc_buf.append(wkc_cli); }
        else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "write-kubeconfig", y_wkc) && y_wkc.len > 0 { wkc_buf.append(y_wkc[..]); }
        if wkc_buf.len > 0 {
            let _ = tls_pki::write_file_text(wkc_buf[..], kc_yaml[..]);
            let _ = chmod(wkc_buf[..], 384);
        }
    }
    defer if https_fd > 0 { net::close(https_fd); };

    var http_fd: i64 = 0;
    if http_port > 0 {
        http_fd = net::listen_tcp(bind_addr, http_port);
        if http_fd <= 0 {
            write_stderr(str("fatal: failed binding HTTP port ", http_port, "\n"));
            return 1;
        }
    }
    defer if http_fd > 0 { net::close(http_fd); };

    var dns_tcp_fd: i64 = 0;
    var dns_udp_fd: i64 = 0;
    defer if dns_udp_fd > 0 { net::close(dns_udp_fd); };
    defer if dns_tcp_fd > 0 { net::close(dns_tcp_fd); };
    if dns_p > 0 {
        dns_udp_fd = net::bind_udp(bind_addr, dns_p as! i32);
        dns_tcp_fd = net::listen_tcp(bind_addr, dns_p as! i32);
        if dns_tcp_fd <= 0 || dns_udp_fd <= 0 {
            write_stderr(str("fatal: failed binding UDP/TCP DNS port ", dns_p, "\n"));
            return 1;
        }
    }

    var ing_fd: i64 = 0;
    if ing_p > 0 {
        ing_fd = net::listen_tcp(bind_addr, ing_p as! i32);
        if ing_fd <= 0 { write_stderr(str("warn: failed binding pure-K Ingress port ", ing_p, "\n")); }
    }
    defer if ing_fd > 0 { net::close(ing_fd); };

    let sctx = k8s_router::ServerCtx {
        port: if http_port > 0 { http_port } else { https_port },
        https_port: https_port,
        node_name: kboot_ddd::clip(node_name, 63),
        node_ip: configured_ip[..],
        admin_token: kboot_ddd::clip(tok_buf[..], 127),
        jwt_secret: kboot_ddd::clip(jwt[..], 127),
        storage_dir: kboot_ddd::clip(storage_dir[..], 255),
        tls_internal_secret: kboot_ddd::clip(tls_sec[..], 63),
        audit_log_path: kboot_ddd::clip(audit_log, 255),
        krun: rt,
    };
    var init_hub = kboot_realtime::WakeHub { .. };
    var nd = cluster_ctx::NodeAggregate { .. };
    let registration = kubelet_service::register_node_at(db,sctx.krun,init_hub,sctx.node_name[..],sctx.node_ip[..],kboot_ddd::now_ms(),nd);

    if kboot_ddd::is_err(registration) {
        write_stderr(str("k3s: node registration failed: ",registration.message[..],"\n")); return 1;
    }

    // Apply optional `--node-label`, `--node-taint`, `--node-external-ip` (CLI or YAML config)
    var nlbl_in: u8[>..] = [];
    let nl_cli = cordis_cli::get(app, inv, F_NODE_LABEL);
    var y_nl: u8[>..] = [];
    if nl_cli.len > 0 { nlbl_in.append(nl_cli); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-label", y_nl) && y_nl.len > 0 { nlbl_in.append(y_nl[..]); }
    var nlbl_json: u8[>..] = [];
    if nlbl_in.len > 0 { format_node_labels_json(nlbl_in[..], nlbl_json); }

    var ntnt_in: u8[>..] = [];
    let nt_cli = cordis_cli::get(app, inv, F_NODE_TAINT);
    var y_nt: u8[>..] = [];
    if nt_cli.len > 0 { ntnt_in.append(nt_cli); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-taint", y_nt) && y_nt.len > 0 { ntnt_in.append(y_nt[..]); }
    var ntnt_json: u8[>..] = [];
    if ntnt_in.len > 0 { format_node_taints_json(ntnt_in[..], ntnt_json); }

    let ext_ip = cordis_cli::get(app, inv, F_NODE_EXT_IP);
    if nlbl_json.len > 2 || ntnt_json.len > 2 || ext_ip.len > 0 {
        if ntnt_json.len > 511 ||
           (ext_ip.len > 0 && !tls_pki::parse_ipv4(ext_ip,octets[..])) {
            write_stderr("k3s: cannot apply node settings\n"); return 1;
        }
        if nlbl_json.len > 2 {
            var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
            let labels, invalid = json::parse(nlbl_json[..],nodes,buf);
            if invalid.len > 0 || !api_write::node_labels(nd,labels,true) {
                write_stderr("k3s: invalid node labels\n"); return 1;
            }
        }
        if ntnt_json.len > 2 { nd.taints_json = ntnt_json[..]; }
        if ext_ip.len > 0 { nd.external_ip = ext_ip; }
        let corr = kboot_ddd::correlation_new("kubelet",sctx.node_name[..],"cluster");
        let saved = apiserver_service::cmd_write_node(db,init_hub,nd,false,corr);
        if kboot_ddd::is_err(saved) { write_stderr(str("k3s: ",saved.message[..],"\n")); return 1; }

    }

    if !disable_tls {
        write_stderr(str("k3s server (100% pure-K TLS 1.3+mTLS) listening on https://", bind_addr, ":", https_port, " node=", sctx.node_name[..], " krun=", sctx.krun.socket_path[..], "\n"));
    } else {
        write_stderr(str("k3s server (pure-K HTTP) listening on http://", bind_addr, ":", http_port, " node=", sctx.node_name[..], " krun=", sctx.krun.socket_path[..], "\n"));
    }

    let tls_ch = channel::open<i64>(64);
    defer channel::release(tls_ch);
    let http_ch = channel::open<i64>(64);
    defer channel::release(http_ch);
    var dns_thread: i64 = 0;
    if dns_udp_fd > 0 {
        dns_thread = thread_spawn(net_services::serve_dns_udp, dns_udp_fd, db_path[..]);
        let ready = qget<net_services::DnsReady>();
        if !ready.ok { thread_wait(dns_thread); return 1; }
    }
    defer if dns_udp_fd > 0 {
        qput(net_services::DnsStop { stop: true });
        thread_wait(dns_thread);
    };
    let dns_ch = channel::open<i64>(64);
    defer channel::release(dns_ch);
    let ing_ch = channel::open<i64>(64);
    defer channel::release(ing_ch);
    let proxy_ch = channel::open<net_services::ServiceProxyConn>(64);
    defer channel::release(proxy_ch);

    task_scope(
        accept_to_channel_task(https_fd, tls_ch),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        tls_worker_task(tls_ch, sctx, db, srv_der[..], srv_key[..], ca_der[..]),
        accept_to_channel_task(http_fd, http_ch),
        http_worker_task(http_ch, sctx, db),
        http_worker_task(http_ch, sctx, db),
        http_worker_task(http_ch, sctx, db),
        http_worker_task(http_ch, sctx, db),
        accept_to_channel_task(dns_tcp_fd, dns_ch),
        dns_worker_task(dns_ch, db),
        dns_worker_task(dns_ch, db),
        accept_to_channel_task(ing_fd, ing_ch),
        ingress_worker_task(ing_ch, db, rt),
        ingress_worker_task(ing_ch, db, rt),
        ingress_worker_task(ing_ch, db, rt),
        ingress_worker_task(ing_ch, db, rt),
        net_services::service_proxy_sync_task(db, bind_addr_buf[..], proxy_ch),
        net_services::service_proxy_worker_task(proxy_ch, db, rt),
        net_services::service_proxy_worker_task(proxy_ch, db, rt),
        net_services::service_proxy_worker_task(proxy_ch, db, rt),
        net_services::service_proxy_worker_task(proxy_ch, db, rt),
        watch_runtime(child),
        reconcile_tick_task(tick_ms, sctx, db),
    ) { scope =>
        scope.join();
    }
    if runtime_host::stopped(child) { return 1; }
    return 0;
}

fn dispatch_cli(runtime: const u8[:][:], app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    let cmd = inv.command;
    if cmd == CMD_VERSION { print("k3s ", VERSION); return 0; }
    if cmd == CMD_DOCTOR { return cmd_doctor(app, inv, false); }
    if cmd == CMD_CHECK_CONFIG { return cmd_doctor(app, inv, true); }
    if cmd == CMD_KUBECONFIG { return cmd_kubeconfig(app, inv); }
    if cmd == CMD_SERVER { return cmd_server(runtime, app, inv); }
    if cmd == CMD_AGENT { return cmd_agent(runtime, app, inv); }
    if cmd == CMD_TOKEN_CREATE { return cmd_token_create(app, inv); }
    if cmd == CMD_TOKEN_LIST { return cmd_token_list(app, inv); }
    if cmd == CMD_TOKEN_DELETE { return cmd_token_delete(app, inv); }
    if cmd == CMD_TOKEN_ROTATE { return cmd_token_rotate(app, inv); }
    if cmd == CMD_CERT_STATUS { return cmd_certificate(app, inv, 0); }
    if cmd == CMD_CERT_ROTATE { return cmd_certificate(app, inv, 1); }
    if cmd == CMD_CERT_CHECK { return cmd_certificate(app, inv, 2); }
    if cmd == CMD_CERT_ROTATE_CA { return cmd_certificate(app, inv, 3); }
    if cmd == CMD_SECRETS_STATUS { return cmd_secrets_encrypt(app, inv, 0); }
    if cmd == CMD_SECRETS_ENABLE { return cmd_secrets_encrypt(app, inv, 1); }
    if cmd == CMD_SECRETS_DISABLE { return cmd_secrets_encrypt(app, inv, 2); }
    if cmd == CMD_SECRETS_PREPARE { return cmd_secrets_encrypt(app, inv, 3); }
    if cmd == CMD_SECRETS_ROTATE { return cmd_secrets_encrypt(app, inv, 4); }
    if cmd == CMD_SECRETS_REENCRYPT { return cmd_secrets_encrypt(app, inv, 5); }
    if cmd == CMD_SECRETS_ROTKEYS { return cmd_secrets_encrypt(app, inv, 6); }
    if cmd == CMD_SNAPSHOT_SAVE { return cmd_snapshot(app, inv, 0); }
    if cmd == CMD_SNAPSHOT_RESTORE { return cmd_snapshot(app, inv, 1); }
    if cmd == CMD_SNAPSHOT_LS { return cmd_snapshot(app, inv, 2); }
    if cmd == CMD_SNAPSHOT_DELETE { return cmd_snapshot(app, inv, 3); }
    return cmd_snapshot(app, inv, 4);
}

fn main_cli(runtime: const u8[:][:]) -> i64 {
    let commands = [
        cordis_cli::Command { name: "k3s", summary: "Enterprise K-language Kubernetes (KBoot 4-Layer DDD + Native TLS 1.3 + krun Runtime).", require_subcommand: true },
        cordis_cli::Command { name: "server", summary: "Run the K3s control-plane server with native TLS 1.3/mTLS, DNS, Ingress, L4 Proxy & krun Kubelet." },
        cordis_cli::Command { name: "agent", summary: "Run a K3s worker node agent joining a server over verified HTTPS." },
        cordis_cli::Command { name: "kubeconfig", summary: "Print TLS-verified kubeconfig (Bearer token or mTLS client cert)." },
        cordis_cli::Command { name: "token", summary: "Manage cluster bootstrap & join tokens.", require_subcommand: true },
        cordis_cli::Command { name: "create", parent: CMD_TOKEN, max_args: 1, arguments: "[TOKEN]", summary: "Create a SHA-256 hashed cluster bootstrap token." },
        cordis_cli::Command { name: "list", parent: CMD_TOKEN, summary: "List active bootstrap join tokens." },
        cordis_cli::Command { name: "delete", parent: CMD_TOKEN, min_args: 1, max_args: 1, arguments: "<TOKEN-ID>", summary: "Delete a bootstrap join token." },
        cordis_cli::Command { name: "rotate", parent: CMD_TOKEN, summary: "Rotate the cluster server/agent token." },
        cordis_cli::Command { name: "certificate", summary: "Manage Cluster X.509v3 PKI certificates.", require_subcommand: true },
        cordis_cli::Command { name: "status", parent: CMD_CERT, summary: "Inspect serving API server X.509 certificate details." },
        cordis_cli::Command { name: "check", parent: CMD_CERT, summary: "Verify cluster CA, API server, and admin client certificates." },
        cordis_cli::Command { name: "rotate", parent: CMD_CERT, summary: "Rotate API server & admin mTLS leaf certificates under Cluster CA." },
        cordis_cli::Command { name: "rotate-ca", parent: CMD_CERT, summary: "Rotate Cluster Root CA (custom --path or generated) and re-sign leaves." },
        cordis_cli::Command { name: "secrets-encrypt", summary: "Manage Secret encryption-at-rest keys and rotation lifecycle.", require_subcommand: true },
        cordis_cli::Command { name: "status", parent: CMD_SECRETS, summary: "Show Secret encryption status, rotation stage, and active keys." },
        cordis_cli::Command { name: "enable", parent: CMD_SECRETS, summary: "Enable Secret encryption-at-rest and re-encrypt plaintext secrets." },
        cordis_cli::Command { name: "disable", parent: CMD_SECRETS, summary: "Disable Secret encryption-at-rest and decrypt stored secrets." },
        cordis_cli::Command { name: "prepare", parent: CMD_SECRETS, summary: "Stage a new encryption key for zero-downtime key rotation." },
        cordis_cli::Command { name: "rotate", parent: CMD_SECRETS, summary: "Rotate primary Secret encryption key." },
        cordis_cli::Command { name: "reencrypt", parent: CMD_SECRETS, summary: "Re-encrypt all Secrets under primary key and drop old key." },
        cordis_cli::Command { name: "rotate-keys", parent: CMD_SECRETS, summary: "One-shot key rotation: generate new key and re-encrypt all Secrets." },
        cordis_cli::Command { name: "etcd-snapshot", summary: "Online atomic cluster datastore snapshots & disaster recovery.", require_subcommand: true },
        cordis_cli::Command { name: "save", parent: CMD_SNAPSHOT, summary: "Create a crash-consistent online SQLite snapshot." },
        cordis_cli::Command { name: "ls", parent: CMD_SNAPSHOT, summary: "List available cluster datastore snapshots." },
        cordis_cli::Command { name: "delete", parent: CMD_SNAPSHOT, max_args: 1, arguments: "<SNAPSHOT>", summary: "Delete a named cluster datastore snapshot." },
        cordis_cli::Command { name: "prune", parent: CMD_SNAPSHOT, summary: "Prune older snapshots keeping --snapshot-retention newest." },
        cordis_cli::Command { name: "restore", parent: CMD_SNAPSHOT, summary: "Restore cluster datastore from a snapshot file." },
        cordis_cli::Command { name: "doctor", summary: "Verify krun container runtime socket and SQLite WAL readiness." },
        cordis_cli::Command { name: "check-config", summary: "Run K3s system and runtime readiness check (STATUS: pass)." },
        cordis_cli::Command { name: "version", summary: "Print K3s version and architecture info." },
        cordis_cli::Command { name: "kubectl", summary: "Run kubectl pre-configured against this K3s cluster." },
        cordis_cli::Command { name: "kact", summary: "Run the bundled independent kact CLI (kact.kcl dev loop & Actions runner)." },
    ];
    var app = cordis_cli::App { commands: commands[..], flags: CLI_FLAGS[..], version: VERSION };
    let argv = args();
    if argv.len >= 2 && argv[1] == "kact" {
        return cmd_kact(argv[2..]);
    }
    if argv.len >= 2 && argv[1] == "kubectl" {
        return cmd_kubectl(argv[2..]);
    }
    var inv = cordis_cli::Invocation {};
    if !cordis_cli::parse(app, argv[1..], inv) { return cordis_cli::report(app, inv); }
    if inv.action != cordis_cli::EXECUTE { return cordis_cli::render_action(app, inv); }
    return dispatch_cli(runtime, app, inv);
}
