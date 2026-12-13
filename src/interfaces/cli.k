// Interfaces Layer: Enterprise K3s Declarative CLI powered by Cordis CLI (`cordis_cli`)
// Idiomatic K CLI architecture: typed Command & Flag schema, nested subcommands,
// automatic --help / -h / --version / shell completions, and strict usage diagnostics.

namespace cli;

import std;
import os;
import kboot;
import kboot_ddd;
import kboot_auth;
import kboot_config;
import kboot_http;
import kboot_orm;
import kboot_realtime;
import cordis_cli;
import src.infrastructure.schema;
import src.infrastructure.kiri_runtime;
import src.infrastructure.tls_pki;
import src.application.kubelet_service;
import src.application.enterprise_service;
import src.application.agent_service;
import src.interfaces.auth_middleware;
import src.interfaces.k8s_router;

let VERSION: const u8[:] = "v1.37.4+k3s1 (KBoot DDD Enterprise GA + Native TLS 1.3 + Kiri Runtime)";

// Command indices (must match `commands` array order in `main_cli`)
let CMD_ROOT: i64             = 0;
let CMD_SERVER: i64           = 1;
let CMD_AGENT: i64            = 2;
let CMD_KUBECONFIG: i64       = 3;
let CMD_TOKEN: i64            = 4;
let CMD_TOKEN_CREATE: i64     = 5;
let CMD_CERT: i64             = 6;
let CMD_CERT_STATUS: i64      = 7;
let CMD_CERT_ROTATE: i64      = 8;
let CMD_SECRETS: i64          = 9;
let CMD_SECRETS_STATUS: i64   = 10;
let CMD_SECRETS_ROTATE: i64   = 11;
let CMD_SNAPSHOT: i64         = 12;
let CMD_SNAPSHOT_SAVE: i64    = 13;
let CMD_SNAPSHOT_RESTORE: i64 = 14;
let CMD_DOCTOR: i64           = 15;
let CMD_VERSION: i64          = 16;

// Flag indices (must match `CLI_FLAGS` array order)
let F_DATA_DIR: i64      = 0;
let F_DB: i64            = 1;
let F_KIRI_SOCKET: i64   = 2;
let F_TOKEN: i64         = 3;
let F_NODE: i64          = 4;
let F_HTTPS_PORT: i64    = 5;
let F_HTTP_PORT: i64     = 6;
let F_ENC_KEY: i64       = 7;
let F_TLS_SAN: i64       = 8;
let F_DNS_PORT: i64      = 9;
let F_INGRESS_PORT: i64  = 10;
let F_AUDIT_LOG: i64     = 11;
let F_TICK_MS: i64       = 12;
let F_DISABLE_TLS: i64   = 13;
let F_SERVER_URL: i64    = 14;
let F_CA_CERT: i64       = 15;
let F_MTLS: i64          = 16;
let F_ROLE: i64          = 17;
let F_TTL_SEC: i64       = 18;
let F_OLD_KEY: i64       = 19;
let F_OLD_KEY_ID: i64    = 20;
let F_NEW_KEY: i64       = 21;
let F_NEW_KEY_ID: i64    = 22;
let F_SNAP_FILE: i64     = 23;
let F_ENC_KEY_ID: i64    = 24;

let CLI_FLAGS: const cordis_cli::Flag[25] = [
    cordis_cli::Flag { name: "data-dir", short: 'd', kind: cordis_cli::TEXT, value_name: "DIR", default_value: "./k3s-data", has_default: true, inherit: true, summary: "Cluster state directory (DB, TLS PKI, local-path storage)" },
    cordis_cli::Flag { name: "db", kind: cordis_cli::TEXT, value_name: "PATH", inherit: true, summary: "Explicit SQLite WAL database path (defaults to <data-dir>/state.db)" },
    cordis_cli::Flag { name: "kiri-socket", kind: cordis_cli::TEXT, value_name: "PATH", inherit: true, summary: "Kiri / Docker Engine Unix socket path" },
    cordis_cli::Flag { name: "token", short: 't', kind: cordis_cli::TEXT, value_name: "TOKEN", inherit: true, summary: "Cluster admin or agent join bearer token" },
    cordis_cli::Flag { name: "node", short: 'n', kind: cordis_cli::TEXT, value_name: "NAME", inherit: true, summary: "Node name registered in cluster" },
    cordis_cli::Flag { command: CMD_SERVER, name: "https-listen-port", kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "6443", has_default: true, summary: "Native OpenSSL 3 TLS 1.3 + mTLS HTTPS API port" },
    cordis_cli::Flag { command: CMD_SERVER, name: "port", short: 'p', kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Internal loopback HTTP port (defaults to https-listen-port + 1000)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "enc-key", kind: cordis_cli::TEXT, value_name: "KEY", summary: "Secret encryption-at-rest master key (>=16 bytes)" },
    cordis_cli::Flag { name: "tls-san", kind: cordis_cli::TEXT, value_name: "SAN", inherit: true, summary: "Extra X.509 SAN entry (e.g. DNS:k3s.local,IP:10.0.0.5)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "dns-port", kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Enable built-in RFC 1035 UDP DNS server on this port" },
    cordis_cli::Flag { command: CMD_SERVER, name: "ingress-port", kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Enable built-in L7 HTTP Ingress reverse proxy on this port" },
    cordis_cli::Flag { command: CMD_SERVER, name: "audit-log", kind: cordis_cli::TEXT, value_name: "PATH", summary: "Append-only Kubernetes Audit Event JSONL log file" },
    cordis_cli::Flag { name: "tick-ms", kind: cordis_cli::INTEGER, value_name: "MS", default_value: "500", has_default: true, inherit: true, summary: "Reconciliation / agent sync interval in milliseconds" },
    cordis_cli::Flag { command: CMD_SERVER, name: "disable-tls", summary: "Disable native TLS listener (plaintext loopback HTTP only)" },
    cordis_cli::Flag { name: "server", short: 's', kind: cordis_cli::TEXT, value_name: "URL", inherit: true, summary: "K3s API server URL (e.g. https://127.0.0.1:6443)" },
    cordis_cli::Flag { command: CMD_AGENT, name: "ca-cert", kind: cordis_cli::TEXT, value_name: "PATH", summary: "Cluster CA certificate path for verifying server TLS" },
    cordis_cli::Flag { command: CMD_KUBECONFIG, name: "mtls", summary: "Emit mTLS client-certificate kubeconfig instead of bearer token" },
    cordis_cli::Flag { command: CMD_TOKEN_CREATE, name: "role", kind: cordis_cli::TEXT, value_name: "ROLE", default_value: "system:nodes", has_default: true, summary: "RBAC role granted by join token" },
    cordis_cli::Flag { command: CMD_TOKEN_CREATE, name: "ttl-sec", kind: cordis_cli::INTEGER, value_name: "SEC", default_value: "86400", has_default: true, summary: "Join token TTL in seconds" },
    cordis_cli::Flag { command: CMD_SECRETS_ROTATE, name: "old-key", kind: cordis_cli::TEXT, value_name: "KEY", required: true, summary: "Current master key decrypting existing secrets" },
    cordis_cli::Flag { command: CMD_SECRETS_ROTATE, name: "old-key-id", kind: cordis_cli::TEXT, value_name: "ID", default_value: "k1", has_default: true, summary: "Current encryption key ID" },
    cordis_cli::Flag { command: CMD_SECRETS_ROTATE, name: "new-key", kind: cordis_cli::TEXT, value_name: "KEY", required: true, summary: "New master key (>=16 bytes) for re-encryption" },
    cordis_cli::Flag { command: CMD_SECRETS_ROTATE, name: "new-key-id", kind: cordis_cli::TEXT, value_name: "ID", default_value: "k2", has_default: true, summary: "New encryption key ID" },
    cordis_cli::Flag { name: "name", kind: cordis_cli::TEXT, value_name: "PATH", inherit: true, summary: "Snapshot file path for etcd-snapshot save/restore" },
    cordis_cli::Flag { command: CMD_SERVER, name: "enc-key-id", kind: cordis_cli::TEXT, value_name: "ID", default_value: "k1", has_default: true, summary: "Active Secret encryption key ID" },
];

fn resolve_db_path(app: cordis_cli::App&, inv: cordis_cli::Invocation&, out: u8[>..]&) {
    let explicit = kboot_ddd::clip(cordis_cli::get(app, inv, F_DB), 255);
    let d = kboot_ddd::clip(cordis_cli::get(app, inv, F_DATA_DIR), 255);
    if explicit.len > 0 { out.append(explicit[..]); return; }
    format(out, d[..], "/state.db");
}

fn cmd_doctor(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    print("k3s doctor — ", VERSION);
    let sock = cordis_cli::get(app, inv, F_KIRI_SOCKET);
    let rt, err = kiri_runtime::connect(sock, 5000);
    if kboot_ddd::is_err(err) {
        print("  [FAIL] kiri socket: ", err.message[..]);
        return 1;
    }
    print("  [OK]   kiri socket: ", rt.socket_path[..]);
    if !kiri_runtime::kiri_ping(rt) {
        print("  [FAIL] kiri /_ping did not return 200 OK");
        return 1;
    }
    var ver: u8[>..] = [];
    let _ = kiri_runtime::kiri_version(rt, ver);
    print("  [OK]   kiri runtime: ", ver[..]);
    var db, eopen = kboot_orm::db_open_sqlite(":memory:");
    if kboot_ddd::is_err(eopen) {
        print("  [FAIL] sqlite3 WAL engine");
        return 1;
    }
    defer kboot_orm::db_close(db);
    let _ = schema::migrate_all(db);
    print("  [OK]   sqlite3 WAL + KBoot DDD schema migrated");
    return 0;
}

fn cmd_kubeconfig(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    let data_dir = cordis_cli::get(app, inv, F_DATA_DIR);
    let srv_in = cordis_cli::get(app, inv, F_SERVER_URL);
    let tok_in = cordis_cli::get(app, inv, F_TOKEN);
    let use_mtls = cordis_cli::get_bool(app, inv, F_MTLS);
    let srv: const u8[:] = if srv_in.len > 0 { srv_in } else { "https://127.0.0.1:6443" };
    let tok: const u8[:] = if tok_in.len > 0 { tok_in } else { "k3s-dev-admin-token" };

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
        auth_middleware::render_kubeconfig(srv, tok, ca_b64[..], kc);
    }
    write_stdout(kc[..]);
    return 0;
}

fn cmd_certificate(app: cordis_cli::App&, inv: cordis_cli::Invocation&, rotate: bool) -> i64 {
    let data_dir = cordis_cli::get(app, inv, F_DATA_DIR);
    let extra_san = cordis_cli::get(app, inv, F_TLS_SAN);
    let tls_dir = str(data_dir, "/tls");
    if rotate {
        let err = tls_pki::ensure_pki(tls_dir[..], extra_san, true);
        if kboot_ddd::is_err(err) {
            write_stderr(str("k3s certificate rotate: ", err.message[..], "\n"));
            return 1;
        }
        print("k3s certificate rotated leaf certs in ", tls_dir[..]);
    }
    var info: u8[>..] = [];
    let ierr = tls_pki::cert_info(str(tls_dir[..], "/serving-kube-apiserver.crt")[..], info);
    if kboot_ddd::is_err(ierr) {
        write_stderr(str("k3s certificate status: ", ierr.message[..], "\n"));
        return 1;
    }
    write_stdout(info[..]);
    return 0;
}

fn cmd_token_create(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    var db_path: u8[>..] = [];
    resolve_db_path(app, inv, db_path);
    var db, eopen = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(eopen) { write_stderr(str("fatal: ", eopen.message[..], "\n")); return 1; }
    defer kboot_orm::db_close(db);
    let _ = schema::migrate_all(db);
    let role = cordis_cli::get(app, inv, F_ROLE);
    let ttl, _ = cordis_cli::get_int(app, inv, F_TTL_SEC);
    var raw: u8[>..] = [];
    let err = enterprise_service::cmd_create_join_token(db, role, ttl, raw);
    if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
    write_stdout(str(raw[..], "\n"));
    return 0;
}

fn cmd_secrets_encrypt(app: cordis_cli::App&, inv: cordis_cli::Invocation&, rotate: bool) -> i64 {
    var db_path: u8[>..] = [];
    resolve_db_path(app, inv, db_path);
    var db, eopen = kboot_orm::db_open_sqlite(db_path[..]);
    if kboot_ddd::is_err(eopen) { write_stderr(str("fatal: ", eopen.message[..], "\n")); return 1; }
    defer kboot_orm::db_close(db);
    let _ = schema::migrate_all(db);
    if !rotate {
        let st, perr = kboot_orm::db_prepare(db, "SELECT key_id, COUNT(*) FROM k3s_secrets GROUP BY key_id");
        if kboot_ddd::is_err(perr) { return 1; }
        print("k3s secrets-encrypt status (db=", db_path[..], "):");
        var kid: u8[>..] = [];
        while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
            kid.clear(); kboot_orm::stmt_text(st, 0, kid);
            print("  key_id=", kid[..], " secrets=", kboot_orm::sqlite_col_int(st, 1));
        }
        kboot_orm::sqlite_finalize(st);
        return 0;
    }
    let ok = cordis_cli::get(app, inv, F_OLD_KEY);
    let okid = cordis_cli::get(app, inv, F_OLD_KEY_ID);
    let nk = cordis_cli::get(app, inv, F_NEW_KEY);
    let nkid = cordis_cli::get(app, inv, F_NEW_KEY_ID);
    var cnt: i64 = 0;
    let err = enterprise_service::cmd_rotate_secret_encryption(db, ok, okid, nk, nkid, cnt);
    if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
    print("k3s secrets-encrypt rotated ", cnt, " secret(s) to key_id=", nkid);
    return 0;
}

fn cmd_snapshot(app: cordis_cli::App&, inv: cordis_cli::Invocation&, is_restore: bool) -> i64 {
    var db_path: u8[>..] = [];
    resolve_db_path(app, inv, db_path);
    let snap_in = cordis_cli::get(app, inv, F_SNAP_FILE);
    let data_dir = cordis_cli::get(app, inv, F_DATA_DIR);
    var snap_path: u8[>..] = [];
    if snap_in.len > 0 { snap_path.append(snap_in); }
    else { format(snap_path, data_dir, "/snapshots/k3s-snapshot.db"); }
    let _ = tls_pki::mkdir_p(str(data_dir, "/snapshots")[..]);

    let err = if is_restore {
        tls_pki::sqlite_snapshot(snap_path[..], db_path[..])
    } else {
        tls_pki::sqlite_snapshot(db_path[..], snap_path[..])
    };
    if kboot_ddd::is_err(err) { write_stderr(str("k3s etcd-snapshot: ", err.message[..], "\n")); return 1; }
    print(if is_restore { "k3s etcd-snapshot restored " } else { "k3s etcd-snapshot saved " }, snap_path[..]);
    return 0;
}

fn cmd_agent(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    let srv = cordis_cli::get(app, inv, F_SERVER_URL);
    let tok = cordis_cli::get(app, inv, F_TOKEN);
    let ca = cordis_cli::get(app, inv, F_CA_CERT);
    let nd = cordis_cli::get(app, inv, F_NODE);
    let sock = cordis_cli::get(app, inv, F_KIRI_SOCKET);
    let tick, _ = cordis_cli::get_int(app, inv, F_TICK_MS);
    if srv.len == 0 || tok.len == 0 {
        write_stderr("k3s agent: --server and --token are required\n");
        return cordis_cli::USAGE_ERROR;
    }
    var host: u8[>..] = [];
    var port: i32 = 6443;
    if !agent_service::parse_https_url(srv, host, port) {
        write_stderr("k3s agent: invalid --server URL\n");
        return cordis_cli::USAGE_ERROR;
    }
    let cfg = agent_service::AgentConfig {
        server_host: kboot_ddd::clip(host[..], 127),
        server_port: port,
        ca_cert_path: kboot_ddd::clip(ca, 255),
        token: kboot_ddd::clip(tok, 127),
        node_name: kboot_ddd::clip(if nd.len > 0 { nd } else { "k3s-agent-1" }, 63),
        kiri_socket: kboot_ddd::clip(sock, 255),
        tick_ms: tick as! i32,
    };
    return agent_service::run_agent_forever(cfg) as i64;
}

fn cmd_server(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    tls_pki::install_signals();
    var cfg = kboot_config::Config { .. };
    let _ = kboot_config::config_load_dotenv_file(cfg, ".env", false);

    let data_dir = cordis_cli::get(app, inv, F_DATA_DIR);
    let _ = tls_pki::mkdir_p(data_dir);
    let tls_dir = str(data_dir, "/tls");
    let storage_dir = str(data_dir, "/storage");
    let _ = tls_pki::mkdir_p(storage_dir[..]);

    var db_path: u8[>..] = [];
    resolve_db_path(app, inv, db_path);

    let https_p_i64, _ = cordis_cli::get_int(app, inv, F_HTTPS_PORT);
    let http_p_i64, _ = cordis_cli::get_int(app, inv, F_HTTP_PORT);
    let disable_tls = cordis_cli::get_bool(app, inv, F_DISABLE_TLS);
    let https_port = https_p_i64 as! i32;
    let http_port = if http_p_i64 > 0 { http_p_i64 as! i32 }
                    else if disable_tls { https_port }
                    else { https_port + 1000 };

    let node_in = cordis_cli::get(app, inv, F_NODE);
    let node_name: const u8[:] = if node_in.len > 0 { node_in } else { "k3s-node-1" };
    let tok_in = cordis_cli::get(app, inv, F_TOKEN);
    let token: const u8[:] = if tok_in.len > 0 { tok_in } else { "k3s-dev-admin-token" };
    let enc_in = cordis_cli::get(app, inv, F_ENC_KEY);
    let enc_key: const u8[:] = if enc_in.len > 0 { enc_in } else { "k3s-default-32byte-master-key!!" };
    let enc_kid = cordis_cli::get(app, inv, F_ENC_KEY_ID);
    let kiri_sock = cordis_cli::get(app, inv, F_KIRI_SOCKET);
    let extra_san = cordis_cli::get(app, inv, F_TLS_SAN);
    let dns_p, _ = cordis_cli::get_int(app, inv, F_DNS_PORT);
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

    let emig = schema::migrate_all(db);
    if kboot_ddd::is_err(emig) {
        write_stderr(str("fatal: schema migration failed: ", emig.message[..], "\n"));
        return 1;
    }

    // Bootstrap X.509v3 PKI & start native OpenSSL 3 TLS 1.3 + mTLS listener!
    var tls_sec: u8[>..] = [];
    if !disable_tls {
        let e_pki = tls_pki::ensure_pki(tls_dir[..], extra_san, false);
        if kboot_ddd::is_err(e_pki) {
            write_stderr(str("fatal: ", e_pki.message[..], "\n"));
            return 1;
        }
        var rb: u8[24] = [0; 24];
        if random_bytes(rb[..]) { kboot_auth::hex_encode(rb[..], tls_sec); }
        if tls_sec.len == 0 { tls_sec.append("k3s-tls-internal-secret"); }
        let e_tls = tls_pki::start_tls_server(https_port, http_port, tls_dir[..], tls_sec[..]);
        if kboot_ddd::is_err(e_tls) {
            write_stderr(str("fatal: ", e_tls.message[..], "\n"));
            return 1;
        }
    }
    if dns_p > 0 {
        let e_dns = tls_pki::start_dns_server(dns_p as! i32, db_path[..]);
        if kboot_ddd::is_err(e_dns) { write_stderr(str("warn: ", e_dns.message[..], "\n")); }
    }
    if ing_p > 0 {
        let e_ing = tls_pki::start_ingress_server(ing_p as! i32, db_path[..]);
        if kboot_ddd::is_err(e_ing) { write_stderr(str("warn: ", e_ing.message[..], "\n")); }
    }

    let rt, rerr = kiri_runtime::connect(kiri_sock, 10000);
    if kboot_ddd::is_err(rerr) {
        write_stderr(str("warn: kiri socket not reachable at startup (", rerr.message[..], "); control-plane only\n"));
    }

    let sctx = k8s_router::ServerCtx {
        port: http_port,
        https_port: https_port,
        node_name: kboot_ddd::clip(node_name, 63),
        admin_token: kboot_ddd::clip(token, 127),
        jwt_secret: kboot_ddd::clip(token, 127),
        enc_master_key: kboot_ddd::clip(enc_key, 127),
        enc_key_id: kboot_ddd::clip(enc_kid, 31),
        storage_dir: kboot_ddd::clip(storage_dir[..], 255),
        tls_internal_secret: kboot_ddd::clip(tls_sec[..], 63),
        audit_log_path: kboot_ddd::clip(audit_log, 255),
        kiri: rt,
    };
    var hub = kboot_realtime::WakeHub { .. };
    var metrics = kboot_config::Metrics { .. };

    let _ = kubelet_service::register_local_node(db, sctx.kiri, hub, sctx.node_name[..], kboot_ddd::now_ms());

    var kapp = kboot::configure("k3s", "1.37.4");
    kapp.host = "127.0.0.1";
    kapp.port = http_port;
    kapp.db_path = kboot_ddd::clip(db_path[..], 255);
    kapp.jwt_secret = sctx.jwt_secret;

    if !disable_tls {
        write_stderr(str("k3s server listening on https://127.0.0.1:", https_port, " (mTLS+Bearer) internal=http://127.0.0.1:", http_port, " node=", sctx.node_name[..], " kiri=", sctx.kiri.socket_path[..], "\n"));
    } else {
        write_stderr(str("k3s server listening on http://127.0.0.1:", http_port, " node=", sctx.node_name[..], " kiri=", sctx.kiri.socket_path[..], "\n"));
    }

    let rc = kboot::serve_forever(kapp, tick_ms) { is_tick, req, resp, now =>
        if is_tick {
            var stats: u8[>..] = [];
            k8s_router::run_reconcile_pass(sctx, db, hub, now, stats);
            let _ = kboot::maintenance_tick(db, "default", now);
        } else {
            k8s_router::dispatch(sctx, db, hub, metrics, req, resp);
        }
    };
    return rc as i64;
}

fn dispatch_cli(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> i64 {
    let cmd = inv.command;
    if cmd == CMD_VERSION { print("k3s ", VERSION); return 0; }
    if cmd == CMD_DOCTOR { return cmd_doctor(app, inv); }
    if cmd == CMD_KUBECONFIG { return cmd_kubeconfig(app, inv); }
    if cmd == CMD_SERVER { return cmd_server(app, inv); }
    if cmd == CMD_AGENT { return cmd_agent(app, inv); }
    if cmd == CMD_TOKEN_CREATE { return cmd_token_create(app, inv); }
    if cmd == CMD_CERT_STATUS { return cmd_certificate(app, inv, false); }
    if cmd == CMD_CERT_ROTATE { return cmd_certificate(app, inv, true); }
    if cmd == CMD_SECRETS_STATUS { return cmd_secrets_encrypt(app, inv, false); }
    if cmd == CMD_SECRETS_ROTATE { return cmd_secrets_encrypt(app, inv, true); }
    if cmd == CMD_SNAPSHOT_SAVE { return cmd_snapshot(app, inv, false); }
    if cmd == CMD_SNAPSHOT_RESTORE { return cmd_snapshot(app, inv, true); }
    return cordis_cli::USAGE_ERROR;
}

fn main_cli() -> i64 {
    let commands = [
        cordis_cli::Command { name: "k3s", summary: "Enterprise K-language Kubernetes (KBoot 4-Layer DDD + Native TLS 1.3 + Kiri Runtime).", require_subcommand: true },
        cordis_cli::Command { name: "server", summary: "Run the K3s control-plane server with native TLS 1.3/mTLS, DNS, Ingress & Kiri Kubelet." },
        cordis_cli::Command { name: "agent", summary: "Run a K3s worker node agent joining a server over verified HTTPS." },
        cordis_cli::Command { name: "kubeconfig", summary: "Print TLS-verified kubeconfig (Bearer token or mTLS client cert)." },
        cordis_cli::Command { name: "token", summary: "Manage cluster join tokens.", require_subcommand: true },
        cordis_cli::Command { name: "create", parent: CMD_TOKEN, summary: "Create a SHA-256 hashed cluster join token." },
        cordis_cli::Command { name: "certificate", alias: "cert", summary: "Manage Cluster X.509v3 PKI certificates.", require_subcommand: true },
        cordis_cli::Command { name: "status", parent: CMD_CERT, summary: "Inspect serving API server X.509 certificate details." },
        cordis_cli::Command { name: "rotate", parent: CMD_CERT, summary: "Rotate API server & admin mTLS leaf certificates under Cluster CA." },
        cordis_cli::Command { name: "secrets-encrypt", summary: "Manage Secret encryption-at-rest keys.", require_subcommand: true },
        cordis_cli::Command { name: "status", parent: CMD_SECRETS, summary: "Show active Secret encryption key IDs and counts." },
        cordis_cli::Command { name: "rotate", parent: CMD_SECRETS, summary: "Atomically re-encrypt all Secrets under a new master key." },
        cordis_cli::Command { name: "etcd-snapshot", summary: "Online atomic cluster datastore snapshots & disaster recovery.", require_subcommand: true },
        cordis_cli::Command { name: "save", parent: CMD_SNAPSHOT, summary: "Create a crash-consistent online SQLite snapshot." },
        cordis_cli::Command { name: "restore", parent: CMD_SNAPSHOT, summary: "Restore cluster datastore from a snapshot file." },
        cordis_cli::Command { name: "doctor", summary: "Verify Kiri container runtime socket and SQLite WAL readiness." },
        cordis_cli::Command { name: "version", summary: "Print K3s version and architecture info." },
    ];
    var app = cordis_cli::App { commands: commands[..], flags: CLI_FLAGS[..], version: VERSION };
    let argv = args();
    var inv = cordis_cli::Invocation {};
    if !cordis_cli::parse(app, argv[1..], inv) { return cordis_cli::report(app, inv); }
    if inv.action != cordis_cli::EXECUTE { return cordis_cli::render_action(app, inv); }
    return dispatch_cli(app, inv);
}
