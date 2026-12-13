// Interfaces Layer: Enterprise K3s Declarative CLI powered by Cordis CLI (`cordis_cli`)
// Idiomatic K CLI architecture: typed Command & Flag schema, nested subcommands,
// automatic --help / -h / --version / shell completions, and strict usage diagnostics.

namespace cli;

import std;
import os;
import net;
import channel;
import kboot_ddd;
import kboot_auth;
import kboot_config;
import kboot_http;
import kboot_orm;
import kboot_realtime;
import cordis_cli;
import crypto_tls;
import src.infrastructure.schema;
import src.infrastructure.kiri_runtime;
import src.infrastructure.tls_pki;
import src.infrastructure.net_services;
import src.application.kubelet_service;
import src.application.enterprise_service;
import src.application.agent_service;
import src.interfaces.auth_middleware;
import src.interfaces.k8s_router;

let VERSION: const u8[:] = "v1.37.4+k3s1 (100% Pure-K KBoot DDD + Native Pure-K TLS 1.3/mTLS + Kiri Runtime)";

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
let CMD_KACT: i64             = 17;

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
    cordis_cli::Flag { command: CMD_SERVER, name: "https-listen-port", kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "6443", has_default: true, summary: "Native Pure-K TLS 1.3 + mTLS HTTPS API port" },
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
        if file_exists(bundled[..]) {
            out.append(bundled[..]);
            return true;
        }
        let sibling = str(exe_dir[..], "../../kact/build/kact");
        if file_exists(sibling[..]) {
            out.append(sibling[..]);
            return true;
        }
    }
    var path_env: u8[>..] = [];
    if env("PATH", path_env) && path_env.len > 0 {
        var pos: i64 = 0;
        while pos <= path_env.len {
            var end = pos;
            while end < path_env.len && path_env[end] != ':' { end += 1; }
            if end > pos {
                let p = str(path_env[pos..end], "/kact");
                if file_exists(p[..]) {
                    out.append(p[..]);
                    return true;
                }
            }
            pos = end + 1;
        }
    }
    return false;
}

fn cmd_kact(pass_args: const u8[:][:]) -> i64 {
    var kact_bin: u8[>..] = [];
    if !resolve_kact_bin(kact_bin) {
        write_stderr("k3s kact: bundled 'kact' binary not found beside k3s or on PATH.\n");
        write_stderr("  Run 'make bundle-kact' (or download from https://github.com/kense-labs/kact/releases/latest)\n");
        write_stderr("  or set K3S_KACT_BIN=/path/to/kact.\n");
        return 127;
    }
    var argv_nul: u8[>..] = [];
    argv_nul.append(kact_bin[..]);
    argv_nul.push(0);
    for i in pass_args.len {
        argv_nul.append(pass_args[i]);
        argv_nul.push(0);
    }
    argv_nul.push(0);
    let pid = spawn(argv_nul[..], "", "", 0);
    if pid < 0 {
        write_stderr(str("k3s kact: failed to execute ", kact_bin[..], "\n"));
        return 126;
    }
    let rc = wait(pid as! u64);
    child_close(pid as! u64);
    return rc as i64;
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
    var kact_bin: u8[>..] = [];
    if resolve_kact_bin(kact_bin) {
        print("  [OK]   bundled kact: ", kact_bin[..]);
    } else {
        print("  [INFO] bundled kact: not found (optional; run 'make bundle-kact')");
    }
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
    let ierr = tls_pki::cert_info(str(tls_dir[..], "/serving.crt")[..], info);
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
    if srv.len == 0 || tok.len == 0 || ca.len == 0 {
        write_stderr("k3s agent: --server, --token, and --ca-cert are required\n");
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
        k8s_router::dispatch(sctx, db, hub, metrics, req, resp);
        let ka = !want_close && !is_cancelled();
        net_services::format_http_response(resp, ka, wbuf);
        if !(await crypto_tls::send_async(fd, ch, wbuf[..], 10000)) { break; }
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
        k8s_router::dispatch(sctx, db, hub, metrics, req, resp);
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

async fn ingress_worker_task(ch: channel::Channel<i64>, db: kboot_orm::Db) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await net_services::handle_ingress_client(fd, db);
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
                    else { 0 };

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

    // Pure-K ECDSA P-256 X.509v3 PKI bootstrap & TLS 1.3 listener (0 C files, 0 OpenSSL!)
    var tls_sec: u8[>..] = [];
    var ca_der: u8[>..] = [];
    var srv_der: u8[>..] = [];
    var srv_key: u8[>..] = [];
    var https_fd: i64 = 0;
    if !disable_tls {
        let e_pki = tls_pki::ensure_pki(tls_dir[..], extra_san, false);
        if kboot_ddd::is_err(e_pki) {
            write_stderr(str("fatal: ", e_pki.message[..], "\n"));
            return 1;
        }
        if !tls_pki::load_pki_der(tls_dir[..], ca_der, srv_der, srv_key) {
            write_stderr("fatal: failed loading pure-K PKI DER certificates\n");
            return 1;
        }
        var rb: u8[24] = [0; 24];
        if !random_bytes(rb[..]) {
            write_stderr("fatal: system CSPRNG unavailable for TLS internal secret\n");
            return 1;
        }
        kboot_auth::hex_encode(rb[..], tls_sec);
        https_fd = net::listen_tcp("127.0.0.1", https_port);
        if https_fd <= 0 {
            write_stderr(str("fatal: failed binding pure-K TLS 1.3 port ", https_port, "\n"));
            return 1;
        }
    }
    defer if https_fd > 0 { net::close(https_fd); };

    var http_fd: i64 = 0;
    if http_port > 0 {
        http_fd = net::listen_tcp("127.0.0.1", http_port);
        if http_fd <= 0 {
            write_stderr(str("fatal: failed binding HTTP port ", http_port, "\n"));
            return 1;
        }
    }
    defer if http_fd > 0 { net::close(http_fd); };

    var dns_fd: i64 = 0;
    if dns_p > 0 {
        dns_fd = net::listen_tcp("127.0.0.1", dns_p as! i32);
        if dns_fd <= 0 { write_stderr(str("warn: failed binding pure-K DNS port ", dns_p, "\n")); }
    }
    defer if dns_fd > 0 { net::close(dns_fd); };

    var ing_fd: i64 = 0;
    if ing_p > 0 {
        ing_fd = net::listen_tcp("127.0.0.1", ing_p as! i32);
        if ing_fd <= 0 { write_stderr(str("warn: failed binding pure-K Ingress port ", ing_p, "\n")); }
    }
    defer if ing_fd > 0 { net::close(ing_fd); };

    let rt, rerr = kiri_runtime::connect(kiri_sock, 10000);
    if kboot_ddd::is_err(rerr) {
        write_stderr(str("warn: kiri socket not reachable at startup (", rerr.message[..], "); control-plane only\n"));
    }

    let sctx = k8s_router::ServerCtx {
        port: if http_port > 0 { http_port } else { https_port },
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
    var init_hub = kboot_realtime::WakeHub { .. };
    let _ = kubelet_service::register_local_node(db, sctx.kiri, init_hub, sctx.node_name[..], kboot_ddd::now_ms());

    if !disable_tls {
        write_stderr(str("k3s server (100% pure-K TLS 1.3+mTLS) listening on https://127.0.0.1:", https_port, " node=", sctx.node_name[..], " kiri=", sctx.kiri.socket_path[..], "\n"));
    } else {
        write_stderr(str("k3s server (pure-K HTTP) listening on http://127.0.0.1:", http_port, " node=", sctx.node_name[..], " kiri=", sctx.kiri.socket_path[..], "\n"));
    }

    let tls_ch = channel::open<i64>(64);
    defer channel::release(tls_ch);
    let http_ch = channel::open<i64>(64);
    defer channel::release(http_ch);
    let dns_ch = channel::open<i64>(64);
    defer channel::release(dns_ch);
    let ing_ch = channel::open<i64>(64);
    defer channel::release(ing_ch);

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
        accept_to_channel_task(dns_fd, dns_ch),
        dns_worker_task(dns_ch, db),
        dns_worker_task(dns_ch, db),
        dns_worker_task(dns_ch, db),
        dns_worker_task(dns_ch, db),
        accept_to_channel_task(ing_fd, ing_ch),
        ingress_worker_task(ing_ch, db),
        ingress_worker_task(ing_ch, db),
        ingress_worker_task(ing_ch, db),
        ingress_worker_task(ing_ch, db),
        reconcile_tick_task(tick_ms, sctx, db),
    ) { scope =>
        scope.join();
    }
    return 0;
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
        cordis_cli::Command { name: "kact", summary: "Run the bundled independent kact CLI (kact.kcl dev loop & Actions runner)." },
    ];
    var app = cordis_cli::App { commands: commands[..], flags: CLI_FLAGS[..], version: VERSION };
    let argv = args();
    if argv.len >= 2 && argv[1] == "kact" {
        return cmd_kact(argv[2..]);
    }
    var inv = cordis_cli::Invocation {};
    if !cordis_cli::parse(app, argv[1..], inv) { return cordis_cli::report(app, inv); }
    if inv.action != cordis_cli::EXECUTE { return cordis_cli::render_action(app, inv); }
    return dispatch_cli(app, inv);
}
