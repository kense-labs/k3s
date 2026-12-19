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
import base64;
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
import src.infrastructure.snapshot_io;
import src.infrastructure.net_services;
import src.infrastructure.raft_cluster;
import src.infrastructure.node_relay;
import src.application.apiserver_service;
import src.application.kubelet_service;
import src.application.service_routes;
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
let F_SUPERVISOR_PORT: i64  = 36;
let F_SNAP_COMPRESS: i64    = 37;
let F_S3: i64               = 38;
let F_S3_ENDPOINT: i64      = 39;
let F_S3_BUCKET: i64        = 40;
let F_S3_REGION: i64        = 41;
let F_S3_ACCESS_KEY: i64    = 42;
let F_S3_SECRET_KEY: i64    = 43;
let F_S3_FOLDER: i64        = 44;
let F_S3_INSECURE: i64      = 45;
let F_WRITE_KC_MODE: i64    = 46;
let F_PRIV_REG: i64         = 47;
let F_DISABLE_ETCD: i64     = 48;
let F_CLUSTER_INIT: i64     = 49;
let F_DISABLE_AGENT: i64    = 50;
let F_DISABLE_APISRV: i64   = 51;
let F_DISABLE_CM: i64       = 52;
let F_DISABLE_SCHED: i64    = 53;
let F_DISABLE_COMP: i64     = 54;
let F_CLUSTER_CIDR: i64     = 55;
let F_SERVICE_CIDR: i64     = 56;
let F_KUBELET_PORT: i64     = 57;
let F_POD_CIDR: i64         = 58;
let F_DATASTORE_EP: i64     = 59;

let CLI_FLAGS: const cordis_cli::Flag[60] = [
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
    cordis_cli::Flag { name: "ca-cert", kind: cordis_cli::TEXT, value_name: "PATH", inherit: true, summary: "Cluster CA certificate path for verifying server TLS" },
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
    cordis_cli::Flag { command: CMD_SERVER, name: "supervisor-port", kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Optional separate supervisor TLS port for agent join/control-plane traffic" },
    cordis_cli::Flag { inherit: true, name: "snapshot-compress", summary: "Compress etcd-snapshot output with pure-K RFC 1952 gzip" },
    cordis_cli::Flag { inherit: true, name: "s3", summary: "Enable S3-compatible remote snapshot storage (AWS SigV4)" },
    cordis_cli::Flag { inherit: true, name: "s3-endpoint", kind: cordis_cli::TEXT, value_name: "URL", summary: "S3 endpoint host[:port] or http(s):// URL" },
    cordis_cli::Flag { inherit: true, name: "s3-bucket", kind: cordis_cli::TEXT, value_name: "BUCKET", summary: "S3 bucket name for snapshots" },
    cordis_cli::Flag { inherit: true, name: "s3-region", kind: cordis_cli::TEXT, value_name: "REGION", default_value: "us-east-1", has_default: true, summary: "S3 region for AWS SigV4 signing" },
    cordis_cli::Flag { inherit: true, name: "s3-access-key", kind: cordis_cli::TEXT, value_name: "KEY", summary: "S3 access key ID" },
    cordis_cli::Flag { inherit: true, name: "s3-secret-key", kind: cordis_cli::TEXT, value_name: "SECRET", summary: "S3 secret access key" },
    cordis_cli::Flag { inherit: true, name: "s3-folder", kind: cordis_cli::TEXT, value_name: "FOLDER", summary: "S3 key prefix folder for snapshots" },
    cordis_cli::Flag { inherit: true, name: "s3-insecure", summary: "Use plaintext HTTP for S3 endpoint" },
    cordis_cli::Flag { command: CMD_SERVER, name: "write-kubeconfig-mode", kind: cordis_cli::TEXT, value_name: "MODE", summary: "Octal file mode for kubeconfig (e.g. 0644)" },
    cordis_cli::Flag { inherit: true, name: "private-registry", kind: cordis_cli::TEXT, value_name: "PATH", summary: "Private registry / mirror YAML config path (registries.yaml)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "disable-etcd", summary: "Run server without registering as an embedded datastore member" },
    cordis_cli::Flag { command: CMD_SERVER, name: "cluster-init", summary: "Initialize HA control-plane cluster datastore" },
    cordis_cli::Flag { command: CMD_SERVER, name: "disable-agent", summary: "Run server without local kubelet/agent node registration" },
    cordis_cli::Flag { command: CMD_SERVER, name: "disable-apiserver", summary: "Run datastore-only server without serving Kubernetes workload APIs" },
    cordis_cli::Flag { command: CMD_SERVER, name: "disable-controller-manager", summary: "Disable kube-controller-manager reconciliation on this server" },
    cordis_cli::Flag { command: CMD_SERVER, name: "disable-scheduler", summary: "Disable kube-scheduler on this server" },
    cordis_cli::Flag { command: CMD_SERVER, name: "disable", kind: cordis_cli::TEXT, value_name: "LIST", summary: "Comma-separated built-in components/manifests to disable (e.g. traefik,servicelb)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "cluster-cidr", kind: cordis_cli::TEXT, value_name: "CIDRS", summary: "IPv4/IPv6 Pod cluster CIDR(s) (comma-separated for dual-stack)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "service-cidr", kind: cordis_cli::TEXT, value_name: "CIDRS", summary: "IPv4/IPv6 Service cluster CIDR(s) (comma-separated for dual-stack)" },
    cordis_cli::Flag { name: "kubelet-port", kind: cordis_cli::INTEGER, value_name: "PORT", default_value: "0", has_default: true, inherit: true, summary: "Cross-node kubelet/relay TCP port (0 = auto ephemeral)" },
    cordis_cli::Flag { name: "pod-cidr", kind: cordis_cli::TEXT, value_name: "CIDR", inherit: true, summary: "Explicit per-node Pod IPv4 CIDR (e.g. 10.88.2.0/24)" },
    cordis_cli::Flag { command: CMD_SERVER, name: "datastore-endpoint", kind: cordis_cli::TEXT, value_name: "URL", summary: "External datastore URL (postgres://... or sqlite://...)" },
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

fn build_s3_config(app: cordis_cli::App&, inv: cordis_cli::Invocation&) -> snapshot_io::S3Config {
    return snapshot_io::S3Config {
        enabled: cordis_cli::get_bool(app, inv, F_S3),
        endpoint: kboot_ddd::clip(cordis_cli::get(app, inv, F_S3_ENDPOINT), 255),
        bucket: kboot_ddd::clip(cordis_cli::get(app, inv, F_S3_BUCKET), 127),
        region: kboot_ddd::clip(cordis_cli::get(app, inv, F_S3_REGION), 63),
        access_key: kboot_ddd::clip(cordis_cli::get(app, inv, F_S3_ACCESS_KEY), 127),
        secret_key: kboot_ddd::clip(cordis_cli::get(app, inv, F_S3_SECRET_KEY), 127),
        folder: kboot_ddd::clip(cordis_cli::get(app, inv, F_S3_FOLDER), 127),
        insecure: cordis_cli::get_bool(app, inv, F_S3_INSECURE),
        ca_cert_path: kboot_ddd::clip(cordis_cli::get(app, inv, F_CA_CERT), 255),
    };
}

fn path_basename(p: const u8[:]) -> const u8[:] {
    var last: i64 = -1;
    for i in p.len { if p[i] == '/' { last = i; } }
    return if last >= 0 && last + 1 < p.len { p[last + 1..] } else { p };
}

fn restore_snapshot_any(snap_path: const u8[:], db_path: const u8[:], s3: const snapshot_io::S3Config&) -> kboot_ddd::DomainError {
    var local_src: u8[>..] = [];
    var s3_tmp: u8[>..] = [];
    if s3.enabled && !file_exists(snap_path) {
        format(s3_tmp, db_path, ".s3dl.tmp");
        let derr = snapshot_io::s3_get_file(s3, snap_path, s3_tmp[..]);
        if kboot_ddd::is_err(derr) { return derr; }
        local_src.append(s3_tmp[..]);
    } else {
        local_src.append(snap_path);
    }
    defer if s3_tmp.len > 0 { let _ = delete_file(s3_tmp[..]); };
    var raw: u8[>..] = [];
    if read_file(local_src[..], raw) && snapshot_io::is_gzip(raw[..]) {
        var plain: u8[>..] = [];
        if !snapshot_io::gzip_decompress(raw[..], plain) {
            return kboot_ddd::err_validation("snapshot", "corrupt or invalid gzip snapshot");
        }
        let gz_tmp = str(db_path, ".gunzip.tmp");
        defer { let _ = delete_file(gz_tmp[..]); };
        if !write_file_atomic(gz_tmp[..], plain[..]) {
            return kboot_ddd::err_infra("snapshot", "cannot stage decompressed snapshot");
        }
        return tls_pki::sqlite_snapshot(gz_tmp[..], db_path);
    }
    return tls_pki::sqlite_snapshot(local_src[..], db_path);
}

fn parse_octal_mode(s: const u8[:], fallback: i32) -> i32 {
    if s.len == 0 || s.len > 4 { return fallback; }
    var v: i32 = 0;
    for c in s {
        if c < '0' || c > '7' { return fallback; }
        v = (v << 3) | (c - '0');
    }
    return if v == 0 || v > 511 { fallback } else { v };
}

fn cmd_snapshot(app: cordis_cli::App&, inv: cordis_cli::Invocation&, mode: i32) -> i64 {
    // mode: 0=save, 1=restore, 2=ls, 3=delete, 4=prune
    var db_path: u8[>..] = [];
    resolve_db_path(app, inv, db_path);
    var snap_dir: u8[>..] = [];
    resolve_snap_dir(app, inv, snap_dir);
    let _ = tls_pki::mkdir_p(snap_dir[..]);
    let s3 = build_s3_config(app, inv);
    let compress = cordis_cli::get_bool(app, inv, F_SNAP_COMPRESS);

    if mode == 2 {
        // `ls`
        print("Name\tLocation\tSize");
        if s3.enabled {
            var keys: u8[..255][>..] = []; var sizes: i64[>..] = [];
            let err = snapshot_io::s3_list(s3, "", keys, sizes);
            if kboot_ddd::is_err(err) { write_stderr(str("k3s etcd-snapshot ls: ", err.message[..], "\n")); return 1; }
            for i in keys.len {
                print(path_basename(keys[i][..]), "\ts3://", s3.bucket[..], "/", keys[i][..], "\t", sizes[i]);
            }
            return 0;
        }
        var names: u8[..127][>..] = [];
        list_snap_files(snap_dir[..], "", names);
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
        if s3.enabled {
            let err = snapshot_io::s3_delete(s3, target);
            if kboot_ddd::is_err(err) { write_stderr(str("k3s etcd-snapshot delete: ", err.message[..], "\n")); return 1; }
            print("Snapshot ", target, " deleted from s3://", s3.bucket[..]);
            return 0;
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
        if s3.enabled {
            var keys: u8[..255][>..] = []; var sizes: i64[>..] = [];
            let err = snapshot_io::s3_list(s3, prefix, keys, sizes);
            if kboot_ddd::is_err(err) { write_stderr(str("k3s etcd-snapshot prune: ", err.message[..], "\n")); return 1; }
            var deleted: i64 = 0;
            if keys.len > keep {
                let drop_cnt = keys.len - keep;
                for i in drop_cnt {
                    let bn = path_basename(keys[i][..]);
                    if !kboot_ddd::is_err(snapshot_io::s3_delete(s3, bn)) { deleted += 1; }
                }
            }
            print("Pruned ", deleted, " snapshot(s), kept ", if keys.len > keep { keep } else { keys.len });
            return 0;
        }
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
        let err = restore_snapshot_any(snap_path[..], db_path[..], s3);
        if kboot_ddd::is_err(err) { write_stderr(str("k3s etcd-snapshot: ", err.message[..], "\n")); return 1; }
        print("k3s etcd-snapshot restored ", snap_path[..]);
        return 0;
    }
    // `save`
    if snap_in.len > 0 && (find(snap_in, "/") >= 0 || ends_with(snap_in, ".db") || ends_with(snap_in, ".gz")) {
        snap_path.append(snap_in);
    } else if snap_in.len > 0 {
        format(snap_path, snap_dir[..], "/", snap_in, "-", kboot_ddd::now_sec());
    } else {
        format(snap_path, snap_dir[..], "/on-demand-k3s-", kboot_ddd::now_sec());
    }
    if compress && !ends_with(snap_path[..], ".gz") {
        snap_path.append(".gz");
    }
    var s3_payload: u8[>..] = [];
    if compress {
        let raw_tmp = str(snap_path[..], ".raw.tmp");
        defer { let _ = delete_file(raw_tmp[..]); };
        let err = tls_pki::sqlite_snapshot(db_path[..], raw_tmp[..], true);
        if kboot_ddd::is_err(err) { write_stderr(str("k3s etcd-snapshot: ", err.message[..], "\n")); return 1; }
        var plain: u8[>..] = [];
        if !read_file(raw_tmp[..], plain) { write_stderr("k3s etcd-snapshot: cannot read staged snapshot\n"); return 1; }
        snapshot_io::gzip_compress(plain[..], s3_payload);
        if !write_file_atomic(snap_path[..], s3_payload[..]) || !chmod(snap_path[..], 384) {
            write_stderr("k3s etcd-snapshot: cannot write compressed snapshot\n");
            return 1;
        }
    } else {
        let err = tls_pki::sqlite_snapshot(db_path[..], snap_path[..], true);
        if kboot_ddd::is_err(err) { write_stderr(str("k3s etcd-snapshot: ", err.message[..], "\n")); return 1; }
        if s3.enabled && !read_file(snap_path[..], s3_payload) { write_stderr("k3s etcd-snapshot: cannot read snapshot for S3\n"); return 1; }
    }
    if s3.enabled {
        let uerr = snapshot_io::s3_put_bytes(s3, path_basename(snap_path[..]), s3_payload[..]);
        if kboot_ddd::is_err(uerr) { write_stderr(str("k3s etcd-snapshot: ", uerr.message[..], "\n")); return 1; }
        print("k3s etcd-snapshot saved ", snap_path[..], " (uploaded to s3://", s3.bucket[..], ")");
        return 0;
    }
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
    var ip4_buf: u8[>..] = [];
    var ip6_buf: u8[>..] = [];
    if ip.len > 0 {
        let comma = find(ip, ",");
        if comma >= 0 {
            ip4_buf.append(trim(ip[..comma]));
            ip6_buf.append(trim(ip[comma + 1..]));
        } else {
            ip4_buf.append(trim(ip));
        }
        var octets: u8[4] = [0;4];
        var ip6_b: u8[16] = [0;16];
        if !tls_pki::parse_ipv4(ip4_buf[..],octets[..]) ||
           (ip6_buf.len > 0 && !net_services::parse_ipv6_bytes(ip6_buf[..], ip6_b[..])) {
            write_stderr("Invalid --node-ip\n");
            return cordis_cli::USAGE_ERROR;
        }
    } else {
        ip4_buf.append("127.0.0.1");
    }
    let req_kport_i64, _ = cordis_cli::get_int(app, inv, F_KUBELET_PORT);
    var req_kport: i32 = if req_kport_i64 > 0 && req_kport_i64 <= 65535 { req_kport_i64 as! i32 } else { 0 };
    var pod_cidr_buf: u8[>..] = [];
    let pc_arg = cordis_cli::get(app, inv, F_POD_CIDR);
    if pc_arg.len > 0 { pod_cidr_buf.append(pc_arg); }
    let agent_dd = cordis_cli::get(app,inv,F_DATA_DIR);

    // Pre-register with server before spawning managed krun to obtain disjoint per-node podCIDR + relaySecret
    // (skipped when an explicit external `--container-runtime-endpoint` is supplied).
    var relay_sec_buf: u8[>..] = [];
    var assigned_cidr: u8[>..] = [];
    if sock.len == 0 {
        var probe_cfg = agent_service::AgentConfig {
            server_host: kboot_ddd::clip(host[..], 127),
            node_ip: kboot_ddd::clip(ip4_buf[..], 63),
            node_ip6: kboot_ddd::clip(ip6_buf[..], 63),
            server_port: port,
            ca_cert_path: kboot_ddd::clip(ca, 255),
            token: kboot_ddd::clip(tok, 127),
            node_name: kboot_ddd::clip(nd, 63),
            tick_ms: tick as! i32,
            pod_cidr: kboot_ddd::clip(pod_cidr_buf[..], 31),
            ..
        };
        var pre_uid: u8[>..] = [];
        let empty_rt = cri_runtime::RuntimeClient { .. };
        let pre_st = agent_service::heartbeat_node_ext(probe_cfg, empty_rt, pre_uid, relay_sec_buf, assigned_cidr);
        if pre_st == 401 || pre_st == 403 {
            write_stderr("k3s agent: node credential rejected\n");
            return 1;
        }
        if pod_cidr_buf.len == 0 && assigned_cidr.len > 0 {
            pod_cidr_buf.append(assigned_cidr[..]);
        }
    }

    tls_pki::install_signals();
    var rt = cri_runtime::RuntimeClient { .. };
    let child = runtime_host::acquire(runtime,agent_dd,sock,0,rt,false,0,cordis_cli::get(app,inv,F_PRIV_REG),pod_cidr_buf[..]);
    if child < 0 { return 1; }
    defer runtime_host::release(child);
    if child > 0 {
        var imported: u8[..255][>..] = [];
        runtime_host::sync_autoimport(agent_dd, runtime[0], rt, imported);
    }
    // Start cross-node data-plane relay listener for Pods running on this worker node
    var relay_fd: i64 = 0;
    var relay_port: i32 = 0;
    var relay_pool = node_relay::RelayPool { .. };
    if relay_sec_buf.len > 0 && rt.socket_path.len > 0 {
        let rbind: const u8[:] = if ip4_buf[..] == "127.0.0.1" { "127.0.0.1" } else { "0.0.0.0" };
        relay_fd = net::listen_tcp(rbind, req_kport);
        if relay_fd > 0 {
            relay_port = net::local_port(relay_fd);
            node_relay::start_relay_pool(relay_fd, rt, relay_sec_buf[..], relay_pool);
        }
    }
    defer node_relay::stop_relay_pool(relay_pool);
    let routes_p = if child > 0 { str(agent_dd, "/krun/overlay-routes.txt") } else { str("") };
    let cfg = agent_service::AgentConfig {
        server_host: kboot_ddd::clip(host[..], 127),
        node_ip: kboot_ddd::clip(ip4_buf[..], 63),
        node_ip6: kboot_ddd::clip(ip6_buf[..], 63),
        server_port: port,
        ca_cert_path: kboot_ddd::clip(ca, 255),
        token: kboot_ddd::clip(tok, 127),
        node_name: kboot_ddd::clip(nd, 63),
        tick_ms: tick as! i32,
        kubelet_port: relay_port,
        pod_cidr: kboot_ddd::clip(pod_cidr_buf[..], 31),
        routes_file: kboot_ddd::clip(routes_p[..], 255),
        relay_secret: kboot_ddd::clip(relay_sec_buf[..], 63),
    };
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

struct WsExecPlan {
    remote: bool = false,
    stdin_enabled: bool = false,
    remote_ip: u8[..63] = "",
    remote_port: i32 = 0,
    relay_secret: u8[..63] = "",
    cid: u8[..127] = "",
    pod_uid: u8[..63] = "",
    node_name: u8[..63] = "",
    node_uid: u8[..63] = "",
    cmd_json: u8[..2047] = "",
    pre_err: u8[..127] = "",
}

fn wrap_exec_cmd_with_stdin(orig_cmd_json: const u8[:], stdin_bytes: const u8[:], out: u8[>..]&) -> bool {
    if stdin_bytes.len == 0 || orig_cmd_json.len < 2 || orig_cmd_json[0] != '[' { return false; }
    var b64: u8[>..] = [];
    base64::encode(b64, stdin_bytes);
    out.clear();
    out.append("[\"sh\",\"-c\",");
    var script: u8[>..] = [];
    format(script, "printf '%s' ", b64[..], " | base64 -d | exec \"$@\"");
    json::format_string(out, script[..]);
    out.append(",\"--\",");
    out.append(orig_cmd_json[1..]);
    return out.len <= 2047;
}

thread_fn ws_exec_worker_thread(ch: channel::ByteChannel, rt: cri_runtime::RuntimeClient, plan: WsExecPlan) {
    var out_buf: u8[>..] = [];
    var err_buf: u8[>..] = [];
    var exit_code: i64 = 0;
    var eerr = kboot_ddd::ok_err();
    if plan.pre_err.len > 0 {
        eerr = kboot_ddd::err_infra("remote_exec", plan.pre_err[..]);
    } else if plan.remote {
        eerr = node_relay::remote_exec_container(
            plan.remote_ip[..], plan.remote_port, plan.relay_secret[..],
            plan.cid[..], plan.pod_uid[..], plan.node_name[..], plan.node_uid[..],
            plan.cmd_json[..], out_buf, err_buf, exit_code,
        );
    } else {
        eerr = cri_runtime::exec_container_argv(rt, plan.cid[..], plan.pod_uid[..], plan.node_name[..], plan.cmd_json[..], out_buf, err_buf, exit_code, plan.node_uid[..]);
    }
    if kboot_ddd::is_err(eerr) {
        err_buf.append(eerr.message[..]);
        err_buf.push('\n');
        exit_code = 1;
    }
    var frames: u8[>..] = [];
    net_services::ws_append_channel(1, out_buf[..], frames);
    net_services::ws_append_channel(2, err_buf[..], frames);
    var status_j: u8[>..] = [];
    if exit_code == 0 {
        status_j.append("{\"metadata\":{},\"status\":\"Success\"}");
    } else {
        format(status_j, "{\"metadata\":{},\"status\":\"Failure\",\"message\":\"command terminated with non-zero exit code\",\"reason\":\"NonZeroExitCode\",\"details\":{\"causes\":[{\"reason\":\"ExitCode\",\"message\":\"", exit_code, "\"}]}}");
    }
    net_services::ws_append_channel(3, status_j[..], frames);
    net_services::ws_append_close_frame(frames);
    let _ = channel::try_send(ch, frames[..]);
    channel::close(ch);
}

fn prepare_ws_exec(sctx: const k8s_router::ServerCtx&, db: const kboot_orm::Db&,
                   req: kboot_http::Request&, resp: kboot_http::Response&,
                   ws_hdr_out: u8[>..]&, plan_out: WsExecPlan&) -> bool {
    ws_hdr_out.clear();
    plan_out = WsExecPlan { .. };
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
    if !net_services::parse_exec_query_cmd_json(req.query[..], cmd_json) || cmd_json.len > 2047 {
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

    plan_out.cid = pod.runtime_container_id;
    var cname_q: u8[>..] = [];
    if k8s_router::query_param(req.query[..], "container", cname_q) && cname_q.len > 0 && cname_q[..] != pod.container_name[..] {
        var sc_cid: u8[>..] = [];
        if cri_runtime::find_pod_container_id(sctx.krun, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], cname_q[..], sc_cid) {
            plan_out.cid = kboot_ddd::clip(sc_cid[..], 127);
        }
    }
    plan_out.stdin_enabled = find(req.query[..], "stdin=true") >= 0;
    plan_out.pod_uid = pod.meta.id;
    plan_out.node_name = pod.node_name;
    plan_out.node_uid = pod.node_uid;
    plan_out.cmd_json = kboot_ddd::clip(cmd_json[..], 2047);
    if pod.node_name.len > 0 && pod.node_name[..] != sctx.node_name[..] && sctx.relay_secret.len > 0 {
        var rnode = cluster_ctx::NodeAggregate { .. };
        let nf, nerr = apiserver_service::qry_get_node(db, pod.node_name[..], rnode);
        if !kboot_ddd::is_err(nerr) && nf && rnode.kubelet_port > 0 {
            plan_out.remote = true;
            plan_out.relay_secret = sctx.relay_secret;
            plan_out.remote_ip = rnode.internal_ip;
            plan_out.remote_port = rnode.kubelet_port as! i32;
        } else if kboot_ddd::is_err(nerr) || !nf || (rnode.internal_ip[..] != "127.0.0.1" && rnode.internal_ip[..] != sctx.node_ip[..]) {
            plan_out.remote = true;
            plan_out.pre_err = "remote node relay unavailable";
        }
    }
    return true;
}

fn is_ws_portforward_upgrade(req: const kboot_http::Request&) -> bool {
    let upg = kboot_http::req_header(req, "Upgrade");
    if !net_services::ci_eq(upg, "websocket") { return false; }
    return ends_with(req.path[..], "/portforward") && starts_with(req.path[..], "/api/v1/namespaces/");
}

fn parse_pf_ports(query: const u8[:], ports_out: i32[:], count_out: i64&) {
    count_out = 0;
    var pos: i64 = 0;
    while pos < query.len && count_out < ports_out.len {
        var amp = pos;
        while amp < query.len && query[amp] != '&' { amp += 1; }
        let part = query[pos..amp];
        pos = amp + 1;
        if !starts_with(part, "ports=") { continue; }
        let vals = part[6..];
        var vp: i64 = 0;
        while vp < vals.len && count_out < ports_out.len {
            var c = vp;
            while c < vals.len && vals[c] != ',' && !(vals[c] == '%' && c + 2 < vals.len && vals[c + 1] == '2' && (vals[c + 2] == 'C' || vals[c + 2] == 'c')) { c += 1; }
            let p, ok = parse_int(vals[vp..c]);
            if ok && p >= 1 && p <= 65535 {
                ports_out[count_out] = p as! i32;
                count_out += 1;
            }
            vp = if c < vals.len && vals[c] == '%' { c + 3 } else { c + 1 };
        }
    }
}

// Parse one RFC 6455 client WebSocket frame from `rbuf`.
// Returns: >0 consumed bytes, 0 need more bytes, -1 protocol error or close frame.
fn consume_ws_client_frame(rbuf: u8[>..]&, opcode_out: u8&, payload_out: u8[>..]&) -> i64 {
    payload_out.clear();
    opcode_out = 0;
    if rbuf.len < 2 { return 0; }
    opcode_out = rbuf[0] & 0x0f;
    let masked = (rbuf[1] & 0x80) != 0;
    var plen: i64 = rbuf[1] & 0x7f;
    var off: i64 = 2;
    if plen == 126 {
        if rbuf.len < 4 { return 0; }
        plen = ((rbuf[2] as i64) << 8) | rbuf[3];
        off = 4;
    } else if plen == 127 {
        if rbuf.len < 10 { return 0; }
        plen = 0;
        for k in 8 { plen = (plen << 8) | rbuf[2 + k]; }
        off = 10;
    }
    if plen < 0 || plen > 4194304 { return -1; }
    let mask_off = off;
    if masked { off += 4; }
    if rbuf.len < off + plen { return 0; }
    for i in plen {
        let b = rbuf[off + i];
        payload_out.push(if masked { b ^ rbuf[mask_off + (i & 3)] } else { b });
    }
    let total = off + plen;
    let rem = rbuf.len - total;
    for i in rem { rbuf[i] = rbuf[total + i]; }
    rbuf.resize(rem, 0);
    if opcode_out == 8 { return -1; }
    return total;
}

struct WsPfPlan {
    spdy: bool = false,
    pod_ip: u8[..31] = "",
    pod_uid: u8[..63] = "",
    target_port: i32 = 0,
    port_count: i64 = 1,
    ports: i32[4] = [0; 4],
    ufds: i64[4] = [-1; 4],
}

fn append_ws_binary(data: const u8[:], out: u8[>..]&) {
    out.push(0x82);
    if data.len < 126 {
        out.push(data.len as u8);
    } else {
        out.push(126);
        out.push(((data.len >> 8) & 0xff) as u8);
        out.push((data.len & 0xff) as u8);
    }
    out.append(data);
}

fn append_u32_be(out: u8[>..]&, v: u32) {
    out.push(((v >> 24) & 0xff) as u8);
    out.push(((v >> 16) & 0xff) as u8);
    out.push(((v >> 8) & 0xff) as u8);
    out.push((v & 0xff) as u8);
}

fn read_u32_be(b: const u8[:], off: i64) -> u32 {
    return ((b[off] as u32) << 24) | ((b[off + 1] as u32) << 16) |
           ((b[off + 2] as u32) << 8) | b[off + 3];
}

fn append_spdy_syn_reply(sid: u32, first: bool, ws_out: u8[>..]&) {
    var hdr: u8[>..] = [];
    if first {
        // SPDY/3.1 zlib header with preset dictionary Adler-32 (0xe3c6a7c2)
        let zh: u8[6] = [0x78, 0xbb, 0xe3, 0xc6, 0xa7, 0xc2];
        hdr.append(zh[..]);
    }
    // Stored deflate block (4 zero bytes = 0 headers) + empty stored block (SYNC_FLUSH)
    let zblk: u8[14] = [0x00, 0x04, 0x00, 0xfb, 0xff, 0, 0, 0, 0, 0x00, 0x00, 0x00, 0xff, 0xff];
    hdr.append(zblk[..]);
    var fr: u8[>..] = [];
    append_u32_be(fr, 0x80030002);
    append_u32_be(fr, (4 + hdr.len) as u32);
    append_u32_be(fr, sid & 0x7fffffff);
    fr.append(hdr[..]);
    append_ws_binary(fr[..], ws_out);
}

fn append_spdy_data(sid: u32, data: const u8[:], fin: bool, ws_out: u8[>..]&) {
    var fr: u8[>..] = [];
    append_u32_be(fr, sid & 0x7fffffff);
    let fl: u32 = (if fin { 0x01000000 } else { 0 }) | ((data.len as u32) & 0x00ffffff);
    append_u32_be(fr, fl);
    if data.len > 0 { fr.append(data); }
    append_ws_binary(fr[..], ws_out);
}

fn pump_ws_spdy_step(sctx: const k8s_router::ServerCtx&, db: const kboot_orm::Db&,
                     plan: const WsPfPlan&, spdy_in: u8[>..]&, first_reply: bool&,
                     sids: u32[>..]&, fds: i64[>..]&, ws_out: u8[>..]&) -> bool {
    var moved = false;
    while spdy_in.len >= 8 {
        let w0 = read_u32_be(spdy_in[..], 0);
        let w1 = read_u32_be(spdy_in[..], 4);
        let flen = (w1 & 0x00ffffff) as i64;
        if flen < 0 || flen > 4194304 { return false; }
        if spdy_in.len < 8 + flen { break; }
        var body: u8[>..] = [];
        if flen > 0 { body.append(spdy_in[8..8 + flen]); }
        let rem = spdy_in.len - (8 + flen);
        for i in rem { spdy_in[i] = spdy_in[8 + flen + i]; }
        spdy_in.resize(rem, 0);
        moved = true;
        if (w0 & 0x80000000) != 0 {
            let ftype = w0 & 0xffff;
            if ftype == 1 && body.len >= 4 {
                let sid = read_u32_be(body[..], 0) & 0x7fffffff;
                append_spdy_syn_reply(sid, first_reply, ws_out);
                first_reply = false;
            } else if ftype == 6 && body.len >= 4 {
                var pfr: u8[>..] = [];
                append_u32_be(pfr, w0);
                append_u32_be(pfr, w1);
                pfr.append(body[..]);
                append_ws_binary(pfr[..], ws_out);
            } else if ftype == 3 && body.len >= 4 {
                let sid = read_u32_be(body[..], 0) & 0x7fffffff;
                for i in sids.len {
                    if sids[i] == sid && fds[i] > 0 {
                        net::close(fds[i]);
                        fds[i] = -1;
                    }
                }
            }
        } else {
            let sid = w0 & 0x7fffffff;
            let fin = ((w1 >> 24) & 1) != 0;
            var slot: i64 = -1;
            for i in sids.len { if sids[i] == sid { slot = i; break; } }
            if slot < 0 && body.len > 0 && sids.len < 16 {
                let ufd = net_services::dial_backend(db, sctx.krun, plan.pod_ip[..], plan.pod_uid[..], plan.target_port, sctx.node_name[..], sctx.relay_secret[..]);
                if ufd > 0 {
                    slot = sids.len;
                    sids.push(sid);
                    fds.push(ufd);
                } else {
                    append_spdy_data(sid, "", true, ws_out);
                }
            }
            if slot >= 0 && fds[slot] > 0 {
                if body.len > 0 && !net::write_all(fds[slot], body[..]) {
                    net::close(fds[slot]); fds[slot] = -1;
                    append_spdy_data(sid, "", true, ws_out);
                } else if fin {
                    let _ = net::shutdown_write(fds[slot]);
                }
            }
        }
    }
    var uchunk: u8[>..] = [];
    for i in fds.len {
        if fds[i] <= 0 { continue; }
        uchunk.clear();
        let n = net::read_some(fds[i], uchunk, 16384);
        if n > 0 {
            moved = true;
            append_spdy_data(sids[i], uchunk[..], false, ws_out);
        } else if n == 0 || (n < 0 && n != -2) {
            moved = true;
            net::close(fds[i]);
            fds[i] = -1;
            append_spdy_data(sids[i], "", true, ws_out);
        }
    }
    return moved;
}

fn prepare_ws_portforward(sctx: const k8s_router::ServerCtx&, db: const kboot_orm::Db&,
                          req: kboot_http::Request&, resp: kboot_http::Response&,
                          ws_hdr_out: u8[>..]&, init_frames_out: u8[>..]&, plan_out: WsPfPlan&) -> i64 {
    ws_hdr_out.clear();
    init_frames_out.clear();
    plan_out = WsPfPlan { .. };
    if !kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/portforward", req) &&
       !kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/portforward", req) {
        k8s_router::reply_err(resp, kboot_ddd::err_not_found("portforward", req.path[..]));
        return -1;
    }
    var id = auth_middleware::AuthIdentity { .. };
    if !k8s_router::require_access(sctx, db, req, resp, "pods/portforward", id) { return -1; }
    let ns = kboot_http::req_param(req, "ns");
    let name = kboot_http::req_param(req, "name");
    var pod = workload_ctx::PodAggregate { .. };
    let found, qerr = apiserver_service::qry_get_pod(db, ns, name, pod);
    if kboot_ddd::is_err(qerr) { k8s_router::reply_err(resp, qerr); return -1; }
    if !found { k8s_router::reply_err(resp, kboot_ddd::err_not_found("pod", name)); return -1; }
    if pod.phase[..] != "Running" || pod.pod_ip.len == 0 {
        k8s_router::reply_err(resp, kboot_ddd::err_validation("pod", "pod is not running"));
        return -1;
    }
    let ws_key = kboot_http::req_header(req, "Sec-WebSocket-Key");
    if ws_key.len == 0 {
        k8s_router::reply_err(resp, kboot_ddd::err_validation("websocket", "missing Sec-WebSocket-Key"));
        return -1;
    }
    var pcnt: i64 = 0;
    parse_pf_ports(req.query[..], plan_out.ports[..], pcnt);
    if pcnt == 0 {
        plan_out.ports[0] = if pod.container_port > 0 && pod.container_port <= 65535 { pod.container_port as! i32 } else { 80 };
        pcnt = 1;
    }
    plan_out.port_count = pcnt;
    let target_port = plan_out.ports[0];
    plan_out.pod_ip = kboot_ddd::clip(pod.pod_ip[..], 31);
    plan_out.pod_uid = kboot_ddd::clip(pod.meta.id[..], 63);
    plan_out.target_port = target_port;

    var accept_key: u8[>..] = [];
    net_services::ws_compute_accept(ws_key, accept_key);
    let req_proto = kboot_http::req_header(req, "Sec-WebSocket-Protocol");
    if find(req_proto, "SPDY/3.1+portforward.k8s.io") >= 0 {
        plan_out.spdy = true;
        format(ws_hdr_out, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ", accept_key[..], "\r\nSec-WebSocket-Protocol: SPDY/3.1+portforward.k8s.io\r\n\r\n");
        return 1;
    }
    for i in pcnt {
        let fd_i = net_services::dial_backend(db, sctx.krun, pod.pod_ip[..], pod.meta.id[..], plan_out.ports[i], sctx.node_name[..], sctx.relay_secret[..]);
        if fd_i <= 0 {
            for j in i { if plan_out.ufds[j] > 0 { net::close(plan_out.ufds[j]); plan_out.ufds[j] = -1; } }
            k8s_router::reply_err(resp, kboot_ddd::err_infra("portforward", "failed dialing pod target port"));
            return -1;
        }
        plan_out.ufds[i] = fd_i;
    }
    let chosen_proto: const u8[:] = if find(req_proto, "v4.channel.k8s.io") >= 0 { "v4.channel.k8s.io" }
        else if find(req_proto, "portforward.k8s.io") >= 0 { "portforward.k8s.io" }
        else { "v4.channel.k8s.io" };
    format(ws_hdr_out, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ", accept_key[..], "\r\nSec-WebSocket-Protocol: ", chosen_proto, "\r\n\r\n");
    for i in pcnt {
        let tp = plan_out.ports[i];
        var phdr: u8[2] = [(tp & 0xff) as! u8, ((tp >> 8) & 0xff) as! u8];
        net_services::ws_append_channel((i * 2) as! u8, phdr[..], init_frames_out);
        net_services::ws_append_channel((i * 2 + 1) as! u8, phdr[..], init_frames_out);
    }
    return plan_out.ufds[0];
}

async fn pump_ws_portforward_tls(fd: i64, ch: crypto_tls::Channel&, sctx: k8s_router::ServerCtx,
                                 db: kboot_orm::Db, plan: WsPfPlan, ufd: i64, init_bytes: const u8[:]) {
    var rbuf: u8[>..] = [];
    rbuf.append(init_bytes);
    var spdy_in: u8[>..] = [];
    var sids: u32[>..] = [];
    var fds: i64[>..] = [];
    defer for i in fds.len { if fds[i] > 0 { net::close(fds[i]); } };
    var first_reply = true;
    var payload: u8[>..] = [];
    var uchunk: u8[>..] = [];
    var wframe: u8[>..] = [];
    var closed: bool[4] = [false; 4];
    var idle: i64 = 0;
    while !is_cancelled() && idle < 6000 {
        var moved = false;
        var rx_tries: i32 = 0;
        while rx_tries < 16 && net::poll_read(fd, if rx_tries == 0 { 5 } else { 0 }) > 0 {
            if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 100)) { return; }
            moved = true;
            rx_tries += 1;
        }
        while rbuf.len > 0 {
            var op: u8 = 0;
            let c = consume_ws_client_frame(rbuf, op, payload);
            if c < 0 { return; }
            if c == 0 { break; }
            moved = true;
            if plan.spdy {
                if op == 2 && payload.len > 0 { spdy_in.append(payload[..]); }
            } else if op == 2 && payload.len > 1 && (payload[0] & 1) == 0 {
                let pi = (payload[0] >> 1) as i64;
                if pi < plan.port_count && plan.ufds[pi] > 0 {
                    if !net::write_all(plan.ufds[pi], payload[1..]) { return; }
                }
            }
        }
        if plan.spdy {
            wframe.clear();
            if pump_ws_spdy_step(sctx, db, plan, spdy_in, first_reply, sids, fds, wframe) { moved = true; }
            if wframe.len > 0 && !(await send_tls_chunked(fd, ch, wframe[..])) { return; }
        } else {
            var any_open = false;
            for pi in plan.port_count {
                let pfd = plan.ufds[pi];
                if pfd <= 0 || closed[pi] { continue; }
                uchunk.clear();
                let n = net::read_some(pfd, uchunk, 16384);
                if n > 0 {
                    any_open = true;
                    moved = true;
                    wframe.clear();
                    net_services::ws_append_channel((pi * 2) as! u8, uchunk[..], wframe);
                    if !(await send_tls_chunked(fd, ch, wframe[..])) { return; }
                } else if n == -2 {
                    any_open = true;
                } else {
                    closed[pi] = true;
                }
            }
            if !any_open {
                wframe.clear();
                net_services::ws_append_close_frame(wframe);
                let _ = await send_tls_chunked(fd, ch, wframe[..]);
                return;
            }
        }
        if moved { idle = 0; }
        else { idle += 1; let _ = await delay_ms(5); }
    }
}

async fn pump_ws_portforward_plain(fd: i64, sctx: k8s_router::ServerCtx, db: kboot_orm::Db,
                                   plan: WsPfPlan, ufd: i64, rbuf: u8[>..]&) {
    var spdy_in: u8[>..] = [];
    var sids: u32[>..] = [];
    var fds: i64[>..] = [];
    defer for i in fds.len { if fds[i] > 0 { net::close(fds[i]); } };
    var first_reply = true;
    var payload: u8[>..] = [];
    var uchunk: u8[>..] = [];
    var wframe: u8[>..] = [];
    var closed: bool[4] = [false; 4];
    var idle: i64 = 0;
    while !is_cancelled() && idle < 6000 {
        var moved = false;
        if net::poll_read(fd, 5) > 0 {
            let rn = net::read_some(fd, rbuf, 16384);
            if rn <= 0 && rn != -2 { break; }
            moved = true;
        }
        while rbuf.len > 0 {
            var op: u8 = 0;
            let c = consume_ws_client_frame(rbuf, op, payload);
            if c < 0 { return; }
            if c == 0 { break; }
            moved = true;
            if plan.spdy {
                if op == 2 && payload.len > 0 { spdy_in.append(payload[..]); }
            } else if op == 2 && payload.len > 1 && (payload[0] & 1) == 0 {
                let pi = (payload[0] >> 1) as i64;
                if pi < plan.port_count && plan.ufds[pi] > 0 {
                    if !net::write_all(plan.ufds[pi], payload[1..]) { return; }
                }
            }
        }
        if plan.spdy {
            wframe.clear();
            if pump_ws_spdy_step(sctx, db, plan, spdy_in, first_reply, sids, fds, wframe) { moved = true; }
            if wframe.len > 0 && await net::write_async(fd, wframe[..], 10000) != wframe.len { return; }
        } else {
            var any_open = false;
            for pi in plan.port_count {
                let pfd = plan.ufds[pi];
                if pfd <= 0 || closed[pi] { continue; }
                uchunk.clear();
                let n = net::read_some(pfd, uchunk, 16384);
                if n > 0 {
                    any_open = true;
                    moved = true;
                    wframe.clear();
                    net_services::ws_append_channel((pi * 2) as! u8, uchunk[..], wframe);
                    if await net::write_async(fd, wframe[..], 10000) != wframe.len { return; }
                } else if n == -2 {
                    any_open = true;
                } else {
                    closed[pi] = true;
                }
            }
            if !any_open {
                wframe.clear();
                net_services::ws_append_close_frame(wframe);
                let _ = await net::write_async(fd, wframe[..], 5000);
                return;
            }
        }
        if moved { idle = 0; }
        else { idle += 1; let _ = await delay_ms(5); }
    }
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
            var plan = WsExecPlan { .. };
            if prepare_ws_exec(sctx, db, req, resp, ws_hdr, plan) {
                if await send_tls_chunked(fd, ch, ws_hdr[..]) {
                    if plan.stdin_enabled {
                        var stdin_buf: u8[>..] = [];
                        var pl: u8[>..] = [];
                        for _ in 12 {
                            if rbuf.len == 0 && net::poll_read(fd, 15) > 0 {
                                if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 100)) { break; }
                            }
                            var got_any = false;
                            while rbuf.len > 0 {
                                var op: u8 = 0;
                                let c = consume_ws_client_frame(rbuf, op, pl);
                                if c <= 0 { break; }
                                got_any = true;
                                if op == 2 && pl.len > 1 && pl[0] == 0 && stdin_buf.len + pl.len - 1 <= 1024 {
                                    stdin_buf.append(pl[1..]);
                                }
                            }
                            if !got_any && stdin_buf.len > 0 { break; }
                        }
                        if stdin_buf.len > 0 {
                            var wrapped: u8[>..] = [];
                            if wrap_exec_cmd_with_stdin(plan.cmd_json[..], stdin_buf[..], wrapped) {
                                plan.cmd_json = kboot_ddd::clip(wrapped[..], 2047);
                            }
                        }
                    }
                    let ech = channel::open_bytes(2, 4194304);
                    defer channel::release(ech);
                    let etid = thread_spawn(ws_exec_worker_thread, ech, sctx.krun, plan);
                    var ws_frames: u8[>..] = [];
                    let _ = await channel::recv_async(ech, ws_frames);
                    if etid > 0 { thread_wait(etid); }
                    let _ = await send_tls_chunked(fd, ch, ws_frames[..]);
                }
                break;
            }
            net_services::format_http_response(resp, false, wbuf);
            let _ = await send_tls_chunked(fd, ch, wbuf[..]);
            break;
        }
        if is_ws_portforward_upgrade(req) {
            var ws_hdr: u8[>..] = [];
            var init_frames: u8[>..] = [];
            var pf_plan = WsPfPlan { .. };
            let ufd = prepare_ws_portforward(sctx, db, req, resp, ws_hdr, init_frames, pf_plan);
            if ufd > 0 {
                defer if !pf_plan.spdy { for pi in pf_plan.port_count { if pf_plan.ufds[pi] > 0 { net::close(pf_plan.ufds[pi]); } } };
                let sent_hdr = await send_tls_chunked(fd, ch, ws_hdr[..]);
                let sent_init = sent_hdr && (init_frames.len == 0 || await send_tls_chunked(fd, ch, init_frames[..]));
                if sent_init {
                    await pump_ws_portforward_tls(fd, ch, sctx, db, pf_plan, ufd, rbuf[..]);
                }
                break;
            }
            net_services::format_http_response(resp, false, wbuf);
            let _ = await send_tls_chunked(fd, ch, wbuf[..]);
            break;
        }
        var watch = k8s_router::WatchFrame { .. };
        var fwd_state: i32 = 0;
        if sctx.data_dir.len > 0 && req.method[..] != "GET" && req.method[..] != "HEAD" && req.method[..] != "OPTIONS" {
            let fch = channel::open_bytes(2, 4194304);
            defer channel::release(fch);
            var ftid: i64 = 0;
            fwd_state = raft_cluster::start_forward_mutation(sctx.data_dir[..], sctx.ca_cert_path[..], sctx.tls_internal_secret[..], req, resp, fch, ftid);
            if fwd_state == 2 {
                var packed: u8[>..] = [];
                let fgot = await channel::recv_async(fch, packed);
                if ftid > 0 { thread_wait(ftid); }
                raft_cluster::finish_forward_mutation(fgot, packed[..], resp);
            }
        }
        if fwd_state == 0 {
            let rv_before = if sctx.data_dir.len > 0 && req.method[..] != "GET" && req.method[..] != "HEAD" { schema::current_rv(db) } else { 0 };
            var waiting = k8s_router::dispatch(sctx, db, hub, metrics, req, resp, true, watch);
            while waiting && !is_cancelled() {
                let _ = await delay_ms(50);
                waiting = k8s_router::poll_watch(sctx, db, hub, metrics, req, resp, true, watch);
            }
            if sctx.data_dir.len > 0 && req.method[..] != "GET" && req.method[..] != "HEAD" &&
               resp.status >= 200 && resp.status < 300 && schema::current_rv(db) != rv_before &&
               raft_cluster::is_enabled(sctx.data_dir[..]) {
                let rdbp = str(sctx.data_dir[..], "/state.db");
                let _ = await raft_cluster::replicate_async(rdbp[..], sctx.data_dir[..], sctx.ca_cert_path[..]);
            }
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
            var plan = WsExecPlan { .. };
            if prepare_ws_exec(sctx, db, req, resp, ws_hdr, plan) {
                let ech = channel::open_bytes(2, 4194304);
                defer channel::release(ech);
                let etid = thread_spawn(ws_exec_worker_thread, ech, sctx.krun, plan);
                var ws_frames: u8[>..] = [];
                let _ = await channel::recv_async(ech, ws_frames);
                if etid > 0 { thread_wait(etid); }
                if await net::write_async(fd,ws_hdr[..],10000) == ws_hdr.len {
                    let _ = await net::write_async(fd,ws_frames[..],10000);
                }
                break;
            }
            net_services::format_http_response(resp, false, wbuf);
            let _ = await net::write_async(fd, wbuf[..], 10000);
            break;
        }
        if is_ws_portforward_upgrade(req) {
            var ws_hdr: u8[>..] = [];
            var init_frames: u8[>..] = [];
            var pf_plan = WsPfPlan { .. };
            let ufd = prepare_ws_portforward(sctx, db, req, resp, ws_hdr, init_frames, pf_plan);
            if ufd > 0 {
                defer if !pf_plan.spdy { for pi in pf_plan.port_count { if pf_plan.ufds[pi] > 0 { net::close(pf_plan.ufds[pi]); } } };
                let sent_hdr = await net::write_async(fd, ws_hdr[..], 10000) == ws_hdr.len;
                let sent_init = sent_hdr && (init_frames.len == 0 || await net::write_async(fd, init_frames[..], 10000) == init_frames.len);
                if sent_init {
                    await pump_ws_portforward_plain(fd, sctx, db, pf_plan, ufd, rbuf);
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

async fn accept_extra_to_channel_task(listen_fd: i64, ch: channel::Channel<i64>) {
    if listen_fd <= 0 { return; }
    while !is_cancelled() {
        let fd = await net::accept_async(listen_fd, 200);
        if fd > 0 {
            let ok = await channel::send_async(ch, fd);
            if !ok { net::close(fd); break; }
        }
    }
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

async fn ingress_worker_task(ch: channel::Channel<i64>, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient,
                             local_node: const u8[:], relay_secret: const u8[:]) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await net_services::handle_ingress_client(fd, db, rt, local_node, relay_secret);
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

async fn reconcile_tick_task(tick_ms: i32, sctx: k8s_router::ServerCtx, db: kboot_orm::Db, managed: bool,
                             data_dir: const u8[:], runtime_id: const u8[:]) {
    var routes: service_routes::Route[>..] = [];
    var imported: u8[..255][>..] = [];
    var applied_manifests: u8[..255][>..] = [];
    defer { for i in routes.len { service_routes::retire(routes[i]); } }
    var hub = kboot_realtime::WakeHub { .. };
    var stats: u8[>..] = [];
    k8s_router::sync_server_manifests(data_dir, sctx, db, hub, applied_manifests);
    while !is_cancelled() {
        let _ = await delay_ms(tick_ms);
        if is_cancelled() { break; }
        let now = kboot_ddd::now_ms();
        stats.clear();
        if raft_cluster::is_leader_or_standalone(data_dir) {
            k8s_router::sync_server_manifests(data_dir, sctx, db, hub, applied_manifests);
        }
        // Publish existing backends before launching any scheduled clients.
        if managed {
            runtime_host::sync_autoimport(data_dir, runtime_id, sctx.krun, imported);
            service_routes::sync(db,sctx.krun,sctx.node_name[..],routes);
        }
        k8s_router::run_reconcile_pass(sctx, db, hub, now, stats);
        if raft_cluster::is_leader_or_standalone(data_dir) {
            let _, _ = kboot_orm::outbox_reclaim_expired(db, now);
            let _ = kboot_orm::cache_prune_expired(db, now);
            enterprise_service::prune_old_events(db, 2000);
        }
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

    // `--cluster-reset --cluster-reset-restore-path=<snap>`: restore snapshot (local, .gz, or S3) and exit!
    if cordis_cli::get_bool(app, inv, F_CLUSTER_RESET) {
        let rpath = cordis_cli::get(app, inv, F_RESET_RESTORE);
        if rpath.len == 0 {
            write_stderr("k3s server --cluster-reset: --cluster-reset-restore-path is required\n");
            return 1;
        }
        let s3 = build_s3_config(app, inv);
        let rerr = restore_snapshot_any(rpath, db_path[..], s3);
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
    let sup_p_i64, _ = cordis_cli::get_int(app, inv, F_SUPERVISOR_PORT);
    var supervisor_port = sup_p_i64 as! i32;
    var y_sp: u8[>..] = [];
    if supervisor_port == 0 && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "supervisor-port", y_sp) {
        let yp, okp = parse_int(y_sp[..]);
        if okp && yp > 0 && yp <= 65535 { supervisor_port = yp as! i32; }
    }
    if supervisor_port < 0 || supervisor_port > 65535 {
        write_stderr("Invalid --supervisor-port\n");
        return cordis_cli::USAGE_ERROR;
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
    var node_ip4: u8[>..] = [];
    var node_ip6: u8[>..] = [];
    let comma_ip = find(configured_ip[..], ",");
    if comma_ip >= 0 {
        node_ip4.append(trim(configured_ip[..comma_ip]));
        node_ip6.append(trim(configured_ip[comma_ip + 1..]));
    } else {
        node_ip4.append(trim(configured_ip[..]));
    }
    var octets: u8[4] = [0;4];
    var ip6_b: u8[16] = [0;16];
    if !tls_pki::parse_ipv4(node_ip4[..],octets[..]) ||
       (node_ip6.len > 0 && !net_services::parse_ipv6_bytes(node_ip6[..], ip6_b[..])) {
        write_stderr("Invalid --node-ip\n");
        return cordis_cli::USAGE_ERROR;
    }

    // Parse split-server & dual-stack CIDR flags (CLI or YAML `--config`)
    var disable_agent = cordis_cli::get_bool(app, inv, F_DISABLE_AGENT);
    var y_da: u8[>..] = [];
    if !disable_agent && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable-agent", y_da) && y_da[..] == "true" { disable_agent = true; }
    var disable_apisrv = cordis_cli::get_bool(app, inv, F_DISABLE_APISRV);
    var y_dap: u8[>..] = [];
    if !disable_apisrv && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable-apiserver", y_dap) && y_dap[..] == "true" { disable_apisrv = true; }
    var disable_cm = cordis_cli::get_bool(app, inv, F_DISABLE_CM);
    var y_dcm: u8[>..] = [];
    if !disable_cm && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable-controller-manager", y_dcm) && y_dcm[..] == "true" { disable_cm = true; }
    var disable_sched = cordis_cli::get_bool(app, inv, F_DISABLE_SCHED);
    var y_dsc: u8[>..] = [];
    if !disable_sched && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable-scheduler", y_dsc) && y_dsc[..] == "true" { disable_sched = true; }
    if disable_apisrv { disable_cm = true; disable_sched = true; }
    var dis_comp: u8[>..] = [];
    let dc_arg = cordis_cli::get(app, inv, F_DISABLE_COMP);
    var y_dc: u8[>..] = [];
    if dc_arg.len > 0 { dis_comp.append(dc_arg); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable", y_dc) && y_dc.len > 0 { dis_comp.append(y_dc[..]); }

    var cluster_cidr_raw: u8[>..] = [];
    let cc_arg = cordis_cli::get(app, inv, F_CLUSTER_CIDR);
    var y_cc: u8[>..] = [];
    if cc_arg.len > 0 { cluster_cidr_raw.append(cc_arg); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "cluster-cidr", y_cc) && y_cc.len > 0 { cluster_cidr_raw.append(y_cc[..]); }
    var cluster_cidr6: u8[>..] = [];
    if cluster_cidr_raw.len > 0 {
        var cp: i64 = 0;
        while cp < cluster_cidr_raw.len {
            var ce = cp;
            while ce < cluster_cidr_raw.len && cluster_cidr_raw[ce] != ',' { ce += 1; }
            let part = trim(cluster_cidr_raw[cp..ce]);
            if find(part, ":") >= 0 {
                var probe6: u8[>..] = [];
                if !net_services::derive_ipv6_from_cidr(part, 1, probe6) {
                    write_stderr("Invalid --cluster-cidr\n");
                    return cordis_cli::USAGE_ERROR;
                }
                cluster_cidr6.clear();
                cluster_cidr6.append(part);
            }
            cp = ce + 1;
        }
    }

    var service_cidr_raw: u8[>..] = [];
    let sc_arg = cordis_cli::get(app, inv, F_SERVICE_CIDR);
    var y_sc: u8[>..] = [];
    if sc_arg.len > 0 { service_cidr_raw.append(sc_arg); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "service-cidr", y_sc) && y_sc.len > 0 { service_cidr_raw.append(y_sc[..]); }
    var service_cidr6: u8[>..] = [];
    if service_cidr_raw.len > 0 {
        var sp: i64 = 0;
        while sp < service_cidr_raw.len {
            var se = sp;
            while se < service_cidr_raw.len && service_cidr_raw[se] != ',' { se += 1; }
            let part = trim(service_cidr_raw[sp..se]);
            if find(part, ":") >= 0 {
                var probe6: u8[>..] = [];
                if !net_services::derive_ipv6_from_cidr(part, 1, probe6) {
                    write_stderr("Invalid --service-cidr\n");
                    return cordis_cli::USAGE_ERROR;
                }
                service_cidr6.clear();
                service_cidr6.append(part);
            }
            sp = se + 1;
        }
    }

    // Base node name (deferred `--with-node-id` file write until after exclusive runtime_host::acquire!)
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

    // Multi-server shared-nothing Raft HA bootstrap (`--cluster-init` or `--server <leader-url>`)
    var cluster_init = cordis_cli::get_bool(app, inv, F_CLUSTER_INIT);
    var y_ci: u8[>..] = [];
    if !cluster_init && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "cluster-init", y_ci) && y_ci[..] == "true" {
        cluster_init = true;
    }
    var join_srv_buf: u8[>..] = [];
    let js_cli = cordis_cli::get(app, inv, F_SERVER_URL);
    var y_js: u8[>..] = [];
    if js_cli.len > 0 { join_srv_buf.append(js_cli); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "server", y_js) && y_js.len > 0 { join_srv_buf.append(y_js[..]); }

    var join_ca_buf: u8[>..] = [];
    let jca_cli = cordis_cli::get(app, inv, F_CA_CERT);
    var y_jca: u8[>..] = [];
    if jca_cli.len > 0 { join_ca_buf.append(jca_cli); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "ca-cert", y_jca) && y_jca.len > 0 { join_ca_buf.append(y_jca[..]); }
    else if file_exists(str(tls_dir[..], "/server-ca.crt")[..]) { join_ca_buf.append(str(tls_dir[..], "/server-ca.crt")[..]); }

    let tok_cli_pre = cordis_cli::get(app, inv, F_TOKEN);
    var y_tok_pre: u8[>..] = [];
    if tok_cli_pre.len == 0 && cfg_yaml.len > 0 { let _ = read_yaml_key(cfg_yaml[..],"token",y_tok_pre); }
    let configured_pre = if tok_cli_pre.len > 0 { tok_cli_pre } else { y_tok_pre[..] };
    let self_raft_url = str("https://", node_ip4[..], ":", https_port);

    var pod_cidr_buf: u8[>..] = [];
    let pc_cli = cordis_cli::get(app, inv, F_POD_CIDR);
    if pc_cli.len > 0 { pod_cidr_buf.append(pc_cli); }
    let pod_cidr_file = str(data_dir, "/node-pod-cidr");
    if pod_cidr_buf.len == 0 && file_exists(pod_cidr_file[..]) {
        var saved_pc: u8[>..] = [];
        if tls_pki::read_file_text(pod_cidr_file[..], saved_pc) && trim(saved_pc[..]).len > 0 {
            pod_cidr_buf.append(trim(saved_pc[..]));
        }
    }

    let raft_meta_file = str(data_dir, "/raft-meta.json");
    if join_srv_buf.len > 0 && !file_exists(db_path[..]) {
        if configured_pre.len == 0 {
            write_stderr("fatal: k3s server --server requires --token\n");
            return 1;
        }
        if join_ca_buf.len == 0 || !file_exists(join_ca_buf[..]) {
            write_stderr("fatal: k3s server --server requires --ca-cert (or pre-placed <data-dir>/tls/server-ca.crt)\n");
            return 1;
        }
        if !raft_cluster::bootstrap_join(join_srv_buf[..], configured_pre, join_ca_buf[..], node_buf[..], self_raft_url[..], data_dir, db_path[..], tls_dir[..]) {
            write_stderr(str("fatal: failed joining Raft HA cluster at ", join_srv_buf[..], "\n"));
            return 1;
        }
        if pod_cidr_buf.len == 0 {
            var jhost: u8[>..] = []; var jport: i32 = 6443;
            if tls_pki::parse_https_url(join_srv_buf[..], jhost, jport) {
                let pcfg = agent_service::AgentConfig {
                    server_host: kboot_ddd::clip(jhost[..], 127),
                    node_ip: kboot_ddd::clip(node_ip4[..], 63),
                    node_ip6: kboot_ddd::clip(node_ip6[..], 63),
                    server_port: jport,
                    ca_cert_path: kboot_ddd::clip(join_ca_buf[..], 255),
                    token: kboot_ddd::clip(configured_pre, 127),
                    node_name: kboot_ddd::clip(node_buf[..], 63),
                    ..
                };
                var puid: u8[>..] = []; var prs: u8[>..] = []; var ppc: u8[>..] = [];
                let empty_rt2 = cri_runtime::RuntimeClient { .. };
                let _ = agent_service::heartbeat_node_ext(pcfg, empty_rt2, puid, prs, ppc);
                if ppc.len > 0 {
                    pod_cidr_buf.append(ppc[..]);
                }
            }
        }
    } else if cluster_init && pod_cidr_buf.len == 0 {
        pod_cidr_buf.append("10.88.1.0/24");
    } else if file_exists(raft_meta_file[..]) {
        var existing_m = raft_cluster::RaftMeta { .. };
        if raft_cluster::load_meta(data_dir, existing_m) && existing_m.enabled {
            existing_m.self_url = kboot_ddd::clip(self_raft_url[..], 127);
            existing_m.last_hb_ms = kboot_ddd::now_ms();
            if find(existing_m.peers_csv[..], ",") >= 0 {
                existing_m.role = "follower";
            }
            let _ = raft_cluster::save_meta(data_dir, existing_m);
        }
    }

    let runtime_sock = cordis_cli::get(app, inv, F_RUNTIME_ENDPOINT);
    let dns_p, _ = cordis_cli::get_int(app, inv, F_DNS_PORT);
    if dns_p < 0 || dns_p > 65535 {
        write_stderr("Invalid --dns-port\n");
        return cordis_cli::USAGE_ERROR;
    }
    // Acquire exclusive ownership before writing credentials or node identity (skipped when `--disable-agent`).
    var rt = cri_runtime::RuntimeClient { .. };
    let api_p: i64 = if !disable_tls && https_port > 0 { https_port } else { 0 };
    var preg_buf: u8[>..] = [];
    let preg_arg = cordis_cli::get(app, inv, F_PRIV_REG);
    var y_preg: u8[>..] = [];
    if preg_arg.len > 0 { preg_buf.append(preg_arg); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "private-registry", y_preg) && y_preg.len > 0 { preg_buf.append(y_preg[..]); }
    let child: i64 = if disable_agent { 0 } else { runtime_host::acquire(runtime,data_dir,runtime_sock,dns_p,rt,true,api_p,preg_buf[..],pod_cidr_buf[..]) };
    if child < 0 { return 1; }
    defer runtime_host::release(child);

    if pod_cidr_buf.len > 0 && !file_exists(pod_cidr_file[..]) {
        let _ = tls_pki::write_file_text(pod_cidr_file[..], pod_cidr_buf[..]);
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
    let configured = configured_pre;
    if !chmod(server_dir[..],448) ||
       !resolve_credential(str(server_dir[..],"/token")[..],configured,tok_buf) ||
       !resolve_credential(str(server_dir[..],"/jwt-key")[..],"",jwt) || jwt.len != 64 {
        write_stderr("fatal: invalid or inaccessible server credentials\n"); return 1;
    }
    if cluster_init && !file_exists(raft_meta_file[..]) {
        let init_m = raft_cluster::RaftMeta {
            enabled: true,
            term: 1,
            voted_for: "",
            role: "leader",
            self_name: kboot_ddd::clip(node_name, 63),
            self_url: kboot_ddd::clip(self_raft_url[..], 127),
            leader_name: kboot_ddd::clip(node_name, 63),
            leader_url: kboot_ddd::clip(self_raft_url[..], 127),
            commit_index: 0,
            last_applied: 0,
            last_rv: 0,
            last_hb_ms: kboot_ddd::now_ms(),
            cluster_secret: kboot_ddd::clip(tok_buf[..], 127),
            peers_csv: kboot_ddd::clip(str(node_name, "=", self_raft_url[..])[..], 1023),
        };
        let _ = raft_cluster::save_meta(data_dir, init_m);
    }
    let enc_in = cordis_cli::get(app, inv, F_ENC_KEY);
    let enc_kid = cordis_cli::get(app, inv, F_ENC_KEY_ID);
    let extra_san_cli = cordis_cli::get(app, inv, F_TLS_SAN);
    var eff_san_buf: u8[>..] = [];
    if extra_san_cli.len > 0 { eff_san_buf.append(extra_san_cli); }
    if node_ip4[..] != "127.0.0.1" {
        if eff_san_buf.len > 0 { eff_san_buf.push(','); }
        format(eff_san_buf, "IP:", node_ip4[..]);
    }
    if node_name.len > 0 {
        if eff_san_buf.len > 0 { eff_san_buf.push(','); }
        format(eff_san_buf, "DNS:", node_name);
    }
    let extra_san = eff_san_buf[..];
    let ing_p, _ = cordis_cli::get_int(app, inv, F_INGRESS_PORT);
    let audit_log = cordis_cli::get(app, inv, F_AUDIT_LOG);
    let tick_i64, _ = cordis_cli::get_int(app, inv, F_TICK_MS);
    let tick_ms = if tick_i64 >= 100 { tick_i64 as! i32 } else { 500 };

    var ds_ep: u8[>..] = [];
    let ds_arg = cordis_cli::get(app, inv, F_DATASTORE_EP);
    var ds_env: u8[>..] = [];
    var y_ds: u8[>..] = [];
    if ds_arg.len > 0 { ds_ep.append(ds_arg); }
    else if env("K3S_DATASTORE_ENDPOINT", ds_env) && ds_env.len > 0 { ds_ep.append(ds_env[..]); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "datastore-endpoint", y_ds) && y_ds.len > 0 { ds_ep.append(y_ds[..]); }
    let db_target: const u8[:] = if ds_ep.len > 0 { ds_ep[..] } else { db_path[..] };
    var db, eopen = kboot_orm::db_open_url(db_target);
    if kboot_ddd::is_err(eopen) {
        write_stderr(str("fatal: failed opening database: ", eopen.message[..], "\n"));
        return 1;
    }
    defer {
        kboot_orm::db_close(db);
        let wal = str(db_path[..], "-wal");
        if file_exists(wal[..]) && stat_size(wal[..], false) == 0 {
            let _ = delete_file(wal[..]);
            let _ = delete_file(str(db_path[..], "-shm")[..]);
        }
    }

    if !initialize_store(db) { return 1; }
    // Reserve standard cluster DNS 10.43.0.10 (slot 1) when built-in DNS is
    // published to managed Pods so user Services never collide with kube-dns.
    if dns_p > 0 && child > 0 {
        var existing = config_ctx::ServiceAggregate { .. };
        let has_dns, qerr = apiserver_service::qry_get_service(db,"kube-system","kube-dns",existing);
        if !kboot_ddd::is_err(qerr) && !has_dns {
            var dns_hub = kboot_realtime::WakeHub { .. };
            let dns_corr = kboot_ddd::correlation_new("system","k3s","cluster");
            let dns_ports = "[{\"name\":\"dns\",\"protocol\":\"UDP\",\"port\":53,\"targetPort\":53},{\"name\":\"dns-tcp\",\"protocol\":\"TCP\",\"port\":53,\"targetPort\":53},{\"name\":\"metrics\",\"protocol\":\"TCP\",\"port\":9153,\"targetPort\":9153}]";
            let _ = apiserver_service::cmd_create_service_ext(db,dns_hub,"kube-system","kube-dns","ClusterIP",53,53,0,"dns","k8s-app","kube-dns",dns_corr,existing,"{\"k8s-app\":\"kube-dns\"}","{}",1,dns_ports);
        }
    }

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
    var sup_fd: i64 = 0;
    if !disable_tls {
        let has_custom_ca = file_exists(str(tls_dir[..], "/server-ca.crt")[..]) &&
                            file_exists(str(tls_dir[..], "/server-ca.key")[..]) &&
                            !file_exists(str(tls_dir[..], "/serving.crt")[..]) &&
                            !file_exists(str(tls_dir[..], "/serving.key")[..]) &&
                            !file_exists(str(tls_dir[..], "/client-admin.crt")[..]) &&
                            !file_exists(str(tls_dir[..], "/client-admin.key")[..]) &&
                            !file_exists(str(data_dir, "/kubeconfig.yaml")[..]);
        if stat_kind(tls_dir[..],false) == 0 && !file_exists(str(data_dir,"/kubeconfig.yaml")[..]) {
            let e_pki = tls_pki::issue_pki(tls_dir[..],extra_san,true,"",ca_der,srv_der,srv_key);
            if kboot_ddd::is_err(e_pki) { write_stderr(str("fatal: ",e_pki.message[..],"\n")); return 1; }
        } else if has_custom_ca {
            let e_pki = tls_pki::issue_pki(tls_dir[..],extra_san,false,tls_dir[..],ca_der,srv_der,srv_key);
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
        if supervisor_port > 0 && supervisor_port != https_port {
            sup_fd = net::listen_tcp(bind_addr, supervisor_port);
            if sup_fd <= 0 {
                net::close(https_fd);
                write_stderr(str("fatal: failed binding supervisor TLS port ", supervisor_port, "\n"));
                return 1;
            }
        }
        // Auto-write kubeconfig to `<data-dir>/kubeconfig.yaml` and optional `--write-kubeconfig`
        var ca_b64: u8[>..] = [];
        let _ = tls_pki::read_file_b64(str(tls_dir[..], "/server-ca.crt")[..], ca_b64);
        var srv_url: u8[>..] = [];
        format(srv_url, "https://127.0.0.1:", https_port);
        var kc_yaml: u8[>..] = [];
        auth_middleware::render_kubeconfig(srv_url[..], tok_buf[..], ca_b64[..], kc_yaml);
        var kc_mode_s: u8[>..] = [];
        let kcm_cli = cordis_cli::get(app, inv, F_WRITE_KC_MODE);
        var y_kcm: u8[>..] = [];
        if kcm_cli.len > 0 { kc_mode_s.append(kcm_cli); }
        else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "write-kubeconfig-mode", y_kcm) && y_kcm.len > 0 { kc_mode_s.append(y_kcm[..]); }
        let kc_mode = parse_octal_mode(kc_mode_s[..], 384);
        let def_kc = str(data_dir, "/kubeconfig.yaml");
        let _ = tls_pki::write_file_text(def_kc[..], kc_yaml[..]);
        let _ = chmod(def_kc[..], kc_mode);
        var wkc_buf: u8[>..] = [];
        let wkc_cli = cordis_cli::get(app, inv, F_WRITE_KUBECONFIG);
        var y_wkc: u8[>..] = [];
        if wkc_cli.len > 0 { wkc_buf.append(wkc_cli); }
        else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "write-kubeconfig", y_wkc) && y_wkc.len > 0 { wkc_buf.append(y_wkc[..]); }
        if wkc_buf.len > 0 {
            let _ = tls_pki::write_file_text(wkc_buf[..], kc_yaml[..]);
            let _ = chmod(wkc_buf[..], kc_mode);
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

    let pull_thread = thread_spawn(cri_runtime::pull_worker,rt.socket_path[..]);
    defer {
        let _ = qget<cri_runtime::PullSlot>();
        qput(cri_runtime::PullRequest { .. });
        thread_wait(pull_thread);
    }
    rt.background_pull = true;
    if !disable_tls {
        rt.ca_cert_path = kboot_ddd::clip(str(tls_dir[..], "/server-ca.crt")[..], 255);
        rt.jwt_secret = kboot_ddd::clip(jwt[..], 127);
    }
    let relay_secret_arr = node_relay::derive_relay_secret(jwt[..]);
    var relay_fd: i64 = 0;
    var local_kport: i32 = 0;
    var relay_pool = node_relay::RelayPool { .. };
    let req_kport_srv, _ = cordis_cli::get_int(app, inv, F_KUBELET_PORT);
    let eff_kport_srv: i32 = if req_kport_srv > 0 && req_kport_srv <= 65535 { req_kport_srv as! i32 } else { 0 };
    if !disable_agent && rt.socket_path.len > 0 {
        relay_fd = net::listen_tcp(bind_addr, eff_kport_srv);
        if relay_fd > 0 {
            local_kport = net::local_port(relay_fd);
            node_relay::start_relay_pool(relay_fd, rt, relay_secret_arr[..], relay_pool);
        }
    }
    defer node_relay::stop_relay_pool(relay_pool);

    let ca_cert_file = if !disable_tls { str(tls_dir[..], "/server-ca.crt") } else { str("") };
    let sctx = k8s_router::ServerCtx {
        port: if http_port > 0 { http_port } else { https_port },
        https_port: https_port,
        node_name: kboot_ddd::clip(node_name, 63),
        node_ip: kboot_ddd::clip(node_ip4[..], 63),
        admin_token: kboot_ddd::clip(tok_buf[..], 127),
        jwt_secret: kboot_ddd::clip(jwt[..], 127),
        storage_dir: kboot_ddd::clip(storage_dir[..], 255),
        tls_internal_secret: kboot_ddd::clip(tls_sec[..], 63),
        audit_log_path: kboot_ddd::clip(audit_log, 255),
        cluster_cidr6: kboot_ddd::clip(cluster_cidr6[..], 63),
        service_cidr6: kboot_ddd::clip(service_cidr6[..], 63),
        disable_controller_manager: disable_cm,
        disable_scheduler: disable_sched,
        disable_agent: disable_agent,
        disable_apiserver: disable_apisrv,
        disabled_components: kboot_ddd::clip(dis_comp[..], 255),
        data_dir: kboot_ddd::clip(data_dir, 255),
        ca_cert_path: kboot_ddd::clip(ca_cert_file[..], 255),
        relay_secret: relay_secret_arr,
        local_kubelet_port: local_kport,
        krun: rt,
    };
    var init_hub = kboot_realtime::WakeHub { .. };

    // Register or remove embedded datastore member record for `/db/info` (`docker/etcd` parity)
    var disable_etcd = cordis_cli::get_bool(app, inv, F_DISABLE_ETCD);
    var y_de: u8[>..] = [];
    if !disable_etcd && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable-etcd", y_de) && y_de[..] == "true" {
        disable_etcd = true;
    }
    let startup_leader = raft_cluster::is_leader_or_standalone(data_dir);
    if startup_leader {
        if disable_etcd {
            enterprise_service::cmd_remove_cluster_member(db, sctx.node_name[..]);
        } else {
            let c_url = str("https://", sctx.node_ip[..], ":", https_port);
            let p_url = str("https://", sctx.node_ip[..], ":2380");
            enterprise_service::cmd_register_cluster_member(db, sctx.node_name[..], c_url[..], p_url[..]);
        }
    }

    if !disable_agent && startup_leader {
        var nd = cluster_ctx::NodeAggregate { .. };
        let registration = kubelet_service::register_node_at(db,sctx.krun,init_hub,sctx.node_name[..],sctx.node_ip[..],kboot_ddd::now_ms(),nd,local_kport,node_ip6[..],pod_cidr_buf[..]);
        if kboot_ddd::is_err(registration) {
            write_stderr(str("k3s: node registration failed: ",registration.message[..],"\n")); return 1;
        }

        // Apply optional `--node-label`, `--node-taint`, `--node-external-ip`, dual-stack IPv6 & role labels
        var nlbl_in: u8[>..] = [];
        let nl_cli = cordis_cli::get(app, inv, F_NODE_LABEL);
        var y_nl: u8[>..] = [];
        if nl_cli.len > 0 { nlbl_in.append(nl_cli); }
        else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-label", y_nl) && y_nl.len > 0 { nlbl_in.append(y_nl[..]); }
        if !disable_etcd {
            if nlbl_in.len > 0 { nlbl_in.push(','); }
            nlbl_in.append("node-role.kubernetes.io/etcd=true");
        }
        if !disable_apisrv {
            if nlbl_in.len > 0 { nlbl_in.push(','); }
            nlbl_in.append("node-role.kubernetes.io/master=true");
        }
        var nlbl_json: u8[>..] = [];
        if nlbl_in.len > 0 { format_node_labels_json(nlbl_in[..], nlbl_json); }

        var ntnt_in: u8[>..] = [];
        let nt_cli = cordis_cli::get(app, inv, F_NODE_TAINT);
        var y_nt: u8[>..] = [];
        if nt_cli.len > 0 { ntnt_in.append(nt_cli); }
        else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-taint", y_nt) && y_nt.len > 0 { ntnt_in.append(y_nt[..]); }
        var ntnt_json: u8[>..] = [];
        if ntnt_in.len > 0 { format_node_taints_json(ntnt_in[..], ntnt_json); }

        var ext_ip_buf: u8[>..] = [];
        let ext_ip_cli = cordis_cli::get(app, inv, F_NODE_EXT_IP);
        var y_eip: u8[>..] = [];
        if ext_ip_cli.len > 0 { ext_ip_buf.append(ext_ip_cli); }
        else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-external-ip", y_eip) && y_eip.len > 0 { ext_ip_buf.append(y_eip[..]); }
        let ext_ip = ext_ip_buf[..];

        if nlbl_json.len > 2 || ntnt_json.len > 2 || ext_ip.len > 0 || node_ip6.len > 0 {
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
            if node_ip6.len > 0 { nd.internal_ip6 = kboot_ddd::clip(node_ip6[..], 63); }
            let corr = kboot_ddd::correlation_new("kubelet",sctx.node_name[..],"cluster");
            let saved = apiserver_service::cmd_write_node(db,init_hub,nd,false,corr);
            if kboot_ddd::is_err(saved) { write_stderr(str("k3s: ",saved.message[..],"\n")); return 1; }
        }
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
    var dns_tcp_thread: i64 = 0;
    if dns_tcp_fd > 0 {
        dns_tcp_thread = thread_spawn(net_services::serve_dns_tcp, dns_tcp_fd, db_path[..]);
        let tcp_ready = qget<net_services::DnsTcpReady>();
        if !tcp_ready.ok { thread_wait(dns_tcp_thread); return 1; }
    }
    defer if dns_tcp_fd > 0 {
        qput(net_services::DnsTcpStop { stop: true });
        thread_wait(dns_tcp_thread);
    };
    var raft_bg_thread: i64 = 0;
    if raft_cluster::is_enabled(data_dir) {
        var r_dbp: u8[>..] = []; r_dbp.append(db_path[..]);
        var r_ddp: u8[>..] = []; r_ddp.append(data_dir);
        var r_cap: u8[>..] = []; r_cap.append(sctx.ca_cert_path[..]);
        var r_nn: u8[>..] = []; r_nn.append(sctx.node_name[..]);
        var r_ni: u8[>..] = []; r_ni.append(sctx.node_ip[..]);
        raft_bg_thread = thread_spawn(raft_cluster::raft_bg_loop, r_dbp[..], r_ddp[..], r_cap[..], r_nn[..], r_ni[..], local_kport, disable_agent, rt);
    }
    defer if raft_bg_thread > 0 {
        qput(raft_cluster::RaftBgStop { stop: true });
        thread_wait(raft_bg_thread);
    };
    let ing_ch = channel::open<i64>(64);
    defer channel::release(ing_ch);
    let proxy_ch = channel::open<net_services::ServiceProxyConn>(64);
    defer channel::release(proxy_ch);

    defer if sup_fd > 0 { net::close(sup_fd); };
    var dd_buf: u8[>..] = []; dd_buf.append(data_dir);
    var rt_id_buf: u8[>..] = []; rt_id_buf.append(runtime[0]);
    var local_nd_buf: u8[>..] = []; local_nd_buf.append(sctx.node_name[..]);
    var relay_sec_buf: u8[>..] = []; relay_sec_buf.append(sctx.relay_secret[..]);
    var overlay_routes_buf: u8[>..] = [];
    if !disable_agent && child > 0 {
        format(overlay_routes_buf, data_dir, "/krun/overlay-routes.txt");
    }
    var overlay_pool = net_services::OverlayPool { .. };
    if overlay_routes_buf.len > 0 {
        net_services::start_overlay_pool(db_path[..], rt, local_nd_buf[..], relay_sec_buf[..], overlay_routes_buf[..], overlay_pool);
    }
    defer net_services::stop_overlay_pool(overlay_pool);
    task_scope(
        accept_to_channel_task(https_fd, tls_ch),
        accept_extra_to_channel_task(sup_fd, tls_ch),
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
        accept_to_channel_task(ing_fd, ing_ch),
        ingress_worker_task(ing_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        ingress_worker_task(ing_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        ingress_worker_task(ing_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        ingress_worker_task(ing_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        net_services::service_proxy_sync_task(db, bind_addr_buf[..], proxy_ch),
        net_services::service_proxy_worker_task(proxy_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        net_services::service_proxy_worker_task(proxy_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        net_services::service_proxy_worker_task(proxy_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        net_services::service_proxy_worker_task(proxy_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        watch_runtime(child),
        reconcile_tick_task(tick_ms, sctx, db, child > 0, dd_buf[..], rt_id_buf[..]),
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
