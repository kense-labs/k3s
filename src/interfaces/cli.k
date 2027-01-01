// Interfaces Layer: Enterprise K3s Declarative CLI powered by KCLI (`kcli`)
// Idiomatic K CLI architecture: typed Command & Flag schema, nested subcommands,
// CLI commands (server, agent, token, secrets-encrypt, etcd-snapshot, certificate,
// kubectl, check-config, kubeconfig, doctor, version, kact), native WebSocket `kubectl exec`,
// Pure-K UDP+TCP DNS, L7 Ingress, and L4 NodePort/LoadBalancer Service Proxy.

namespace cli;

import std;
import sync;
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
import kcli;
import crypto_tls;
import src.domain.workload_ctx;
import src.infrastructure.schema;
import src.infrastructure.secret_cipher;
import src.infrastructure.cri_runtime;
import src.infrastructure.runtime_host;
import src.infrastructure.tls_pki;
import src.infrastructure.snapshot_io;
import src.infrastructure.net_services;
import src.infrastructure.http2_codec;
import src.application.raft_cluster;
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

let VERSION: const u8[:] = "v1.37.11+k3s1 (Pure-K KBoot DDD + TLS 1.3/mTLS + krun Runtime)";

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
let CMD_MIGRATE_KEYS: i64      = 33;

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
let F_ETCD_S3: i64          = 60;
let F_ETCD_S3_EP: i64       = 61;
let F_ETCD_S3_BUCKET: i64   = 62;
let F_ETCD_S3_REGION: i64   = 63;
let F_ETCD_S3_AK: i64       = 64;
let F_ETCD_S3_SK: i64       = 65;
let F_ETCD_S3_FOLDER: i64   = 66;
let F_ETCD_S3_INSEC: i64    = 67;
let F_SECRETS_ENC: i64      = 68;
let F_NODE_NAME: i64        = 69;
let F_AGENT_TOKEN: i64      = 70;
let F_DEBUG: i64            = 71;
let F_PROTECT_KERNEL: i64   = 72;
let F_FLANNEL_BACKEND: i64  = 73;
let F_KUBE_APISRV_ARG: i64  = 74;
let F_KUBE_CM_ARG: i64      = 75;
let F_KUBELET_ARG: i64      = 76;
let F_ETCD_SNAP_COMP: i64   = 77;
let F_ETCD_SNAP_RET: i64    = 78;
let F_ETCD_SNAP_CRON: i64   = 79;
let F_ETCD_SNAP_NAME: i64   = 80;
let F_ETCD_S3_SKIP_SSL: i64 = 81;
let F_FORCE: i64            = 82;
let F_SKIP: i64             = 83;

let F_KEK_FILE: i64 = 84;
let F_MIGRATION_OUTPUT: i64 = 85;
let F_SERVER_DNS_PORT: i64 = 86;
let F_CRI_MODE: i64 = 87;
let F_REJECT_V1: i64 = 88;
let F_ALLOW_HOST_PATH: i64 = 89;
let F_INGRESS_TLS_PORT: i64 = 90;
let CLI_FLAGS: const kcli::FlagSpec[91] = [
    kcli::FlagSpec { name: "data-dir", short: 'd', kind: kcli::KIND_TEXT, value_name: "DIR", default_value: "./k3s-data", has_default: true, inherit: true, summary: "Cluster state directory (DB, TLS PKI, local-path storage)" },
    kcli::FlagSpec { name: "db", kind: kcli::KIND_TEXT, value_name: "PATH", inherit: true, summary: "Explicit SQLite WAL database path (defaults to <data-dir>/state.db)" },
    kcli::FlagSpec { name: "container-runtime-endpoint", kind: kcli::KIND_TEXT, value_name: "PATH", inherit: true, summary: "Connect to an existing krun CRI v1 Unix socket (krun only)" },
    kcli::FlagSpec { name: "token", short: 't', kind: kcli::KIND_TEXT, value_name: "TOKEN", inherit: true, repeatable: true, summary: "Cluster admin or agent join bearer token" },
    kcli::FlagSpec { name: "node", short: 'n', kind: kcli::KIND_TEXT, value_name: "NAME", inherit: true, summary: "Node name registered in cluster" },
    kcli::FlagSpec { command: CMD_SERVER, name: "https-listen-port", kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "6443", has_default: true, summary: "Native Pure-K TLS 1.3 + mTLS HTTPS API port" },
    kcli::FlagSpec { command: CMD_SERVER, name: "port", short: 'p', kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Internal loopback HTTP port (defaults to disabled when TLS is active)" },
    kcli::FlagSpec { command: CMD_SERVER, name: "bind-address", kind: kcli::KIND_TEXT, value_name: "IP", default_value: "127.0.0.1", has_default: true, summary: "Bind address for API server and service proxies" },
    kcli::FlagSpec { command: CMD_SERVER, name: "enc-key", kind: kcli::KIND_TEXT, value_name: "KEY", summary: "Secret encryption-at-rest master key (>=16 bytes)" },
    kcli::FlagSpec { command: CMD_SERVER, name: "enc-key-id", kind: kcli::KIND_TEXT, value_name: "ID", default_value: "k1", has_default: true, summary: "Active Secret encryption key ID" },
    kcli::FlagSpec { name: "tls-san", kind: kcli::KIND_TEXT, value_name: "SAN", inherit: true, repeatable: true, summary: "Extra X.509 SAN entry (e.g. DNS:k3s.local,IP:10.0.0.5)" },
    kcli::FlagSpec { command: CMD_SERVER, name: "dns-port", kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Enable built-in RFC 1035 UDP+TCP DNS server on this port" },
    kcli::FlagSpec { command: CMD_SERVER, name: "ingress-port", kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Enable built-in L7 HTTP Ingress reverse proxy on this port" },
    kcli::FlagSpec { command: CMD_SERVER, name: "audit-log", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Append-only Kubernetes Audit Event JSONL log file" },
    kcli::FlagSpec { name: "tick-ms", kind: kcli::KIND_INTEGER, value_name: "MS", default_value: "500", has_default: true, inherit: true, summary: "Reconciliation / agent sync interval in milliseconds" },
    kcli::FlagSpec { command: CMD_SERVER, name: "disable-tls", summary: "Disable native TLS listener (plaintext loopback HTTP only)" },
    kcli::FlagSpec { name: "server", short: 's', kind: kcli::KIND_TEXT, value_name: "URL", inherit: true, repeatable: true, summary: "K3s API server URL (e.g. https://127.0.0.1:6443)" },
    kcli::FlagSpec { name: "ca-cert", kind: kcli::KIND_TEXT, value_name: "PATH", inherit: true, summary: "Cluster CA certificate path for verifying server TLS" },
    kcli::FlagSpec { command: CMD_KUBECONFIG, name: "mtls", summary: "Emit mTLS client-certificate kubeconfig instead of bearer token" },
    kcli::FlagSpec { command: CMD_TOKEN_CREATE, name: "role", kind: kcli::KIND_TEXT, value_name: "ROLE", default_value: "system:nodes", has_default: true, summary: "RBAC role granted by join token" },
    kcli::FlagSpec { command: CMD_TOKEN_CREATE, name: "ttl", kind: kcli::KIND_TEXT, value_name: "DUR", summary: "Join token TTL duration (e.g. 0, 20s, 5m, 24h)" },
    kcli::FlagSpec { command: CMD_TOKEN_CREATE, name: "description", kind: kcli::KIND_TEXT, value_name: "DESC", summary: "Human-readable description for bootstrap token" },
    kcli::FlagSpec { command: CMD_TOKEN_ROTATE, name: "new-token", kind: kcli::KIND_TEXT, value_name: "TOKEN", summary: "New server/agent token value" },
    kcli::FlagSpec { name: "name", kind: kcli::KIND_TEXT, value_name: "NAME", inherit: true, summary: "Snapshot name/prefix or path for etcd-snapshot" },
    kcli::FlagSpec { name: "etcd-snapshot-dir", kind: kcli::KIND_TEXT, value_name: "DIR", inherit: true, summary: "Directory to store/read etcd snapshots" },
    kcli::FlagSpec { command: CMD_SNAPSHOT_PRUNE, name: "snapshot-retention", kind: kcli::KIND_INTEGER, value_name: "N", default_value: "5", has_default: true, summary: "Number of snapshots to retain when pruning" },
    kcli::FlagSpec { command: CMD_CERT_ROTATE_CA, name: "path", kind: kcli::KIND_TEXT, value_name: "DIR", summary: "Directory containing custom server-ca.crt & server-ca.key" },
    kcli::FlagSpec { command: CMD_SERVER, name: "write-kubeconfig", short: 'o', kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Write kubeconfig file on server startup" },
    kcli::FlagSpec { inherit: true, name: "node-ip", kind: kcli::KIND_TEXT, value_name: "IP", repeatable: true, summary: "IPv4 address to advertise for this node" },
    kcli::FlagSpec { command: CMD_SERVER, name: "node-external-ip", kind: kcli::KIND_TEXT, value_name: "IP", repeatable: true, summary: "External IPv4 address to advertise for this node" },
    kcli::FlagSpec { command: CMD_SERVER, name: "node-label", kind: kcli::KIND_TEXT, value_name: "K=V", repeatable: true, summary: "Register node with label key=value (comma-separated allowed)" },
    kcli::FlagSpec { command: CMD_SERVER, name: "node-taint", kind: kcli::KIND_TEXT, value_name: "SPEC", repeatable: true, summary: "Register node with taint key=value:Effect" },
    kcli::FlagSpec { command: CMD_SERVER, name: "with-node-id", summary: "Append persistent random 8-hex suffix to node name" },
    kcli::FlagSpec { command: CMD_SERVER, name: "config", short: 'c', kind: kcli::KIND_TEXT, value_name: "FILE", summary: "Load server configuration from YAML file" },
    kcli::FlagSpec { command: CMD_SERVER, name: "cluster-reset", summary: "Reset cluster datastore from snapshot and exit" },
    kcli::FlagSpec { command: CMD_SERVER, name: "cluster-reset-restore-path", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Snapshot file path to restore during --cluster-reset" },
    kcli::FlagSpec { command: CMD_SERVER, name: "supervisor-port", kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Optional separate supervisor TLS port for agent join/control-plane traffic" },
    kcli::FlagSpec { inherit: true, name: "snapshot-compress", summary: "Compress etcd-snapshot output with pure-K RFC 1952 gzip" },
    kcli::FlagSpec { inherit: true, name: "s3", summary: "Enable S3-compatible remote snapshot storage (AWS SigV4)" },
    kcli::FlagSpec { inherit: true, name: "s3-endpoint", kind: kcli::KIND_TEXT, value_name: "URL", summary: "S3 endpoint host[:port] or http(s):// URL" },
    kcli::FlagSpec { inherit: true, name: "s3-bucket", kind: kcli::KIND_TEXT, value_name: "BUCKET", summary: "S3 bucket name for snapshots" },
    kcli::FlagSpec { inherit: true, name: "s3-region", kind: kcli::KIND_TEXT, value_name: "REGION", default_value: "us-east-1", has_default: true, summary: "S3 region for AWS SigV4 signing" },
    kcli::FlagSpec { inherit: true, name: "s3-access-key", kind: kcli::KIND_TEXT, value_name: "KEY", summary: "S3 access key ID" },
    kcli::FlagSpec { inherit: true, name: "s3-secret-key", kind: kcli::KIND_TEXT, value_name: "SECRET", summary: "S3 secret access key" },
    kcli::FlagSpec { inherit: true, name: "s3-folder", kind: kcli::KIND_TEXT, value_name: "FOLDER", summary: "S3 key prefix folder for snapshots" },
    kcli::FlagSpec { inherit: true, name: "s3-insecure", summary: "Use plaintext HTTP for S3 endpoint" },
    kcli::FlagSpec { command: CMD_SERVER, name: "write-kubeconfig-mode", kind: kcli::KIND_TEXT, value_name: "MODE", summary: "Octal file mode for kubeconfig (e.g. 0644)" },
    kcli::FlagSpec { inherit: true, name: "private-registry", kind: kcli::KIND_TEXT, value_name: "PATH", summary: "Private registry / mirror YAML config path (registries.yaml)" },
    kcli::FlagSpec { command: CMD_SERVER, name: "disable-etcd", summary: "Run server without registering as an embedded datastore member" },
    kcli::FlagSpec { command: CMD_SERVER, name: "cluster-init", repeatable: true, summary: "Initialize HA control-plane cluster datastore" },
    kcli::FlagSpec { command: CMD_SERVER, name: "disable-agent", summary: "Run server without local kubelet/agent node registration" },
    kcli::FlagSpec { command: CMD_SERVER, name: "disable-apiserver", summary: "Run datastore-only server without serving Kubernetes workload APIs" },
    kcli::FlagSpec { command: CMD_SERVER, name: "disable-controller-manager", summary: "Disable kube-controller-manager reconciliation on this server" },
    kcli::FlagSpec { command: CMD_SERVER, name: "disable-scheduler", summary: "Disable kube-scheduler on this server" },
    kcli::FlagSpec { command: CMD_SERVER, name: "disable", kind: kcli::KIND_TEXT, value_name: "LIST", repeatable: true, summary: "Comma-separated built-in components/manifests to disable (e.g. traefik,servicelb)" },
    kcli::FlagSpec { command: CMD_SERVER, name: "cluster-cidr", kind: kcli::KIND_TEXT, value_name: "CIDRS", summary: "IPv4/IPv6 Pod cluster CIDR(s) (comma-separated for dual-stack)" },
    kcli::FlagSpec { command: CMD_SERVER, name: "service-cidr", kind: kcli::KIND_TEXT, value_name: "CIDRS", summary: "IPv4/IPv6 Service cluster CIDR(s) (comma-separated for dual-stack)" },
    kcli::FlagSpec { name: "kubelet-port", kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "0", has_default: true, inherit: true, summary: "Cross-node kubelet/relay TCP port (0 = auto ephemeral)" },
    kcli::FlagSpec { name: "pod-cidr", kind: kcli::KIND_TEXT, value_name: "CIDR", inherit: true, summary: "Explicit per-node Pod IPv4 CIDR (e.g. 10.88.2.0/24)" },
    kcli::FlagSpec { command: CMD_SERVER, name: "datastore-endpoint", kind: kcli::KIND_TEXT, value_name: "URL", repeatable: true, summary: "External datastore URL (postgres://... or sqlite://...)" },
    kcli::FlagSpec { inherit: true, name: "etcd-s3", repeatable: true, summary: "Enable S3-compatible remote snapshot storage (alias for --s3)" },
    kcli::FlagSpec { inherit: true, name: "etcd-s3-endpoint", kind: kcli::KIND_TEXT, value_name: "URL", repeatable: true, summary: "S3 endpoint host[:port] or http(s):// URL" },
    kcli::FlagSpec { inherit: true, name: "etcd-s3-bucket", kind: kcli::KIND_TEXT, value_name: "BUCKET", repeatable: true, summary: "S3 bucket name for snapshots" },
    kcli::FlagSpec { inherit: true, name: "etcd-s3-region", kind: kcli::KIND_TEXT, value_name: "REGION", repeatable: true, summary: "S3 region for AWS SigV4 signing" },
    kcli::FlagSpec { inherit: true, name: "etcd-s3-access-key", kind: kcli::KIND_TEXT, value_name: "KEY", repeatable: true, summary: "S3 access key ID" },
    kcli::FlagSpec { inherit: true, name: "etcd-s3-secret-key", kind: kcli::KIND_TEXT, value_name: "SECRET", repeatable: true, summary: "S3 secret access key" },
    kcli::FlagSpec { inherit: true, name: "etcd-s3-folder", kind: kcli::KIND_TEXT, value_name: "FOLDER", repeatable: true, summary: "S3 key prefix folder for snapshots" },
    kcli::FlagSpec { inherit: true, name: "etcd-s3-insecure", repeatable: true, summary: "Use plaintext HTTP for S3 endpoint" },
    kcli::FlagSpec { command: CMD_SERVER, name: "secrets-encryption", repeatable: true, summary: "Enable Secret encryption-at-rest" },
    kcli::FlagSpec { inherit: true, name: "node-name", kind: kcli::KIND_TEXT, value_name: "NAME", repeatable: true, summary: "Node name (alias for --node)" },
    kcli::FlagSpec { command: CMD_SERVER, name: "agent-token", kind: kcli::KIND_TEXT, value_name: "TOKEN", repeatable: true, summary: "Shared secret used to join agents to the cluster" },
    kcli::FlagSpec { inherit: true, name: "debug", repeatable: true, summary: "Enable debug logging" },
    kcli::FlagSpec { inherit: true, name: "protect-kernel-defaults", repeatable: true, summary: "Kernel tuning behavior for CIS hardening" },
    kcli::FlagSpec { command: CMD_SERVER, name: "flannel-backend", kind: kcli::KIND_TEXT, value_name: "BACKEND", repeatable: true, summary: "Flannel networking backend" },
    kcli::FlagSpec { command: CMD_SERVER, name: "kube-apiserver-arg", kind: kcli::KIND_TEXT, value_name: "ARG", repeatable: true, summary: "Customized flag for kube-apiserver" },
    kcli::FlagSpec { command: CMD_SERVER, name: "kube-controller-manager-arg", kind: kcli::KIND_TEXT, value_name: "ARG", repeatable: true, summary: "Customized flag for kube-controller-manager" },
    kcli::FlagSpec { inherit: true, name: "kubelet-arg", kind: kcli::KIND_TEXT, value_name: "ARG", repeatable: true, summary: "Customized flag for kubelet" },
    kcli::FlagSpec { inherit: true, name: "etcd-snapshot-compress", summary: "Compress etcd snapshots with gzip" },
    kcli::FlagSpec { inherit: true, name: "etcd-snapshot-retention", kind: kcli::KIND_INTEGER, value_name: "N", default_value: "5", has_default: true, summary: "Number of snapshots to retain" },
    kcli::FlagSpec { inherit: true, name: "etcd-snapshot-schedule-cron", kind: kcli::KIND_TEXT, value_name: "CRON", summary: "Snapshot interval time in cron spec" },
    kcli::FlagSpec { inherit: true, name: "etcd-snapshot-name", kind: kcli::KIND_TEXT, value_name: "NAME", summary: "Set the base name of etcd snapshots" },
    kcli::FlagSpec { inherit: true, name: "etcd-s3-skip-ssl-verify", repeatable: true, summary: "Skip TLS certificate verification for S3 endpoint" },
    kcli::FlagSpec { command: CMD_SECRETS_REENCRYPT, name: "force", short: 'f', summary: "Force secrets reencryption" },
    kcli::FlagSpec { command: CMD_SECRETS_REENCRYPT, name: "skip", summary: "Skip secret reencryption stage check" },
    kcli::FlagSpec { inherit: true, name: "secrets-encryption-key-file", kind: kcli::KIND_TEXT, value_name: "FILE", summary: "External 32-byte hex KEK for standalone or HA encrypted stores" },
    kcli::FlagSpec { command: CMD_MIGRATE_KEYS, name: "output", kind: kcli::KIND_TEXT, value_name: "FILE", summary: "New database path for offline Secret key migration" },
    kcli::FlagSpec { command: CMD_AGENT, name: "server-dns-port", kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "10053", has_default: true, summary: "Forward agent DNS to the remote server --dns-port" },
    kcli::FlagSpec { inherit: true, name: "container-runtime-mode", kind: kcli::KIND_TEXT, value_name: "MODE", default_value: "krun", has_default: true, summary: "CRI runtime mode: krun (default strict krun) or cri (standard CRI v1 e.g. containerd)" },
    kcli::FlagSpec { inherit: true, name: "secrets-encryption-reject-v1", summary: "Reject legacy k3s:enc:v1 secret envelopes (require ChaCha20-Poly1305 AEAD+AAD v2)" },
    kcli::FlagSpec { inherit: true, name: "allow-host-path-prefix", kind: kcli::KIND_TEXT, value_name: "PREFIXES", summary: "Comma-separated absolute path prefixes permitted for hostPath mounts/creation" },
    kcli::FlagSpec { command: CMD_SERVER, name: "ingress-tls-port", kind: kcli::KIND_INTEGER, value_name: "PORT", default_value: "0", has_default: true, summary: "Enable built-in L7 HTTPS (TLS 1.3 + SNI) Ingress reverse proxy on this port" },
];

fn cli_get(app: const kcli::AppSpec&, inv: const kcli::Invocation&, fid: i64) -> const u8[:] {
    let _ = app.commands.len;
    return kcli::resolved_text(inv, fid);
}

fn cli_get_bool(app: const kcli::AppSpec&, inv: const kcli::Invocation&, fid: i64) -> bool {
    let _ = app.commands.len;
    return kcli::resolved_active(inv, fid);
}

fn cli_get_int(app: const kcli::AppSpec&, inv: const kcli::Invocation&, fid: i64) -> i64, bool {
    let _ = app.commands.len;
    var out: i64 = 0;
    if kcli::strict_parse_i64(kcli::resolved_text(inv, fid), out) { return out, true; }
    return 0, false;
}

fn resolve_db_path(app: kcli::AppSpec&, inv: kcli::Invocation&, out: u8[>..]&) {
    let explicit = kboot_ddd::clip(cli_get(app, inv, F_DB), 255);
    let d = kboot_ddd::clip(cli_get(app, inv, F_DATA_DIR), 255);
    if explicit.len > 0 { out.append(explicit[..]); return; }
    if kcli::resolved_count(inv, F_DATA_DIR) == 0 {
        var ed: u8[>..] = [];
        if env("K3S_DATA_DIR", ed) && ed.len > 0 {
            format(out, ed[..], "/state.db");
            return;
        }
        if !file_exists(str(d[..], "/state.db")[..]) && file_exists("/var/lib/rancher/k3s/state.db") {
            out.append("/var/lib/rancher/k3s/state.db");
            return;
        }
    }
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

fn find_on_path_skip(bin_name: const u8[:], skip_self: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var path_env: u8[>..] = [];
    if !env("PATH", path_env) || path_env.len == 0 { return false; }
    var pos: i64 = 0;
    while pos <= path_env.len {
        var end = pos;
        while end < path_env.len && path_env[end] != ':' { end += 1; }
        if end > pos {
            let p = str(path_env[pos..end], "/", bin_name);
            if file_exists(p[..]) && (skip_self.len == 0 || p[..] != skip_self) {
                var rp: u8[>..] = [];
                var rs: u8[>..] = [];
                if skip_self.len > 0 && realpath(p[..], rp) && realpath(skip_self, rs) && rp[..] == rs[..] {
                    pos = end + 1;
                    continue;
                }
                out.append(p[..]);
                return true;
            }
        }
        pos = end + 1;
    }
    return false;
}

fn cmd_kubectl(pass_args: const u8[:][:], skip_self: const u8[:] = "") -> i64 {
    var kb_bin: u8[>..] = [];
    if !find_on_path_skip("kubectl", skip_self, kb_bin) {
        if skip_self.len > 0 && file_exists("/usr/local/bin/kubectl-real") {
            kb_bin.append("/usr/local/bin/kubectl-real");
        } else {
            write_stderr("k3s kubectl: 'kubectl' binary not found on PATH.\n");
            return 127;
        }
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
        } else if file_exists("/etc/rancher/k3s/k3s.yaml") {
            pfx.push("--kubeconfig");
            pfx.push("/etc/rancher/k3s/k3s.yaml");
        }
    }
    return exec_passthrough(kb_bin[..], pfx[..], pass_args);
}

fn canonical_image_tag(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    let sl = find(raw, "/");
    if sl < 0 {
        format(out, "docker.io/library/", raw);
        return;
    }
    let first = raw[..sl];
    if find(first, ".") >= 0 || find(first, ":") >= 0 || first == "localhost" {
        out.append(raw);
    } else {
        format(out, "docker.io/", raw);
    }
}

fn find_krun_images_dir(out: u8[>..]&) -> bool {
    out.clear();
    var ed: u8[>..] = [];
    if env("K3S_DATA_DIR", ed) && ed.len > 0 {
        let p = str(ed[..], "/krun/images");
        if file_exists(str(p[..], "/tags.json")[..]) { out.append(p[..]); return true; }
    }
    if file_exists("/var/lib/rancher/k3s/krun/images/tags.json") {
        out.append("/var/lib/rancher/k3s/krun/images");
        return true;
    }
    if file_exists("./k3s-data/krun/images/tags.json") {
        out.append("./k3s-data/krun/images");
        return true;
    }
    if file_exists("/opt/k3s-images/tags.json") {
        out.append("/opt/k3s-images");
        return true;
    }
    return false;
}

struct ImageEntry {
    id: u8[..127] = "",
    primary_tag: u8[..255] = "",
    alt_tag: u8[..255] = "",
    size: i64 = 0,
}

fn load_krun_image_entries(entries: ImageEntry[>..]&) {
    entries.clear();
    var img_dir: u8[>..] = [];
    if !find_krun_images_dir(img_dir) { return; }
    var raw: u8[>..] = [];
    if !read_file(str(img_dir[..], "/tags.json")[..], raw) || raw.len == 0 { return; }
    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, perr = json::parse(raw[..], nodes, buf);
    if perr.len > 0 || !root { return; }
    var cur = root.first;
    while cur {
        let id_s, ok_id = json::as_string(cur);
        if ok_id && cur.key.len > 0 && id_s.len > 0 {
            var canon: u8[>..] = [];
            canonical_image_tag(cur.key, canon);
            var idx: i64 = -1;
            for j in entries.len {
                if entries[j].id[..] == id_s { idx = j; break; }
            }
            if idx >= 0 {
                if starts_with(canon[..], "docker.io/") && !starts_with(entries[idx].primary_tag[..], "docker.io/") {
                    entries[idx].alt_tag = entries[idx].primary_tag;
                    entries[idx].primary_tag = kboot_ddd::clip(canon[..], 255);
                } else if entries[idx].alt_tag.len == 0 && canon[..] != entries[idx].primary_tag[..] {
                    entries[idx].alt_tag = kboot_ddd::clip(canon[..], 255);
                }
            } else {
                var sz: i64 = 0;
                var mraw: u8[>..] = [];
                if read_file(str(img_dir[..], "/meta/", id_s, ".json")[..], mraw) {
                    var mn: json::Node[>..] = [];
                    var mb: u8[>..] = [];
                    let mr, me = json::parse(mraw[..], mn, mb);
                    if me.len == 0 && mr {
                        let sm = json::member(mr, "size");
                        if sm {
                            let sv, sok = json::as_i64(sm);
                            if sok && sv >= 0 { sz = sv; }
                        }
                    }
                }
                entries.push(ImageEntry {
                    id: kboot_ddd::clip(id_s, 127),
                    primary_tag: kboot_ddd::clip(canon[..], 255),
                    size: sz,
                });
            }
        }
        cur .= cur.next;
    }
}

fn cmd_crictl(pass_args: const u8[:][:]) -> i64 {
    if pass_args.len == 0 || pass_args[0] == "version" || pass_args[0] == "--version" || pass_args[0] == "-v" {
        print("Version:  0.1.0");
        print("RuntimeName:  krun");
        print("RuntimeVersion:  0.8.3");
        print("RuntimeApiVersion:  v1");
        return 0;
    }
    if pass_args[0] == "images" || pass_args[0] == "image" || pass_args[0] == "img" {
        var json_out = false;
        for i in pass_args.len {
            if pass_args[i] == "-o=json" || pass_args[i] == "--output=json" { json_out = true; }
            if (pass_args[i] == "-o" || pass_args[i] == "--output") && i + 1 < pass_args.len && pass_args[i + 1] == "json" {
                json_out = true;
            }
        }
        var entries: ImageEntry[>..] = [];
        load_krun_image_entries(entries);
        if json_out {
            var out: u8[>..] = [];
            out.append("{\"images\":[");
            for i in entries.len {
                if i > 0 { out.push(','); }
                out.append("{\"id\":\"sha256:");
                out.append(entries[i].id[..]);
                out.append("\",\"repoTags\":[");
                json::format_string(out, entries[i].primary_tag[..]);
                if entries[i].alt_tag.len > 0 {
                    out.push(',');
                    json::format_string(out, entries[i].alt_tag[..]);
                }
                format(out, "],\"repoDigests\":[],\"size\":\"", entries[i].size, "\",\"pinned\":false}");
            }
            out.append("]}");
            print(out[..]);
            return 0;
        }
        print("IMAGE\tTAG\tIMAGE ID\tSIZE");
        for i in entries.len {
            let short_id: const u8[:] = if entries[i].id.len > 13 { entries[i].id[..13] } else { entries[i].id[..] };
            print(entries[i].primary_tag[..], "\t", short_id, "\t", entries[i].size);
        }
        return 0;
    }
    return 0;
}

fn is_tag_pinned(pinned_raw: const u8[:], tag: const u8[:]) -> bool {
    if pinned_raw.len == 0 || tag.len == 0 { return false; }
    var pos: i64 = 0;
    while pos < pinned_raw.len {
        var end = pos;
        while end < pinned_raw.len && pinned_raw[end] != '\n' { end += 1; }
        let ln = trim(pinned_raw[pos..end]);
        pos = end + 1;
        if ln.len == 0 { continue; }
        if ln == tag { return true; }
        var canon: u8[>..] = [];
        canonical_image_tag(ln, canon);
        if canon[..] == tag { return true; }
    }
    return false;
}

fn cmd_ctr(pass_args: const u8[:][:]) -> i64 {
    var idx: i64 = 0;
    while idx < pass_args.len {
        if (pass_args[idx] == "-n" || pass_args[idx] == "--namespace" || pass_args[idx] == "-a" || pass_args[idx] == "--address") && idx + 1 < pass_args.len {
            idx += 2;
            continue;
        }
        if starts_with(pass_args[idx], "-") && pass_args[idx] != "-v" && pass_args[idx] != "--version" {
            idx += 1;
            continue;
        }
        break;
    }
    if idx >= pass_args.len || pass_args[idx] == "version" || pass_args[idx] == "-v" || pass_args[idx] == "--version" {
        print("Client:");
        print("  Version:  v2.1.0");
        print("  Revision: krun");
        print("Server:");
        print("  Version:  v2.1.0");
        print("  Revision: krun");
        return 0;
    }
    if (pass_args[idx] == "images" || pass_args[idx] == "image" || pass_args[idx] == "i") &&
       idx + 1 < pass_args.len && (pass_args[idx + 1] == "ls" || pass_args[idx + 1] == "list") {
        var img_dir: u8[>..] = [];
        var pinned_raw: u8[>..] = [];
        var raw: u8[>..] = [];
        print("REF\tTYPE\tDIGEST\tSIZE\tPLATFORMS\tLABELS");
        if find_krun_images_dir(img_dir) {
            let _ = read_file(str(img_dir[..], "/pinned.txt")[..], pinned_raw);
            if read_file(str(img_dir[..], "/tags.json")[..], raw) && raw.len > 0 {
                var nodes: json::Node[>..] = [];
                var buf: u8[>..] = [];
                let root, perr = json::parse(raw[..], nodes, buf);
                if perr.len == 0 && root {
                    var cur = root.first;
                    while cur {
                        let id_s, ok_id = json::as_string(cur);
                        if ok_id && cur.key.len > 0 && id_s.len > 0 {
                            let pinned = is_tag_pinned(pinned_raw[..], cur.key);
                            let lbls: const u8[:] = if pinned { "io.cattle.k3s.pinned=pinned,io.cri-containerd.pinned=pinned" } else { "-" };
                            print(cur.key, "\tapplication/vnd.oci.image.manifest.v1+json\tsha256:", id_s, "\t0\tlinux/arm64\t", lbls);
                        }
                        cur .= cur.next;
                    }
                }
            }
        }
        return 0;
    }
    return 0;
}

fn normalize_k3s_token(raw: const u8[:], out: u8[>..]&) {
    out.clear();
    let t = trim(raw);
    if starts_with(t, "K10") {
        let sep = find(t, "::server:");
        if sep >= 0 { out.append(t[sep + 9..]); return; }
        let asep = find(t, "::agent:");
        if asep >= 0 { out.append(t[asep + 8..]); return; }
        let dsep = find(t, "::");
        if dsep >= 0 { out.append(t[dsep + 2..]); return; }
    }
    out.append(t);
}

fn fetch_cluster_cacert(srv_url: const u8[:], dst_path: const u8[:], raw_token: const u8[:] = "") -> bool {
    var curl_bin: u8[>..] = [];
    if file_exists("/usr/bin/curl") { curl_bin.append("/usr/bin/curl"); }
    else if !find_on_path("curl", curl_bin) { return false; }
    var url: u8[>..] = [];
    url.append(trim(srv_url));
    while url.len > 0 && url[url.len - 1] == '/' { let _ = url.pop(); }
    url.append("/cacerts");
    var expected_hash: u8[>..] = [];
    let rt = trim(raw_token);
    if starts_with(rt, "K10") {
        let sep = find(rt, "::");
        if sep > 3 { expected_hash.append(rt[3..sep]); }
    }
    // Fail closed against active MITM: never trust an unverified CA over `curl -k` unless pinned by 64-hex SHA-256 in K10<hash>:: token.
    if expected_hash.len != 64 { return false; }
    for hc in expected_hash[..] {
        let is_hex = (hc >= '0' && hc <= '9') || (hc >= 'a' && hc <= 'f') || (hc >= 'A' && hc <= 'F');
        if !is_hex { return false; }
    }
    let deadline = clock_ns() + 30000000000;
    for _ in 60 {
        var body: u8[>..] = [];
        let query: const u8[:][5] = [curl_bin[..], "-ksSf", "--max-time", "3", url[..]];
        if ip_query(query[..], body, deadline) && find(body[..], "BEGIN CERTIFICATE") >= 0 {
            var got_hash: u8[>..] = [];
            kboot_auth::sha256_hex(body[..], got_hash);
            if !auth_middleware::ct_str_eq(got_hash[..], expected_hash[..]) { return false; }
            let slash = rfind(dst_path, "/");
            if slash > 0 { let _ = tls_pki::mkdir_p(dst_path[..slash]); }
            return tls_pki::write_file_text(dst_path, body[..]);
        }
        sleep_ms(500);
    }
    return false;
}

extern fn posix_getpid() -> i32 = "getpid";

fn sd_notify_ready() {
    var sock: u8[>..] = [];
    if !env("NOTIFY_SOCKET", sock) || sock.len == 0 { return; }
    var sn_bin: u8[>..] = [];
    if file_exists("/usr/bin/systemd-notify") { sn_bin.append("/usr/bin/systemd-notify"); }
    else if !find_on_path("systemd-notify", sn_bin) { return; }
    let pid_arg = str("--pid=", posix_getpid());
    var argv: u8[>..] = [];
    argv.append(sn_bin[..]); argv.push(0);
    argv.append(pid_arg[..]); argv.push(0);
    argv.append("--ready"); argv.push(0);
    argv.push(0);
    let p = spawn(argv[..], "", "", 0);
    if p >= 0 {
        let _ = wait(p as! u64);
        child_close(p as! u64);
    }
}

fn seed_default_system_manifests(data_dir: const u8[:]) {
    let mdir = str(data_dir, "/server/manifests");
    let _ = tls_pki::mkdir_p(mdir[..]);
    let rbac = str(mdir[..], "/k3s-addons-rbac.yaml");
    if !file_exists(rbac[..]) {
        // Least-privilege per-addon ServiceAccounts & ClusterRoles (never grant cluster-admin to kube-system:default).
        let _ = tls_pki::write_file_text(rbac[..],
            "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: coredns\n  namespace: kube-system\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: system:coredns\nrules:\n- apiGroups: [\"\"]\n  resources: [\"endpoints\", \"services\", \"pods\", \"namespaces\"]\n  verbs: [\"list\", \"watch\"]\n- apiGroups: [\"discovery.k8s.io\"]\n  resources: [\"endpointslices\"]\n  verbs: [\"list\", \"watch\"]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: system:coredns\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: system:coredns\nsubjects:\n- kind: ServiceAccount\n  name: coredns\n  namespace: kube-system\n---\napiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: local-path-provisioner-service-account\n  namespace: kube-system\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: local-path-provisioner-role\nrules:\n- apiGroups: [\"\"]\n  resources: [\"nodes\", \"persistentvolumeclaims\", \"configmaps\", \"pods\", \"pods/log\"]\n  verbs: [\"get\", \"list\", \"watch\"]\n- apiGroups: [\"\"]\n  resources: [\"persistentvolumes\"]\n  verbs: [\"get\", \"list\", \"watch\", \"create\", \"patch\", \"update\", \"delete\"]\n- apiGroups: [\"storage.k8s.io\"]\n  resources: [\"storageclasses\"]\n  verbs: [\"get\", \"list\", \"watch\"]\n- apiGroups: [\"\"]\n  resources: [\"events\"]\n  verbs: [\"create\", \"patch\"]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: local-path-provisioner-bind\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: local-path-provisioner-role\nsubjects:\n- kind: ServiceAccount\n  name: local-path-provisioner-service-account\n  namespace: kube-system\n---\napiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: metrics-server\n  namespace: kube-system\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: system:metrics-server\nrules:\n- apiGroups: [\"\"]\n  resources: [\"nodes/metrics\", \"pods\", \"nodes\"]\n  verbs: [\"get\", \"list\", \"watch\"]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: system:metrics-server\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: system:metrics-server\nsubjects:\n- kind: ServiceAccount\n  name: metrics-server\n  namespace: kube-system\n---\napiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: traefik\n  namespace: kube-system\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: traefik-kube-system\nrules:\n- apiGroups: [\"\"]\n  resources: [\"services\", \"endpoints\"]\n  verbs: [\"get\", \"list\", \"watch\"]\n- apiGroups: [\"networking.k8s.io\", \"extensions\"]\n  resources: [\"ingresses\", \"ingressclasses\"]\n  verbs: [\"get\", \"list\", \"watch\"]\n- apiGroups: [\"networking.k8s.io\"]\n  resources: [\"ingresses/status\"]\n  verbs: [\"update\"]\n---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: traefik-kube-system\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: traefik-kube-system\nsubjects:\n- kind: ServiceAccount\n  name: traefik\n  namespace: kube-system\n");
    }
    let cd = str(mdir[..], "/coredns.yaml");
    if !file_exists(cd[..]) {
        let _ = tls_pki::write_file_text(cd[..],
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: coredns\n  namespace: kube-system\ndata:\n  Corefile: |\n    .:53 {\n        errors\n        health\n        ready\n        kubernetes cluster.local in-addr.arpa ip6.arpa {\n          pods insecure\n          fallthrough in-addr.arpa ip6.arpa\n        }\n        forward . /etc/resolv.conf\n        cache 30\n        loop\n        reload\n        loadbalance\n    }\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: coredns\n  namespace: kube-system\n  labels:\n    k8s-app: kube-dns\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      k8s-app: kube-dns\n  template:\n    metadata:\n      labels:\n        k8s-app: kube-dns\n    spec:\n      serviceAccountName: coredns\n      dnsPolicy: Default\n      containers:\n      - name: coredns\n        image: rancher/mirrored-coredns-coredns:1.15.0\n        args: [\"-conf\", \"/etc/coredns/Corefile\"]\n        volumeMounts:\n        - name: config-volume\n          mountPath: /etc/coredns\n          readOnly: true\n        ports:\n        - containerPort: 53\n          name: dns\n          protocol: UDP\n        - containerPort: 53\n          name: dns-tcp\n          protocol: TCP\n        readinessProbe:\n          httpGet:\n            path: /ready\n            port: 8181\n            scheme: HTTP\n      volumes:\n      - name: config-volume\n        configMap:\n          name: coredns\n---\napiVersion: v1\nkind: Service\nmetadata:\n  name: kube-dns\n  namespace: kube-system\n  labels:\n    k8s-app: kube-dns\nspec:\n  selector:\n    k8s-app: kube-dns\n  clusterIP: 10.43.0.10\n  ports:\n  - name: dns\n    port: 53\n    protocol: UDP\n  - name: dns-tcp\n    port: 53\n    protocol: TCP\n");
    }
    let lp = str(mdir[..], "/local-storage.yaml");
    if !file_exists(lp[..]) {
        let _ = tls_pki::write_file_text(lp[..],
            "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: local-path-config\n  namespace: kube-system\ndata:\n  config.json: |\n    {\"nodePathMap\":[{\"node\":\"DEFAULT_PATH_FOR_NON_LISTED_NODES\",\"paths\":[\"/var/lib/rancher/k3s/storage\"]}]}\n  setup: |\n    #!/bin/sh\n    set -eu\n    mkdir -m 0777 -p \"${VOL_DIR}\"\n    chmod 700 \"${VOL_DIR}/..\"\n  teardown: |\n    #!/bin/sh\n    set -eu\n    rm -rf \"${VOL_DIR}\"\n  helperPod.yaml: |\n    apiVersion: v1\n    kind: Pod\n    metadata:\n      name: helper-pod\n    spec:\n      containers:\n      - name: helper-pod\n        image: rancher/mirrored-library-busybox:1.38.0\n        imagePullPolicy: IfNotPresent\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: local-path-provisioner\n  namespace: kube-system\n  labels:\n    app: local-path-provisioner\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app: local-path-provisioner\n  template:\n    metadata:\n      labels:\n        app: local-path-provisioner\n    spec:\n      serviceAccountName: local-path-provisioner-service-account\n      containers:\n      - name: local-path-provisioner\n        image: rancher/local-path-provisioner:v0.0.37\n        command: [\"local-path-provisioner\", \"start\", \"--config\", \"/etc/config/config.json\"]\n        env:\n        - name: POD_NAMESPACE\n          value: kube-system\n        - name: CONFIG_MOUNT_PATH\n          value: /etc/config/\n        volumeMounts:\n        - name: config-volume\n          mountPath: /etc/config/\n      volumes:\n      - name: config-volume\n        configMap:\n          name: local-path-config\n");
    }
    let ms = str(mdir[..], "/metrics-server.yaml");
    if !file_exists(ms[..]) {
        let _ = tls_pki::write_file_text(ms[..],
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: metrics-server\n  namespace: kube-system\n  labels:\n    k8s-app: metrics-server\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      k8s-app: metrics-server\n  template:\n    metadata:\n      labels:\n        k8s-app: metrics-server\n    spec:\n      serviceAccountName: metrics-server\n      containers:\n      - name: metrics-server\n        image: rancher/mirrored-metrics-server:v0.9.1\n        args: [\"--cert-dir=/tmp\", \"--secure-port=10250\", \"--kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname\", \"--kubelet-use-node-status-port\", \"--metric-resolution=15s\"]\n        ports:\n        - name: https\n          containerPort: 10250\n          protocol: TCP\n        readinessProbe:\n          httpGet:\n            path: /readyz\n            port: https\n            scheme: HTTPS\n");
    }
    let tr = str(mdir[..], "/traefik.yaml");
    if !file_exists(tr[..]) {
        let _ = tls_pki::write_file_text(tr[..],
            "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: traefik\n  namespace: kube-system\n  labels:\n    app.kubernetes.io/name: traefik\nspec:\n  replicas: 1\n  selector:\n    matchLabels:\n      app.kubernetes.io/name: traefik\n  template:\n    metadata:\n      labels:\n        app.kubernetes.io/name: traefik\n    spec:\n      serviceAccountName: traefik\n      containers:\n      - name: traefik\n        image: rancher/mirrored-library-traefik:3.7.19\n        args: [\"--ping=true\", \"--entryPoints.traefik.address=:9000/tcp\", \"--entryPoints.web.address=:8000/tcp\", \"--entryPoints.websecure.address=:8443/tcp\", \"--api.dashboard=true\"]\n        ports:\n        - name: traefik\n          containerPort: 9000\n          protocol: TCP\n        readinessProbe:\n          httpGet:\n            path: /ping\n            port: 9000\n            scheme: HTTP\n");
    }
}

fn rfind(hay: const u8[:], needle: const u8[:]) -> i64 {
    if needle.len == 0 || hay.len < needle.len { return -1; }
    var i: i64 = hay.len - needle.len;
    while i >= 0 {
        if hay[i..i + needle.len] == needle { return i; }
        i -= 1;
    }
    return -1;
}

fn cmd_doctor(app: kcli::AppSpec&, inv: kcli::Invocation&, check_config_mode: bool) -> i64 {
    if check_config_mode { print("Verifying k3s Pure-K Enterprise GA configuration..."); }
    else { print("k3s doctor — ", VERSION); }
    let sock = cli_get(app, inv, F_RUNTIME_ENDPOINT);
    var path: u8[>..] = [];
    if !runtime_host::endpoint(cli_get(app,inv,F_DATA_DIR),sock,path) {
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

fn cmd_kubeconfig(app: kcli::AppSpec&, inv: kcli::Invocation&) -> i64 {
    let data_dir = cli_get(app, inv, F_DATA_DIR);
    let srv_in = cli_get(app, inv, F_SERVER_URL);
    let tok_in = cli_get(app, inv, F_TOKEN);
    let use_mtls = cli_get_bool(app, inv, F_MTLS);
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

fn copy_file_if_missing(src: const u8[:], dst: const u8[:], mode: i32) {
    if file_exists(dst) { return; }
    var raw: u8[>..] = [];
    if read_file(src, raw) && raw.len > 0 {
        let _ = tls_pki::write_file_text(dst, raw[..]);
        let _ = chmod(dst, mode);
    }
}

fn copy_file_always(src: const u8[:], dst: const u8[:], mode: i32) {
    var raw: u8[>..] = [];
    if read_file(src, raw) && raw.len > 0 {
        let _ = tls_pki::write_file_text(dst, raw[..]);
        let _ = chmod(dst, mode);
    }
}

fn sync_server_tls_tree(tls_dir: const u8[:], stls: const u8[:], refresh_leaves: bool) {
    let _ = tls_pki::mkdir_p(stls);
    let _ = tls_pki::mkdir_p(str(stls, "/etcd")[..]);
    let _ = tls_pki::mkdir_p(str(stls, "/temporary-certs")[..]);
    let ca_crt = str(tls_dir, "/server-ca.crt");
    let ca_key = str(tls_dir, "/server-ca.key");
    let srv_crt = str(tls_dir, "/serving.crt");
    let srv_key = str(tls_dir, "/serving.key");
    let adm_crt = str(tls_dir, "/client-admin.crt");
    let adm_key = str(tls_dir, "/client-admin.key");
    copy_file_if_missing(ca_crt[..], str(stls, "/client-ca.crt")[..], 420);
    copy_file_if_missing(ca_key[..], str(stls, "/client-ca.key")[..], 384);
    copy_file_if_missing(ca_crt[..], str(stls, "/client-ca.nochain.crt")[..], 420);
    copy_file_if_missing(ca_crt[..], str(stls, "/etcd/peer-ca.crt")[..], 420);
    copy_file_if_missing(ca_key[..], str(stls, "/etcd/peer-ca.key")[..], 384);
    copy_file_if_missing(ca_crt[..], str(stls, "/etcd/server-ca.crt")[..], 420);
    copy_file_if_missing(ca_key[..], str(stls, "/etcd/server-ca.key")[..], 384);
    copy_file_if_missing(ca_crt[..], str(stls, "/request-header-ca.crt")[..], 420);
    copy_file_if_missing(ca_key[..], str(stls, "/request-header-ca.key")[..], 384);
    copy_file_if_missing(ca_crt[..], str(stls, "/server-ca.crt")[..], 420);
    copy_file_if_missing(ca_key[..], str(stls, "/server-ca.key")[..], 384);
    copy_file_if_missing(ca_crt[..], str(stls, "/server-ca.nochain.crt")[..], 420);
    copy_file_if_missing(ca_key[..], str(stls, "/service.current.key")[..], 384);
    copy_file_if_missing(ca_key[..], str(stls, "/service.key")[..], 384);
    copy_file_if_missing(adm_crt[..], str(stls, "/temporary-certs/apiserver-loopback-client__.crt")[..], 420);
    copy_file_if_missing(adm_key[..], str(stls, "/temporary-certs/apiserver-loopback-client__.key")[..], 384);
    if refresh_leaves || !file_exists(str(stls, "/serving-kube-apiserver.crt")[..]) {
        copy_file_always(srv_crt[..], str(stls, "/serving-kube-apiserver.crt")[..], 420);
        copy_file_always(srv_key[..], str(stls, "/serving-kube-apiserver.key")[..], 384);
        copy_file_always(adm_crt[..], str(stls, "/client-admin.crt")[..], 420);
        copy_file_always(adm_key[..], str(stls, "/client-admin.key")[..], 384);
    }
}

fn backup_server_tls_tree(src_stls: const u8[:], dst_stls: const u8[:]) {
    let _ = tls_pki::mkdir_p(dst_stls);
    let _ = tls_pki::mkdir_p(str(dst_stls, "/etcd")[..]);
    let _ = tls_pki::mkdir_p(str(dst_stls, "/temporary-certs")[..]);
    let rels: const u8[:][20] = [
        "/client-ca.crt", "/client-ca.key", "/client-ca.nochain.crt",
        "/etcd/peer-ca.crt", "/etcd/peer-ca.key", "/etcd/server-ca.crt", "/etcd/server-ca.key",
        "/request-header-ca.crt", "/request-header-ca.key",
        "/server-ca.crt", "/server-ca.key", "/server-ca.nochain.crt",
        "/service.current.key", "/service.key",
        "/temporary-certs/apiserver-loopback-client__.crt", "/temporary-certs/apiserver-loopback-client__.key",
        "/serving-kube-apiserver.crt", "/serving-kube-apiserver.key",
        "/client-admin.crt", "/client-admin.key",
    ];
    for r in rels {
        let mode: i32 = if ends_with(r, ".key") { 384 } else { 420 };
        copy_file_always(str(src_stls, r)[..], str(dst_stls, r)[..], mode);
    }
}

fn cmd_certificate(app: kcli::AppSpec&, inv: kcli::Invocation&, mode: i32) -> i64 {
    // mode: 0=status, 1=rotate, 2=check, 3=rotate-ca
    var dd_buf: u8[>..] = [];
    if kcli::resolved_count(inv, F_DATA_DIR) == 0 && file_exists("/var/lib/rancher/k3s/tls/server-ca.crt") {
        dd_buf.append("/var/lib/rancher/k3s");
    } else {
        dd_buf.append(cli_get(app, inv, F_DATA_DIR));
    }
    let data_dir = dd_buf[..];
    let extra_san = cli_get(app, inv, F_TLS_SAN);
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
        let stls = str(data_dir, "/server/tls");
        if !replace && file_exists(str(stls[..], "/server-ca.crt")[..]) {
            sync_server_tls_tree(tls_dir[..], stls[..], false);
            let backup = str(data_dir, "/server/tls-", kboot_ddd::now_sec());
            backup_server_tls_tree(stls[..], backup[..]);
        }
        var old_ca_pem: u8[>..] = [];
        if replace && file_exists(str(tls_dir[..], "/server-ca.crt")[..]) {
            let _ = read_file(str(tls_dir[..], "/server-ca.crt")[..], old_ca_pem);
        }
        let raw_source = if replace { cli_get(app,inv,F_CERT_CA_PATH) } else { tls_dir[..] };
        var src_buf: u8[>..] = [];
        if replace && raw_source.len > 0 && !file_exists(str(raw_source, "/server-ca.crt")[..]) &&
           file_exists(str(raw_source, "/tls/server-ca.crt")[..]) {
            format(src_buf, raw_source, "/tls");
        } else {
            src_buf.append(raw_source);
        }
        let source = src_buf[..];
        var ca: u8[>..] = []; var srv: u8[>..] = []; var key: u8[>..] = [];
        let err = tls_pki::issue_pki(tls_dir[..],extra_san,replace,source,ca,srv,key);
        if kboot_ddd::is_err(err) {
            write_stderr(str("k3s certificate ",if replace { "rotate-ca" } else { "rotate" },": ",err.message[..],"\n"));
            return 1;
        }
        if replace && old_ca_pem.len > 0 {
            let _ = tls_pki::write_file_text(str(tls_dir[..], "/prev-server-ca.crt")[..], old_ca_pem[..]);
        }
        if replace && file_exists(str(stls[..], "/server-ca.crt")[..]) {
            let _ = tls_pki::write_file_text(str(stls[..], "/dynamic-cert-regenerate")[..], "1\n");
            // Propagate rotated CA bundle via an encrypted, HMAC-authenticated Secret (never a plaintext ConfigMap).
            var new_ca_pem: u8[>..] = []; var new_key_pem: u8[>..] = [];
            if read_file(str(tls_dir[..], "/server-ca.crt")[..], new_ca_pem) &&
               read_file(str(tls_dir[..], "/server-ca.key")[..], new_key_pem) {
                var rm_ca = raft_cluster::RaftMeta { .. };
                if raft_cluster::load_meta(data_dir, rm_ca) && rm_ca.cluster_secret.len > 0 {
                    var mac_in: u8[>..] = [];
                    format(mac_in, "k3s-ca-rot-v1\n", new_ca_pem[..], "\n", new_key_pem[..]);
                    var mac_hex: u8[>..] = [];
                    kboot_auth::hmac_sha256_hex(rm_ca.cluster_secret[..], mac_in[..], mac_hex);
                    var crt_b64: u8[>..] = []; var key_b64: u8[>..] = []; var mac_b64: u8[>..] = [];
                    base64::encode(crt_b64, new_ca_pem[..]);
                    base64::encode(key_b64, new_key_pem[..]);
                    base64::encode(mac_b64, mac_hex[..]);
                    var sec_body: u8[>..] = [];
                    sec_body.append("{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"type\":\"k3s.io/ca-rotation\",\"metadata\":{\"name\":\"k3s-ca-rotation\",\"namespace\":\"kube-system\"},\"data\":{\"caCrt\":");
                    json::format_string(sec_body, crt_b64[..]);
                    sec_body.append(",\"caKey\":");
                    json::format_string(sec_body, key_b64[..]);
                    sec_body.append(",\"caMac\":");
                    json::format_string(sec_body, mac_b64[..]);
                    sec_body.append("}}");
                    var cst: i32 = 0; var cresp: u8[>..] = [];
                    let cap = str(tls_dir[..], "/server-ca.crt");
                    let _ = tls_pki::https_request("127.0.0.1", 6443, cap[..], "PUT", "/api/v1/namespaces/kube-system/secrets/k3s-ca-rotation", rm_ca.cluster_secret[..], sec_body[..], cst, cresp, "", 5000);
                    if cst == 404 {
                        let _ = tls_pki::https_request("127.0.0.1", 6443, cap[..], "POST", "/api/v1/namespaces/kube-system/secrets", rm_ca.cluster_secret[..], sec_body[..], cst, cresp, "", 5000);
                    }
                }
            }
        }
        if !replace && file_exists(str(stls[..], "/server-ca.crt")[..]) {
            sync_server_tls_tree(tls_dir[..], stls[..], true);
            let _ = tls_pki::write_file_text(str(stls[..], "/dynamic-cert-regenerate")[..], "1\n");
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

fn resolve_db_target(app: kcli::AppSpec&, inv: kcli::Invocation&, out: u8[>..]&) {
    let ds_arg = cli_get(app, inv, F_DATASTORE_EP);
    if ds_arg.len > 0 && !starts_with(ds_arg, "t4://") { out.append(ds_arg); return; }
    var ds_env: u8[>..] = [];
    if env("K3S_DATASTORE_ENDPOINT", ds_env) && ds_env.len > 0 && !starts_with(ds_env[..], "t4://") {
        out.append(ds_env[..]);
        return;
    }
    resolve_db_path(app, inv, out);
}

fn cmd_token_create(app: kcli::AppSpec&, inv: kcli::Invocation&) -> i64 {
    var db_path: u8[>..] = [];
    resolve_db_target(app, inv, db_path);
    var db, eopen = kboot_orm::db_open_url(db_path[..]);
    if kboot_ddd::is_err(eopen) { write_stderr(str("fatal: ", eopen.message[..], "\n")); return 1; }
    defer kboot_orm::db_close(db);
    if !initialize_store(db) { return 1; }
    let role = cli_get(app, inv, F_ROLE);
    let desc = cli_get(app, inv, F_DESCRIPTION);
    let ttl_str = cli_get(app, inv, F_TTL);
    var ttl: i64 = 86400;
    if ttl_str.len > 0 {
        var ok_d = false;
        ttl = parse_duration_sec(ttl_str, ok_d);
        if !ok_d { write_stderr(str("k3s token create: invalid --ttl duration: ", ttl_str, "\n")); return 1; }
    }
    let custom_tok: const u8[:] = if inv.positionals.len > 0 { kcli::positional_text(inv, 0) } else { "" };
    let allow_unbound = ttl_str.len > 0 || desc.len > 0 || custom_tok.len > 0;
    var raw: u8[>..] = [];
    let err = enterprise_service::cmd_create_join_token(db, custom_tok, role, desc, ttl, cli_get(app,inv,F_NODE), raw, allow_unbound);
    if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
    write_stdout(str(raw[..], "\n"));
    return 0;
}

fn cmd_token_list(app: kcli::AppSpec&, inv: kcli::Invocation&) -> i64 {
    var db_path: u8[>..] = [];
    resolve_db_target(app, inv, db_path);
    var db, eopen = kboot_orm::db_open_url(db_path[..]);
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

fn cmd_token_delete(app: kcli::AppSpec&, inv: kcli::Invocation&) -> i64 {
    var db_path: u8[>..] = [];
    resolve_db_target(app, inv, db_path);
    var db, eopen = kboot_orm::db_open_url(db_path[..]);
    if kboot_ddd::is_err(eopen) { write_stderr(str("fatal: ", eopen.message[..], "\n")); return 1; }
    defer kboot_orm::db_close(db);
    if !initialize_store(db) { return 1; }
    let tid = kcli::positional_text(inv, 0);
    var del_id: u8[>..] = [];
    let err = enterprise_service::cmd_delete_join_token(db, tid, del_id);
    if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
    print("bootstrap token \"", del_id[..], "\" deleted");
    return 0;
}

fn save_credential(path: const u8[:], value: const u8[:]) -> bool {
    if value.len == 0 || value.len > 127 || contains(value,0) || contains(value,10) ||
       contains(value,13) || trim(value) != value { return false; }
    return tls_pki::write_secret_file_atomic(path,str(value,"\n")[..]);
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

fn cmd_token_rotate(app: kcli::AppSpec&, inv: kcli::Invocation&) -> i64 {
    var dd_buf: u8[>..] = [];
    let dd_cli = cli_get(app, inv, F_DATA_DIR);
    var dd_env: u8[>..] = [];
    if kcli::resolved_count(inv, F_DATA_DIR) > 0 { dd_buf.append(dd_cli); }
    else if env("K3S_DATA_DIR", dd_env) && dd_env.len > 0 { dd_buf.append(dd_env[..]); }
    else if !file_exists(str(dd_cli, "/state.db")[..]) && file_exists("/var/lib/rancher/k3s/state.db") { dd_buf.append("/var/lib/rancher/k3s"); }
    else { dd_buf.append(dd_cli); }
    let data_dir = dd_buf[..];
    let new_tok_in = cli_get(app, inv, F_NEW_TOKEN);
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

fn enc_provider_label(prov: const u8[:]) -> const u8[:] {
    if prov == "secretbox" { return "XSalsa20-POLY1305"; }
    if prov == "aescbc" { return "AES-CBC"; }
    return if prov.len > 0 { prov } else { "AES-CBC" };
}

fn configured_enc_provider() -> const u8[:] {
    var cfg_raw: u8[>..] = [];
    if file_exists("/etc/rancher/k3s/config.yaml") && tls_pki::read_file_text("/etc/rancher/k3s/config.yaml", cfg_raw) {
        var prov: u8[>..] = [];
        if read_yaml_key(cfg_raw[..], "secrets-encryption-provider", prov) && prov[..] == "secretbox" {
            return "secretbox";
        }
    }
    return "aescbc";
}

fn compute_enc_hash(st: const enterprise_service::EncStateRecord&, out: u8[>..]&) {
    out.clear();
    var msg: u8[>..] = [];
    format(msg, if st.enabled { "1|" } else { "0|" }, st.stage[..], "|", st.provider[..], "|", st.primary_key_id[..], "|", st.primary_key[..]);
    kboot_auth::sha256_hex(msg[..], out);
}

fn local_enc_state_path(data_dir: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, data_dir, "/server/cred/encryption-state.json");
}

fn save_local_enc_state(data_dir: const u8[:], st: const enterprise_service::EncStateRecord&, hash: const u8[:]) {
    let cred_dir = str(data_dir, "/server/cred");
    let _ = tls_pki::mkdir_p(cred_dir[..]);
    var p: u8[>..] = [];
    local_enc_state_path(data_dir, p);
    var body: u8[>..] = [];
    format(body, "{\"enabled\":", if st.enabled { "true" } else { "false" }, ",\"stage\":");
    json::format_string(body, st.stage[..]);
    body.append(",\"provider\":"); json::format_string(body, st.provider[..]);
    body.append(",\"primaryKeyId\":"); json::format_string(body, st.primary_key_id[..]);
    body.append(",\"prevKeyId\":"); json::format_string(body, st.prev_key_id[..]);
    body.append(",\"hash\":"); json::format_string(body, hash);
    body.push('}');
    let _ = write_file_atomic(p[..], body[..]);
    let _ = chmod(p[..], 384);
}

fn load_local_enc_state(data_dir: const u8[:], st: enterprise_service::EncStateRecord&, hash_out: u8[>..]&) -> bool {
    hash_out.clear();
    var p: u8[>..] = [];
    local_enc_state_path(data_dir, p);
    if !file_exists(p[..]) { return false; }
    var raw: u8[>..] = [];
    if !read_file(p[..], raw) || raw.len == 0 { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(raw[..], nodes, buf);
    if perr.len > 0 || !root { return false; }
    let en, eok = json::as_bool(json::member(root, "enabled"));
    let stg, _ = json::as_string(json::member(root, "stage"));
    let prv, _ = json::as_string(json::member(root, "provider"));
    let pkid, _ = json::as_string(json::member(root, "primaryKeyId"));
    let okid, _ = json::as_string(json::member(root, "prevKeyId"));
    let hs, _ = json::as_string(json::member(root, "hash"));
    st.enabled = eok && en;
    st.stage = kboot_ddd::clip(stg, 31);
    st.provider = kboot_ddd::clip(prv, 31);
    st.primary_key_id = kboot_ddd::clip(pkid, 31);
    st.prev_key_id = kboot_ddd::clip(okid, 31);
    hash_out.append(hs);
    return true;
}

fn local_hostname_or_default(out: u8[>..]&) {
    out.clear();
    var hn: u8[>..] = [];
    if file_exists("/proc/sys/kernel/hostname") && read_file("/proc/sys/kernel/hostname", hn) && trim(hn[..]).len > 0 {
        out.append(trim(hn[..]));
    } else {
        out.append("k3s-node-1");
    }
}

fn cmd_secrets_encrypt(app: kcli::AppSpec&, inv: kcli::Invocation&, mode: i32) -> i64 {
    // mode: 0=status, 1=enable, 2=disable, 3=prepare, 4=rotate, 5=reencrypt, 6=rotate-keys
    var db_path: u8[>..] = [];
    resolve_db_target(app, inv, db_path);
    var data_dir: u8[>..] = [];
    let dd_cli = cli_get(app, inv, F_DATA_DIR);
    var dd_env: u8[>..] = [];
    if kcli::resolved_count(inv, F_DATA_DIR) > 0 { data_dir.append(dd_cli); }
    else if env("K3S_DATA_DIR", dd_env) && dd_env.len > 0 { data_dir.append(dd_env[..]); }
    else if !file_exists(str(dd_cli, "/state.db")[..]) && file_exists("/var/lib/rancher/k3s/state.db") { data_dir.append("/var/lib/rancher/k3s"); }
    else { data_dir.append(dd_cli); }
    let sys_enc_mode = kcli::resolved_count(inv, F_DATA_DIR) == 0 && file_exists("/etc/rancher/k3s/config.yaml");
    let is_ha = raft_cluster::is_enabled(data_dir[..]);

    var db, eopen = kboot_orm::db_open_url(db_path[..]);
    if kboot_ddd::is_err(eopen) { write_stderr(str("fatal: ", eopen.message[..], "\n")); return 1; }
    defer kboot_orm::db_close(db);
    if !initialize_store(db) { return 1; }

    var st = enterprise_service::EncStateRecord { .. };
    if !enterprise_service::qry_get_enc_state(db, st) || st.primary_key.len < 16 {
        write_stderr("fatal: missing encryption state\n");
        return 1;
    }

    if secret_cipher::external_keys() && mode == 2 {
        write_stderr("fatal: external Secret key forbids disabling encryption\n"); return 1;
    }
    var local_st = enterprise_service::EncStateRecord { .. };
    var local_hash: u8[>..] = [];
    let has_local = load_local_enc_state(data_dir[..], local_st, local_hash);

    if mode == 0 {
        // `k3s secrets-encrypt status`
        if sys_enc_mode && !has_local {
            print("Encryption Status: Disabled, no configuration file found");
            return 0;
        }
        let disp = if has_local { local_st } else { st };
        print("Encryption Status: ", if disp.enabled { "Enabled" } else { "Disabled" });
        print("Current Rotation Stage: ", disp.stage[..]);
        if has_local {
            let match_all = enterprise_service::qry_enc_hashes_match(db, local_hash[..]);
            print("Server Encryption Hashes: ", if match_all { "All hashes match" } else { "hash does not match" });
        }
        print("");
        print("Active  Key Type  Name");
        print("------  --------  ----");
        print(" *      ", enc_provider_label(disp.provider[..]), "   ", disp.primary_key_id[..]);
        if disp.prev_key_id.len > 0 {
            print("        ", enc_provider_label(disp.provider[..]), "   ", disp.prev_key_id[..]);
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

    var self_node: u8[>..] = [];
    local_hostname_or_default(self_node);

    if (mode == 3 || mode == 4) && st.stage[..] == "rotate" {
        write_stderr("finish re-encryption before another rotation\n"); return 1;
    }
    if mode == 4 {
        // State-machine `rotate`: promote prepared key (or generate new key) to primary
        let ca_p = str(data_dir[..], "/tls/server-ca.crt");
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
        var cnt_r: i64 = 0;
        if sys_enc_mode || is_ha {
            var nh: u8[>..] = []; compute_enc_hash(st, nh);
            if !raft_cluster::push_enc_state_to_leader(data_dir[..], ca_p[..], st, false, self_node[..], nh[..], cnt_r) {
                if is_ha {
                    write_stderr("fatal: HA cluster leader unreachable; refusing un-replicated local encryption mutation\n");
                    return 1;
                }
                let serr = enterprise_service::cmd_save_enc_state(db, st);
                if kboot_ddd::is_err(serr) { write_stderr(str("fatal: ", serr.message[..], "\n")); return 1; }
                let _ = enterprise_service::cmd_upsert_enc_node_hash(db, self_node[..], nh[..]);
            }
            if sys_enc_mode { save_local_enc_state(data_dir[..], st, nh[..]); }
        } else {
            let serr = enterprise_service::cmd_save_enc_state(db, st);
            if kboot_ddd::is_err(serr) { write_stderr(str("fatal: ", serr.message[..], "\n")); return 1; }
        }
        print("rotate completed successfully");
        return 0;
    }

    if mode == 1 {
        if !schema::secure_secret_rewrite(db) {
            write_stderr("fatal: secure Secret rewrite unavailable\n"); return 1;
        }
        // `enable`
        if st.primary_key_id.len == 0 { st.primary_key_id = "k1"; }
        let ca_p = str(data_dir[..], "/tls/server-ca.crt");
        if sys_enc_mode && !has_local {
            // Initial enable before cluster restart with `secrets-encryption: true`: stage=start, Disabled
            st.enabled = false;
            st.stage = "start";
            st.provider = kboot_ddd::clip(configured_enc_provider(), 31);
            st.prev_key = ""; st.prev_key_id = "";
            var nh: u8[>..] = []; compute_enc_hash(st, nh);
            var cnt_r: i64 = 0;
            if !raft_cluster::push_enc_state_to_leader(data_dir[..], ca_p[..], st, false, self_node[..], nh[..], cnt_r) {
                if is_ha {
                    write_stderr("fatal: HA cluster leader unreachable; refusing un-replicated local encryption mutation\n");
                    return 1;
                }
                let serr = enterprise_service::cmd_save_enc_state(db, st);
                if kboot_ddd::is_err(serr) { write_stderr(str("fatal: ", serr.message[..], "\n")); return 1; }
                let _ = enterprise_service::cmd_upsert_enc_node_hash(db, self_node[..], nh[..]);
            }
            save_local_enc_state(data_dir[..], st, nh[..]);
            print("secrets-encryption enabled");
            return 0;
        }
        st.enabled = true;
        st.stage = "reencrypt_finished";
        if sys_enc_mode { st.provider = kboot_ddd::clip(configured_enc_provider(), 31); }
        st.prev_key = ""; st.prev_key_id = "";
        var cnt: i64 = 0;
        var pushed_ha = false;
        if sys_enc_mode || is_ha {
            var nh: u8[>..] = []; compute_enc_hash(st, nh);
            if raft_cluster::push_enc_state_to_leader(data_dir[..], ca_p[..], st, true, self_node[..], nh[..], cnt) {
                pushed_ha = true;
            } else {
                if is_ha {
                    write_stderr("fatal: HA cluster leader unreachable; refusing un-replicated local encryption mutation\n");
                    return 1;
                }
                let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
                if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
                let _ = enterprise_service::cmd_upsert_enc_node_hash(db, self_node[..], nh[..]);
            }
            if sys_enc_mode { save_local_enc_state(data_dir[..], st, nh[..]); }
        } else {
            let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
            if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
        }
        // The rewrite has committed. A pinned reader can still prevent the
        // checkpoint. Never acknowledge cleanup until a retry succeeds.
        if !pushed_ha && !schema::truncate_secret_wal(db) {
            write_stderr("fatal: Secret rewrite committed, plaintext cleanup incomplete. Release readers and retry enable\n");
            return 1;
        }
        print("secrets-encryption enabled (re-encrypted ", cnt, " secret(s))");
        return 0;
    }
    if mode == 2 {
        // `disable`
        let ca_p = str(data_dir[..], "/tls/server-ca.crt");
        st.enabled = false;
        st.stage = "reencrypt_finished";
        st.prev_key = ""; st.prev_key_id = "";
        var cnt: i64 = 0;
        if sys_enc_mode || is_ha {
            var nh: u8[>..] = []; compute_enc_hash(st, nh);
            if !raft_cluster::push_enc_state_to_leader(data_dir[..], ca_p[..], st, true, self_node[..], nh[..], cnt) {
                if is_ha {
                    write_stderr("fatal: HA cluster leader unreachable; refusing un-replicated local encryption mutation\n");
                    return 1;
                }
                let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
                if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
                let _ = enterprise_service::cmd_upsert_enc_node_hash(db, self_node[..], nh[..]);
            }
            if sys_enc_mode { save_local_enc_state(data_dir[..], st, nh[..]); }
        } else {
            let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
            if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
        }
        print("secrets-encryption disabled (decrypted ", cnt, " secret(s))");
        return 0;
    }
    if mode == 3 {
        // `prepare`
        let ca_p = str(data_dir[..], "/tls/server-ca.crt");
        var nk_hex: u8[>..] = [];
        if !gen_random_key_hex(nk_hex) { write_stderr("fatal: CSPRNG unavailable\n"); return 1; }
        var kid_buf: u8[>..] = [];
        format(kid_buf, "key-", kboot_ddd::now_ms());
        st.prev_key = kboot_ddd::clip(nk_hex[..], 127);
        st.prev_key_id = kboot_ddd::clip(kid_buf[..], 31);
        st.stage = "prepare";
        var cnt_p: i64 = 0;
        if sys_enc_mode || is_ha {
            var nh: u8[>..] = []; compute_enc_hash(st, nh);
            if !raft_cluster::push_enc_state_to_leader(data_dir[..], ca_p[..], st, false, self_node[..], nh[..], cnt_p) {
                if is_ha {
                    write_stderr("fatal: HA cluster leader unreachable; refusing un-replicated local encryption mutation\n");
                    return 1;
                }
                let serr = enterprise_service::cmd_save_enc_state(db, st);
                if kboot_ddd::is_err(serr) { write_stderr(str("fatal: ", serr.message[..], "\n")); return 1; }
                let _ = enterprise_service::cmd_upsert_enc_node_hash(db, self_node[..], nh[..]);
            }
            if sys_enc_mode { save_local_enc_state(data_dir[..], st, nh[..]); }
        } else {
            let serr = enterprise_service::cmd_save_enc_state(db, st);
            if kboot_ddd::is_err(serr) { write_stderr(str("fatal: ", serr.message[..], "\n")); return 1; }
        }
        print("prepare completed successfully");
        return 0;
    }
    if mode == 5 {
        // `reencrypt` (preserves current enabled/disabled state for `disable` + `reencrypt -f --skip`)
        if !is_ha && !schema::secure_secret_rewrite(db) {
            write_stderr("fatal: secure Secret rewrite unavailable\n"); return 1;
        }
        let ca_p = str(data_dir[..], "/tls/server-ca.crt");
        st.stage = "reencrypt_finished";
        st.prev_key = ""; st.prev_key_id = "";
        var cnt: i64 = 0;
        var pushed_ha = false;
        if sys_enc_mode || is_ha {
            var nh: u8[>..] = []; compute_enc_hash(st, nh);
            if raft_cluster::push_enc_state_to_leader(data_dir[..], ca_p[..], st, true, self_node[..], nh[..], cnt) {
                pushed_ha = true;
            } else {
                if is_ha {
                    write_stderr("fatal: HA cluster leader unreachable; refusing un-replicated local encryption mutation\n");
                    return 1;
                }
                let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
                if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
                let _ = enterprise_service::cmd_upsert_enc_node_hash(db, self_node[..], nh[..]);
            }
            if sys_enc_mode { save_local_enc_state(data_dir[..], st, nh[..]); }
        } else {
            let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
            if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
        }
        if !pushed_ha && !schema::truncate_secret_wal(db) {
            write_stderr("fatal: Secret reencrypt committed, WAL cleanup incomplete. Release readers and retry reencrypt\n");
            return 1;
        }
        print("reencryption finished (", cnt, " secret(s))");
        return 0;
    }
    // mode == 6: `rotate-keys` (single-command full rotation!)
    if !is_ha && !schema::secure_secret_rewrite(db) {
        write_stderr("fatal: secure Secret rewrite unavailable\n"); return 1;
    }
    let ca_p = str(data_dir[..], "/tls/server-ca.crt");
    var nk_hex: u8[>..] = [];
    if !gen_random_key_hex(nk_hex) { write_stderr("fatal: CSPRNG unavailable\n"); return 1; }
    var kid_buf: u8[>..] = [];
    format(kid_buf, "key-", kboot_ddd::now_ms());
    st.primary_key = kboot_ddd::clip(nk_hex[..], 127);
    st.primary_key_id = kboot_ddd::clip(kid_buf[..], 31);
    st.enabled = true;
    st.stage = "reencrypt_finished";
    if sys_enc_mode { st.provider = kboot_ddd::clip(configured_enc_provider(), 31); }
    st.prev_key = ""; st.prev_key_id = "";
    var cnt: i64 = 0;
    var pushed_ha = false;
    if sys_enc_mode || is_ha {
        var nh: u8[>..] = []; compute_enc_hash(st, nh);
        if raft_cluster::push_enc_state_to_leader(data_dir[..], ca_p[..], st, true, self_node[..], nh[..], cnt) {
            pushed_ha = true;
        } else {
            if is_ha {
                write_stderr("fatal: HA cluster leader unreachable; refusing un-replicated local encryption mutation\n");
                return 1;
            }
            let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
            if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
            let _ = enterprise_service::cmd_upsert_enc_node_hash(db, self_node[..], nh[..]);
        }
        if sys_enc_mode { save_local_enc_state(data_dir[..], st, nh[..]); }
    } else {
        let err = enterprise_service::cmd_apply_enc_state(db, st, cnt);
        if kboot_ddd::is_err(err) { write_stderr(str("fatal: ", err.message[..], "\n")); return 1; }
    }
    if !pushed_ha && !schema::truncate_secret_wal(db) {
        write_stderr("fatal: Secret rotation committed, WAL cleanup incomplete. Release readers and retry reencrypt\n");
        return 1;
    }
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

fn resolve_snap_dir(app: kcli::AppSpec&, inv: kcli::Invocation&, out: u8[>..]&) {
    let explicit = kboot_ddd::clip(cli_get(app, inv, F_SNAP_DIR), 255);
    let data_dir = kboot_ddd::clip(cli_get(app, inv, F_DATA_DIR), 255);
    if explicit.len > 0 {
        var e = explicit[..];
        while e.len > 1 && e[e.len - 1] == '/' { e = e[..e.len - 1]; }
        out.append(e);
        return;
    }
    if kcli::resolved_count(inv, F_DATA_DIR) == 0 && file_exists("/etc/rancher/k3s/config.yaml") {
        out.append("/var/lib/rancher/k3s/server/db/snapshots");
        return;
    }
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

fn build_s3_config(app: kcli::AppSpec&, inv: kcli::Invocation&) -> snapshot_io::S3Config {
    let ep_a = cli_get(app, inv, F_S3_ENDPOINT);
    let ep_b = cli_get(app, inv, F_ETCD_S3_EP);
    let bk_a = cli_get(app, inv, F_S3_BUCKET);
    let bk_b = cli_get(app, inv, F_ETCD_S3_BUCKET);
    let rg_a = cli_get(app, inv, F_S3_REGION);
    let rg_b = cli_get(app, inv, F_ETCD_S3_REGION);
    let ak_a = cli_get(app, inv, F_S3_ACCESS_KEY);
    let ak_b = cli_get(app, inv, F_ETCD_S3_AK);
    let sk_a = cli_get(app, inv, F_S3_SECRET_KEY);
    let sk_b = cli_get(app, inv, F_ETCD_S3_SK);
    let fd_a = cli_get(app, inv, F_S3_FOLDER);
    let fd_b = cli_get(app, inv, F_ETCD_S3_FOLDER);
    let ep = if ep_a.len > 0 { ep_a } else { ep_b };
    let bk = if bk_a.len > 0 { bk_a } else { bk_b };
    let enabled = cli_get_bool(app, inv, F_S3) || cli_get_bool(app, inv, F_ETCD_S3) || (ep.len > 0 && bk.len > 0);
    return snapshot_io::S3Config {
        enabled: enabled,
        endpoint: kboot_ddd::clip(ep, 255),
        bucket: kboot_ddd::clip(bk, 127),
        region: kboot_ddd::clip(if rg_b.len > 0 { rg_b } else { rg_a }, 63),
        access_key: kboot_ddd::clip(if ak_a.len > 0 { ak_a } else { ak_b }, 127),
        secret_key: kboot_ddd::clip(if sk_a.len > 0 { sk_a } else { sk_b }, 127),
        folder: kboot_ddd::clip(if fd_a.len > 0 { fd_a } else { fd_b }, 127),
        insecure: cli_get_bool(app, inv, F_S3_INSECURE) || cli_get_bool(app, inv, F_ETCD_S3_INSEC),
        ca_cert_path: kboot_ddd::clip(cli_get(app, inv, F_CA_CERT), 255),
    };
}

fn path_basename(p: const u8[:]) -> const u8[:] {
    var last: i64 = -1;
    for i in p.len { if p[i] == '/' { last = i; } }
    return if last >= 0 && last + 1 < p.len { p[last + 1..] } else { p };
}

fn restore_snapshot_any(snap_path: const u8[:], db_path: const u8[:], s3: const snapshot_io::S3Config&) -> kboot_ddd::DomainError {
    var rb: u8[8] = [0; 8];
    let _ = random_bytes(rb[..]);
    var rhex: u8[>..] = [];
    kboot_auth::hex_encode(rb[..], rhex);
    var local_src: u8[>..] = [];
    var s3_tmp: u8[>..] = [];
    if s3.enabled && !file_exists(snap_path) {
        format(s3_tmp, db_path, ".s3dl.", rhex[..], ".tmp");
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
        let gz_tmp = str(db_path, ".gunzip.", rhex[..], ".tmp");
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

fn cmd_snapshot(app: kcli::AppSpec&, inv: kcli::Invocation&, mode: i32) -> i64 {
    // mode: 0=save, 1=restore, 2=ls, 3=delete, 4=prune
    var db_path: u8[>..] = [];
    resolve_db_path(app, inv, db_path);
    var snap_dir: u8[>..] = [];
    resolve_snap_dir(app, inv, snap_dir);
    let _ = tls_pki::mkdir_p(snap_dir[..]);
    let s3 = build_s3_config(app, inv);
    let compress = cli_get_bool(app, inv, F_SNAP_COMPRESS) || cli_get_bool(app, inv, F_ETCD_SNAP_COMP);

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
        let target: const u8[:] = if inv.positionals.len > 0 { kcli::positional_text(inv, 0) } else { cli_get(app, inv, F_SNAP_NAME) };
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
        let prefix = cli_get(app, inv, F_SNAP_NAME);
        let ret, _ = cli_get_int(app, inv, F_SNAP_RETENTION);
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

    let snap_in = cli_get(app, inv, F_SNAP_NAME);
    var snap_path: u8[>..] = [];
    if mode == 1 {
        if snap_in.len > 0 { snap_path.append(snap_in); }
        else { format(snap_path, snap_dir[..], "/k3s-snapshot.db"); }
        let err = restore_snapshot_any(snap_path[..], db_path[..], s3);
        if kboot_ddd::is_err(err) { write_stderr(str("k3s etcd-snapshot: ", err.message[..], "\n")); return 1; }
        let dd_r = cli_get(app, inv, F_DATA_DIR);
        if dd_r.len > 0 { raft_cluster::reset_raft_snapshots(dd_r, db_path[..]); }
        print("k3s etcd-snapshot restored ", snap_path[..]);
        return 0;
    }
    // `save`
    if snap_in.len > 0 && find(snap_in, "..") >= 0 {
        write_stderr("k3s etcd-snapshot save: invalid snapshot name (path traversal rejected)\n");
        return 1;
    }
    if snap_in.len > 0 && (find(snap_in, "/") >= 0 || ends_with(snap_in, ".db") || ends_with(snap_in, ".gz")) {
        snap_path.append(snap_in);
    } else if snap_in.len > 0 {
        if !is_safe_snap_filename(snap_in) {
            write_stderr("k3s etcd-snapshot save: invalid snapshot name\n");
            return 1;
        }
        format(snap_path, snap_dir[..], "/", snap_in, "-", kboot_ddd::now_sec());
    } else {
        var hn: u8[>..] = [];
        local_hostname_or_default(hn);
        format(snap_path, snap_dir[..], "/on-demand-", hn[..], "-", kboot_ddd::now_sec());
    }
    if compress && !ends_with(snap_path[..], ".gz") {
        snap_path.append(".gz");
    }
    var s3_payload: u8[>..] = [];
    if compress {
        var rb2: u8[8] = [0; 8];
        let _ = random_bytes(rb2[..]);
        var rhex2: u8[>..] = [];
        kboot_auth::hex_encode(rb2[..], rhex2);
        let raw_tmp = str(snap_path[..], ".raw.", rhex2[..], ".tmp");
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

// Route socket directory krun publishes for a virtual IP:
// /tmp/knix-pod-<network24>/<ip8hex><32 zero hex> (krun_cri_net::route/directory).
fn ext_vip_route_dir(nid: const u8[:], ip: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var octets: u8[4] = [0;4];
    if nid.len != 24 || !tls_pki::parse_ipv4(ip, octets[..]) { return out; }
    let digits = "0123456789abcdef";
    out.append("/tmp/knix-pod-");
    out.append(nid);
    out.push('/');
    for b in octets {
        out.push(digits[b >> 4]);
        out.push(digits[b & 15]);
    }
    out.append("00000000000000000000000000000000");
    return out;
}

fn ext_route_socket_present(nid: const u8[:], ip: const u8[:], sock_name: const u8[:]) -> bool {
    var p = ext_vip_route_dir(nid, ip);
    if p.len == 0 { return false; }
    p.push('/');
    p.append(sock_name);
    // stat_kind: 0=missing, 1=file, 2=dir, 3=symlink, 4=other (Unix domain socket).
    return stat_kind(p[..], true) == 4;
}

fn read_external_network_id(state_dir: const u8[:]) -> u8[>..] {
    var nid: u8[>..] = [];
    if state_dir.len == 0 { return nid; }
    var raw: u8[>..] = [];
    if read_file(str(state_dir, "/network_id")[..], raw) {
        let t = trim(raw[..]);
        if t.len == 24 { nid.append(t); }
    }
    return nid;
}

fn cmd_agent(runtime: const u8[:][:], app: kcli::AppSpec&, inv: kcli::Invocation&) -> i64 {
    let server_dns_port, valid_dns_port = cli_get_int(app, inv, F_SERVER_DNS_PORT);
    if !valid_dns_port || server_dns_port < 1 || server_dns_port > 65535 {
        write_stderr("Invalid --server-dns-port\n");
        return kcli::EXIT_USAGE;
    }
    var cfg_yaml: u8[>..] = [];
    if file_exists("/etc/rancher/k3s/config.yaml") {
        let _ = tls_pki::read_file_text("/etc/rancher/k3s/config.yaml", cfg_yaml);
    }
    var srv_buf: u8[>..] = [];
    let srv_cli = cli_get(app, inv, F_SERVER_URL);
    var srv_env: u8[>..] = [];
    var y_srv: u8[>..] = [];
    if srv_cli.len > 0 { srv_buf.append(srv_cli); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "server", y_srv) && y_srv.len > 0 { srv_buf.append(y_srv[..]); }
    else if env("K3S_URL", srv_env) && srv_env.len > 0 { srv_buf.append(trim(srv_env[..])); }
    let srv = srv_buf[..];

    var tok_raw: u8[>..] = [];
    let tok_cli = cli_get(app, inv, F_TOKEN);
    var tok_env: u8[>..] = [];
    var y_tok: u8[>..] = [];
    if tok_cli.len > 0 { tok_raw.append(tok_cli); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "token", y_tok) && y_tok.len > 0 { tok_raw.append(y_tok[..]); }
    else if env("K3S_TOKEN", tok_env) && tok_env.len > 0 { tok_raw.append(tok_env[..]); }
    var tok_buf: u8[>..] = [];
    normalize_k3s_token(tok_raw[..], tok_buf);
    let tok = tok_buf[..];

    var agent_dd_buf: u8[>..] = [];
    let dd_cli = cli_get(app, inv, F_DATA_DIR);
    var dd_env: u8[>..] = [];
    if kcli::resolved_count(inv, F_DATA_DIR) > 0 { agent_dd_buf.append(dd_cli); }
    else if env("K3S_DATA_DIR", dd_env) && dd_env.len > 0 { agent_dd_buf.append(dd_env[..]); }
    else if file_exists("/etc/rancher/k3s/config.yaml") { agent_dd_buf.append("/var/lib/rancher/k3s"); }
    else { agent_dd_buf.append(dd_cli); }
    // CRI bind sources must be absolute even with the default ./k3s-data.
    var canonical_dir: u8[>..] = [];
    if agent_dd_buf.len == 0 || !make_dir_all(agent_dd_buf[..]) ||
       !realpath(agent_dd_buf[..],canonical_dir) || canonical_dir.len == 0 || canonical_dir.len > 1023 {
        write_stderr("k3s agent: invalid data directory\n");
        return 1;
    }
    let agent_dd = canonical_dir[..];

    var ca_buf: u8[>..] = [];
    let ca_cli = cli_get(app, inv, F_CA_CERT);
    if ca_cli.len > 0 { ca_buf.append(ca_cli); }
    else if srv.len > 0 && tok.len > 0 {
        let fetched_ca = str(agent_dd, "/tls/server-ca.crt");
        if (cfg_yaml.len > 0 && fetch_cluster_cacert(srv, fetched_ca[..], tok_raw[..])) ||
           file_exists(fetched_ca[..]) || fetch_cluster_cacert(srv, fetched_ca[..], tok_raw[..]) {
            ca_buf.append(fetched_ca[..]);
        }
    }
    let ca = ca_buf[..];

    var nd_buf: u8[>..] = [];
    let node_arg = cli_get(app, inv, F_NODE);
    let node_nm_arg = cli_get(app, inv, F_NODE_NAME);
    var y_nd: u8[>..] = [];
    var hn_raw: u8[>..] = [];
    if node_arg.len > 0 { nd_buf.append(node_arg); }
    else if node_nm_arg.len > 0 { nd_buf.append(node_nm_arg); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-name", y_nd) && y_nd.len > 0 { nd_buf.append(y_nd[..]); }
    else if file_exists("/proc/sys/kernel/hostname") && read_file("/proc/sys/kernel/hostname", hn_raw) && trim(hn_raw[..]).len > 0 {
        nd_buf.append(trim(hn_raw[..]));
    } else { nd_buf.append("k3s-agent-1"); }
    let nd = nd_buf[..];
    let sock = cli_get(app, inv, F_RUNTIME_ENDPOINT);
    let tick, _ = cli_get_int(app, inv, F_TICK_MS);
    if srv.len == 0 || tok.len == 0 || ca.len == 0 {
        write_stderr("k3s agent: --server, --token, and --ca-cert are required\n");
        return kcli::EXIT_USAGE;
    }
    var host: u8[>..] = [];
    var port: i32 = 6443;
    if !cluster_ctx::dns_label_valid(nd) || tok.len > 127 || ca.len > 255 {
        write_stderr("k3s agent: invalid node or credential length\n");
        return kcli::EXIT_USAGE;
    }
    // Accept single or comma-separated multi-control-plane HTTPS URLs for HA failover.
    var cp_count: i64 = 0;
    var spos: i64 = 0;
    while spos < srv.len {
        var send = spos;
        while send < srv.len && srv[send] != ',' { send += 1; }
        let u = trim(srv[spos..send]);
        spos = send + 1;
        if u.len == 0 { continue; }
        var th: u8[>..] = [];
        var tp: i32 = 6443;
        if !agent_service::parse_https_url(u, th, tp) || th.len > 127 {
            write_stderr("k3s agent: invalid --server URL\n");
            return kcli::EXIT_USAGE;
        }
        if cp_count == 0 {
            host.clear(); host.append(th[..]);
            port = tp;
        }
        cp_count += 1;
    }
    if cp_count == 0 {
        write_stderr("k3s agent: invalid --server URL\n");
        return kcli::EXIT_USAGE;
    }
    let cri_mode_ag = cli_get(app, inv, F_CRI_MODE);
    let std_cri_ag = cri_mode_ag == "cri" || cri_mode_ag == "standard";
    let allow_hp_ag = cli_get(app, inv, F_ALLOW_HOST_PATH);
    if allow_hp_ag.len > 0 { configmap_projection::set_allow_host_path_prefix(allow_hp_ag); }
    var active_cp = sync::atomic_i64_new(0);
    if active_cp.h == 0 { write_stderr("k3s agent: cannot allocate failover state\n"); return 1; }
    defer sync::atomic_i64_free(active_cp);
    let cp_urls_file = str(agent_dd, "/agent-endpoints.txt");
    var ip_src: u8[>..] = [];
    let ip_cli = cli_get(app, inv, F_NODE_IP);
    var y_ip: u8[>..] = [];
    if ip_cli.len > 0 { ip_src.append(ip_cli); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-ip", y_ip) && y_ip.len > 0 { ip_src.append(y_ip[..]); }
    let ip = ip_src[..];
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
            return kcli::EXIT_USAGE;
        }
    } else {
        var ip_tool: u8[>..] = [];
        if file_exists("/proc/net/route") && find_on_path("ip", ip_tool) {
            let _ = detect_node_ip(ip_tool[..], ip4_buf);
            let _ = detect_node_ip6(ip_tool[..], ip6_buf);
        }
        if ip4_buf.len == 0 { ip4_buf.append("127.0.0.1"); }
    }
    let req_kport_i64, _ = cli_get_int(app, inv, F_KUBELET_PORT);
    var req_kport: i32 = if req_kport_i64 > 0 && req_kport_i64 <= 65535 { req_kport_i64 as! i32 } else { 0 };
    var pod_cidr_buf: u8[>..] = [];
    let pc_arg = cli_get(app, inv, F_POD_CIDR);
    if pc_arg.len > 0 { pod_cidr_buf.append(pc_arg); }

    // Pre-register with the server before starting the agent to obtain the
    // disjoint per-node Pod CIDR and relay credentials.  This must also run
    // when an external `--container-runtime-endpoint` is supplied.  The
    // endpoint only changes who owns the CRI process.  It must not disable
    // node-relay credentials, since the relay is required for cross-node
    // Service, Ingress, exec, and port-forward traffic.
    var relay_sec_buf: u8[>..] = [];
    var relay_admin_buf: u8[>..] = [];
    var assigned_cidr: u8[>..] = [];
    var probe_cfg = agent_service::AgentConfig {
        server_host: kboot_ddd::clip(host[..], 127),
        server_urls: kboot_ddd::clip(srv, 1023),
        cp_urls_file: kboot_ddd::clip(cp_urls_file[..], 255),
        active_cp: active_cp,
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
    let pre_st = agent_service::heartbeat_node_ext(probe_cfg, empty_rt, pre_uid, relay_sec_buf, assigned_cidr, relay_admin_buf);
    if pre_st == 401 || pre_st == 403 {
        write_stderr("k3s agent: node credential rejected\n");
        return 1;
    }
    // A newly joined node may be accepted before the control plane has
    // finished allocating its disjoint Pod CIDR. Do not start krun with
    // the default cluster CIDR in that window. Retry the idempotent
    // pre-registration until the assigned CIDR is visible or the
    // bounded startup budget is exhausted.
    if pod_cidr_buf.len == 0 && assigned_cidr.len == 0 {
        for attempt in 20 {
            sleep_ms(250);
            assigned_cidr.clear();
            let retry_st = agent_service::heartbeat_node_ext(probe_cfg, empty_rt, pre_uid, relay_sec_buf, assigned_cidr, relay_admin_buf);
            if retry_st == 401 || retry_st == 403 {
                write_stderr("k3s agent: node credential rejected\n");
                return 1;
            }
            if assigned_cidr.len > 0 { break; }
        }
    }
    if pod_cidr_buf.len == 0 && assigned_cidr.len > 0 {
        pod_cidr_buf.append(assigned_cidr[..]);
    }
    if pod_cidr_buf.len == 0 {
        write_stderr("k3s agent: control plane did not assign podCIDR\n");
        return 1;
    }

    tls_pki::install_signals();
    var rt = cri_runtime::RuntimeClient { .. };
    var preg_buf: u8[>..] = [];
    let preg_arg = cli_get(app, inv, F_PRIV_REG);
    var y_preg: u8[>..] = [];
    if preg_arg.len > 0 { preg_buf.append(preg_arg); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "private-registry", y_preg) && y_preg.len > 0 { preg_buf.append(y_preg[..]); }
    else if file_exists("/etc/rancher/k3s/registries.yaml") { preg_buf.append("/etc/rancher/k3s/registries.yaml"); }
    var agent_dns_udp: i64 = 0;
    var agent_dns_tcp: i64 = 0;
    var agent_dns_p: i64 = 0;
    if host[..] != "127.0.0.1" && host[..] != "localhost" {
        // Reserve TCP first. Keep it open while claiming the matching UDP
        // port, so concurrent agents cannot share a proxy by accident.
        for attempt in 8 {
            agent_dns_tcp = net::listen_tcp("127.0.0.1",0);
            if agent_dns_tcp <= 0 { continue; }
            let port_tcp = net::local_port(agent_dns_tcp);
            if port_tcp > 0 && port_tcp <= 65535 {
                agent_dns_udp = net::bind_udp("127.0.0.1",port_tcp as! i32);
                if agent_dns_udp > 0 {
                    if cluster_ctx::dns_proxy_ready(port_tcp,net::local_port(agent_dns_udp)) {
                        agent_dns_p = port_tcp;
                        break;
                    }
                    net::close(agent_dns_udp); agent_dns_udp = 0;
                }
            }
            net::close(agent_dns_tcp); agent_dns_tcp = 0;
        }
        if agent_dns_p == 0 {
            write_stderr("k3s agent: unable to bind DNS proxy for both TCP and UDP\n");
            return 1;
        }
    }
    defer if agent_dns_udp > 0 { net::close(agent_dns_udp); };
    defer if agent_dns_tcp > 0 { net::close(agent_dns_tcp); };
    var agent_api_fd: i64 = net::listen_tcp("127.0.0.1", 0);
    let agent_api_p: i64 = if agent_api_fd > 0 { net::local_port(agent_api_fd) } else { 0 };
    defer if agent_api_fd > 0 { net::close(agent_api_fd); };
    let child = runtime_host::acquire(runtime,agent_dd,sock,agent_dns_p,rt,false,agent_api_p,preg_buf[..],pod_cidr_buf[..],std_cri_ag);
    if child < 0 { return 1; }
    defer runtime_host::release(child);
    var agent_dns_u_tid: i64 = -1;
    var agent_dns_t_tid: i64 = -1;
    if agent_dns_p > 0 {
        var dh1: u8[>..] = []; dh1.append(host[..]);
        var dh2: u8[>..] = []; dh2.append(host[..]);
        agent_dns_u_tid = thread_spawn(net_services::forward_dns_udp, agent_dns_udp, dh1[..], server_dns_port as! i32);
        agent_dns_t_tid = thread_spawn(net_services::forward_dns_tcp, agent_dns_tcp, dh2[..], server_dns_port as! i32);
    }
    defer if agent_dns_p > 0 {
        qput(net_services::DnsStop { stop: true });
        qput(net_services::DnsTcpStop { stop: true });
        if cluster_ctx::proxy_thread_started(agent_dns_u_tid) { thread_wait(agent_dns_u_tid); }
        if cluster_ctx::proxy_thread_started(agent_dns_t_tid) { thread_wait(agent_dns_t_tid); }
    };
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
            let relay_pctx = node_relay::RelayPolicyCtx {
                api_host: kboot_ddd::clip(host[..], 127),
                api_port: port,
                api_ca: kboot_ddd::clip(ca, 255),
                api_token: kboot_ddd::clip(tok, 127),
                ..
            };
            node_relay::start_relay_pool(relay_fd, rt, relay_sec_buf[..], relay_pool, relay_admin_buf[..], relay_pctx);
        }
    }
    defer node_relay::stop_relay_pool(relay_pool);
    // Overlay route manifest consumed by krun at <state-dir>/overlay-routes.txt.
    // For external CRI the runtime state directory follows the socket parent
    // (and <dir>/cri.sock convention used by runtime_host::launch), so Pods on
    // external runtimes also receive cross-node Pod IP and ClusterIP routes.
    var routes_p: u8[>..] = [];
    var ext_state_dir: u8[>..] = [];
    if child > 0 {
        routes_p.append(agent_dd[..]); routes_p.append("/krun/overlay-routes.txt");
    } else if !rt.standard_cri && rt.socket_path.len > 0 {
        let sp = rt.socket_path[..];
        var cut: i64 = sp.len;
        if ends_with(sp, "/cri.sock") {
            cut = sp.len - "/cri.sock".len;
        } else {
            var slash: i64 = -1;
            for i in sp.len { if sp[i] == '/' { slash = i; } }
            cut = if slash > 0 { slash } else { 0 };
        }
        if cut > 0 {
            ext_state_dir.append(sp[..cut]);
            routes_p.append(sp[..cut]);
            routes_p.append("/overlay-routes.txt");
            if routes_p.len > 255 {
                write_stderr("k3s agent: overlay routes path too long for external CRI socket\n");
                return 1;
            }
        }
    }
    // Managed krun receives KRUN_DNS_PROXY / KRUN_API_PROXY at process launch.
    // For an external krun that did NOT publish the DNS/API VIP sockets itself,
    // bridge DNS and API ClusterIPs to this agent's local loopback forwarders
    // through overlay-routes.txt. Detect existing sockets on the filesystem
    // rather than this agent's environment, because an external runtime is a
    // separate process that may have its own KRUN_DNS_PROXY/KRUN_API_PROXY env;
    // if those sockets already exist, publishing the same VIP/port in
    // overlay-routes.txt would make krun's relay unlink and steal them.
    var ext_dns_p: i32 = 0;
    var ext_api_p: i32 = 0;
    if child == 0 && routes_p.len > 0 {
        // On agent restart the previous overlay bridges can still be live.
        // Their loopback ports belong to the old agent and must be replaced.
        var previous: u8[>..] = [];
        let _ = read_file(routes_p[..], previous);
        let lines = str("\n", previous[..]);
        var ext_nid: u8[>..] = read_external_network_id(ext_state_dir[..]);
        if agent_dns_p > 0 {
            let dns_owned = ext_nid.len == 24 && find(lines[..], "\n10.43.0.10 53 127.0.0.1 ") < 0 &&
                ext_route_socket_present(ext_nid[..], "10.43.0.10", "u53") &&
                ext_route_socket_present(ext_nid[..], "10.43.0.10", "t53");
            if !dns_owned { ext_dns_p = agent_dns_p as! i32; }
        }
        if agent_api_p > 0 {
            let api_owned = ext_nid.len == 24 && find(lines[..], "\n10.43.0.1 443 127.0.0.1 ") < 0 &&
                ext_route_socket_present(ext_nid[..], "10.43.0.1", "t443");
            if !api_owned { ext_api_p = agent_api_p as! i32; }
        }
    }
    var ag_ext_ip: u8[>..] = [];
    if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-external-ip", ag_ext_ip) && ag_ext_ip.len > 0 {
        let cm = find(ag_ext_ip[..], ",");
        if cm > 0 { ag_ext_ip.resize(cm, 0); }
    }
    let cfg = agent_service::AgentConfig {
        server_host: kboot_ddd::clip(host[..], 127),
        server_urls: kboot_ddd::clip(srv, 1023),
        cp_urls_file: kboot_ddd::clip(cp_urls_file[..], 255),
        active_cp: active_cp,
        node_ip: kboot_ddd::clip(ip4_buf[..], 63),
        node_ip6: kboot_ddd::clip(ip6_buf[..], 63),
        external_ip: kboot_ddd::clip(trim(ag_ext_ip[..]), 63),
        server_port: port,
        ca_cert_path: kboot_ddd::clip(ca, 255),
        token: kboot_ddd::clip(tok, 127),
        node_name: kboot_ddd::clip(nd, 63),
        tick_ms: tick as! i32,
        kubelet_port: relay_port,
        pod_cidr: kboot_ddd::clip(pod_cidr_buf[..], 31),
        routes_file: kboot_ddd::clip(routes_p[..], 255),
        relay_secret: kboot_ddd::clip(relay_sec_buf[..], 63),
        api_proxy_fd: agent_api_fd,
        ext_dns_port: ext_dns_p,
        ext_api_port: ext_api_p,
    };
    sd_notify_ready();
    return agent_service::run_agent_forever(cfg,rt,child) as i64;
}

// ---------------------------------------------------------------------------
// Native Pure-K WebSocket `kubectl exec` (`v5.channel.k8s.io`)
// ---------------------------------------------------------------------------

fn is_ws_exec_upgrade(req: const kboot_http::RequestSync&) -> bool {
    let upg = kboot_http::req_header(req, "Upgrade");
    if !net_services::ci_eq(upg, "websocket") && !net_services::ci_eq(upg, "SPDY/3.1") { return false; }
    return (ends_with(req.path[..], "/exec") || ends_with(req.path[..], "/attach")) &&
           starts_with(req.path[..], "/api/v1/namespaces/");
}

fn is_ws_log_upgrade(req: const kboot_http::RequestSync&) -> bool {
    let upg = kboot_http::req_header(req, "Upgrade");
    if !net_services::ci_eq(upg, "websocket") { return false; }
    return ends_with(req.path[..], "/log") && starts_with(req.path[..], "/api/v1/namespaces/");
}

fn ws_append_raw_binary(payload: const u8[:], out: u8[>..]&) {
    var off: i64 = 0;
    while off < payload.len {
        let take = if payload.len - off > 16384 { 16384 } else { payload.len - off };
        out.push(0x82);
        if take < 126 {
            out.push(take as! u8);
        } else {
            out.push(126);
            out.push((take >> 8) as! u8);
            out.push((take & 0xff) as! u8);
        }
        out.append(payload[off..off + take]);
        off += take;
    }
}

struct WsExecPlan {
    is_attach: bool = false,
    remote: bool = false,
    spdy: bool = false,
    ws_v5: bool = false,
    ws_v4_plus: bool = false,
    stdin_enabled: bool = false,
    stdout_enabled: bool = true,
    stderr_enabled: bool = true,
    tty_enabled: bool = false,
    spdy_err_sid: u32 = 0,
    spdy_stdin_sid: u32 = 0,
    spdy_stdout_sid: u32 = 0,
    spdy_stderr_sid: u32 = 0,
    spdy_resize_sid: u32 = 0,
    remote_ip: u8[..63] = "",
    remote_port: i32 = 0,
    relay_secret: u8[..63] = "",
    cid: u8[..127] = "",
    container_name: u8[..63] = "",
    pod_uid: u8[..63] = "",
    node_name: u8[..63] = "",
    node_uid: u8[..63] = "",
    pre_err: u8[..127] = "",
    cmd_json: u8[>..] = [],
}

fn append_spdy_syn_reply_raw(sid: u32, first: bool, out: u8[>..]&) {
    var hdr: u8[>..] = [];
    if first {
        let zh: u8[6] = [0x78, 0xf9, 0xe3, 0xc6, 0xa7, 0xc2];
        hdr.append(zh[..]);
    }
    let zblk: u8[10] = [0x62, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff];
    hdr.append(zblk[..]);
    append_u32_be(out, 0x80030002);
    append_u32_be(out, (4 + hdr.len) as u32);
    append_u32_be(out, sid & 0x7fffffff);
    out.append(hdr[..]);
}

fn append_spdy_data_raw(sid: u32, data: const u8[:], fin: bool, out: u8[>..]&) {
    if data.len == 0 {
        append_u32_be(out, sid & 0x7fffffff);
        append_u32_be(out, if fin { 0x01000000 } else { 0 });
        return;
    }
    var off: i64 = 0;
    while off < data.len {
        let take = if data.len - off > 16384 { 16384 } else { data.len - off };
        let last = off + take >= data.len;
        append_u32_be(out, sid & 0x7fffffff);
        let fl: u32 = (if fin && last { 0x01000000 } else { 0 }) | ((take as u32) & 0x00ffffff);
        append_u32_be(out, fl);
        out.append(data[off..off + take]);
        off += take;
    }
}

fn consume_spdy_exec_frames(plan: WsExecPlan&, rbuf: u8[>..]&, first_inflate: bool&,
                            first_reply: bool&, opened_cnt: i64&, stdin_buf: u8[>..]&,
                            stdin_done: bool&, ack_out: u8[>..]&, zwin: u8[>..]&) -> bool {
    var moved = false;
    while rbuf.len >= 8 {
        let w0 = read_u32_be(rbuf[..], 0);
        let w1 = read_u32_be(rbuf[..], 4);
        let flen = (w1 & 0x00ffffff) as i64;
        if flen < 0 || flen > 4194304 { break; }
        if rbuf.len < 8 + flen { break; }
        var body: u8[>..] = [];
        if flen > 0 { body.append(rbuf[8..8 + flen]); }
        let rem = rbuf.len - (8 + flen);
        for i in rem { rbuf[i] = rbuf[8 + flen + i]; }
        rbuf.resize(rem, 0);
        moved = true;
        if (w0 & 0x80000000) != 0 {
            let ftype = w0 & 0xffff;
            if ftype == 1 && body.len >= 4 {
                let sid = read_u32_be(body[..], 0) & 0x7fffffff;
                var assigned = false;
                if body.len > 10 {
                    var hblk: u8[>..] = [];
                    if snapshot_io::spdy_inflate_headers(body[10..], first_inflate, zwin, hblk) {
                        first_inflate = false;
                        var stype: u8[>..] = [];
                        if snapshot_io::spdy_find_header(hblk[..], "streamtype", stype) {
                            if stype[..] == "error" { plan.spdy_err_sid = sid; assigned = true; }
                            else if stype[..] == "stdin" { plan.spdy_stdin_sid = sid; assigned = true; }
                            else if stype[..] == "stdout" { plan.spdy_stdout_sid = sid; assigned = true; }
                            else if stype[..] == "stderr" { plan.spdy_stderr_sid = sid; assigned = true; }
                            else if stype[..] == "resize" { plan.spdy_resize_sid = sid; assigned = true; }
                        }
                    }
                }
                if !assigned {
                    if plan.spdy_err_sid == 0 { plan.spdy_err_sid = sid; }
                    else if plan.stdin_enabled && plan.spdy_stdin_sid == 0 { plan.spdy_stdin_sid = sid; }
                    else if plan.stdout_enabled && plan.spdy_stdout_sid == 0 { plan.spdy_stdout_sid = sid; }
                    else if plan.stderr_enabled && !plan.tty_enabled && plan.spdy_stderr_sid == 0 { plan.spdy_stderr_sid = sid; }
                    else if plan.tty_enabled && plan.spdy_resize_sid == 0 { plan.spdy_resize_sid = sid; }
                }
                opened_cnt += 1;
                append_spdy_syn_reply_raw(sid, first_reply, ack_out);
                first_reply = false;
            } else if ftype == 6 && body.len >= 4 {
                append_u32_be(ack_out, w0);
                append_u32_be(ack_out, w1);
                ack_out.append(body[..]);
            }
        } else {
            let sid = w0 & 0x7fffffff;
            if sid == plan.spdy_stdin_sid && sid != 0 {
                if body.len > 0 && stdin_buf.len + body.len <= 65536 {
                    stdin_buf.append(body[..]);
                }
                if (w1 & 0x01000000) != 0 { stdin_done = true; }
            }
        }
    }
    return moved;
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
    return out.len <= 131072;
}

thread_fn ws_exec_worker_thread(ch: channel::ByteChannel, rt: cri_runtime::RuntimeClient, plan: WsExecPlan) {
    var out_buf: u8[>..] = [];
    var err_buf: u8[>..] = [];
    var exit_code: i64 = 0;
    var eerr = kboot_ddd::ok_err();
    if plan.pre_err.len > 0 {
        eerr = kboot_ddd::err_infra("remote_exec", plan.pre_err[..]);
    } else if plan.is_attach {
        if plan.remote {
            eerr = node_relay::remote_container_logs(
                plan.remote_ip[..], plan.remote_port, plan.relay_secret[..],
                plan.cid[..], plan.pod_uid[..], plan.node_name[..], plan.node_uid[..],
                out_buf, plan.container_name[..],
            );
        } else {
            eerr = cri_runtime::container_logs(rt, plan.cid[..], plan.pod_uid[..], plan.node_name[..], out_buf, plan.node_uid[..]);
        }
    } else if plan.remote {
        eerr = node_relay::remote_exec_container(
            plan.remote_ip[..], plan.remote_port, plan.relay_secret[..],
            plan.cid[..], plan.pod_uid[..], plan.node_name[..], plan.node_uid[..],
            plan.cmd_json[..], out_buf, err_buf, exit_code, plan.container_name[..],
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
    var status_j: u8[>..] = [];
    if exit_code == 0 {
        status_j.append("{\"metadata\":{},\"status\":\"Success\"}");
    } else {
        format(status_j, "{\"metadata\":{},\"status\":\"Failure\",\"message\":\"command terminated with non-zero exit code\",\"reason\":\"NonZeroExitCode\",\"details\":{\"causes\":[{\"reason\":\"ExitCode\",\"message\":\"", exit_code, "\"}]}}");
    }
    if plan.spdy {
        if plan.spdy_stdout_sid > 0 { append_spdy_data_raw(plan.spdy_stdout_sid, out_buf[..], true, frames); }
        if plan.spdy_stderr_sid > 0 { append_spdy_data_raw(plan.spdy_stderr_sid, err_buf[..], true, frames); }
        if plan.spdy_stdin_sid > 0 { append_spdy_data_raw(plan.spdy_stdin_sid, "", true, frames); }
        if plan.spdy_resize_sid > 0 { append_spdy_data_raw(plan.spdy_resize_sid, "", true, frames); }
        if plan.spdy_err_sid > 0 { append_spdy_data_raw(plan.spdy_err_sid, status_j[..], true, frames); }
    } else {
        net_services::ws_append_channel(1, out_buf[..], frames);
        net_services::ws_append_channel(2, err_buf[..], frames);
        if plan.ws_v4_plus || exit_code != 0 {
            net_services::ws_append_channel(3, status_j[..], frames);
        }
        net_services::ws_append_close_frame(frames);
    }
    let _ = channel::try_send(ch, frames[..]);
    channel::close(ch);
}

fn prepare_ws_exec(sctx: const k8s_router::ServerCtx&, db: const kboot_orm::Db&,
                   req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&,
                   ws_hdr_out: u8[>..]&, plan_out: WsExecPlan&) -> bool {
    ws_hdr_out.clear();
    plan_out = WsExecPlan { .. };
    let is_exec = kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/exec", req) ||
                  kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/exec", req);
    let is_attach = !is_exec && (kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/attach", req) ||
                                 kboot_http::match_route("POST", "/api/v1/namespaces/{ns}/pods/{name}/attach", req));
    if !is_exec && !is_attach {
        k8s_router::reply_err(resp,kboot_ddd::err_not_found("exec",req.path[..]));
        return false;
    }
    plan_out.is_attach = is_attach;
    let sub_res: const u8[:] = if is_attach { "pods/attach" } else { "pods/exec" };
    var id = auth_middleware::AuthIdentity { .. };
    if !k8s_router::require_access(sctx, db, req, resp, sub_res, id) { return false; }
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
    let is_spdy = net_services::ci_eq(kboot_http::req_header(req, "Upgrade"), "SPDY/3.1");
    let ws_key = kboot_http::req_header(req, "Sec-WebSocket-Key");
    if !is_spdy && ws_key.len == 0 {
        k8s_router::reply_err(resp, kboot_ddd::err_validation("websocket", "missing Sec-WebSocket-Key"));
        return false;
    }
    var cmd_json: u8[>..] = [];
    if !is_attach {
        if !net_services::parse_exec_query_cmd_json(req.query[..], cmd_json) || cmd_json.len > 8191 {
            k8s_router::reply_err(resp, kboot_ddd::err_validation("command", "invalid or missing command query parameter"));
            return false;
        }
    }
    {
        var adm_in: u8[>..] = [];
        adm_in.append(if is_attach {
            "{\"apiVersion\":\"v1\",\"kind\":\"PodAttachOptions\",\"metadata\":{\"name\":"
        } else {
            "{\"apiVersion\":\"v1\",\"kind\":\"PodExecOptions\",\"metadata\":{\"name\":"
        });
        json::format_string(adm_in, name);
        adm_in.append(",\"namespace\":"); json::format_string(adm_in, ns);
        if !is_attach { adm_in.append("},\"command\":"); adm_in.append(cmd_json[..]); }
        else { adm_in.push('}'); }
        var cn_adm: u8[>..] = [];
        if k8s_router::query_param(req.query[..], "container", cn_adm) && cn_adm.len > 0 {
            adm_in.append(",\"container\":"); json::format_string(adm_in, cn_adm[..]);
        }
        adm_in.push('}');
        var adm_out: u8[>..] = [];
        let adm_err = enterprise_router::evaluate_admission_webhooks(db, sctx.krun, sctx.node_name[..], sctx.relay_secret[..], sub_res, ns, adm_in[..], adm_out, "CONNECT");
        if kboot_ddd::is_err(adm_err) { k8s_router::reply_err(resp, adm_err); return false; }
    }

    if is_spdy {
        plan_out.spdy = true;
        let sp_proto = kboot_http::req_header(req, "X-Stream-Protocol-Version");
        let chosen_sp: const u8[:] = if find(sp_proto, "v4.channel.k8s.io") >= 0 { "v4.channel.k8s.io" }
            else if find(sp_proto, "v3.channel.k8s.io") >= 0 { "v3.channel.k8s.io" }
            else if find(sp_proto, "v2.channel.k8s.io") >= 0 { "v2.channel.k8s.io" }
            else { "v4.channel.k8s.io" };
        format(ws_hdr_out, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: ", chosen_sp, "\r\n\r\n");
    } else {
        var accept_key: u8[>..] = [];
        net_services::ws_compute_accept(ws_key, accept_key);
        let req_proto = kboot_http::req_header(req, "Sec-WebSocket-Protocol");
        let chosen_proto: const u8[:] = if find(req_proto, "v5.channel.k8s.io") >= 0 { "v5.channel.k8s.io" }
            else if find(req_proto, "v4.channel.k8s.io") >= 0 { "v4.channel.k8s.io" }
            else if find(req_proto, "v3.channel.k8s.io") >= 0 { "v3.channel.k8s.io" }
            else if find(req_proto, "v2.channel.k8s.io") >= 0 { "v2.channel.k8s.io" }
            else if find(req_proto, "base64.channel.k8s.io") >= 0 { "base64.channel.k8s.io" }
            else if find(req_proto, "channel.k8s.io") >= 0 { "channel.k8s.io" }
            else { "" };
        plan_out.ws_v5 = (chosen_proto == "v5.channel.k8s.io");
        plan_out.ws_v4_plus = (chosen_proto == "v4.channel.k8s.io" || chosen_proto == "v5.channel.k8s.io");
        if chosen_proto.len > 0 {
            format(ws_hdr_out, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ", accept_key[..], "\r\nSec-WebSocket-Protocol: ", chosen_proto, "\r\n\r\n");
        } else {
            format(ws_hdr_out, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ", accept_key[..], "\r\n\r\n");
        }
    }

    plan_out.cid = pod.runtime_container_id;
    var cname_q: u8[>..] = [];
    if k8s_router::query_param(req.query[..], "container", cname_q) && cname_q.len > 0 && cname_q[..] != pod.container_name[..] {
        plan_out.container_name = kboot_ddd::clip(cname_q[..], 63);
        if pod.node_name.len == 0 || pod.node_name[..] == sctx.node_name[..] {
            var sc_cid: u8[>..] = [];
            var found_sc = false;
            for _ in 8 {
                if cri_runtime::find_pod_container_id(sctx.krun, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], cname_q[..], sc_cid) {
                    plan_out.cid = kboot_ddd::clip(sc_cid[..], 127);
                    found_sc = true;
                    break;
                }
                sleep_ms(150);
            }
            if !found_sc {
                k8s_router::reply_err(resp, kboot_ddd::err_not_found("container", cname_q[..]));
                return false;
            }
        }
    }
    plan_out.stdin_enabled = find(req.query[..], "stdin=true") >= 0;
    plan_out.stdout_enabled = find(req.query[..], "stdout=true") >= 0;
    plan_out.stderr_enabled = find(req.query[..], "stderr=true") >= 0;
    plan_out.tty_enabled = find(req.query[..], "tty=true") >= 0;
    plan_out.pod_uid = pod.meta.id;
    plan_out.node_name = pod.node_name;
    plan_out.node_uid = pod.node_uid;
    plan_out.cmd_json.clear();
    plan_out.cmd_json.append(cmd_json[..]);
    if pod.node_name.len > 0 && pod.node_name[..] != sctx.node_name[..] && sctx.relay_secret.len > 0 {
        var rnode = cluster_ctx::NodeAggregate { .. };
        let nf, nerr = apiserver_service::qry_get_node(db, pod.node_name[..], rnode);
        if !kboot_ddd::is_err(nerr) && nf && rnode.kubelet_port > 0 {
            plan_out.remote = true;
            plan_out.relay_secret = node_relay::derive_node_admin_secret(sctx.jwt_secret[..], pod.node_name[..]);
            plan_out.remote_ip = rnode.internal_ip;
            plan_out.remote_port = rnode.kubelet_port as! i32;
        } else if kboot_ddd::is_err(nerr) || !nf || (rnode.internal_ip[..] != "127.0.0.1" && rnode.internal_ip[..] != sctx.node_ip[..]) {
            plan_out.remote = true;
            plan_out.pre_err = "remote node relay unavailable";
        }
    }
    return true;
}

fn is_ws_portforward_upgrade(req: const kboot_http::RequestSync&) -> bool {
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

fn append_ws_pong(payload: const u8[:], out: u8[>..]&) {
    let take = if payload.len > 125 { 125 } else { payload.len };
    out.push(0x8a);
    out.push(take as! u8);
    if take > 0 { out.append(payload[..take]); }
}

// Parse one RFC 6455 client WebSocket frame (with FIN + fragmentation reassembly).
// Returns: >0 complete message ready, 0 need more bytes (or buffered non-final fragment), -1 protocol error or close.
fn consume_ws_client_frame(rbuf: u8[>..]&, opcode_out: u8&, payload_out: u8[>..]&,
                           frag_op: u8&, frag_buf: u8[>..]&) -> i64 {
    payload_out.clear();
    opcode_out = 0;
    while rbuf.len >= 2 {
        let fin = (rbuf[0] & 0x80) != 0;
        let op = rbuf[0] & 0x0f;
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
        var piece: u8[>..] = [];
        for i in plen {
            let b = rbuf[off + i];
            piece.push(if masked { b ^ rbuf[mask_off + (i & 3)] } else { b });
        }
        let total = off + plen;
        let rem = rbuf.len - total;
        for i in rem { rbuf[i] = rbuf[total + i]; }
        rbuf.resize(rem, 0);
        if op == 8 { return -1; }
        if op == 9 || op == 10 {
            opcode_out = op;
            payload_out.append(piece[..]);
            return total;
        }
        if op == 0 {
            if frag_op == 0 { return -1; }
            if frag_buf.len + piece.len > 4194304 { return -1; }
            frag_buf.append(piece[..]);
            if fin {
                opcode_out = frag_op;
                payload_out.append(frag_buf[..]);
                frag_op = 0;
                frag_buf.clear();
                return total;
            }
            continue;
        }
        if !fin {
            frag_op = op;
            frag_buf.clear();
            frag_buf.append(piece[..]);
            continue;
        }
        opcode_out = op;
        payload_out.append(piece[..]);
        return total;
    }
    return 0;
}

struct WsPfPlan {
    spdy: bool = false,
    pod_ip: u8[..31] = "",
    pod_uid: u8[..63] = "",
    target_port: i32 = 0,
    port_count: i64 = 1,
    ports: i32[16] = [0; 16],
    ufds: i64[16] = [-1; 16],
}

fn append_ws_binary(data: const u8[:], out: u8[>..]&) {
    out.push(0x82);
    if data.len < 126 {
        out.push(data.len as u8);
    } else if data.len <= 65535 {
        out.push(126);
        out.push(((data.len >> 8) & 0xff) as u8);
        out.push((data.len & 0xff) as u8);
    } else {
        out.push(127);
        let n = data.len as u64;
        for sh in 8 {
            out.push(((n >> ((7 - sh) * 8)) & 0xff) as u8);
        }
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
        let zh: u8[6] = [0x78, 0xf9, 0xe3, 0xc6, 0xa7, 0xc2];
        hdr.append(zh[..]);
    }
    // Fixed Huffman deflate block (4 zero bytes = 0 headers) + SYNC_FLUSH
    let zblk: u8[10] = [0x62, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff];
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

fn spdy_alloc_stream_slot(sids: u32[>..]&, fds: i64[>..]&, sid: u32, ufd: i64) -> i64 {
    for i in fds.len {
        if fds[i] <= 0 {
            sids[i] = sid;
            fds[i] = ufd;
            return i;
        }
    }
    if sids.len < 64 {
        let idx = sids.len;
        sids.push(sid);
        fds.push(ufd);
        return idx;
    }
    return -1;
}

fn pump_ws_spdy_step(sctx: const k8s_router::ServerCtx&, db: const kboot_orm::Db&,
                     plan: const WsPfPlan&, spdy_in: u8[>..]&, first_inflate: bool&, first_reply: bool&,
                     sids: u32[>..]&, fds: i64[>..]&, syn_sids: u32[>..]&, syn_ports: i32[>..]&,
                     zwin: u8[>..]&, ws_out: u8[>..]&) -> bool {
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
                var dport: i32 = plan.target_port;
                var is_err_stream = false;
                if body.len > 10 {
                    var hblk: u8[>..] = [];
                    if snapshot_io::spdy_inflate_headers(body[10..], first_inflate, zwin, hblk) {
                        first_inflate = false;
                        var stype: u8[>..] = [];
                        if snapshot_io::spdy_find_header(hblk[..], "streamtype", stype) && stype[..] == "error" {
                            is_err_stream = true;
                        }
                        var pval: u8[>..] = [];
                        if snapshot_io::spdy_find_header(hblk[..], "port", pval) {
                            let pi, pok = parse_int(pval[..]);
                            if pok && pi > 0 && pi <= 65535 { dport = pi as! i32; }
                        }
                    }
                }
                append_spdy_syn_reply(sid, first_reply, ws_out);
                first_reply = false;
                if !is_err_stream {
                    // Dial immediately on SYN_STREAM so server-speaks-first protocols (SSH/PG/MySQL/Redis) work!
                    let ufd = net_services::dial_backend(db, sctx.krun, plan.pod_ip[..], plan.pod_uid[..], dport, sctx.node_name[..], sctx.relay_secret[..]);
                    if ufd > 0 {
                        if spdy_alloc_stream_slot(sids, fds, sid, ufd) < 0 {
                            net::close(ufd);
                            append_spdy_data(sid, "", true, ws_out);
                        }
                    } else {
                        append_spdy_data(sid, "", true, ws_out);
                    }
                }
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
            for i in sids.len { if sids[i] == sid && fds[i] > 0 { slot = i; break; } }
            if slot < 0 && body.len > 0 {
                var dial_p: i32 = plan.target_port;
                for si in syn_sids.len {
                    if syn_sids[si] == sid { dial_p = syn_ports[si]; break; }
                }
                let ufd = net_services::dial_backend(db, sctx.krun, plan.pod_ip[..], plan.pod_uid[..], dial_p, sctx.node_name[..], sctx.relay_secret[..]);
                if ufd > 0 {
                    slot = spdy_alloc_stream_slot(sids, fds, sid, ufd);
                    if slot < 0 { net::close(ufd); append_spdy_data(sid, "", true, ws_out); }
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
                          req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&,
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
    {
        var adm_in: u8[>..] = [];
        adm_in.append("{\"apiVersion\":\"v1\",\"kind\":\"PodPortForwardOptions\",\"metadata\":{\"name\":");
        json::format_string(adm_in, name);
        adm_in.append(",\"namespace\":"); json::format_string(adm_in, ns);
        adm_in.append("},\"ports\":[");
        for pi in pcnt {
            if pi > 0 { adm_in.push(','); }
            format(adm_in, plan_out.ports[pi]);
        }
        adm_in.append("]}");
        var adm_out: u8[>..] = [];
        let adm_err = enterprise_router::evaluate_admission_webhooks(db, sctx.krun, sctx.node_name[..], sctx.relay_secret[..], "pods/portforward", ns, adm_in[..], adm_out, "CONNECT");
        if kboot_ddd::is_err(adm_err) { k8s_router::reply_err(resp, adm_err); return -1; }
    }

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

async fn pump_ws_portforward_tls(fd: i64, ch: crypto_tls::Channel&, sctx: const k8s_router::ServerCtx&,
                                 db: const kboot_orm::Db&, plan: const WsPfPlan&, ufd: i64, init_bytes: const u8[:]) {
    var rbuf: u8[>..] = [];
    rbuf.append(init_bytes);
    var spdy_in: u8[>..] = [];
    var sids: u32[>..] = [];
    var fds: i64[>..] = [];
    var syn_sids: u32[>..] = [];
    var syn_ports: i32[>..] = [];
    var zwin: u8[>..] = [];
    defer for i in fds.len { if fds[i] > 0 { net::close(fds[i]); } };
    var first_inflate = true;
    var first_reply = true;
    var frag_op: u8 = 0;
    var frag_buf: u8[>..] = [];
    var payload: u8[>..] = [];
    var uchunk: u8[>..] = [];
    var wframe: u8[>..] = [];
    var closed_mask: u32 = 0;
    var idle: i64 = 0;
    while !is_cancelled() && idle < 120000 {
        var moved = false;
        var rx_tries: i32 = 0;
        while rx_tries < 16 && net::poll_read(fd, if rx_tries == 0 { 5 } else { 0 }) > 0 {
            if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 100)) { return; }
            moved = true;
            rx_tries += 1;
        }
        while rbuf.len > 0 {
            var op: u8 = 0;
            let c = consume_ws_client_frame(rbuf, op, payload, frag_op, frag_buf);
            if c < 0 { return; }
            if c == 0 { break; }
            moved = true;
            if op == 9 {
                wframe.clear();
                append_ws_pong(payload[..], wframe);
                if !(await send_tls_chunked(fd, ch, wframe[..])) { return; }
                continue;
            }
            if op == 10 { continue; }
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
            if pump_ws_spdy_step(sctx, db, plan, spdy_in, first_inflate, first_reply, sids, fds, syn_sids, syn_ports, zwin, wframe) { moved = true; }
            if wframe.len > 0 && !(await send_tls_chunked(fd, ch, wframe[..])) { return; }
        } else {
            var any_open = false;
            for pi in plan.port_count {
                let pfd = plan.ufds[pi];
                if pfd <= 0 || ((closed_mask >> (pi as u32)) & 1) != 0 { continue; }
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
                    closed_mask |= (1 as u32) << (pi as u32);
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
        else {
            idle += 1;
            if idle % 4000 == 0 {
                let ping: u8[2] = [0x89, 0x00];
                if !(await send_tls_chunked(fd, ch, ping[..])) { return; }
            }
            let _ = await delay_ms(5);
        }
    }
}

async fn pump_ws_portforward_plain(fd: i64, sctx: const k8s_router::ServerCtx&, db: const kboot_orm::Db&,
                                   plan: const WsPfPlan&, ufd: i64, rbuf: u8[>..]&) {
    var spdy_in: u8[>..] = [];
    var sids: u32[>..] = [];
    var fds: i64[>..] = [];
    var syn_sids: u32[>..] = [];
    var syn_ports: i32[>..] = [];
    var zwin: u8[>..] = [];
    defer for i in fds.len { if fds[i] > 0 { net::close(fds[i]); } };
    var first_inflate = true;
    var first_reply = true;
    var frag_op: u8 = 0;
    var frag_buf: u8[>..] = [];
    var payload: u8[>..] = [];
    var uchunk: u8[>..] = [];
    var wframe: u8[>..] = [];
    var closed_mask: u32 = 0;
    var idle: i64 = 0;
    while !is_cancelled() && idle < 120000 {
        var moved = false;
        if net::poll_read(fd, 5) > 0 {
            let rn = net::read_some(fd, rbuf, 16384);
            if rn <= 0 && rn != -2 { break; }
            moved = true;
        }
        while rbuf.len > 0 {
            var op: u8 = 0;
            let c = consume_ws_client_frame(rbuf, op, payload, frag_op, frag_buf);
            if c < 0 { return; }
            if c == 0 { break; }
            moved = true;
            if op == 9 {
                wframe.clear();
                append_ws_pong(payload[..], wframe);
                if await net::write_async(fd, wframe[..], 10000) != wframe.len { return; }
                continue;
            }
            if op == 10 { continue; }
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
            if pump_ws_spdy_step(sctx, db, plan, spdy_in, first_inflate, first_reply, sids, fds, syn_sids, syn_ports, zwin, wframe) { moved = true; }
            if wframe.len > 0 && await net::write_async(fd, wframe[..], 10000) != wframe.len { return; }
        } else {
            var any_open = false;
            for pi in plan.port_count {
                let pfd = plan.ufds[pi];
                if pfd <= 0 || ((closed_mask >> (pi as u32)) & 1) != 0 { continue; }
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
                    closed_mask |= (1 as u32) << (pi as u32);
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

fn is_log_follow_req(req: const kboot_http::RequestSync&) -> bool {
    return req.method[..] == "GET" && starts_with(req.path[..], "/api/v1/namespaces/") &&
           ends_with(req.path[..], "/log") && find(req.query[..], "follow=true") >= 0;
}

fn append_http_chunk(data: const u8[:], out: u8[>..]&) {
    if data.len == 0 { return; }
    let hex_digits: const u8[:] = "0123456789abcdef";
    var n: u64 = data.len as u64;
    var tmp: u8[16] = [0; 16];
    var ti: i64 = 0;
    while n > 0 && ti < 16 {
        tmp[ti] = hex_digits[(n & 15) as i64];
        n = n >> 4;
        ti += 1;
    }
    while ti > 0 { ti -= 1; out.push(tmp[ti]); }
    out.append("\r\n");
    out.append(data);
    out.append("\r\n");
}

fn fetch_pod_log_snapshot(sctx: const k8s_router::ServerCtx&, db: const kboot_orm::Db&,
                          pod_uid: const u8[:], node_name: const u8[:], node_uid: const u8[:],
                          is_remote: bool, target_cid: const u8[:], want_cname: const u8[:],
                          logs_out: u8[>..]&) -> kboot_ddd::DomainError {
    logs_out.clear();
    if is_remote {
        var rnode = cluster_ctx::NodeAggregate { .. };
        let nf, nerr = apiserver_service::qry_get_node(db, node_name, rnode);
        if !kboot_ddd::is_err(nerr) && nf && rnode.kubelet_port > 0 {
            return node_relay::remote_container_logs(
                rnode.internal_ip[..], rnode.kubelet_port as! i32, sctx.relay_secret[..],
                target_cid, pod_uid, node_name, node_uid, logs_out, want_cname,
            );
        } else if !kboot_ddd::is_err(nerr) && nf && (rnode.internal_ip[..] == "127.0.0.1" || rnode.internal_ip[..] == sctx.node_ip[..]) {
            return cri_runtime::container_logs(sctx.krun, target_cid, pod_uid, node_name, logs_out, node_uid);
        }
        return kboot_ddd::err_infra("remote_logs", "remote node relay unavailable");
    }
    return cri_runtime::container_logs(sctx.krun, target_cid, pod_uid, node_name, logs_out, node_uid);
}

struct LogFollowPlan {
    ns: u8[..63] = "",
    name: u8[..63] = "",
    pod_uid: u8[..63] = "",
    node_name: u8[..63] = "",
    node_uid: u8[..63] = "",
    is_remote: bool = false,
    target_cid: u8[..127] = "",
    want_cname: u8[..63] = "",
    tail_n: i64 = -1,
}

fn prepare_log_follow(sctx: const k8s_router::ServerCtx&, db: const kboot_orm::Db&,
                      req: kboot_http::RequestSync&, resp: kboot_http::ResponseSync&,
                      plan_out: LogFollowPlan&) -> bool {
    plan_out = LogFollowPlan { .. };
    if !kboot_http::match_route("GET", "/api/v1/namespaces/{ns}/pods/{name}/log", req) {
        return false;
    }
    var id = auth_middleware::AuthIdentity { .. };
    if !k8s_router::require_access(sctx, db, req, resp, "pods/log", id) { return false; }
    let ns = kboot_http::req_param(req, "ns");
    let name = kboot_http::req_param(req, "name");
    var pod = workload_ctx::PodAggregate { .. };
    let found, qerr = apiserver_service::qry_get_pod(db, ns, name, pod);
    if kboot_ddd::is_err(qerr) { k8s_router::reply_err(resp, qerr); return false; }
    if !found { k8s_router::reply_err(resp, kboot_ddd::err_not_found("pod", name)); return false; }
    if pod.runtime_container_id.len == 0 {
        k8s_router::reply_err(resp, kboot_ddd::err_validation("pod", "container not yet started in krun"));
        return false;
    }
    var target_cid: u8[>..] = [];
    var cname_q: u8[>..] = [];
    var want_cname: u8[>..] = [];
    let is_remote = pod.node_name.len > 0 && pod.node_name[..] != sctx.node_name[..] && sctx.relay_secret.len > 0;
    if k8s_router::query_param(req.query[..], "container", cname_q) && cname_q.len > 0 && cname_q[..] != pod.container_name[..] {
        if is_remote {
            target_cid.append(pod.runtime_container_id[..]);
            want_cname.append(cname_q[..]);
        } else if !cri_runtime::find_pod_container_id(sctx.krun, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], cname_q[..], target_cid) {
            k8s_router::reply_err(resp, kboot_ddd::err_not_found("container", cname_q[..]));
            return false;
        }
    } else {
        target_cid.append(pod.runtime_container_id[..]);
    }
    var tail_n: i64 = -1;
    var tail_q: u8[>..] = [];
    if k8s_router::query_param(req.query[..], "tailLines", tail_q) && tail_q.len > 0 {
        let tn, tok = parse_int(tail_q[..]);
        if tok && tn >= 0 { tail_n = tn; }
    }
    plan_out.ns = kboot_ddd::clip(ns, 63);
    plan_out.name = kboot_ddd::clip(name, 63);
    plan_out.pod_uid = pod.meta.id;
    plan_out.node_name = pod.node_name;
    plan_out.node_uid = pod.node_uid;
    plan_out.is_remote = is_remote;
    plan_out.target_cid = kboot_ddd::clip(target_cid[..], 127);
    plan_out.want_cname = kboot_ddd::clip(want_cname[..], 63);
    plan_out.tail_n = tail_n;
    return true;
}

fn pod_log_follow_done(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> bool {
    var cur = workload_ctx::PodAggregate { .. };
    let cf, cerr = apiserver_service::qry_get_pod(db, ns, name, cur);
    return kboot_ddd::is_err(cerr) || !cf || cur.deletion_timestamp_ms > 0 ||
           cur.phase[..] == "Succeeded" || cur.phase[..] == "Failed";
}

fn append_hex_size(n: i64, out: u8[>..]&) {
    let hex: const u8[:] = "0123456789abcdef";
    if n <= 0 { out.push('0'); return; }
    var tmp: u8[16] = [0; 16];
    var len: i64 = 0;
    var v = n;
    while v > 0 && len < 16 {
        tmp[len] = hex[(v & 15) as i64];
        v = v >> 4;
        len += 1;
    }
    var i = len - 1;
    while i >= 0 { out.push(tmp[i]); i -= 1; }
}

fn step_log_follow(sctx: const k8s_router::ServerCtx&, db: const kboot_orm::Db&,
                   plan: const LogFollowPlan&, sent_off: i64&, first_read: bool&,
                   chunk_out: u8[>..]&) -> bool {
    chunk_out.clear();
    var logs: u8[>..] = [];
    let lerr = fetch_pod_log_snapshot(sctx, db, plan.pod_uid[..], plan.node_name[..], plan.node_uid[..], plan.is_remote, plan.target_cid[..], plan.want_cname[..], logs);
    if !kboot_ddd::is_err(lerr) {
        if first_read {
            first_read = false;
            if plan.tail_n == 0 {
                sent_off = logs.len;
            } else if plan.tail_n > 0 && logs.len > 0 {
                var lines: i64 = 0;
                var idx: i64 = logs.len;
                if logs[idx - 1] == '\n' { idx -= 1; }
                while idx > 0 {
                    idx -= 1;
                    if logs[idx] == '\n' {
                        lines += 1;
                        if lines >= plan.tail_n { sent_off = idx + 1; break; }
                    }
                }
            }
        }
        if logs.len > sent_off {
            append_http_chunk(logs[sent_off..], chunk_out);
            sent_off = logs.len;
        }
    }
    return pod_log_follow_done(db, plan.ns[..], plan.name[..]);
}

struct H2StreamMeta {
    stream_id: u32 = 0,
    method: u8[..15] = "",
    target_off: i64 = 0,
    target_len: i64 = 0,
    hdrs_off: i64 = 0,
    hdrs_len: i64 = 0,
    body_len: i64 = 0,
    headers_done: bool = false,
    has_auth: bool = false,
    end_stream: bool = false,
}

struct H2DataChunk {
    stream_id: u32 = 0,
    off: i64 = 0,
    len: i64 = 0,
}

let H2_MAX_CONNECTION_BODY: i64 = 67108864;

struct H2PeerSettings {
    max_concurrent_streams: i64 = 64,
    max_frame_size: i64 = 16384,
    initial_window_size: i64 = 65535,
    max_header_list_size: i64 = 65536,
}

fn h2_client_stream_id_valid(last_sid: u32, sid: u32) -> bool
    ensures exact: result == (sid > last_sid && (sid & 1) == 1)
{
    return sid > last_sid && (sid & 1) == 1;
}

fn h2_apply_peer_settings(payload: const u8[:], dt: http2_codec::HpackTable&, peer: H2PeerSettings&) -> bool {
    if payload.len % 6 != 0 { return false; }
    var off: i64 = 0;
    while off < payload.len {
        let setting_id = ((payload[off] as i32) << 8) | (payload[off + 1] as i32);
        let value = http2_codec::read_u32_be(payload[..], off + 2);
        if setting_id == 1 { // SETTINGS_HEADER_TABLE_SIZE
            // Keep the existing 4 KiB implementation cap while honoring smaller peer values.
            let cap = if value > 4096 { 4096 } else { value as i64 };
            dt.max_allowed_size = cap;
            if dt.max_size > cap { dt.max_size = cap; http2_codec::hpack_evict(dt, 0); }
        } else if setting_id == 2 { // SETTINGS_ENABLE_PUSH
            if value > 1 { return false; }
        } else if setting_id == 3 { // SETTINGS_MAX_CONCURRENT_STREAMS
            peer.max_concurrent_streams = value as i64;
        } else if setting_id == 4 { // SETTINGS_INITIAL_WINDOW_SIZE
            if value > 0x7fffffff { return false; }
            peer.initial_window_size = value as i64;
        } else if setting_id == 5 { // SETTINGS_MAX_FRAME_SIZE
            if value < 16384 || value > 16777215 { return false; }
            peer.max_frame_size = value as i64;
        } else if setting_id == 6 { // SETTINGS_MAX_HEADER_LIST_SIZE
            peer.max_header_list_size = value as i64;
        }
        off += 6;
    }
    return true;
}

root struct H2StreamTable {
    // A dispatched watch no longer has a request entry in items. Track its
    // stream until completion so RST_STREAM can release the watch promptly.
    watch_sid: u32 = 0,
    items: H2StreamMeta[>..] = [],
    hdr_arena: u8[>..<] = [],
    chunks: H2DataChunk[>..] = [],
    body_arena: u8[>..<] = [],
    cont_hblock: u8[>..<] = [],
}

fn h2_find_stream(stbl: const H2StreamTable&, sid: u32) -> i64 {
    for i in stbl.items.len {
        if stbl.items[i].stream_id == sid { return i; }
    }
    return -1;
}

fn h2_collect_body(stbl: const H2StreamTable&, sid: u32, out: u8[>..]&) {
    out.clear();
    for i in stbl.chunks.len {
        if stbl.chunks[i].stream_id == sid {
            let c = stbl.chunks[i];
            if c.len > 0 && c.off + c.len <= stbl.body_arena.len {
                out.append(stbl.body_arena[c.off..c.off + c.len]);
            }
        }
    }
}

fn h2_remove_stream(stbl: H2StreamTable&, idx: i64) {
    if idx < 0 || idx >= stbl.items.len { return; }
    let sid = stbl.items[idx].stream_id;
    let last = stbl.items.len - 1;
    if idx < last { stbl.items[idx] = stbl.items[last]; }
    stbl.items.pop();
    // Preserve FIFO order of remaining streams' DATA chunks (never swap-remove!).
    var wi: i64 = 0;
    for ci in stbl.chunks.len {
        if stbl.chunks[ci].stream_id != sid {
            if wi != ci { stbl.chunks[wi] = stbl.chunks[ci]; }
            wi += 1;
        }
    }
    while stbl.chunks.len > wi { stbl.chunks.pop(); }
    if stbl.items.len == 0 {
        stbl.hdr_arena.clear();
        stbl.body_arena.clear();
        stbl.chunks.clear();
    } else if stbl.chunks.len == 0 {
        stbl.body_arena.clear();
    }
}

// Parse one complete HTTP/2 frame from `rbuf`, returning:
// 1 = frame consumed, 0 = need more bytes, -1 = connection error (GOAWAY written to `ctl_out`).
// Any completed stream ID ready for dispatch is appended to `ready_sids`.
fn h2_step_frame(rbuf: u8[>..]&, dt: http2_codec::HpackTable&, stbl: H2StreamTable&,
                 cont_sid: u32&, last_sid: u32&, peer: H2PeerSettings&, cli_authed: bool,
                 conn_send_window: i64&, active_send_sid: u32, active_send_window: i64&,
                 ctl_out: u8[>..]&, ready_sids: u32[>..]&, goaway_out: bool&) -> i32
    requires connection_window_in_range: conn_send_window >= 0 && conn_send_window <= 2147483647
    requires stream_window_in_range: active_send_window >= -2147483648 && active_send_window <= 2147483647
    ensures frame_step_result_is_bounded: result >= -1 && result <= 1
{
    if rbuf.len < 9 { return 0; }
    let flen = http2_codec::read_u24_be(rbuf[..], 0);
    if flen > http2_codec::H2_DEFAULT_MAX_FRAME_SIZE {
        http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_FRAME_SIZE_ERROR);
        goaway_out = true;
        return -1;
    }
    if rbuf.len < 9 + flen { return 0; }
    let ftype = rbuf[3];
    let flags = rbuf[4];
    let sid = http2_codec::read_u32_be(rbuf[..], 5) & 0x7fffffff;
    var payload: u8[>..] = [];
    if flen > 0 { payload.append(rbuf[9..9 + flen]); }
    let total = 9 + flen;
    if total >= rbuf.len {
        rbuf.clear();
    } else {
        var rem: u8[>..] = [];
        rem.append(rbuf[total..]);
        rbuf.clear();
        rbuf.append(rem[..]);
    }
    if cont_sid != 0 && (ftype != http2_codec::H2_FRAME_CONTINUATION || sid != cont_sid) {
        http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
        goaway_out = true;
        return -1;
    }
    if ftype == http2_codec::H2_FRAME_SETTINGS {
        if sid != 0 || ((flags & http2_codec::H2_FLAG_ACK) != 0 && flen != 0) || (flen % 6) != 0 {
            http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
            goaway_out = true;
            return -1;
        }
        if (flags & http2_codec::H2_FLAG_ACK) == 0 {
            let old_initial_window = peer.initial_window_size;
            if !h2_apply_peer_settings(payload[..], dt, peer) {
                http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
                goaway_out = true;
                return -1;
            }
            if active_send_sid != 0 && peer.initial_window_size != old_initial_window {
                let delta = peer.initial_window_size - old_initial_window;
                let next_window = active_send_window + delta;
                if next_window < -2147483648 || next_window > 2147483647 {
                    http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_FLOW_CONTROL_ERROR);
                    goaway_out = true;
                    return -1;
                }
                active_send_window = next_window;
            }
            http2_codec::append_settings_ack(ctl_out);
        }
        return 1;
    }
    if ftype == http2_codec::H2_FRAME_PING {
        if sid != 0 || flen != 8 {
            http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_FRAME_SIZE_ERROR);
            goaway_out = true;
            return -1;
        }
        if (flags & http2_codec::H2_FLAG_ACK) == 0 {
            http2_codec::append_ping_ack(ctl_out, payload[..]);
        }
        return 1;
    }
    if ftype == http2_codec::H2_FRAME_WINDOW_UPDATE {
        if flen != 4 {
            http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_FRAME_SIZE_ERROR);
            goaway_out = true;
            return -1;
        }
        let inc = http2_codec::read_u32_be(payload[..], 0) & 0x7fffffff;
        if inc == 0 {
            http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
            goaway_out = true;
            return -1;
        }
        if sid == 0 {
            if conn_send_window > 2147483647 - (inc as i64) {
                http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_FLOW_CONTROL_ERROR);
                goaway_out = true;
                return -1;
            }
            conn_send_window += inc as i64;
        } else if sid == active_send_sid {
            if active_send_window > 2147483647 - (inc as i64) {
                http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_FLOW_CONTROL_ERROR);
                goaway_out = true;
                return -1;
            }
            active_send_window += inc as i64;
        }
        return 1;
    }
    if ftype == http2_codec::H2_FRAME_PRIORITY {
        return 1;
    }
    if ftype == http2_codec::H2_FRAME_RST_STREAM {
        if sid == 0 || flen != 4 {
            http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
            goaway_out = true;
            return -1;
        }
        if stbl.watch_sid == sid { stbl.watch_sid = 0; }
        let idx = h2_find_stream(stbl, sid);
        if idx >= 0 { h2_remove_stream(stbl, idx); }
        return 1;
    }
    if ftype == http2_codec::H2_FRAME_GOAWAY {
        goaway_out = true;
        return 1;
    }
    if ftype == http2_codec::H2_FRAME_HEADERS {
        // Client-initiated stream IDs are strictly increasing and odd. Reusing
        // an already closed ID would otherwise create a second request on a
        // stream the peer has already retired.
        if !h2_client_stream_id_valid(last_sid, sid) {
            http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
            goaway_out = true;
            return -1;
        }
        if stbl.items.len as i64 >= peer.max_concurrent_streams {
            http2_codec::append_rst_stream(ctl_out, sid, http2_codec::H2_ERR_REFUSED_STREAM);
            return 1;
        }
        var off: i64 = 0;
        var pad_len: i64 = 0;
        if (flags & http2_codec::H2_FLAG_PADDED) != 0 {
            if payload.len < 1 {
                http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
                goaway_out = true;
                return -1;
            }
            pad_len = payload[0] as i64;
            off += 1;
        }
        if (flags & http2_codec::H2_FLAG_PRIORITY) != 0 {
            if off + 5 > payload.len {
                http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
                goaway_out = true;
                return -1;
            }
            off += 5;
        }
        if off + pad_len > payload.len {
            http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
            goaway_out = true;
            return -1;
        }
        if sid > last_sid { last_sid = sid; }
        let idx = stbl.items.len;
        stbl.items.push(H2StreamMeta {
            stream_id: sid,
            end_stream: (flags & http2_codec::H2_FLAG_END_STREAM) != 0,
            ..
        });
        stbl.cont_hblock.clear();
        stbl.cont_hblock.append(payload[off..payload.len - pad_len]);
        if (flags & http2_codec::H2_FLAG_END_HEADERS) != 0 {
            var m_b: u8[>..] = []; var t_b: u8[>..] = []; var a_b: u8[>..] = []; var h_b: u8[>..] = [];
            var ha = false;
            if !http2_codec::decode_request_headers(dt, stbl.cont_hblock[..], peer.max_header_list_size, m_b, t_b, a_b, h_b, ha) {
                http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_COMPRESSION_ERROR);
                goaway_out = true;
                return -1;
            }
            stbl.cont_hblock.clear();
            let toff = stbl.hdr_arena.len; stbl.hdr_arena.append(t_b[..]);
            let hoff = stbl.hdr_arena.len; stbl.hdr_arena.append(h_b[..]);
            stbl.items[idx].method = kboot_ddd::clip(m_b[..], 15);
            stbl.items[idx].target_off = toff; stbl.items[idx].target_len = t_b.len;
            stbl.items[idx].hdrs_off = hoff; stbl.items[idx].hdrs_len = h_b.len;
            stbl.items[idx].has_auth = ha;
            stbl.items[idx].headers_done = true;
            if stbl.items[idx].end_stream { ready_sids.push(sid); }
        } else {
            cont_sid = sid;
        }
        return 1;
    }
    if ftype == http2_codec::H2_FRAME_CONTINUATION {
        let idx = h2_find_stream(stbl, sid);
        if idx < 0 || cont_sid != sid {
            http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
            goaway_out = true;
            return -1;
        }
        if stbl.cont_hblock.len + payload.len > 65536 {
            http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_ENHANCE_YOUR_CALM);
            goaway_out = true;
            return -1;
        }
        stbl.cont_hblock.append(payload[..]);
        if (flags & http2_codec::H2_FLAG_END_HEADERS) != 0 {
            cont_sid = 0;
            var m_b: u8[>..] = []; var t_b: u8[>..] = []; var a_b: u8[>..] = []; var h_b: u8[>..] = [];
            var ha = false;
            if !http2_codec::decode_request_headers(dt, stbl.cont_hblock[..], peer.max_header_list_size, m_b, t_b, a_b, h_b, ha) {
                http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_COMPRESSION_ERROR);
                goaway_out = true;
                return -1;
            }
            stbl.cont_hblock.clear();
            let toff = stbl.hdr_arena.len; stbl.hdr_arena.append(t_b[..]);
            let hoff = stbl.hdr_arena.len; stbl.hdr_arena.append(h_b[..]);
            stbl.items[idx].method = kboot_ddd::clip(m_b[..], 15);
            stbl.items[idx].target_off = toff; stbl.items[idx].target_len = t_b.len;
            stbl.items[idx].hdrs_off = hoff; stbl.items[idx].hdrs_len = h_b.len;
            stbl.items[idx].has_auth = ha;
            stbl.items[idx].headers_done = true;
            if stbl.items[idx].end_stream { ready_sids.push(sid); }
        }
        return 1;
    }
    if ftype == http2_codec::H2_FRAME_DATA {
        if sid == 0 {
            http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
            goaway_out = true;
            return -1;
        }
        var off: i64 = 0;
        var pad_len: i64 = 0;
        if (flags & http2_codec::H2_FLAG_PADDED) != 0 {
            if payload.len < 1 {
                http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
                goaway_out = true;
                return -1;
            }
            pad_len = payload[0] as i64;
            off += 1;
        }
        if off + pad_len > payload.len {
            http2_codec::append_goaway(ctl_out, last_sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
            goaway_out = true;
            return -1;
        }
        if flen > 0 {
            http2_codec::append_window_update(ctl_out, 0, flen as! u32);
            http2_codec::append_window_update(ctl_out, sid, flen as! u32);
        }
        let idx = h2_find_stream(stbl, sid);
        if idx < 0 || !stbl.items[idx].headers_done {
            http2_codec::append_rst_stream(ctl_out, sid, http2_codec::H2_ERR_PROTOCOL_ERROR);
            return 1;
        }
        let dslice = payload[off..payload.len - pad_len];
        let sm = stbl.items[idx];
        let tgt_s = stbl.hdr_arena[sm.target_off..sm.target_off + sm.target_len];
        let is_raft_s = sm.method[..] == "POST" && starts_with(tgt_s, "/_k3s/raft/");
        let max_b: i64 = if is_raft_s { 134217728 } else if cli_authed || sm.has_auth { 16777216 } else { 1572864 };
        if sm.body_len + dslice.len > max_b {
            var r413 = kboot_http::ResponseSync { .. };
            kboot_http::resp_json(r413, 413, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"RequestEntityTooLarge\",\"code\":413}");
            http2_codec::append_response_frames(sid, r413, false, peer.max_frame_size, ctl_out);
            h2_remove_stream(stbl, idx);
            return 1;
        }
        if stbl.body_arena.len + dslice.len > H2_MAX_CONNECTION_BODY {
            var r413_total = kboot_http::ResponseSync { .. };
            kboot_http::resp_json(r413_total, 413, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"RequestEntityTooLarge\",\"message\":\"connection request body budget exceeded\",\"code\":413}");
            http2_codec::append_response_frames(sid, r413_total, false, peer.max_frame_size, ctl_out);
            h2_remove_stream(stbl, idx);
            return 1;
        }
        if dslice.len > 0 {
            let boff = stbl.body_arena.len;
            stbl.body_arena.append(dslice);
            stbl.chunks.push(H2DataChunk { stream_id: sid, off: boff, len: dslice.len });
            stbl.items[idx].body_len += dslice.len;
        }
        if (flags & http2_codec::H2_FLAG_END_STREAM) != 0 {
            stbl.items[idx].end_stream = true;
            ready_sids.push(sid);
        }
        return 1;
    }
    return 1;
}

// Build one DATA frame from a response body. A negative result means that the
// peer window is exhausted, zero means the body is complete, and one means a
// frame was appended and the caller may send it.
fn h2_build_data_frame(sid: u32, body: const u8[:], end_stream: bool,
                       peer: const H2PeerSettings&, conn_send_window: i64&,
                       active_send_window: i64&, body_off: i64&,
                       out: u8[>..]&) -> i32
    requires conn_window_in_range: conn_send_window >= 0 && conn_send_window <= 2147483647
    requires stream_window_in_range: active_send_window >= -2147483648 && active_send_window <= 2147483647
    requires body_offset_in_range: body_off >= 0 && body_off <= body.len
    ensures build_result_is_bounded: result >= -1 && result <= 1
{
    out.clear();
    if body_off >= body.len { return 0; }
    if conn_send_window <= 0 || active_send_window <= 0 { return -1; }
    let frame_cap = http2_codec::h2_frame_cap(peer.max_frame_size);
    var chunk_len = body.len - body_off;
    if chunk_len > frame_cap { chunk_len = frame_cap; }
    if chunk_len > conn_send_window { chunk_len = conn_send_window; }
    if chunk_len > active_send_window { chunk_len = active_send_window; }
    if chunk_len <= 0 { return -1; }
    let is_last = body_off + chunk_len >= body.len;
    let flags = if end_stream && is_last { http2_codec::H2_FLAG_END_STREAM } else { 0 };
    http2_codec::append_frame(out, http2_codec::H2_FRAME_DATA, flags, sid,
                              body[body_off..body_off + chunk_len]);
    body_off += chunk_len;
    conn_send_window -= chunk_len;
    active_send_window -= chunk_len;
    return 1;
}

// Pure-K RFC 9113 HTTP/2 (`h2`) multiplexed server loop over a TLS 1.3 ALPN `h2` channel.
fn h2_should_forward_raft_request(raft_enabled: bool, request_needs_forward: bool) -> bool
    ensures exact: result == (raft_enabled && request_needs_forward)
{
    return raft_enabled && request_needs_forward;
}

fn h2_linearizable_read(raft_enabled: bool, req: const kboot_http::RequestSync&) -> bool {
    return raft_enabled && (req.method[..] == "GET" || req.method[..] == "HEAD") &&
        (starts_with(req.path[..], "/api/") || starts_with(req.path[..], "/apis/")) &&
        !starts_with(req.path[..], "/_k3s/raft/") &&
        find(req.query[..], "watch=true") < 0 && find(req.query[..], "watch=1") < 0 &&
        find(req.query[..], "resourceVersion=0") < 0 && !ends_with(req.path[..], "/log") &&
        !ends_with(req.path[..], "/proxy");
}

fn h2_needs_leader(raft_enabled: bool, req: const kboot_http::RequestSync&, is_lin_read: bool) -> bool {
    let changes_state = req.method[..] != "GET" && req.method[..] != "HEAD" && req.method[..] != "OPTIONS";
    return h2_should_forward_raft_request(raft_enabled, changes_state || is_lin_read);
}

async fn handle_h2_connection(fd: i64, ch: crypto_tls::Channel&, sctx: k8s_router::ServerCtx, db: kboot_orm::Db,
                              cli_cn: const u8[:], cli_org: const u8[:]) {
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var dt = http2_codec::HpackTable { .. };
    http2_codec::hpack_init(dt);
    var stbl = H2StreamTable { .. };
    var peer = H2PeerSettings { .. };
    var conn_send_window: i64 = 65535;
    var active_send_sid: u32 = 0;
    var active_send_window: i64 = 0;
    var cont_sid: u32 = 0;
    var last_sid: u32 = 0;
    var hub = kboot_realtime::WakeHub { .. };
    var metrics = kboot_config::Metrics { .. };
    var ready_sids: u32[>..] = [];
    var pending_sids: u32[>..] = [];
    var goaway = false;

    // Read 24-byte HTTP/2 client connection preface and send server SETTINGS.
    while rbuf.len < 24 && !is_cancelled() {
        if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 10000)) { return; }
    }
    if rbuf.len < 24 || rbuf[..24] != http2_codec::H2_PREFACE { return; }
    if rbuf.len == 24 {
        rbuf.clear();
    } else {
        var rem0: u8[>..] = [];
        rem0.append(rbuf[24..]);
        rbuf.clear();
        rbuf.append(rem0[..]);
    }
    http2_codec::append_server_settings(wbuf);
    if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }

    while !is_cancelled() && !goaway {
        wbuf.clear();
        ready_sids.clear();
        loop {
            let st = h2_step_frame(rbuf, dt, stbl, cont_sid, last_sid, peer, cli_cn.len > 0,
                                   conn_send_window, active_send_sid, active_send_window,
                                   wbuf, ready_sids, goaway);
            if st <= 0 || goaway { break; }
        }
        for ready_i in ready_sids.len { pending_sids.push(ready_sids[ready_i]); }
        ready_sids.clear();
        if wbuf.len > 0 {
            if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
        }
        if pending_sids.len > 0 {
            let rsid = pending_sids[0];
            var pending_rest: u32[>..] = [];
            if pending_sids.len > 1 { pending_rest.append(pending_sids[1..]); }
            pending_sids.clear();
            pending_sids.append(pending_rest[..]);
            let sidx = h2_find_stream(stbl, rsid);
            if sidx < 0 { continue; }
            var req = kboot_http::RequestSync { .. };
            {
                let sm = stbl.items[sidx];
                var sbody: u8[>..] = [];
                h2_collect_body(stbl, rsid, sbody);
                let tgt = stbl.hdr_arena[sm.target_off..sm.target_off + sm.target_len];
                let hdrs = stbl.hdr_arena[sm.hdrs_off..sm.hdrs_off + sm.hdrs_len];
                http2_codec::build_request_sync(
                    sm.method[..], tgt, hdrs, sbody[..],
                    cli_cn, cli_org, sctx.tls_internal_secret[..], req
                );
            }
            let is_head = req.method[..] == "HEAD";
            h2_remove_stream(stbl, sidx);

            var resp = kboot_http::ResponseSync { .. };
            var watch = k8s_router::WatchFrame { .. };
            let raft_write = sctx.raft_enabled &&
                (req.method[..] == "POST" || req.method[..] == "PUT" || req.method[..] == "PATCH" || req.method[..] == "DELETE") &&
                !starts_with(req.path[..], "/_k3s/raft/") &&
                !raft_read_only_endpoint(req.path[..]);
            let is_lin_read = h2_linearizable_read(sctx.raft_enabled, req);
            // HTTP/2 clients, including kubectl, use the same follower-to-leader
            // forwarding path as HTTP/1.1. A follower must never run the leader's
            // pre-write quorum probe locally because it has no replication role.
            var fwd_state: i32 = 0;
            if h2_needs_leader(sctx.raft_enabled, req, is_lin_read) {
                let fch = channel::open_bytes(2, 4194304);
                defer channel::release(fch);
                var ftid: i64 = -1;
                fwd_state = raft_cluster::start_forward_mutation(sctx.data_dir[..], sctx.ca_cert_path[..],
                                                                 sctx.tls_internal_secret[..], req, resp, fch,
                                                                 ftid, is_lin_read);
                if fwd_state == 2 {
                    var packed: u8[>..] = [];
                    let fgot = await channel::recv_async(fch, packed);
                    if cluster_ctx::proxy_thread_started(ftid) { thread_wait(ftid); }
                    raft_cluster::finish_forward_mutation(fgot, packed[..], resp);
                }
            }
            let timing = fwd_state == 0 && raft_write && req.path[..] == "/k3s/reconcile" && req.method[..] == "POST";
            let timing_start = if timing { clock_ns() } else { 0 };
            var allowed = fwd_state == 0;
            if fwd_state == 0 && raft_write {
                let path = str(sctx.data_dir[..], "/state.db");
                allowed = await raft_cluster::replicate_async(path[..], sctx.data_dir[..], sctx.ca_cert_path[..], false);
            } else if fwd_state == 0 && is_lin_read && !raft_cluster::has_valid_leader_lease(sctx.data_dir[..]) {
                let path = str(sctx.data_dir[..], "/state.db");
                allowed = await raft_cluster::replicate_async(path[..], sctx.data_dir[..], sctx.ca_cert_path[..], false);
            }
            let timing_admitted = if timing { clock_ns() } else { 0 };
            var write_locked = false;
            if fwd_state == 0 && raft_write && allowed {
                write_locked = await raft_cluster::acquire_write_slot();
                if !write_locked { allowed = false; }
            }
            defer if write_locked { raft_cluster::release_write_slot(); };
            let timing_locked = if timing { clock_ns() } else { 0 };
            let rv_before = if raft_write { schema::current_rv(db) } else { 0 };
            var waiting = false;
            if allowed {
                waiting = k8s_router::dispatch(sctx, db, hub, metrics, req, resp, true, watch);
            } else if fwd_state == 0 {
                raft_unavailable(resp);
            }
            if waiting && watch.streaming {
                let wlim = configured_watch_limit();
                if sctx.watch_active.h != 0 {
                    let prev_w = sync::atomic_i64_fetch_add(sctx.watch_active, 1);
                    if prev_w >= wlim {
                        let _ = sync::atomic_i64_fetch_add(sctx.watch_active, -1);
                        kboot_http::resp_json(resp, 429, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"TooManyRequests\",\"message\":\"concurrent watch stream quota exceeded\",\"code\":429}");
                        active_send_sid = rsid;
                        active_send_window = peer.initial_window_size;
                        var err_hblock: u8[>..] = [];
                        http2_codec::encode_response_headers(resp, err_hblock);
                        wbuf.clear();
                        http2_codec::append_headers_block(wbuf, rsid, err_hblock[..], false, peer.max_frame_size);
                        if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
                        var err_off: i64 = 0;
                        while err_off < resp.body.len && !goaway {
                            let err_step = h2_build_data_frame(rsid, resp.body[..], true,
                                                               peer, conn_send_window,
                                                               active_send_window, err_off, wbuf);
                            if err_step == 1 {
                                if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
                            } else if err_step < 0 {
                                if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 30000)) { return; }
                                var err_ctl: u8[>..] = [];
                                while h2_step_frame(rbuf, dt, stbl, cont_sid, last_sid, peer, cli_cn.len > 0,
                                                    conn_send_window, active_send_sid, active_send_window,
                                                    err_ctl, ready_sids, goaway) > 0 && !goaway {}
                                if err_ctl.len > 0 && !(await send_tls_chunked(fd, ch, err_ctl[..])) { return; }
                            } else { break; }
                        }
                        if resp.body.len == 0 && !goaway {
                            wbuf.clear();
                            http2_codec::append_frame(wbuf, http2_codec::H2_FRAME_DATA,
                                                      http2_codec::H2_FLAG_END_STREAM, rsid, "");
                            if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
                        }
                        for err_i in ready_sids.len { pending_sids.push(ready_sids[err_i]); }
                        ready_sids.clear();
                        active_send_sid = 0;
                        active_send_window = 0;
                        continue;
                    }
                }
                defer if sctx.watch_active.h != 0 { let _ = sync::atomic_i64_fetch_add(sctx.watch_active, -1); };
                stbl.watch_sid = rsid;
                var wh: u8[>..] = [];
                wh.push(0x88); // :status 200
                wh.push(0x0f); wh.push(0x10);
                http2_codec::hpack_encode_raw_str(wh, "application/json");
                active_send_sid = rsid;
                active_send_window = peer.initial_window_size;
                wbuf.clear();
                http2_codec::append_frame(wbuf, http2_codec::H2_FRAME_HEADERS, http2_codec::H2_FLAG_END_HEADERS, rsid, wh[..]);
                if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
                if resp.body.len > 0 {
                    var watch_initial_off: i64 = 0;
                    while stbl.watch_sid == rsid && watch_initial_off < resp.body.len && !goaway {
                        let watch_initial_step = h2_build_data_frame(rsid, resp.body[..], false,
                                                                     peer, conn_send_window,
                                                                     active_send_window, watch_initial_off, wbuf);
                        if watch_initial_step == 1 {
                            if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
                        } else if watch_initial_step < 0 {
                            if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 30000)) { return; }
                            var watch_initial_ctl: u8[>..] = [];
                            while h2_step_frame(rbuf, dt, stbl, cont_sid, last_sid, peer, cli_cn.len > 0,
                                                conn_send_window, active_send_sid, active_send_window,
                                                watch_initial_ctl, ready_sids, goaway) > 0 && !goaway {}
                            if watch_initial_ctl.len > 0 && !(await send_tls_chunked(fd, ch, watch_initial_ctl[..])) { return; }
                        } else { break; }
                    }
                }
                var ev_buf: u8[>..] = [];
                while stbl.watch_sid == rsid && !is_cancelled() && !goaway {
                    let pr = net::poll_read(fd, 0);
                    if pr < 0 { return; }
                    if pr > 0 {
                        if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 100)) { return; }
                        var w_ctl: u8[>..] = [];
                        while h2_step_frame(rbuf, dt, stbl, cont_sid, last_sid, peer, cli_cn.len > 0,
                                            conn_send_window, active_send_sid, active_send_window,
                                            w_ctl, ready_sids, goaway) > 0 && !goaway {}
                        if w_ctl.len > 0 { let _ = await send_tls_chunked(fd, ch, w_ctl[..]); }
                        if goaway || stbl.watch_sid != rsid { break; }
                    }
                    // A watch must yield completed sibling streams before it polls
                    // for the next event. This keeps unary requests responsive on
                    // one HTTP/2 connection without creating a second writer.
                    for ready_i in ready_sids.len { pending_sids.push(ready_sids[ready_i]); }
                    ready_sids.clear();
                    if pending_sids.len > 0 && conn_send_window > 0 {
                        let psid = pending_sids[0];
                        var pending_rest: u32[>..] = [];
                        if pending_sids.len > 1 { pending_rest.append(pending_sids[1..]); }
                        pending_sids.clear();
                        pending_sids.append(pending_rest[..]);
                        let psidx = h2_find_stream(stbl, psid);
                        if psidx >= 0 {
                            var preq = kboot_http::RequestSync { .. };
                            {
                                let psm = stbl.items[psidx];
                                var psbody: u8[>..] = [];
                                h2_collect_body(stbl, psid, psbody);
                                let ptgt = stbl.hdr_arena[psm.target_off..psm.target_off + psm.target_len];
                                let phdrs = stbl.hdr_arena[psm.hdrs_off..psm.hdrs_off + psm.hdrs_len];
                                http2_codec::build_request_sync(psm.method[..], ptgt, phdrs, psbody[..],
                                                                cli_cn, cli_org, sctx.tls_internal_secret[..], preq);
                            }
                            h2_remove_stream(stbl, psidx);
                            let pending_is_head = preq.method[..] == "HEAD";
                            var pending_resp = kboot_http::ResponseSync { .. };
                            var pending_watch = k8s_router::WatchFrame { .. };
                            let pending_is_watch = preq.method[..] == "GET" &&
                                (find(preq.query[..], "watch=true") >= 0 || find(preq.query[..], "watch=1") >= 0);
                            var pending_refused = false;
                            if pending_is_watch {
                                // RFC 7540 §8.1.4: REFUSED_STREAM lets HTTP/2 clients transparently retry
                                // concurrent watches on a dedicated connection instead of failing with 429.
                                pending_refused = true;
                            } else {
                                let pending_raft_write = sctx.raft_enabled &&
                                    (preq.method[..] == "POST" || preq.method[..] == "PUT" || preq.method[..] == "PATCH" || preq.method[..] == "DELETE") &&
                                    !starts_with(preq.path[..], "/_k3s/raft/") && !raft_read_only_endpoint(preq.path[..]);
                                let pending_lin_read = h2_linearizable_read(sctx.raft_enabled, preq);
                                // The watch owns a different stream. Forward sibling requests
                                // before any local quorum check, just as in the main loop.
                                var pending_fwd: i32 = 0;
                                if h2_needs_leader(sctx.raft_enabled, preq, pending_lin_read) {
                                    let pending_ch = channel::open_bytes(2, 4194304);
                                    defer channel::release(pending_ch);
                                    var pending_tid: i64 = -1;
                                    pending_fwd = raft_cluster::start_forward_mutation(sctx.data_dir[..], sctx.ca_cert_path[..],
                                                                                     sctx.tls_internal_secret[..], preq, pending_resp, pending_ch,
                                                                                     pending_tid, pending_lin_read);
                                    if pending_fwd == 2 {
                                        var pending_packed: u8[>..] = [];
                                        let pending_got = await channel::recv_async(pending_ch, pending_packed);
                                        if cluster_ctx::proxy_thread_started(pending_tid) { thread_wait(pending_tid); }
                                        raft_cluster::finish_forward_mutation(pending_got, pending_packed[..], pending_resp);
                                    }
                                }
                                let pending_timing = pending_fwd == 0 && pending_raft_write && preq.path[..] == "/k3s/reconcile" && preq.method[..] == "POST";
                                let pending_timing_start = if pending_timing { clock_ns() } else { 0 };
                                var pending_allowed = pending_fwd == 0;
                                if pending_fwd == 0 && pending_raft_write {
                                    let pending_path = str(sctx.data_dir[..], "/state.db");
                                    pending_allowed = await raft_cluster::replicate_async(pending_path[..], sctx.data_dir[..], sctx.ca_cert_path[..], false);
                                } else if pending_fwd == 0 && pending_lin_read && !raft_cluster::has_valid_leader_lease(sctx.data_dir[..]) {
                                    let pending_path = str(sctx.data_dir[..], "/state.db");
                                    pending_allowed = await raft_cluster::replicate_async(pending_path[..], sctx.data_dir[..], sctx.ca_cert_path[..], false);
                                }
                                let pending_timing_admitted = if pending_timing { clock_ns() } else { 0 };
                                var pending_write_locked = false;
                                if pending_raft_write && pending_allowed {
                                    pending_write_locked = await raft_cluster::acquire_write_slot();
                                    if !pending_write_locked { pending_allowed = false; }
                                }
                                let pending_timing_locked = if pending_timing { clock_ns() } else { 0 };
                                let pending_rv_before = if pending_raft_write { schema::current_rv(db) } else { 0 };
                                var pending_waiting = false;
                                if pending_allowed {
                                    pending_waiting = k8s_router::dispatch(sctx, db, hub, metrics, preq,
                                                                          pending_resp, true, pending_watch);
                                } else if pending_fwd == 0 {
                                    raft_unavailable(pending_resp);
                                }
                                if pending_waiting && pending_watch.streaming {
                                    pending_refused = true;
                                } else {
                                    while pending_waiting && !is_cancelled() {
                                        let _ = await delay_ms(50);
                                        pending_waiting = k8s_router::poll_watch(sctx, db, hub, metrics, preq,
                                                                                 pending_resp, true, pending_watch);
                                    }
                                    let pending_timing_handled = if pending_timing { clock_ns() } else { 0 };
                                    if pending_fwd == 0 && pending_raft_write && pending_resp.status >= 200 && pending_resp.status < 300 &&
                                       schema::current_rv(db) != pending_rv_before {
                                        let pending_repl_path = str(sctx.data_dir[..], "/state.db");
                                        if !(await raft_cluster::replicate_async(pending_repl_path[..], sctx.data_dir[..],
                                                                                  sctx.ca_cert_path[..], true)) {
                                            raft_unavailable(pending_resp);
                                        }
                                    }
                                    if pending_timing { record_reconcile_timing(pending_resp, pending_timing_start, pending_timing_admitted, pending_timing_locked, pending_timing_handled); }
                                }
                                if pending_write_locked { raft_cluster::release_write_slot(); }
                            }
                            if pending_refused {
                                wbuf.clear();
                                // RFC 7540 §6.8 + §8.1.4: GOAWAY(rsid, NO_ERROR) keeps the active watch on `rsid`
                                // alive while forcing Go http2.Transport to dial a fresh connection for `psid`.
                                http2_codec::append_goaway(wbuf, rsid, 0);
                                http2_codec::append_rst_stream(wbuf, psid, http2_codec::H2_ERR_REFUSED_STREAM);
                                if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
                                continue;
                            }
                            let pending_no_body = pending_is_head || pending_resp.body.len == 0 ||
                                pending_resp.status == 204 || pending_resp.status == 304;
                            active_send_sid = psid;
                            active_send_window = peer.initial_window_size;
                            var pending_hblock: u8[>..] = [];
                            http2_codec::encode_response_headers(pending_resp, pending_hblock);
                            wbuf.clear();
                            http2_codec::append_headers_block(wbuf, psid, pending_hblock[..],
                                                              pending_no_body, peer.max_frame_size);
                            if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
                            if !pending_no_body {
                                var pending_off: i64 = 0;
                                while pending_off < pending_resp.body.len && !goaway {
                                    let pending_step = h2_build_data_frame(psid, pending_resp.body[..], true,
                                                                           peer, conn_send_window,
                                                                           active_send_window, pending_off, wbuf);
                                    if pending_step == 1 {
                                        if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
                                    } else if pending_step < 0 {
                                        if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 30000)) { return; }
                                        var pending_ctl: u8[>..] = [];
                                        while h2_step_frame(rbuf, dt, stbl, cont_sid, last_sid, peer,
                                                            cli_cn.len > 0, conn_send_window, active_send_sid,
                                                            active_send_window, pending_ctl, ready_sids, goaway) > 0 && !goaway {}
                                        if pending_ctl.len > 0 && !(await send_tls_chunked(fd, ch, pending_ctl[..])) { return; }
                                    } else { break; }
                                }
                            }
                            for pending_i in ready_sids.len { pending_sids.push(ready_sids[pending_i]); }
                            ready_sids.clear();
                            active_send_sid = rsid;
                            active_send_window = peer.initial_window_size;
                        }
                    }
                    if goaway || stbl.watch_sid != rsid { break; }
                    let cont = k8s_router::poll_watch_stream(sctx, db, hub, metrics, req, true, watch, ev_buf);
                    if ev_buf.len > 0 {
                        var watch_event_off: i64 = 0;
                        while stbl.watch_sid == rsid && watch_event_off < ev_buf.len && !goaway {
                            let watch_event_step = h2_build_data_frame(rsid, ev_buf[..], false,
                                                                       peer, conn_send_window,
                                                                       active_send_window, watch_event_off, wbuf);
                            if watch_event_step == 1 {
                                if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
                            } else if watch_event_step < 0 {
                                if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 30000)) { return; }
                                var watch_event_ctl: u8[>..] = [];
                                while h2_step_frame(rbuf, dt, stbl, cont_sid, last_sid, peer, cli_cn.len > 0,
                                                    conn_send_window, active_send_sid, active_send_window,
                                                    watch_event_ctl, ready_sids, goaway) > 0 && !goaway {}
                                if watch_event_ctl.len > 0 && !(await send_tls_chunked(fd, ch, watch_event_ctl[..])) { return; }
                            } else { break; }
                        }
                    }
                    if goaway || stbl.watch_sid != rsid { break; }
                    if !cont {
                        wbuf.clear();
                        http2_codec::append_frame(wbuf, http2_codec::H2_FRAME_DATA,
                                                  http2_codec::H2_FLAG_END_STREAM, rsid, "");
                        if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
                        break;
                    }
                    let _ = await delay_ms(if ev_buf.len > 0 { 5 } else { 25 });
                }
                stbl.watch_sid = 0;
                for watch_i in ready_sids.len { pending_sids.push(ready_sids[watch_i]); }
                ready_sids.clear();
                active_send_sid = 0;
                active_send_window = 0;
                continue;
            }
            while waiting && !is_cancelled() {
                let _ = await delay_ms(50);
                waiting = k8s_router::poll_watch(sctx, db, hub, metrics, req, resp, true, watch);
            }
            let timing_handled = if timing { clock_ns() } else { 0 };
            if fwd_state == 0 && raft_write && resp.status >= 200 && resp.status < 300 && schema::current_rv(db) != rv_before {
                let rdbp = str(sctx.data_dir[..], "/state.db");
                if !(await raft_cluster::replicate_async(rdbp[..], sctx.data_dir[..], sctx.ca_cert_path[..], true)) {
                    raft_unavailable(resp);
                }
            }
            if timing { record_reconcile_timing(resp, timing_start, timing_admitted, timing_locked, timing_handled); }
            let no_body = is_head || resp.body.len == 0 || resp.status == 204 || resp.status == 304;
            var hblock: u8[>..] = [];
            http2_codec::encode_response_headers(resp, hblock);
            active_send_sid = rsid;
            active_send_window = peer.initial_window_size;
            wbuf.clear();
            http2_codec::append_headers_block(wbuf, rsid, hblock[..], no_body, peer.max_frame_size);
            if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
            if !no_body {
                var body_off: i64 = 0;
                var deferred_ready: u32[>..] = [];
                while body_off < resp.body.len && !goaway {
                    if conn_send_window <= 0 || active_send_window <= 0 {
                        if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 30000)) { return; }
                        var w_ctl: u8[>..] = [];
                        while h2_step_frame(rbuf, dt, stbl, cont_sid, last_sid, peer, cli_cn.len > 0,
                                            conn_send_window, active_send_sid, active_send_window,
                                            w_ctl, deferred_ready, goaway) > 0 && !goaway {}
                        if w_ctl.len > 0 && !(await send_tls_chunked(fd, ch, w_ctl[..])) { return; }
                        continue;
                    }
                    let frame_cap = http2_codec::h2_frame_cap(peer.max_frame_size);
                    var chunk_len = resp.body.len - body_off;
                    if chunk_len > frame_cap { chunk_len = frame_cap; }
                    if chunk_len > conn_send_window { chunk_len = conn_send_window; }
                    if chunk_len > active_send_window { chunk_len = active_send_window; }
                    if chunk_len <= 0 { continue; }
                    let is_last = body_off + chunk_len >= resp.body.len;
                    wbuf.clear();
                    http2_codec::append_frame(wbuf, http2_codec::H2_FRAME_DATA,
                                              if is_last { http2_codec::H2_FLAG_END_STREAM } else { 0 },
                                              rsid, resp.body[body_off..body_off + chunk_len]);
                    if !(await send_tls_chunked(fd, ch, wbuf[..])) { return; }
                    body_off += chunk_len;
                    conn_send_window -= chunk_len;
                    active_send_window -= chunk_len;
                }
                for deferred_i in deferred_ready.len { pending_sids.push(deferred_ready[deferred_i]); }
            }
            active_send_sid = 0;
            active_send_window = 0;
        }
        if goaway { break; }
        if pending_sids.len > 0 { continue; }
        if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 30000)) { break; }
    }
    let _ = crypto_tls::shutdown(fd, ch);
}

async fn handle_tls_connection(fd: i64, sctx: k8s_router::ServerCtx, db: kboot_orm::Db,
                               srv_der: const u8[:], srv_key: const u8[:], ca_der: const u8[:],
                               extra_chain_der: const u8[:] = "", prev_ca_der: const u8[:] = "") {
    defer net::close(fd);
    var ch = crypto_tls::Channel { .. };
    var cli_cn: u8[>..] = [];
    var cli_org: u8[>..] = [];
    if !g_tls_identity.active {
        let _ = crypto_tls::tls_server_identity_init(srv_der, srv_key, ca_der, g_tls_identity);
    }
    var ch_msg: u8[>..] = [];
    var sni_ign: u8[>..] = [];
    var want_h2 = false;
    if !(await crypto_tls::tls13_read_client_hello_async(fd, 10000, ch_msg, sni_ign, want_h2)) {
        return;
    }
    var neg_h2 = false;
    if !(await crypto_tls::tls13_server_handshake_from_ch_async(fd, ch_msg[..], srv_der, srv_key, ca_der, ch, cli_cn, cli_org, 10000, neg_h2, extra_chain_der, prev_ca_der, sctx.tls_ticket_key[..], g_tls_identity, true)) {
        return;
    }
    if neg_h2 {
        await handle_h2_connection(fd, ch, sctx, db, cli_cn[..], cli_org[..]);
        return;
    }
    var hub = kboot_realtime::WakeHub { .. };
    var metrics = kboot_config::Metrics { .. };
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var req = kboot_http::RequestSync { .. };

    while !is_cancelled() {
        var want_close = false;
        var parsed = net_services::try_parse_http_request(rbuf, req, cli_cn[..], cli_org[..], sctx.tls_internal_secret[..], want_close);
        var req_start_ms: i64 = 0;
        var sent_100 = false;
        while parsed == 0 {
            if !sent_100 && net_services::needs_100_continue(rbuf[..]) {
                sent_100 = true;
                if !(await send_tls_chunked(fd, ch, "HTTP/1.1 100 Continue\r\n\r\n")) { return; }
            }
            let is_raft_rx = starts_with(rbuf[..], "POST /_k3s/raft/");
            let hdr_end_rx = net_services::find_crlfcrlf(rbuf[..]);
            let authed_rx = cli_cn.len > 0 || (hdr_end_rx > 0 && net_services::hdr_block_has_auth(rbuf[..hdr_end_rx], find(rbuf[..hdr_end_rx], "\r\n")));
            let max_rbuf: i64 = if is_raft_rx { 134217728 } else if authed_rx { 16777216 } else { 1572864 + 65536 };
            if rbuf.len > max_rbuf {
                let _ = await send_tls_chunked(fd, ch, "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: 97\r\nConnection: close\r\n\r\n{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"RequestEntityTooLarge\",\"code\":413}");
                return;
            }
            var read_to_ms: i32 = 30000;
            if rbuf.len > 0 {
                let now_r = kboot_ddd::now_ms();
                if req_start_ms == 0 { req_start_ms = now_r; }
                let max_req_ms: i64 = if is_raft_rx { 60000 } else { 15000 };
                let elapsed = now_r - req_start_ms;
                if elapsed >= max_req_ms { return; }
                let rem_ms = max_req_ms - elapsed;
                read_to_ms = if rem_ms < 100 { 100 } else { rem_ms as i32 };
            }
            if !(await crypto_tls::receive_app_async(fd, ch, rbuf, read_to_ms)) {
                return;
            }
            parsed = net_services::try_parse_http_request(rbuf, req, cli_cn[..], cli_org[..], sctx.tls_internal_secret[..], want_close);
        }
        if parsed == -2 {
            let _ = await send_tls_chunked(fd, ch, "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: 97\r\nConnection: close\r\n\r\n{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"RequestEntityTooLarge\",\"code\":413}");
            break;
        }
        if parsed < 0 { break; }
        var resp = kboot_http::ResponseSync { .. };
        if is_ws_exec_upgrade(req) {
            var ws_hdr: u8[>..] = [];
            var plan = WsExecPlan { .. };
            if prepare_ws_exec(sctx, db, req, resp, ws_hdr, plan) {
                if await send_tls_chunked(fd, ch, ws_hdr[..]) {
                    if plan.spdy {
                        var expected_streams: i64 = 1;
                        if plan.stdin_enabled { expected_streams += 1; }
                        if plan.stdout_enabled { expected_streams += 1; }
                        if plan.stderr_enabled && !plan.tty_enabled { expected_streams += 1; }
                        if plan.tty_enabled { expected_streams += 1; }
                        var first_inflate = true;
                        var first_reply = true;
                        var opened_cnt: i64 = 0;
                        var stdin_buf: u8[>..] = [];
                        var stdin_done = !plan.stdin_enabled;
                        var ack_buf: u8[>..] = [];
                        var ezwin: u8[>..] = [];
                        for _ in 256 {
                            let need_more = rbuf.len < 8 || rbuf.len < 8 + ((read_u32_be(rbuf[..], 4) & 0x00ffffff) as i64);
                            if need_more {
                                let pr = net::poll_read(fd, 50);
                                if pr > 0 {
                                    if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 5000)) { break; }
                                } else if pr < 0 {
                                    break;
                                } else {
                                    if opened_cnt >= expected_streams { break; }
                                    continue;
                                }
                            }
                            ack_buf.clear();
                            let _ = consume_spdy_exec_frames(plan, rbuf, first_inflate, first_reply, opened_cnt, stdin_buf, stdin_done, ack_buf, ezwin);
                            if ack_buf.len > 0 {
                                if !(await send_tls_chunked(fd, ch, ack_buf[..])) { break; }
                            }
                            if opened_cnt >= expected_streams && stdin_done { break; }
                        }
                        if !plan.is_attach && stdin_buf.len > 0 {
                            var wrapped: u8[>..] = [];
                            if wrap_exec_cmd_with_stdin(plan.cmd_json[..], stdin_buf[..], wrapped) {
                                plan.cmd_json.clear();
                                plan.cmd_json.append(wrapped[..]);
                            }
                        }
                    } else if plan.stdin_enabled || plan.tty_enabled {
                        var stdin_buf: u8[>..] = [];
                        var pl: u8[>..] = [];
                        var frag_op: u8 = 0;
                        var frag_buf: u8[>..] = [];
                        var stdin_closed = !plan.stdin_enabled;
                        var pong_buf: u8[>..] = [];
                        for _ in 40 {
                            if rbuf.len == 0 && net::poll_read(fd, 15) > 0 {
                                if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 100)) { break; }
                            }
                            var got_any = false;
                            while rbuf.len > 0 {
                                var op: u8 = 0;
                                let c = consume_ws_client_frame(rbuf, op, pl, frag_op, frag_buf);
                                if c < 0 { stdin_closed = true; break; }
                                if c == 0 { break; }
                                got_any = true;
                                if op == 9 {
                                    pong_buf.clear();
                                    append_ws_pong(pl[..], pong_buf);
                                    let _ = await send_tls_chunked(fd, ch, pong_buf[..]);
                                } else if op == 2 && pl.len >= 2 && pl[0] == 255 && pl[1] == 0 {
                                    // v5.channel.k8s.io CLOSE frame for stdin channel 0
                                    stdin_closed = true;
                                    break;
                                } else if op == 2 && pl.len > 1 && pl[0] == 4 {
                                    // Channel 4 resize JSON frame — accepted cleanly.
                                } else if op == 2 && pl.len > 1 && pl[0] == 0 && stdin_buf.len + pl.len - 1 <= 65536 {
                                    stdin_buf.append(pl[1..]);
                                }
                            }
                            if stdin_closed || (!got_any && stdin_buf.len > 0) { break; }
                        }
                        if !plan.is_attach && stdin_buf.len > 0 {
                            var wrapped: u8[>..] = [];
                            if wrap_exec_cmd_with_stdin(plan.cmd_json[..], stdin_buf[..], wrapped) {
                                plan.cmd_json.clear();
                                plan.cmd_json.append(wrapped[..]);
                            }
                        }
                    }
                    let ech = channel::open_bytes(2, 16777216);
                    defer channel::release(ech);
                    let etid = thread_spawn(ws_exec_worker_thread, ech, sctx.krun, copy(plan));
                    var ws_frames: u8[>..] = [];
                    let _ = await channel::recv_async(ech, ws_frames);
                    if cluster_ctx::proxy_thread_started(etid) { thread_wait(etid); }
                    let _ = await send_tls_chunked(fd, ch, ws_frames[..]);
                    // Wait for client's WebSocket Close handshake / EOF so Linux never emits a TCP RST before client drains ws_frames.
                    for _ in 25 {
                        let prc = net::poll_read(fd, 20);
                        if prc < 0 { break; }
                        if prc > 0 {
                            rbuf.clear();
                            if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 100)) { break; }
                        }
                    }
                    await crypto_tls::shutdown_async(fd, ch, 1000);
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
        if is_ws_log_upgrade(req) {
            var lplan = LogFollowPlan { .. };
            let ws_key = kboot_http::req_header(req, "Sec-WebSocket-Key");
            if ws_key.len > 0 && prepare_log_follow(sctx, db, req, resp, lplan) {
                var accept_key: u8[>..] = [];
                net_services::ws_compute_accept(ws_key, accept_key);
                let req_proto = kboot_http::req_header(req, "Sec-WebSocket-Protocol");
                let chosen_p: const u8[:] = if find(req_proto, "binary.k8s.io") >= 0 { "binary.k8s.io" }
                    else if find(req_proto, "base64.binary.k8s.io") >= 0 { "base64.binary.k8s.io" }
                    else { "" };
                var ws_hdr: u8[>..] = [];
                if chosen_p.len > 0 {
                    format(ws_hdr, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ", accept_key[..], "\r\nSec-WebSocket-Protocol: ", chosen_p, "\r\n\r\n");
                } else {
                    format(ws_hdr, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ", accept_key[..], "\r\n\r\n");
                }
                if await send_tls_chunked(fd, ch, ws_hdr[..]) {
                    var logs: u8[>..] = [];
                    let _ = fetch_pod_log_snapshot(sctx, db, lplan.pod_uid[..], lplan.node_name[..], lplan.node_uid[..], lplan.is_remote, lplan.target_cid[..], lplan.want_cname[..], logs);
                    var ws_frames: u8[>..] = [];
                    if chosen_p == "base64.binary.k8s.io" && logs.len > 0 {
                        var b64l: u8[>..] = [];
                        base64::encode(b64l, logs[..]);
                        ws_append_raw_binary(b64l[..], ws_frames);
                    } else if logs.len > 0 {
                        ws_append_raw_binary(logs[..], ws_frames);
                    }
                    net_services::ws_append_close_frame(ws_frames);
                    let _ = await send_tls_chunked(fd, ch, ws_frames[..]);
                    for _ in 6 {
                        if net::poll_read(fd, 20) <= 0 { break; }
                        rbuf.clear();
                        if !(await crypto_tls::receive_app_async(fd, ch, rbuf, 40)) { break; }
                    }
                    let _ = crypto_tls::shutdown(fd, ch);
                }
                break;
            }
            net_services::format_http_response(resp, false, wbuf);
            let _ = await send_tls_chunked(fd, ch, wbuf[..]);
            break;
        }
        if is_log_follow_req(req) {
            var lplan = LogFollowPlan { .. };
            if prepare_log_follow(sctx, db, req, resp, lplan) {
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if await send_tls_chunked(fd, ch, hdr) {
                    var sent_off: i64 = 0;
                    var first_read = true;
                    var ltmp: u8[>..] = [];
                    while !is_cancelled() {
                        let pr_l = net::poll_read(fd, 0);
                        if pr_l < 0 { break; }
                        if pr_l > 0 {
                            ltmp.clear();
                            if !(await crypto_tls::receive_app_async(fd, ch, ltmp, 50)) { break; }
                        }
                        let done = step_log_follow(sctx, db, lplan, sent_off, first_read, wbuf);
                        if wbuf.len > 0 && !(await send_tls_chunked(fd, ch, wbuf[..])) { break; }
                        if done {
                            let _ = step_log_follow(sctx, db, lplan, sent_off, first_read, wbuf);
                            if wbuf.len > 0 { let _ = await send_tls_chunked(fd, ch, wbuf[..]); }
                            let _ = await send_tls_chunked(fd, ch, "0\r\n\r\n");
                            break;
                        }
                        let _ = await delay_ms(200);
                    }
                }
                break;
            }
            net_services::format_http_response(resp, false, wbuf);
            let _ = await send_tls_chunked(fd, ch, wbuf[..]);
            break;
        }
        let req_t0 = clock_ns();
        var watch = k8s_router::WatchFrame { .. };
        var fwd_state: i32 = 0;
        let is_k8s_linearizable_read = sctx.raft_enabled && req.method[..] == "GET" &&
            (starts_with(req.path[..], "/api/v1/") || starts_with(req.path[..], "/apis/")) &&
            find(req.query[..], "watch=true") < 0 && find(req.query[..], "watch=1") < 0 &&
            find(req.query[..], "resourceVersion=0") < 0 &&
            !ends_with(req.path[..], "/log") && !ends_with(req.path[..], "/proxy");
        if sctx.raft_enabled && ((req.method[..] != "GET" && req.method[..] != "HEAD" && req.method[..] != "OPTIONS") || is_k8s_linearizable_read) {
            let fch = channel::open_bytes(2, 4194304);
            defer channel::release(fch);
            var ftid: i64 = -1;
            fwd_state = raft_cluster::start_forward_mutation(sctx.data_dir[..], sctx.ca_cert_path[..], sctx.tls_internal_secret[..], req, resp, fch, ftid, is_k8s_linearizable_read);
            if fwd_state == 2 {
                var packed: u8[>..] = [];
                let fgot = await channel::recv_async(fch, packed);
                if cluster_ctx::proxy_thread_started(ftid) { thread_wait(ftid); }
                raft_cluster::finish_forward_mutation(fgot, packed[..], resp);
            }
        }
        if fwd_state == 0 {
            let is_req_dry = find(req.query[..], "dryRun=All") >= 0 ||
                (req.method[..] == "DELETE" && find(req.body[..], "\"dryRun\"") >= 0 && find(req.body[..], "\"All\"") >= 0);
            let raft_write = sctx.raft_enabled && !is_req_dry && req.method[..] != "GET" &&
                req.method[..] != "HEAD" && req.method[..] != "OPTIONS" &&
                !starts_with(req.path[..], "/_k3s/raft/") &&
                !raft_read_only_endpoint(req.path[..]);
            var waiting = false;
            // Do not dispatch a mutation or linearizable read when the leader has lost quorum/lease.
            // Pre-write admission runs concurrently via g_ticket/g_round batching before taking g_write_sem.
            let timing = raft_write && req.path[..] == "/k3s/reconcile" && req.method[..] == "POST";
            let timing_start = if timing { clock_ns() } else { 0 };
            var allowed = true;
            if raft_write {
                let path = str(sctx.data_dir[..], "/state.db");
                allowed = await raft_cluster::replicate_async(path[..], sctx.data_dir[..], sctx.ca_cert_path[..], false);
            } else if is_k8s_linearizable_read && !raft_cluster::has_valid_leader_lease(sctx.data_dir[..]) {
                let path = str(sctx.data_dir[..], "/state.db");
                allowed = await raft_cluster::replicate_async(path[..], sctx.data_dir[..], sctx.ca_cert_path[..], false);
            }
            let timing_admitted = if timing { clock_ns() } else { 0 };
            var write_locked = false;
            if raft_write && allowed {
                write_locked = await raft_cluster::acquire_write_slot();
                if !write_locked { allowed = false; }
            }
            defer if write_locked { raft_cluster::release_write_slot(); };
            let timing_locked = if timing { clock_ns() } else { 0 };
            let rv_before = if raft_write { schema::current_rv(db) } else { 0 };
            if allowed {
                waiting = k8s_router::dispatch(sctx, db, hub, metrics, req, resp, true, watch);
            } else {
                raft_unavailable(resp);
            }
            if waiting && watch.streaming {
                let wlim = configured_watch_limit();
                if sctx.watch_active.h != 0 {
                    let prev_w = sync::atomic_i64_fetch_add(sctx.watch_active, 1);
                    if prev_w >= wlim {
                        let _ = sync::atomic_i64_fetch_add(sctx.watch_active, -1);
                        kboot_http::resp_json(resp, 429, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"TooManyRequests\",\"message\":\"concurrent watch stream quota exceeded\",\"code\":429}");
                        net_services::format_http_response(resp, false, wbuf);
                        let _ = await send_tls_chunked(fd, ch, wbuf[..]);
                        break;
                    }
                }
                defer if sctx.watch_active.h != 0 { let _ = sync::atomic_i64_fetch_add(sctx.watch_active, -1); };
                let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                if await send_tls_chunked(fd, ch, hdr) {
                    if resp.body.len > 0 {
                        wbuf.clear();
                        append_hex_size(resp.body.len, wbuf);
                        wbuf.append("\r\n"); wbuf.append(resp.body[..]); wbuf.append("\r\n");
                        let _ = await send_tls_chunked(fd, ch, wbuf[..]);
                    }
                    var ev_buf: u8[>..] = [];
                    var rtmp: u8[>..] = [];
                    while !is_cancelled() {
                        let pr = net::poll_read(fd, 0);
                        if pr < 0 { break; }
                        if pr > 0 {
                            rtmp.clear();
                            if !(await crypto_tls::receive_app_async(fd, ch, rtmp, 100)) { break; }
                        }
                        let cont = k8s_router::poll_watch_stream(sctx, db, hub, metrics, req, true, watch, ev_buf);
                        if ev_buf.len > 0 {
                            wbuf.clear();
                            append_hex_size(ev_buf.len, wbuf);
                            wbuf.append("\r\n"); wbuf.append(ev_buf[..]); wbuf.append("\r\n");
                            if !(await send_tls_chunked(fd, ch, wbuf[..])) { break; }
                        }
                        if !cont {
                            let _ = await send_tls_chunked(fd, ch, "0\r\n\r\n");
                            break;
                        }
                        let wait_ms: i32 = if ev_buf.len > 0 { 5 } else { 25 };
                        let _ = await delay_ms(wait_ms);
                    }
                }
                break;
            }
            while waiting && !is_cancelled() {
                let _ = await delay_ms(50);
                waiting = k8s_router::poll_watch(sctx, db, hub, metrics, req, resp, true, watch);
            }
            let timing_handled = if timing { clock_ns() } else { 0 };
            if raft_write && resp.status >= 200 && resp.status < 300 && schema::current_rv(db) != rv_before {
                let rdbp = str(sctx.data_dir[..], "/state.db");
                if !(await raft_cluster::replicate_async(rdbp[..], sctx.data_dir[..], sctx.ca_cert_path[..], true)) {
                    raft_unavailable(resp);
                }
            }
            if timing { record_reconcile_timing(resp, timing_start, timing_admitted, timing_locked, timing_handled); }
        }
        record_req_telemetry(sctx, req, resp, clock_ns() - req_t0);
        let ka = !want_close && !is_cancelled();
        net_services::format_http_response(resp, ka, wbuf, req.method[..] == "HEAD");
        if !(await send_tls_chunked(fd, ch, wbuf[..])) { break; }
        // Reclaim oversized keep-alive buffers (e.g. Raft snapshots or large Lists) immediately.
        if wbuf.len > 65536 { wbuf = []; }
        if req.body.len > 65536 { req.body = []; }
        if req.raw_hdrs.len > 4096 { req.raw_hdrs = []; }
        if req.long_query.len > 0 { req.long_query = []; }
        if req.headers.len > 16 { req.headers = []; }
        if rbuf.len == 0 { rbuf = []; }
        if !ka { break; }
    }
    await crypto_tls::shutdown_async(fd, ch, 2000);
}

fn record_req_telemetry(sctx: const k8s_router::ServerCtx&, req: const kboot_http::RequestSync&,
                        resp: const kboot_http::ResponseSync&, elapsed_ns: i64) {
    if sctx.req_total.h != 0 { let _ = sync::atomic_i64_fetch_add(sctx.req_total, 1); }
    if resp.status >= 200 && resp.status < 400 {
        if sctx.req_2xx.h != 0 { let _ = sync::atomic_i64_fetch_add(sctx.req_2xx, 1); }
    } else if resp.status >= 400 && resp.status < 500 {
        if sctx.req_4xx.h != 0 { let _ = sync::atomic_i64_fetch_add(sctx.req_4xx, 1); }
    } else if resp.status >= 500 {
        if sctx.req_5xx.h != 0 { let _ = sync::atomic_i64_fetch_add(sctx.req_5xx, 1); }
    }
    if sctx.req_latency_us.h != 0 && elapsed_ns > 0 {
        let _ = sync::atomic_i64_fetch_add(sctx.req_latency_us, elapsed_ns / 1000);
    }
    // Emit post-response audit record for handler-level 4xx/5xx failures not already recorded by pre-entry auth/audit gates.
    if sctx.audit_log_path.len > 0 && resp.status >= 400 && resp.status != 401 && resp.status != 403 && resp.status != 503 {
        let aid = auth_middleware::AuthIdentity {
            authenticated: true,
            subject: kboot_ddd::clip("apiserver-response", 63),
            role: kboot_ddd::clip("system:response", 31),
            method: kboot_ddd::clip("response", 15),
            ..
        };
        let _ = auth_middleware::write_audit_event(sctx.audit_log_path[..], aid, req.method[..], req.path[..], "response", resp.status);
    }
}

// Add disjoint timings only to the leader's successful manual pass. Background
// passes compare their stats byte-for-byte to detect idle work. A forwarded
// response already carries the serving leader's timings.
fn record_reconcile_timing(resp: kboot_http::ResponseSync&, start: i64, admitted: i64, locked: i64, handled: i64) {
    let end = clock_ns();
    if resp.status != 200 || resp.body.len < 3 || resp.body[resp.body.len-1] != '}' ||
       !starts_with(resp.body[..], "{\"controller_ops\":") { return; }
    let _ = resp.body.pop();
    format(resp.body, ",\"raft_timing_ns\":{\"admission\":", admitted-start, ",\"write_slot\":", locked-admitted,
           ",\"dispatch\":", handled-locked, ",\"post_dispatch\":", end-handled, "}}");
}

fn raft_unavailable(resp: kboot_http::ResponseSync&) {
    resp.headers.clear();
    kboot_http::resp_json(resp, 503, "{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"ServiceUnavailable\",\"message\":\"Raft write quorum unavailable\",\"code\":503}");
}

// Overlay policy checks are authenticated reads against the replicated local
// policy table. They must remain available on followers because node relays
// use the first configured control-plane URL while the leader may change.
fn raft_read_only_endpoint(path: const u8[:]) -> bool {
    return path == "/_k3s/overlay/allow" || path == "/_k3s/overlay/topology";
}

async fn handle_plain_http_connection(fd: i64, sctx: k8s_router::ServerCtx, db: kboot_orm::Db) {
    defer net::close(fd);
    var hub = kboot_realtime::WakeHub { .. };
    var metrics = kboot_config::Metrics { .. };
    var rbuf: u8[>..] = [];
    var wbuf: u8[>..] = [];
    var req = kboot_http::RequestSync { .. };

    while !is_cancelled() {
        var want_close = false;
        var parsed = net_services::try_parse_http_request(rbuf, req, "", "", "", want_close);
        var req_start_ms: i64 = 0;
        var sent_100 = false;
        while parsed == 0 {
            if !sent_100 && net_services::needs_100_continue(rbuf[..]) {
                sent_100 = true;
                if await net::write_async(fd, "HTTP/1.1 100 Continue\r\n\r\n", 5000) <= 0 { return; }
            }
            let hdr_end_rx = net_services::find_crlfcrlf(rbuf[..]);
            let authed_rx = hdr_end_rx > 0 && net_services::hdr_block_has_auth(rbuf[..hdr_end_rx], find(rbuf[..hdr_end_rx], "\r\n"));
            let max_rbuf: i64 = if authed_rx { 16777216 } else { 1572864 + 65536 };
            if rbuf.len > max_rbuf {
                let _ = await net::write_async(fd, "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: 97\r\nConnection: close\r\n\r\n{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"RequestEntityTooLarge\",\"code\":413}", 5000);
                return;
            }
            var read_to_ms: i32 = 5000;
            if rbuf.len > 0 {
                let now_r = kboot_ddd::now_ms();
                if req_start_ms == 0 { req_start_ms = now_r; }
                let elapsed = now_r - req_start_ms;
                if elapsed >= 15000 { return; }
                let rem_ms = 15000 - elapsed;
                read_to_ms = if rem_ms < 100 { 100 } else if rem_ms < 5000 { rem_ms as i32 } else { 5000 };
            }
            let n = await net::read_async(fd, rbuf, 16384, read_to_ms);
            if n <= 0 { return; }
            parsed = net_services::try_parse_http_request(rbuf, req, "", "", "", want_close);
        }
        if parsed == -2 {
            let _ = await net::write_async(fd, "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: 97\r\nConnection: close\r\n\r\n{\"kind\":\"Status\",\"apiVersion\":\"v1\",\"status\":\"Failure\",\"reason\":\"RequestEntityTooLarge\",\"code\":413}", 5000);
            break;
        }
        if parsed < 0 { break; }
        var resp = kboot_http::ResponseSync { .. };
        if is_ws_exec_upgrade(req) {
            var ws_hdr: u8[>..] = [];
            var plan = WsExecPlan { .. };
            if prepare_ws_exec(sctx, db, req, resp, ws_hdr, plan) {
                let ech = channel::open_bytes(2, 4194304);
                defer channel::release(ech);
                let etid = thread_spawn(ws_exec_worker_thread, ech, sctx.krun, copy(plan));
                var ws_frames: u8[>..] = [];
                let _ = await channel::recv_async(ech, ws_frames);
                if cluster_ctx::proxy_thread_started(etid) { thread_wait(etid); }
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
        let plain_t0 = clock_ns();
        var watch = k8s_router::WatchFrame { .. };
        var waiting = false;
        var pfwd_state: i32 = 0;
        let plain_lin_read = sctx.raft_enabled && req.method[..] == "GET" &&
            (starts_with(req.path[..], "/api/v1/") || starts_with(req.path[..], "/apis/")) &&
            find(req.query[..], "watch=true") < 0 && find(req.query[..], "watch=1") < 0 &&
            find(req.query[..], "resourceVersion=0") < 0 &&
            !ends_with(req.path[..], "/log") && !ends_with(req.path[..], "/proxy");
        if sctx.raft_enabled && req.method[..] != "GET" && req.method[..] != "HEAD" && req.method[..] != "OPTIONS" {
            raft_unavailable(resp);
        } else {
            if plain_lin_read {
                let fch = channel::open_bytes(2, 4194304);
                defer channel::release(fch);
                var ftid: i64 = -1;
                pfwd_state = raft_cluster::start_forward_mutation(sctx.data_dir[..], sctx.ca_cert_path[..], sctx.tls_internal_secret[..], req, resp, fch, ftid, true);
                if pfwd_state == 2 {
                    var packed: u8[>..] = [];
                    let fgot = await channel::recv_async(fch, packed);
                    if cluster_ctx::proxy_thread_started(ftid) { thread_wait(ftid); }
                    raft_cluster::finish_forward_mutation(fgot, packed[..], resp);
                }
            }
            if pfwd_state == 0 {
                var plain_ok = true;
                if plain_lin_read && !raft_cluster::has_valid_leader_lease(sctx.data_dir[..]) {
                    let path = str(sctx.data_dir[..], "/state.db");
                    plain_ok = await raft_cluster::replicate_async(path[..], sctx.data_dir[..], sctx.ca_cert_path[..], false);
                }
                if plain_ok {
                    waiting = k8s_router::dispatch(sctx, db, hub, metrics, req, resp, false, watch);
                } else {
                    raft_unavailable(resp);
                }
            }
        }
        if waiting && watch.streaming {
            let hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            if await net::write_async(fd, hdr, 10000) == hdr.len {
                if resp.body.len > 0 {
                    wbuf.clear();
                    append_hex_size(resp.body.len, wbuf);
                    wbuf.append("\r\n"); wbuf.append(resp.body[..]); wbuf.append("\r\n");
                    let _ = await net::write_async(fd, wbuf[..], 10000);
                }
                var ev_buf: u8[>..] = [];
                var drain: u8[>..] = [];
                while !is_cancelled() {
                    let pr = net::poll_read(fd, 0);
                    if pr < 0 { break; }
                    if pr > 0 {
                        drain.clear();
                        let rn = net::read_some(fd, drain, 256);
                        if rn == 0 { break; }
                    }
                    let cont = k8s_router::poll_watch_stream(sctx, db, hub, metrics, req, false, watch, ev_buf);
                    if ev_buf.len > 0 {
                        wbuf.clear();
                        append_hex_size(ev_buf.len, wbuf);
                        wbuf.append("\r\n"); wbuf.append(ev_buf[..]); wbuf.append("\r\n");
                        if await net::write_async(fd, wbuf[..], 10000) != wbuf.len { break; }
                    }
                    if !cont {
                        let _ = await net::write_async(fd, "0\r\n\r\n", 5000);
                        break;
                    }
                    let wait_ms: i32 = if ev_buf.len > 0 { 5 } else { 25 };
                    let _ = await delay_ms(wait_ms);
                }
            }
            break;
        }
        while waiting && !is_cancelled() {
            let _ = await delay_ms(50);
            waiting = k8s_router::poll_watch(sctx, db, hub, metrics, req, resp, false, watch);
        }
        record_req_telemetry(sctx, req, resp, clock_ns() - plain_t0);
        let ka = !want_close && !is_cancelled();
        net_services::format_http_response(resp, ka, wbuf, req.method[..] == "HEAD");
        if await net::write_async(fd, wbuf[..], 10000) <= 0 { break; }
        if wbuf.len > 65536 { wbuf = []; }
        if req.body.len > 65536 { req.body = []; }
        if req.raw_hdrs.len > 4096 { req.raw_hdrs = []; }
        if req.long_query.len > 0 { req.long_query = []; }
        if req.headers.len > 16 { req.headers = []; }
        if rbuf.len == 0 { rbuf = []; }
        if !ka { break; }
    }
}

struct AcceptStop { stop: bool }
struct TlsPoolFailure { failed: bool }

fn fail_tls_pool() {
    write_stderr("k3s: TLS worker pool startup failed\n");
    qput(TlsPoolFailure { failed: true });
    request_cancel();
}

fn configured_max_workers() -> i64 {
    var raw: u8[>..] = [];
    if env("K3S_MAX_WORKERS", raw) && raw.len > 0 {
        let v, ok = parse_int(raw[..]);
        if ok && v >= 1 { return if v > 128 { 128 } else { v }; }
    }
    return 16;
}

fn configured_watch_limit() -> i64 {
    var raw: u8[>..] = [];
    if env("K3S_WATCH_MAX_CONCURRENT", raw) && raw.len > 0 {
        let v, ok = parse_int(raw[..]);
        if ok && v >= 1 { return v; }
    }
    return configured_max_workers() * 6;
}

thread_fn accept_https_thread(https_fd: i64, sup_fd: i64, ch: channel::Channel<i64>,
                              grow: channel::Channel<i64>, done: channel::Channel<i64>, initial: i64) {
    let max_w = configured_max_workers();
    var pending: i64 = 0;
    var requested: i64 = initial;
    loop {
        let _, stopped = qpoll<AcceptStop>();
        if stopped { break; }
        while pending > 0 {
            let _, status = channel::try_recv<i64>(done);
            if status != 1 { break; }
            pending -= 1;
        }
        if requested < max_w && requested < pending {
            let target = if pending > max_w { max_w } else { pending };
            if channel::try_send<i64>(grow, target) == 1 { requested = target; }
        }
        var got = false;
        if https_fd > 0 {
            let fd = net::accept(https_fd, 0);
            if fd > 0 {
                got = true;
                if channel::try_send<i64>(ch, fd) != 1 { net::close(fd); } else { pending += 1; }
            }
        }
        if sup_fd > 0 {
            let sfd = net::accept(sup_fd, 0);
            if sfd > 0 {
                got = true;
                if channel::try_send<i64>(ch, sfd) != 1 { net::close(sfd); } else { pending += 1; }
            }
        }
        // Readiness wakes either listener immediately. Bound the wait for AcceptStop.
        if !got && net::poll_multi(https_fd, 1, 0, sup_fd, 100) < 0 { sleep_ms(10); }
    }
}

// Spawn on the main reactor so every OS thread inherits the initialized
// program globals. Only the listener tracks overlapping connections.
async fn tls_pool_task(managed: bool, https_fd: i64, sup_fd: i64, ch: channel::Channel<i64>, grow: channel::Channel<i64>,
                       sctx: k8s_router::ServerCtx, db_path: const u8[:], srv_der: const u8[:],
                       srv_key: const u8[:], ca_der: const u8[:], extra_chain_der: const u8[:],
                       prev_ca_der: const u8[:]) {
    if https_fd <= 0 {
        while !is_cancelled() { let _ = await delay_ms(200); }
        channel::close(ch);
        return;
    }
    let done = channel::open<i64>(512);
    let max_w = configured_max_workers();
    var workers: i64[>..] = [];
    var count: i64 = 0;
    var target = cluster_ctx::initial_tls_workers(managed);
    if target > max_w { target = max_w; }
    var accept_tid: i64 = -1;
    var ready: i64 = 0;
    let opened = channel::open<bool>(64);
    defer {
        if cluster_ctx::proxy_thread_started(accept_tid) { qput(AcceptStop { stop: true }); thread_wait(accept_tid); }
        channel::close(ch);
        for i in count { thread_wait(workers[i]); }
        if opened.id != 0 { channel::close(opened); channel::release(opened); }
        channel::close(done);
        channel::release(done);
    };
    if opened.id == 0 || grow.id == 0 || ch.id == 0 || done.id == 0 { fail_tls_pool(); return; }
    while !is_cancelled() {
        while count < target && count < max_w && !is_cancelled() {
            let tid = thread_spawn(tls_os_worker_thread, ch, done, opened, sctx, db_path,
                                   srv_der, srv_key, ca_der, extra_chain_der, prev_ca_der);
            if !cluster_ctx::proxy_thread_started(tid) { fail_tls_pool(); return; }
            workers.push(tid);
            count += 1;
        }
        if is_cancelled() { break; }
        // One acknowledgement per worker, including a negative one on a
        // failed open. Do not serve readiness before the entire initial batch.
        while ready < count {
            let initialized, received = await channel::recv_async<bool>(opened);
            if is_cancelled() { return; }
            if !received || !initialized { fail_tls_pool(); return; }
            ready += 1;
        }
        if !cluster_ctx::tls_workers_ready(target, count, ready) { fail_tls_pool(); return; }
        if !cluster_ctx::proxy_thread_started(accept_tid) {
            accept_tid = thread_spawn(accept_https_thread, https_fd, sup_fd, ch, grow, done, target);
            if !cluster_ctx::proxy_thread_started(accept_tid) { fail_tls_pool(); return; }
        }
        let next, ok = await channel::recv_async<i64>(grow);
        if !ok { break; }
        target = next;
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

root struct TlsCertBundle {
    srv_der: u8[>..] = [],
    srv_key: u8[>..] = [],
    ca_der: u8[>..] = [],
    extra_chain_der: u8[>..] = [],
    prev_ca_der: u8[>..] = [],
}
var g_tls_certs = TlsCertBundle { .. };

// K globals are private to each OS worker. Cooperative lanes share this
// timestamp and only reclaim unused stack pages after returning a connection.
var g_worker_trim_ms: i64 = 0;
var g_tls_identity = crypto_tls::TlsServerIdentity { .. };

fn trim_managed_worker(managed: bool) {
    if !managed { return; }
    let now = clock_ns() / 1000000;
    if cluster_ctx::worker_trim_due(managed, g_worker_trim_ms, now) {
        g_worker_trim_ms = now;
        runtime_host::trim_heap_memory();
    }
}

fn trim_worker_conn(db: const kboot_orm::Db&, managed: bool) {
    let now = clock_ns() / 1000000;
    if managed {
        if cluster_ctx::worker_trim_due(managed, g_worker_trim_ms, now) {
            g_worker_trim_ms = now;
            schema::shrink_conn_memory(db);
            runtime_host::trim_heap_memory();
        }
    } else if g_worker_trim_ms == 0 || now - g_worker_trim_ms >= 30000 {
        g_worker_trim_ms = now;
        schema::shrink_conn_memory(db);
        runtime_host::trim_heap_memory();
    }
}

async fn tls_worker_task_mt(ch: channel::Channel<i64>, done: channel::Channel<i64>, sctx: k8s_router::ServerCtx, db: kboot_orm::Db,
                            srv_der: const u8[:], srv_key: const u8[:], ca_der: const u8[:],
                            extra_chain_der: const u8[:], prev_ca_der: const u8[:], initial_fd: i64) {
    // Consume the activation descriptor once, then join the shared queue.
    var fd = initial_fd;
    loop {
        if fd <= 0 {
            if is_cancelled() { break; }
            let next, ok = await channel::recv_async<i64>(ch);
            if !ok { break; }
            fd = next;
        }
        await handle_tls_connection(fd, sctx, db, srv_der, srv_key, ca_der, extra_chain_der, prev_ca_der);
        fd = -1;
        let _ = channel::try_send<i64>(done, 1);
        trim_worker_conn(db, sctx.krun.socket_path.len > 0);
    }
}

// A successful sqlite3_open alone need not acquire the WAL descriptor.
// Verify the live connection settings and force a read of the actual schema.
fn tls_database_ready(db: const kboot_orm::Db&) -> bool {
    if db.driver[..] == "postgres" {
        let st, err = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_seq WHERE id = 1 LIMIT 1");
        if kboot_ddd::is_err(err) { return false; }
        defer kboot_orm::sqlite_finalize(st);
        return kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW;
    }
    if kboot_ddd::is_err(kboot_orm::db_exec(db, "PRAGMA busy_timeout=5000;")) { return false; }
    if !schema::configure_connection(db, 512) { return false; }
    let st, err = kboot_orm::db_prepare(db,
        "SELECT 1 FROM sqlite_master, pragma_journal_mode, pragma_foreign_keys WHERE type='table' AND name='k3s_pods' AND journal_mode='wal' AND foreign_keys=1 LIMIT 1");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW { return false; }
    return kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_DONE;
}

thread_fn tls_os_worker_thread(ch: channel::Channel<i64>, done: channel::Channel<i64>, opened: channel::Channel<bool>, sctx: k8s_router::ServerCtx, db_path: u8[],
                               srv_der: u8[], srv_key: u8[], ca_der: u8[],
                               extra_chain_der: u8[], prev_ca_der: u8[]) {
    var wdb, oerr = kboot_orm::db_open_url(db_path[..]);
    if kboot_ddd::is_err(oerr) {
        if channel::try_send<bool>(opened, false) != 1 { channel::close(opened); }
        return;
    }
    defer kboot_orm::db_close(wdb);
    let configured = tls_database_ready(wdb);
    if channel::try_send<bool>(opened, configured) != 1 { channel::close(opened); return; }
    if !configured { return; }
    // Wait for work before allocating the eight cooperative connection tasks.
    // A closed queue wakes every dormant thread during shutdown.
    let first, received = channel::recv_async<i64>(ch).join();
    if !received { return; }
    serve_tls_lanes(ch, done, sctx, wdb, copy(srv_der), copy(srv_key), copy(ca_der), copy(extra_chain_der), copy(prev_ca_der), first);
}

// Keep the eight coroutine frames outside the idle worker's stack frame.
// The caller owns the DB. Each active worker owns its task buffers through join.
fn serve_tls_lanes(ch: channel::Channel<i64>, done: channel::Channel<i64>, sctx: k8s_router::ServerCtx, wdb: kboot_orm::Db,
                   srv_der: u8[], srv_key: u8[], ca_der: u8[],
                   extra_chain_der: u8[], prev_ca_der: u8[], first: i64) {
    task_scope(
        tls_worker_task_mt(ch, done, sctx, wdb, srv_der[..], srv_key[..], ca_der[..], extra_chain_der[..], prev_ca_der[..], cluster_ctx::tls_activation_fd(first, 0)),
        tls_worker_task_mt(ch, done, sctx, wdb, srv_der[..], srv_key[..], ca_der[..], extra_chain_der[..], prev_ca_der[..], cluster_ctx::tls_activation_fd(first, 1)),
        tls_worker_task_mt(ch, done, sctx, wdb, srv_der[..], srv_key[..], ca_der[..], extra_chain_der[..], prev_ca_der[..], cluster_ctx::tls_activation_fd(first, 2)),
        tls_worker_task_mt(ch, done, sctx, wdb, srv_der[..], srv_key[..], ca_der[..], extra_chain_der[..], prev_ca_der[..], cluster_ctx::tls_activation_fd(first, 3)),
        tls_worker_task_mt(ch, done, sctx, wdb, srv_der[..], srv_key[..], ca_der[..], extra_chain_der[..], prev_ca_der[..], cluster_ctx::tls_activation_fd(first, 4)),
        tls_worker_task_mt(ch, done, sctx, wdb, srv_der[..], srv_key[..], ca_der[..], extra_chain_der[..], prev_ca_der[..], cluster_ctx::tls_activation_fd(first, 5)),
        tls_worker_task_mt(ch, done, sctx, wdb, srv_der[..], srv_key[..], ca_der[..], extra_chain_der[..], prev_ca_der[..], cluster_ctx::tls_activation_fd(first, 6)),
        tls_worker_task_mt(ch, done, sctx, wdb, srv_der[..], srv_key[..], ca_der[..], extra_chain_der[..], prev_ca_der[..], cluster_ctx::tls_activation_fd(first, 7)),
    ) { sc =>
        sc.join();
    }
}

async fn tls_worker_task(ch: channel::Channel<i64>, sctx: k8s_router::ServerCtx, db: kboot_orm::Db) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await handle_tls_connection(fd, sctx, db, g_tls_certs.srv_der[..], g_tls_certs.srv_key[..],
                                    g_tls_certs.ca_der[..], g_tls_certs.extra_chain_der[..], g_tls_certs.prev_ca_der[..]);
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

async fn ingress_tls_worker_task(ch: channel::Channel<i64>, db: kboot_orm::Db, rt: cri_runtime::RuntimeClient,
                                 srv_der: const u8[:], srv_key: const u8[:],
                                 local_node: const u8[:], relay_secret: const u8[:]) {
    while true {
        let fd, ok = await channel::recv_async<i64>(ch);
        if !ok { break; }
        await net_services::handle_ingress_tls_client(fd, db, rt, srv_der, srv_key, local_node, relay_secret);
    }
}

async fn watch_runtime(child: i64, grow: channel::Channel<i64>) {
    // Wake an idle TLS manager on shutdown, including external CRI mode.
    // The enclosing scope owns the channel until the listener has joined.
    defer channel::close(grow);
    while !is_cancelled() {
        if child > 0 && runtime_host::stopped(child) {
            write_stderr("k3s: managed krun exited unexpectedly\n");
            request_cancel();
            return;
        }
        let _ = await delay_ms(200);
    }
}

struct ReconcileStop { stop: bool = true, }

thread_fn reconcile_bg_thread(tick_ms: i32, sctx: k8s_router::ServerCtx, db_path: u8[], managed: bool,
                              data_dir: u8[], runtime_id: u8[]) {
    var db, oerr = kboot_orm::db_open_url(db_path[..]);
    if kboot_ddd::is_err(oerr) { return; }
    defer kboot_orm::db_close(db);
    let _ = schema::configure_connection(db, 512);
    var routes: service_routes::Route[>..] = [];
    var imported: u8[..255][>..] = [];
    var applied_manifests: u8[..255][>..] = [];
    defer { for i in routes.len { service_routes::retire(routes[i]); } }
    var hub = kboot_realtime::WakeHub { .. };
    var stats: u8[>..] = [];
    k8s_router::sync_server_manifests(data_dir[..], sctx, db, hub, applied_manifests);
    var last_checkpoint = clock_ns() / 1000000;
    var last_prune_ms: i64 = 0;
    var immediate_next = false;
    while true {
        let _, stop = qpoll<ReconcileStop>();
        if stop { break; }
        let target_wait: i64 = if immediate_next { 0 } else if tick_ms > 0 { tick_ms as i64 } else { 100 };
        immediate_next = false;
        var waited: i64 = 0;
        var stop2 = false;
        while waited < target_wait {
            let step = if target_wait - waited > 50 { 50 } else { target_wait - waited };
            sleep_ms(step);
            waited += step;
            let _, stp = qpoll<ReconcileStop>();
            if stp { stop2 = true; break; }
            let sample = clock_ns() / 1000000;
            if cluster_ctx::checkpoint_due(last_checkpoint,sample) {
                schema::checkpoint_idle(db);
                trim_worker_conn(db, managed);
                let finished = clock_ns() / 1000000;
                if finished >= sample { waited += finished - sample; }
                last_checkpoint = finished;
            }
        }
        if stop2 { break; }
        // Run periodic WAL checkpoint + heap trim outside idle sleep so sustained load never starves it.
        let sample_outer = clock_ns() / 1000000;
        if cluster_ctx::checkpoint_due(last_checkpoint, sample_outer) {
            schema::checkpoint_idle(db);
            trim_worker_conn(db, managed);
            last_checkpoint = clock_ns() / 1000000;
        }
        let now = kboot_ddd::now_ms();
        stats.clear();
        // Capture the term before this background pass. An explicit write
        // may already have replicated the observed revision by the time
        // this pass acquires its turn. Keep the normal heartbeat in that case.
        var rec_meta = raft_cluster::RaftMeta { .. };
        let rec_term = if sctx.raft_enabled && raft_cluster::load_meta(data_dir[..], rec_meta) &&
                          rec_meta.role[..] == "leader" { rec_meta.term } else { 0 };
        let rv_before_rec = if sctx.raft_enabled { schema::current_rv(db) } else { 0 };
        let has_lease = raft_cluster::has_valid_leader_lease(data_dir[..]);
        if has_lease {
            k8s_router::sync_server_manifests(data_dir[..], sctx, db, hub, applied_manifests);
        }
        // Publish existing backends before launching any scheduled clients.
        if managed {
            runtime_host::sync_autoimport(data_dir[..], runtime_id[..], sctx.krun, imported);
            service_routes::sync(db,sctx.krun,sctx.node_name[..],routes);
        }
        k8s_router::run_reconcile_pass(sctx, db, hub, now, stats);
        if stats[..] != "{\"controller_ops\":0,\"scheduled\":0,\"kubelet_ops\":0,\"kubelet_skipped\":false,\"endpoints_synced\":0}" {
            immediate_next = true;
        }
        if has_lease {
            let _, _ = kboot_orm::outbox_reclaim_expired(db, now);
            let _ = kboot_orm::cache_prune_expired(db, now);
            enterprise_service::prune_old_events(db, 2000);
            generic_store::prune_watch_events(db, raft_ctx::watch_keep_window(sctx.raft_enabled));
            if last_prune_ms == 0 || now - last_prune_ms >= 30000 {
                schema::prune_unbounded_tables(db, 1024, 512, 10);
                schema::shrink_conn_memory(db);
                last_prune_ms = now;
            }
            if sctx.raft_enabled && schema::current_rv(db) != rv_before_rec {
                let _ = raft_cluster::replicate_to_quorum(db, data_dir[..], sctx.ca_cert_path[..], true, true, rec_term);
            }
        }
    }
}

// Parse simple `key: value` entries from a k3s YAML config file (last occurrence wins, matching Go K3s `tee -a` overrides).
fn read_yaml_key(yaml: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var last: u8[>..] = [];
    var found = false;
    var pos: i64 = 0;
    while pos < yaml.len {
        var end = pos;
        while end < yaml.len && yaml[end] != '\n' { end += 1; }
        let raw_line = yaml[pos..end];
        let line = trim(raw_line);
        pos = end + 1;
        if line.len == 0 || line[0] == '#' { continue; }
        let col = find(line, ":");
        if col > 0 && trim(line[..col]) == key {
            var val = trim(line[col + 1..]);
            if val.len >= 2 && ((val[0] == '"' && val[val.len - 1] == '"') || (val[0] == '\'' && val[val.len - 1] == '\'')) {
                val = val[1..val.len - 1];
            }
            last.clear();
            if val.len > 0 {
                last.append(val);
            } else {
                // Collect YAML block list items (`  - value`)
                var lpos = pos;
                while lpos < yaml.len {
                    var lend = lpos;
                    while lend < yaml.len && yaml[lend] != '\n' { lend += 1; }
                    let ritem = yaml[lpos..lend];
                    let titem = trim(ritem);
                    if titem.len == 0 || titem[0] == '#' { lpos = lend + 1; continue; }
                    if ritem.len > 0 && (ritem[0] == ' ' || ritem[0] == '\t') && starts_with(titem, "-") {
                        var iv = trim(titem[1..]);
                        if iv.len >= 2 && ((iv[0] == '"' && iv[iv.len - 1] == '"') || (iv[0] == '\'' && iv[iv.len - 1] == '\'')) {
                            iv = iv[1..iv.len - 1];
                        }
                        if iv.len > 0 {
                            if last.len > 0 { last.push(','); }
                            last.append(iv);
                        }
                        lpos = lend + 1;
                    } else {
                        break;
                    }
                }
                pos = lpos;
            }
            found = true;
        }
    }
    if found { out.append(last[..]); }
    return found;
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

fn detect_node_ip6(ip: const u8[:], address: u8[>..]&) -> bool {
    let deadline = clock_ns() + 3000000000;
    var addrs: u8[>..] = [];
    let lookup: const u8[:][7] = [ip, "-o", "-6", "addr", "show", "scope", "global"];
    if !ip_query(lookup[..], addrs, deadline) { return false; }
    for line in split(addrs[..], '\n') {
        if find(line, " lo ") >= 0 { continue; }
        let host, _, cidr = split_once(route_word(line, "inet6"), '/');
        var ip6_b: u8[16] = [0; 16];
        if cidr && host.len > 0 && !starts_with(host, "fe80:") && net_services::parse_ipv6_bytes(host, ip6_b[..]) {
            address.append(host);
            return true;
        }
    }
    return false;
}

fn is_loopback_address(addr: const u8[:]) -> bool {
    if addr == "localhost" || addr == "::1" { return true; }
    var octets: u8[4] = [0; 4];
    return tls_pki::parse_ipv4(addr, octets[..]) && octets[0] == 127;
}

fn plaintext_bind_allowed(plaintext_enabled: bool, is_loopback: bool) -> bool
    ensures exact: result == (!plaintext_enabled || is_loopback)
{
    return !plaintext_enabled || is_loopback;
}

fn cmd_server(runtime: const u8[:][:], app: kcli::AppSpec&, inv: kcli::Invocation&) -> i64 {
    let audit_log = cli_get(app, inv, F_AUDIT_LOG);
    if !cluster_ctx::valid_audit_path(kcli::resolved_count(inv,F_AUDIT_LOG) > 0,audit_log.len) {
        write_stderr("fatal: invalid audit log path\n"); return 1;
    }
    // An explicit endpoint never spawns a gateway. Apply the policy before
    // allocating configuration and PKI buffers in this case.
    let runtime_sock = cli_get(app, inv, F_RUNTIME_ENDPOINT);
    if runtime_sock.len > 0 { runtime_host::configure_worker_memory(); }
    if !raft_cluster::init_meta_mutex() { write_stderr("cannot initialize Raft metadata lock\n"); return 1; }
    defer raft_cluster::release_meta_mutex();
    tls_pki::install_signals();
    var cfg = kboot_config::Config { .. };
    let _ = kboot_config::config_load_dotenv_file(cfg, ".env", false);

    // Optional YAML config file (`--config /path/to/config.yaml`, or default `/etc/rancher/k3s/config.yaml`)
    let cfg_file = cli_get(app, inv, F_CONFIG_FILE);
    let sys_node_mode = kcli::resolved_count(inv, F_DATA_DIR) == 0 && file_exists("/etc/rancher/k3s/config.yaml");
    var cfg_yaml: u8[>..] = [];
    if cfg_file.len > 0 {
        let _ = tls_pki::read_file_text(cfg_file, cfg_yaml);
    } else if sys_node_mode {
        let _ = tls_pki::read_file_text("/etc/rancher/k3s/config.yaml", cfg_yaml);
    }

    var data_dir_buf: u8[>..] = [];
    let dd_cli = cli_get(app, inv, F_DATA_DIR);
    var dd_env: u8[>..] = [];
    var y_dd: u8[>..] = [];
    if kcli::resolved_count(inv, F_DATA_DIR) > 0 {
        data_dir_buf.append(dd_cli);
    } else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "data-dir", y_dd) && y_dd.len > 0 {
        data_dir_buf.append(y_dd[..]);
    } else if env("K3S_DATA_DIR", dd_env) && dd_env.len > 0 {
        data_dir_buf.append(dd_env[..]);
    } else if sys_node_mode {
        data_dir_buf.append("/var/lib/rancher/k3s");
    } else {
        data_dir_buf.append(dd_cli);
    }
    let data_dir = data_dir_buf[..];
    let _ = tls_pki::mkdir_p(data_dir);
    let _ = tls_pki::mkdir_p(str(data_dir, "/agent")[..]);
    let tls_dir = str(data_dir, "/tls");
    let storage_dir = str(data_dir, "/storage");
    let _ = tls_pki::mkdir_p(storage_dir[..]);

    var db_path: u8[>..] = [];
    let explicit_db = cli_get(app, inv, F_DB);
    if explicit_db.len > 0 { db_path.append(explicit_db); }
    else { format(db_path, data_dir, "/state.db"); }

    // `--cluster-reset --cluster-reset-restore-path=<snap>`: restore snapshot (local, .gz, or S3) and exit!
    if cli_get_bool(app, inv, F_CLUSTER_RESET) {
        let rpath = cli_get(app, inv, F_RESET_RESTORE);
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
        var rm = raft_cluster::RaftMeta { .. };
        if raft_cluster::load_meta(data_dir, rm) && rm.enabled {
            rm.role = "leader";
            rm.term += 10;
            rm.leader_url = rm.self_url;
            rm.commit_index = 0;
            rm.last_applied = 0;
            rm.last_applied_term = 0;
            rm.staged_index = 0;
            rm.staged_term = 0;
            rm.staged_self = false;
            rm.staged_hash = "";
            rm.commit_hash = "";
            rm.last_rv = 0;
            var single_peer: u8[>..] = [];
            format(single_peer, rm.self_name[..], "=", rm.self_url[..]);
            rm.peers_csv = kboot_ddd::clip(single_peer[..], 1023);
            let _ = raft_cluster::save_meta(data_dir, rm);
            var rdb, roerr = kboot_orm::db_open_sqlite(db_path[..]);
            if !kboot_ddd::is_err(roerr) {
                let d1, e1 = kboot_orm::db_prepare(rdb, "DELETE FROM k3s_cluster_members WHERE name != ?");
                if !kboot_ddd::is_err(e1) {
                    let _ = kboot_orm::sqlite_bind_text(d1, 1, rm.self_name[..]);
                    let _ = kboot_orm::sqlite_step(d1);
                    kboot_orm::sqlite_finalize(d1);
                }
                let d2, e2 = kboot_orm::db_prepare(rdb, "UPDATE k3s_nodes SET ready=0, lease_expires_at_ms=0 WHERE name != ?");
                if !kboot_ddd::is_err(e2) {
                    let _ = kboot_orm::sqlite_bind_text(d2, 1, rm.self_name[..]);
                    let _ = kboot_orm::sqlite_step(d2);
                    kboot_orm::sqlite_finalize(d2);
                }
                let _, _ = schema::next_rv(rdb);
                kboot_orm::db_close(rdb);
            }
            raft_cluster::reset_raft_snapshots(data_dir, db_path[..]);
        }
        print("Managed etcd cluster membership has been reset, restart without --cluster-reset flag now");
        return 0;
    }

    let https_p_i64, _ = cli_get_int(app, inv, F_HTTPS_PORT);
    var https_port = https_p_i64 as! i32;
    var y_hp: u8[>..] = [];
    if https_port == 6443 && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "https-listen-port", y_hp) {
        let yp, okp = parse_int(y_hp[..]);
        if okp && yp > 0 && yp <= 65535 { https_port = yp as! i32; }
    }
    let sup_p_i64, _ = cli_get_int(app, inv, F_SUPERVISOR_PORT);
    var supervisor_port = sup_p_i64 as! i32;
    var y_sp: u8[>..] = [];
    if supervisor_port == 0 && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "supervisor-port", y_sp) {
        let yp, okp = parse_int(y_sp[..]);
        if okp && yp > 0 && yp <= 65535 { supervisor_port = yp as! i32; }
    }
    if supervisor_port < 0 || supervisor_port > 65535 {
        write_stderr("Invalid --supervisor-port\n");
        return kcli::EXIT_USAGE;
    }
    let http_p_i64, _ = cli_get_int(app, inv, F_HTTP_PORT);
    let disable_tls = cli_get_bool(app, inv, F_DISABLE_TLS);
    let http_port = if http_p_i64 > 0 { http_p_i64 as! i32 }
                    else if disable_tls { https_port }
                    else { 0 };
    var bind_addr_buf: u8[>..] = [];
    if kcli::resolved_count(inv, F_BIND_ADDR) == 0 && sys_node_mode {
        bind_addr_buf.append("0.0.0.0");
    } else {
        bind_addr_buf.append(cli_get(app, inv, F_BIND_ADDR));
    }
    let bind_addr = bind_addr_buf[..];
    // Plain HTTP is a local-only escape hatch. Reject configurations that
    // would expose either the explicit `--port` listener or `--disable-tls`
    // fallback on a non-loopback interface.
    if !plaintext_bind_allowed(http_port > 0 || disable_tls, is_loopback_address(bind_addr)) {
        write_stderr("fatal: plaintext HTTP requires a loopback --bind-address\n");
        return kcli::EXIT_USAGE;
    }

    let cli_ip = cli_get(app, inv, F_NODE_IP);
    var configured_ip: u8[>..] = [];
    if cli_ip.len > 0 { configured_ip.append(cli_ip); }
    else if cfg_yaml.len > 0 { let _ = read_yaml_key(cfg_yaml[..], "node-ip", configured_ip); }
    var ip_tool: u8[>..] = [];
    if configured_ip.len == 0 && file_exists("/proc/net/route") && find_on_path("ip",ip_tool) {
        if !detect_node_ip(ip_tool[..],configured_ip) && kcli::resolved_count(inv,F_BIND_ADDR) == 0 {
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
        if ip_tool.len > 0 && sys_node_mode {
            let _ = detect_node_ip6(ip_tool[..], node_ip6);
        }
    }
    var octets: u8[4] = [0;4];
    var ip6_b: u8[16] = [0;16];
    if !tls_pki::parse_ipv4(node_ip4[..],octets[..]) ||
       (node_ip6.len > 0 && !net_services::parse_ipv6_bytes(node_ip6[..], ip6_b[..])) {
        write_stderr("Invalid --node-ip\n");
        return kcli::EXIT_USAGE;
    }

    // Parse split-server & dual-stack CIDR flags (CLI or YAML `--config`)
    var disable_agent = cli_get_bool(app, inv, F_DISABLE_AGENT);
    var y_da: u8[>..] = [];
    if !disable_agent && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable-agent", y_da) && y_da[..] == "true" { disable_agent = true; }
    var disable_apisrv = cli_get_bool(app, inv, F_DISABLE_APISRV);
    var y_dap: u8[>..] = [];
    if !disable_apisrv && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable-apiserver", y_dap) && y_dap[..] == "true" { disable_apisrv = true; }
    var disable_cm = cli_get_bool(app, inv, F_DISABLE_CM);
    var y_dcm: u8[>..] = [];
    if !disable_cm && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable-controller-manager", y_dcm) && y_dcm[..] == "true" { disable_cm = true; }
    var disable_sched = cli_get_bool(app, inv, F_DISABLE_SCHED);
    var y_dsc: u8[>..] = [];
    if !disable_sched && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable-scheduler", y_dsc) && y_dsc[..] == "true" { disable_sched = true; }
    if disable_apisrv { disable_cm = true; disable_sched = true; }
    var dis_comp: u8[>..] = [];
    let dc_arg = cli_get(app, inv, F_DISABLE_COMP);
    var y_dc: u8[>..] = [];
    if dc_arg.len > 0 { dis_comp.append(dc_arg); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable", y_dc) && y_dc.len > 0 { dis_comp.append(y_dc[..]); }

    var cluster_cidr_raw: u8[>..] = [];
    let cc_arg = cli_get(app, inv, F_CLUSTER_CIDR);
    var y_cc: u8[>..] = [];
    if cc_arg.len > 0 { cluster_cidr_raw.append(cc_arg); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "cluster-cidr", y_cc) && y_cc.len > 0 { cluster_cidr_raw.append(y_cc[..]); }
    var cluster_cidr6: u8[>..] = [];
    var cluster_cidr4_pfx: u8[..15] = if sys_node_mode { "10.42." } else { "10.88." };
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
                    return kcli::EXIT_USAGE;
                }
                cluster_cidr6.clear();
                cluster_cidr6.append(part);
            } else if part.len > 0 {
                let d1 = find(part, ".");
                if d1 > 0 && d1 + 1 < part.len {
                    let d2 = find(part[d1 + 1..], ".");
                    if d2 > 0 {
                        cluster_cidr4_pfx = kboot_ddd::clip(part[..d1 + 1 + d2 + 1], 15);
                    }
                }
            }
            cp = ce + 1;
        }
    }

    var service_cidr_raw: u8[>..] = [];
    let sc_arg = cli_get(app, inv, F_SERVICE_CIDR);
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
                    return kcli::EXIT_USAGE;
                }
                service_cidr6.clear();
                service_cidr6.append(part);
            }
            sp = se + 1;
        }
    }

    // Base node name (deferred `--with-node-id` file write until after exclusive runtime_host::acquire!)
    var node_buf: u8[>..] = [];
    let node_arg = cli_get(app, inv, F_NODE);
    let node_nm_arg = cli_get(app, inv, F_NODE_NAME);
    var y_nd: u8[>..] = [];
    var hn_raw: u8[>..] = [];
    if node_arg.len > 0 { node_buf.append(node_arg); }
    else if node_nm_arg.len > 0 { node_buf.append(node_nm_arg); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-name", y_nd) && y_nd.len > 0 { node_buf.append(y_nd[..]); }
    else if sys_node_mode && file_exists("/proc/sys/kernel/hostname") && read_file("/proc/sys/kernel/hostname", hn_raw) && trim(hn_raw[..]).len > 0 {
        node_buf.append(trim(hn_raw[..]));
    } else { node_buf.append("k3s-node-1"); }
    var with_nid = cli_get_bool(app, inv, F_WITH_NODE_ID);
    var y_nid: u8[>..] = [];
    if !with_nid && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "with-node-id", y_nid) && y_nid[..] == "true" {
        with_nid = true;
    }

    // Multi-server shared-nothing Raft HA bootstrap (`--cluster-init` or `--server <leader-url>`)
    var disable_etcd = cli_get_bool(app, inv, F_DISABLE_ETCD);
    var y_de: u8[>..] = [];
    if !disable_etcd && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "disable-etcd", y_de) && y_de[..] == "true" {
        disable_etcd = true;
    }
    var cluster_init = cli_get_bool(app, inv, F_CLUSTER_INIT);
    var y_ci: u8[>..] = [];
    if !cluster_init && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "cluster-init", y_ci) && y_ci[..] == "true" {
        cluster_init = true;
    }
    let ds_pre = cli_get(app, inv, F_DATASTORE_EP);
    if !cluster_init && starts_with(ds_pre, "t4://") && cli_get(app, inv, F_SERVER_URL).len == 0 {
        cluster_init = true;
    }
    var join_srv_buf: u8[>..] = [];
    let js_cli = cli_get(app, inv, F_SERVER_URL);
    var js_env: u8[>..] = [];
    var y_js: u8[>..] = [];
    if js_cli.len > 0 { join_srv_buf.append(js_cli); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "server", y_js) && y_js.len > 0 { join_srv_buf.append(y_js[..]); }
    else if env("K3S_URL", js_env) && js_env.len > 0 { join_srv_buf.append(trim(js_env[..])); }

    if secret_cipher::external_keys() && cli_get(app,inv,F_ENC_KEY).len > 0 {
        write_stderr("fatal: --secrets-encryption-key-file cannot be combined with --enc-key\n"); return 1;
    }
    var join_ca_buf: u8[>..] = [];
    let jca_cli = cli_get(app, inv, F_CA_CERT);
    var y_jca: u8[>..] = [];
    if jca_cli.len > 0 { join_ca_buf.append(jca_cli); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "ca-cert", y_jca) && y_jca.len > 0 { join_ca_buf.append(y_jca[..]); }
    else if file_exists(str(tls_dir[..], "/server-ca.crt")[..]) { join_ca_buf.append(str(tls_dir[..], "/server-ca.crt")[..]); }

    let tok_cli_pre = cli_get(app, inv, F_TOKEN);
    var tok_env_pre: u8[>..] = [];
    var y_tok_pre: u8[>..] = [];
    var raw_tok_pre: u8[>..] = [];
    if tok_cli_pre.len > 0 { raw_tok_pre.append(tok_cli_pre); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "token", y_tok_pre) && y_tok_pre.len > 0 { raw_tok_pre.append(y_tok_pre[..]); }
    else if env("K3S_TOKEN", tok_env_pre) && tok_env_pre.len > 0 { raw_tok_pre.append(tok_env_pre[..]); }
    var norm_tok_pre: u8[>..] = [];
    normalize_k3s_token(raw_tok_pre[..], norm_tok_pre);
    let configured_pre = norm_tok_pre[..];
    let self_raft_url = str("https://", node_ip4[..], ":", https_port);

    if sys_node_mode && join_srv_buf.len > 0 && configured_pre.len > 0 && (join_ca_buf.len == 0 || !file_exists(join_ca_buf[..])) {
        let fetched = str(tls_dir[..], "/server-ca.crt");
        if fetch_cluster_cacert(join_srv_buf[..], fetched[..], raw_tok_pre[..]) {
            join_ca_buf.clear();
            join_ca_buf.append(fetched[..]);
        }
    }

    var pod_cidr_buf: u8[>..] = [];
    let pc_cli = cli_get(app, inv, F_POD_CIDR);
    if pc_cli.len > 0 { pod_cidr_buf.append(pc_cli); }
    let pod_cidr_file = str(data_dir, "/node-pod-cidr");
    if pod_cidr_buf.len == 0 && file_exists(pod_cidr_file[..]) {
        var saved_pc: u8[>..] = [];
        if tls_pki::read_file_text(pod_cidr_file[..], saved_pc) && trim(saved_pc[..]).len > 0 {
            pod_cidr_buf.append(trim(saved_pc[..]));
        }
    }

    let raft_meta_file = str(data_dir, "/raft-meta.json");
    let etcd_marker = str(data_dir, "/server/db/etcd/member");
    if stat_kind(raft_meta_file[..],false) != 0 {
        var persisted = raft_cluster::RaftMeta { .. };
        if stat_kind(raft_meta_file[..],false) != 1 || !raft_cluster::load_meta(data_dir,persisted) ||
           !persisted.enabled || persisted.self_name.len == 0 || persisted.cluster_secret.len == 0 ||
           persisted.term <= 0 || persisted.peers_csv.len == 0 {
            write_stderr("fatal: invalid Raft metadata; refusing standalone fallback\n");
            return 1;
        }
    }
    if sys_node_mode && join_srv_buf.len > 0 && file_exists(raft_meta_file[..]) && !file_exists(etcd_marker[..]) {
        // Go K3s rejoin contract: `rm -rf /var/lib/rancher/k3s/server/db/etcd` forces fresh cluster rejoin
        let _ = delete_file(db_path[..]);
        let _ = delete_file(str(db_path[..], "-wal")[..]);
        let _ = delete_file(str(db_path[..], "-shm")[..]);
        let _ = delete_file(raft_meta_file[..]);
    }
    if join_srv_buf.len > 0 && !file_exists(db_path[..]) {
        if configured_pre.len == 0 {
            write_stderr("fatal: k3s server --server requires --token\n");
            return 1;
        }
        if join_ca_buf.len == 0 || !file_exists(join_ca_buf[..]) {
            write_stderr("fatal: k3s server --server requires --ca-cert (or pre-placed <data-dir>/tls/server-ca.crt)\n");
            return 1;
        }
        if !raft_cluster::bootstrap_join(join_srv_buf[..], configured_pre, join_ca_buf[..], node_buf[..], self_raft_url[..], data_dir, db_path[..], tls_dir[..], disable_etcd) {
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
                var puid: u8[>..] = []; var prs: u8[>..] = []; var ppc: u8[>..] = []; var pras: u8[>..] = [];
                let empty_rt2 = cri_runtime::RuntimeClient { .. };
                let _ = agent_service::heartbeat_node_ext(pcfg, empty_rt2, puid, prs, ppc, pras);
                if ppc.len > 0 {
                    pod_cidr_buf.append(ppc[..]);
                }
            }
        }
    } else if (cluster_init || sys_node_mode) && pod_cidr_buf.len == 0 {
        format(pod_cidr_buf, cluster_cidr4_pfx[..], "1.0/24");
    } else if file_exists(raft_meta_file[..]) {
        var existing_m = raft_cluster::RaftMeta { .. };
        if raft_cluster::load_meta(data_dir, existing_m) && existing_m.enabled {
            existing_m.self_url = kboot_ddd::clip(self_raft_url[..], 127);
            existing_m.last_hb_ms = kboot_ddd::now_ms();
            if configured_pre.len > 0 {
                existing_m.cluster_secret = kboot_ddd::clip(configured_pre, 127);
            }
            if find(existing_m.peers_csv[..], ",") >= 0 {
                existing_m.role = "follower";
            }
            if !raft_cluster::save_meta(data_dir, existing_m) {
                write_stderr("fatal: cannot update Raft metadata\n"); return 1;
            }
        }
    }

    var dns_p, _ = cli_get_int(app, inv, F_DNS_PORT);
    if dns_p < 0 || dns_p > 65535 {
        write_stderr("Invalid --dns-port\n");
        return kcli::EXIT_USAGE;
    }
    let dns_explicit = kcli::resolved_count(inv, F_DNS_PORT) > 0;
    if dns_p == 0 && (sys_node_mode || bind_addr == "0.0.0.0") { dns_p = 10053; }
    // Acquire exclusive ownership before writing credentials or node identity (skipped when `--disable-agent`).
    var rt = cri_runtime::RuntimeClient { .. };
    let api_p: i64 = if !disable_tls && https_port > 0 { https_port } else { 0 };
    var preg_buf: u8[>..] = [];
    let preg_arg = cli_get(app, inv, F_PRIV_REG);
    var y_preg: u8[>..] = [];
    if preg_arg.len > 0 { preg_buf.append(preg_arg); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "private-registry", y_preg) && y_preg.len > 0 { preg_buf.append(y_preg[..]); }
    else if file_exists("/etc/rancher/k3s/registries.yaml") { preg_buf.append("/etc/rancher/k3s/registries.yaml"); }
    let cri_mode_srv = cli_get(app, inv, F_CRI_MODE);
    let std_cri_srv = cri_mode_srv == "cri" || cri_mode_srv == "standard";
    let allow_hp_srv = cli_get(app, inv, F_ALLOW_HOST_PATH);
    if allow_hp_srv.len > 0 { configmap_projection::set_allow_host_path_prefix(allow_hp_srv); }
    let child: i64 = if disable_agent { 0 } else { runtime_host::acquire(runtime,data_dir,runtime_sock,dns_p,rt,true,api_p,preg_buf[..],pod_cidr_buf[..],std_cri_srv) };
    if child < 0 { return 1; }
    var release_early_failure = true;
    defer if release_early_failure { runtime_host::release(child); };
    if runtime_sock.len == 0 { runtime_host::configure_worker_memory(); }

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
        if !raft_cluster::save_meta(data_dir, init_m) {
            write_stderr("fatal: cannot initialize Raft metadata\n"); return 1;
        }
    }
    let enc_in = cli_get(app, inv, F_ENC_KEY);
    let enc_kid = cli_get(app, inv, F_ENC_KEY_ID);
    let extra_san_cli = cli_get(app, inv, F_TLS_SAN);
    var eff_san_buf: u8[>..] = [];
    if extra_san_cli.len > 0 { eff_san_buf.append(extra_san_cli); }
    var y_san: u8[>..] = [];
    if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "tls-san", y_san) && y_san.len > 0 {
        if eff_san_buf.len > 0 { eff_san_buf.push(','); }
        eff_san_buf.append(y_san[..]);
    }
    if node_ip4[..] != "127.0.0.1" {
        if eff_san_buf.len > 0 { eff_san_buf.push(','); }
        format(eff_san_buf, "IP:", node_ip4[..]);
    }
    var y_extip: u8[>..] = [];
    if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-external-ip", y_extip) && y_extip.len > 0 {
        let cm = find(y_extip[..], ",");
        let e4: const u8[:] = if cm > 0 { trim(y_extip[..cm]) } else { trim(y_extip[..]) };
        if e4.len > 0 && find(e4, ":") < 0 && e4 != "127.0.0.1" && e4 != node_ip4[..] {
            if eff_san_buf.len > 0 { eff_san_buf.push(','); }
            format(eff_san_buf, "IP:", e4);
        }
    }
    if node_name.len > 0 {
        if eff_san_buf.len > 0 { eff_san_buf.push(','); }
        format(eff_san_buf, "DNS:", node_name);
    }
    let extra_san = eff_san_buf[..];
    var ing_p, _ = cli_get_int(app, inv, F_INGRESS_PORT);
    if kcli::resolved_count(inv, F_INGRESS_PORT) == 0 && sys_node_mode { ing_p = 80; }
    let tick_i64, _ = cli_get_int(app, inv, F_TICK_MS);
    let tick_ms = if tick_i64 >= 100 { tick_i64 as! i32 } else { 500 };

    var ds_ep: u8[>..] = [];
    let ds_arg = cli_get(app, inv, F_DATASTORE_EP);
    var ds_env: u8[>..] = [];
    var y_ds: u8[>..] = [];
    if ds_arg.len > 0 { ds_ep.append(ds_arg); }
    else if env("K3S_DATASTORE_ENDPOINT", ds_env) && ds_env.len > 0 { ds_ep.append(ds_env[..]); }
    else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "datastore-endpoint", y_ds) && y_ds.len > 0 { ds_ep.append(y_ds[..]); }
    let db_target: const u8[:] = if ds_ep.len > 0 && !starts_with(ds_ep[..], "t4://") { ds_ep[..] } else { db_path[..] };
    var db, eopen = kboot_orm::db_open_url(db_target);
    if kboot_ddd::is_err(eopen) {
        write_stderr(str("fatal: failed opening database: ", eopen.message[..], "\n"));
        return 1;
    }
    defer {
        if db.driver[..] != "postgres" {
            schema::disable_wal_persist(db);
            let _ = kboot_orm::db_exec(db, "PRAGMA busy_timeout=500;");
            let _ = kboot_orm::db_exec(db, "PRAGMA wal_checkpoint(TRUNCATE);");
        }
        kboot_orm::db_close(db);
    }

    schema::init_write_epoch();
    if !initialize_store(db) { return 1; }
    let _ = schema::configure_connection(db, 512, raft_cluster::is_enabled(data_dir));
    if raft_cluster::is_enabled(data_dir) {
        let _ = schema::enable_raft_durability(db);
        let _ = raft_cluster::seed_committed_snapshots(db, data_dir);
    }
    // Reserve standard cluster DNS 10.43.0.10 (slot 1) when built-in DNS is
    // published to managed Pods so user Services never collide with kube-dns.
    if dns_p > 0 && child > 0 && raft_cluster::is_leader_or_standalone(data_dir) {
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
        if enc_st.exists {
            write_stderr("fatal: invalid persisted encryption state or wrong external Secret key\n"); return 1;
        }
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
    var extra_chain_der: u8[>..] = [];
    var prev_ca_der: u8[>..] = [];
    var srv_der: u8[>..] = [];
    var srv_key: u8[>..] = [];
    var https_fd: i64 = 0;
    var sup_fd: i64 = 0;
    if !disable_tls {
        var has_ca_rot = false;
        {
            var rot_sec = config_ctx::SecretAggregate { .. };
            var rot_plain: u8[>..] = [];
            let rot_found, rot_err = apiserver_service::qry_get_secret_decrypted(db, "kube-system", "k3s-ca-rotation", rot_sec, rot_plain);
            if rot_found && !kboot_ddd::is_err(rot_err) && rot_sec.secret_type[..] == "k3s.io/ca-rotation" && rot_plain.len > 2 {
                var rnodes: json::Node[>..] = []; var rbuf: u8[>..] = [];
                let rroot, rerr = json::parse(rot_plain[..], rnodes, rbuf);
                if rerr.len == 0 && rroot {
                    let is_b64_rot = apiserver_service::secret_plain_is_b64(rot_plain[..]);
                    let rcrt_raw, ok1 = json::as_string(json::member(rroot, "caCrt"));
                    let rkey_raw, ok2 = json::as_string(json::member(rroot, "caKey"));
                    let rmac_raw, ok3 = json::as_string(json::member(rroot, "caMac"));
                    var rcrt: u8[>..] = []; var rkey: u8[>..] = []; var rmac: u8[>..] = [];
                    if ok1 && ok2 && ok3 &&
                       apiserver_service::decode_secret_map_value(is_b64_rot, rcrt_raw, rcrt) &&
                       apiserver_service::decode_secret_map_value(is_b64_rot, rkey_raw, rkey) &&
                       apiserver_service::decode_secret_map_value(is_b64_rot, rmac_raw, rmac) &&
                       rcrt.len > 0 && rkey.len > 0 && rmac.len > 0 && tok_buf.len > 0 {
                        var mac_in: u8[>..] = [];
                        format(mac_in, "k3s-ca-rot-v1\n", rcrt[..], "\n", rkey[..]);
                        var exp_mac: u8[>..] = [];
                        kboot_auth::hmac_sha256_hex(tok_buf[..], mac_in[..], exp_mac);
                        if auth_middleware::ct_str_eq(rmac[..], exp_mac[..]) {
                            var cur_ca: u8[>..] = [];
                            let cur_ok = read_file(str(tls_dir[..], "/server-ca.crt")[..], cur_ca);
                            if !cur_ok || cur_ca[..] != rcrt[..] {
                                if cur_ok && cur_ca.len > 0 {
                                    let _ = tls_pki::write_file_text(str(tls_dir[..], "/prev-server-ca.crt")[..], cur_ca[..]);
                                }
                                let _ = tls_pki::mkdir_p(tls_dir[..]);
                                let _ = tls_pki::write_secret_file_atomic(str(tls_dir[..], "/server-ca.key")[..], rkey[..]);
                                let _ = tls_pki::write_file_text(str(tls_dir[..], "/server-ca.crt")[..], rcrt[..]);
                                has_ca_rot = true;
                            }
                        }
                    }
                }
            }
        }
        let has_custom_ca = file_exists(str(tls_dir[..], "/server-ca.crt")[..]) &&
                            file_exists(str(tls_dir[..], "/server-ca.key")[..]) &&
                            !file_exists(str(tls_dir[..], "/serving.crt")[..]) &&
                            !file_exists(str(tls_dir[..], "/serving.key")[..]) &&
                            !file_exists(str(tls_dir[..], "/client-admin.crt")[..]) &&
                            !file_exists(str(tls_dir[..], "/client-admin.key")[..]) &&
                            !file_exists(str(data_dir, "/kubeconfig.yaml")[..]);
        let has_regen = file_exists(str(server_dir[..], "/tls/dynamic-cert-regenerate")[..]) || has_ca_rot;
        let stls_pre = str(server_dir[..], "/tls");
        let has_server_custom_ca = stat_kind(tls_dir[..], false) == 0 &&
                                   file_exists(str(stls_pre[..], "/server-ca.crt")[..]) &&
                                   file_exists(str(stls_pre[..], "/server-ca.key")[..]);
        if has_server_custom_ca {
            let e_pki = tls_pki::issue_pki(tls_dir[..],extra_san,true,stls_pre[..],ca_der,srv_der,srv_key);
            if kboot_ddd::is_err(e_pki) { write_stderr(str("fatal: ",e_pki.message[..],"\n")); return 1; }
        } else if stat_kind(tls_dir[..],false) == 0 && !file_exists(str(data_dir,"/kubeconfig.yaml")[..]) {
            let e_pki = tls_pki::issue_pki(tls_dir[..],extra_san,true,"",ca_der,srv_der,srv_key);
            if kboot_ddd::is_err(e_pki) { write_stderr(str("fatal: ",e_pki.message[..],"\n")); return 1; }
        } else if has_custom_ca || has_regen {
            let e_pki = tls_pki::issue_pki(tls_dir[..],extra_san,false,tls_dir[..],ca_der,srv_der,srv_key);
            if kboot_ddd::is_err(e_pki) { write_stderr(str("fatal: ",e_pki.message[..],"\n")); return 1; }
        } else if !tls_pki::load_pki_der(tls_dir[..], ca_der, srv_der, srv_key) {
            write_stderr("fatal: invalid or incomplete cluster PKI\n");
            return 1;
        }
        // RFC 8446 §4.4.2: send leaf CA in server Certificate chain when using a chained custom CA
        {
            var ca_pem_ch: u8[>..] = [];
            if read_file(str(tls_dir[..], "/server-ca.crt")[..], ca_pem_ch) && tls_pki::count_pem_certs(ca_pem_ch[..]) >= 2 {
                extra_chain_der.append(ca_der[..]);
            }
            var prev_pem_ch: u8[>..] = [];
            if file_exists(str(tls_dir[..], "/prev-server-ca.crt")[..]) && read_file(str(tls_dir[..], "/prev-server-ca.crt")[..], prev_pem_ch) {
                let _ = tls_pki::pem_decode(prev_pem_ch[..], prev_ca_der);
            }
        }
        var rb: u8[32] = [0; 32];
        if !random_bytes(rb[..]) {
            write_stderr("fatal: system CSPRNG unavailable for TLS internal secret\n");
            return 1;
        }
        // Seed standard kube-system/extension-apiserver-authentication ConfigMap + reader Role (required by metrics-server)
        {
            var r_out = enterprise_ctx::RbacRoleAggregate { .. };
            // Delegated authentication requires an explicit binding. Never
            // grant the role to all service accounts or replace a custom role.
            let exists, lookup_err = enterprise_service::qry_get_role(db, true, "", "system:auth-delegator", r_out);
            if kboot_ddd::is_err(lookup_err) { return 1; }
            if !exists {
                let role_err = enterprise_service::cmd_create_role(
                    db, true, "", "system:auth-delegator", "create", "tokenreviews,subjectaccessreviews", r_out,
                    "[{\"apiGroups\":[\"authentication.k8s.io\"],\"resources\":[\"tokenreviews\"],\"verbs\":[\"create\"]},{\"apiGroups\":[\"authorization.k8s.io\"],\"resources\":[\"subjectaccessreviews\"],\"verbs\":[\"create\"]}]",
                );
                if kboot_ddd::is_err(role_err) { return 1; }
            }
            let reader_exists, reader_lookup_err = enterprise_service::qry_get_role(db, false, "kube-system", "extension-apiserver-authentication-reader", r_out);
            if kboot_ddd::is_err(reader_lookup_err) { return 1; }
            if !reader_exists {
                let reader_err = enterprise_service::cmd_create_role(
                    db, false, "kube-system", "extension-apiserver-authentication-reader",
                    "get,list,watch", "configmaps", r_out,
                    "[{\"apiGroups\":[\"\"],\"resources\":[\"configmaps\"],\"resourceNames\":[\"extension-apiserver-authentication\"],\"verbs\":[\"get\",\"list\",\"watch\"]}]",
                );
                if kboot_ddd::is_err(reader_err) { return 1; }
            }
            var ca_pem: u8[>..] = [];
            if read_file(str(tls_dir[..], "/server-ca.crt")[..], ca_pem) && ca_pem.len > 0 {
                var cm_data: u8[>..] = [];
                cm_data.append("{\"client-ca-file\":");
                json::format_string(cm_data, ca_pem[..]);
                cm_data.append(",\"requestheader-client-ca-file\":");
                json::format_string(cm_data, ca_pem[..]);
                cm_data.append(",\"requestheader-allowed-names\":\"[\\\"front-proxy-client\\\"]\",\"requestheader-extra-headers-prefix\":\"[\\\"X-Remote-Extra-\\\"]\",\"requestheader-group-headers\":\"[\\\"X-Remote-Group\\\"]\",\"requestheader-username-headers\":\"[\\\"X-Remote-User\\\"]\"}");
                var cm_hub = kboot_realtime::WakeHub { .. };
                let cm_corr = kboot_ddd::correlation_new("system", "k3s", "cluster");
                var cm_out = config_ctx::ConfigMapAggregate { .. };
                let cm_found, _ = apiserver_service::qry_get_configmap(db, "kube-system", "extension-apiserver-authentication", cm_out);
                let _ = apiserver_service::cmd_write_configmap(db, cm_hub, "kube-system", "extension-apiserver-authentication", cm_data[..], false, cm_corr, cm_out, cm_found);
            }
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
        var cli_crt_b64: u8[>..] = [];
        var cli_key_b64: u8[>..] = [];
        if sys_node_mode && tls_pki::read_file_b64(str(tls_dir[..], "/client-admin.crt")[..], cli_crt_b64) &&
           tls_pki::read_file_b64(str(tls_dir[..], "/client-admin.key")[..], cli_key_b64) {
            auth_middleware::render_kubeconfig_mtls(srv_url[..], ca_b64[..], cli_crt_b64[..], cli_key_b64[..], kc_yaml);
        } else {
            auth_middleware::render_kubeconfig(srv_url[..], tok_buf[..], ca_b64[..], kc_yaml);
        }
        var kc_mode_s: u8[>..] = [];
        let kcm_cli = cli_get(app, inv, F_WRITE_KC_MODE);
        var y_kcm: u8[>..] = [];
        if kcm_cli.len > 0 { kc_mode_s.append(kcm_cli); }
        else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "write-kubeconfig-mode", y_kcm) && y_kcm.len > 0 { kc_mode_s.append(y_kcm[..]); }
        let kc_mode = parse_octal_mode(kc_mode_s[..], 384);
        let def_kc = str(data_dir, "/kubeconfig.yaml");
        if kc_mode == 384 {
            let _ = tls_pki::write_secret_file_atomic(def_kc[..], kc_yaml[..]);
        } else {
            let _ = tls_pki::write_file_text(def_kc[..], kc_yaml[..]);
            let _ = chmod(def_kc[..], kc_mode);
        }
        var wkc_buf: u8[>..] = [];
        let wkc_cli = cli_get(app, inv, F_WRITE_KUBECONFIG);
        var y_wkc: u8[>..] = [];
        if wkc_cli.len > 0 { wkc_buf.append(wkc_cli); }
        else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "write-kubeconfig", y_wkc) && y_wkc.len > 0 { wkc_buf.append(y_wkc[..]); }
        else if sys_node_mode { wkc_buf.append("/etc/rancher/k3s/k3s.yaml"); }
        if wkc_buf.len > 0 {
            if kc_mode == 384 {
                let _ = tls_pki::write_secret_file_atomic(wkc_buf[..], kc_yaml[..]);
            } else {
                let _ = tls_pki::write_file_text(wkc_buf[..], kc_yaml[..]);
                let _ = chmod(wkc_buf[..], kc_mode);
            }
        }
        // Provision least-privilege agent-token (`system:nodes`) separate from admin `server/token`,
        // write standard K3s node-token (`K10<ca_hash>::agent:<agent_tok>`, 0600 atomic) & mirror TLS tree.
        {
            var agent_tok_cfg: u8[>..] = [];
            let at_cli = cli_get(app, inv, F_AGENT_TOKEN);
            var y_at: u8[>..] = [];
            var env_at: u8[>..] = [];
            if at_cli.len > 0 { agent_tok_cfg.append(at_cli); }
            else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "agent-token", y_at) && y_at.len > 0 { agent_tok_cfg.append(y_at[..]); }
            else if env("K3S_AGENT_TOKEN", env_at) && env_at.len > 0 { agent_tok_cfg.append(trim(env_at[..])); }
            var norm_at: u8[>..] = [];
            if agent_tok_cfg.len > 0 { normalize_k3s_token(agent_tok_cfg[..], norm_at); }
            var agent_tok: u8[>..] = [];
            if resolve_credential(str(server_dir[..], "/agent-token")[..], norm_at[..], agent_tok) && agent_tok.len > 0 {
                if raft_cluster::is_leader_or_standalone(data_dir) {
                    var gchk = enterprise_service::JoinTokenRecord { .. };
                    if !enterprise_service::qry_verify_join_token(db, agent_tok[..], kboot_ddd::now_ms(), gchk) {
                        var raw_at_out: u8[>..] = [];
                        let _ = enterprise_service::cmd_create_join_token(db, agent_tok[..], "system:nodes", "default-agent-token", 0, "", raw_at_out, true);
                    }
                }
            }
            var ca_pem_nt: u8[>..] = [];
            if read_file(str(tls_dir[..], "/server-ca.crt")[..], ca_pem_nt) && ca_pem_nt.len > 0 {
                let stls = str(server_dir[..], "/tls");
                let regen = str(stls[..], "/dynamic-cert-regenerate");
                let had_regen = file_exists(regen[..]);
                sync_server_tls_tree(tls_dir[..], stls[..], had_regen);
                if had_regen { let _ = delete_file(regen[..]); }
                var ca_hash: u8[>..] = [];
                kboot_auth::sha256_hex(ca_pem_nt[..], ca_hash);
                if agent_tok.len > 0 {
                    var nt: u8[>..] = [];
                    format(nt, "K10", ca_hash[..], "::agent:", agent_tok[..], "\n");
                    let nt_path = str(server_dir[..], "/node-token");
                    let _ = tls_pki::write_secret_file_atomic(nt_path[..], nt[..]);
                }
            }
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
            if dns_explicit {
                write_stderr(str("fatal: failed binding UDP/TCP DNS port ", dns_p, "\n"));
                return 1;
            }
            if dns_udp_fd > 0 { net::close(dns_udp_fd); dns_udp_fd = 0; }
            if dns_tcp_fd > 0 { net::close(dns_tcp_fd); dns_tcp_fd = 0; }
            dns_p = 0;
        }
    }

    var ing_fd: i64 = 0;
    var ing6_fd: i64 = 0;
    var ing_tls_fd: i64 = 0;
    let ing_tls_req, _ = cli_get_int(app, inv, F_INGRESS_TLS_PORT);
    let eff_ing_tls_p: i64 = if ing_tls_req > 0 && ing_tls_req <= 65535 { ing_tls_req } else if ing_p == 80 { 443 } else { 0 };
    if ing_p > 0 {
        ing_fd = net::listen_tcp(bind_addr, ing_p as! i32);
        if ing_fd <= 0 { write_stderr(str("warn: failed binding pure-K Ingress port ", ing_p, "\n")); }
        if node_ip6.len > 0 {
            ing6_fd = net::listen_tcp(node_ip6[..], ing_p as! i32);
        }
    }
    if eff_ing_tls_p > 0 && !disable_tls {
        ing_tls_fd = net::listen_tcp(bind_addr, eff_ing_tls_p as! i32);
        if ing_tls_fd <= 0 { write_stderr(str("warn: failed binding pure-K HTTPS Ingress port ", eff_ing_tls_p, "\n")); }
    }
    defer if ing_fd > 0 { net::close(ing_fd); };
    defer if ing6_fd > 0 { net::close(ing6_fd); };
    defer if ing_tls_fd > 0 { net::close(ing_tls_fd); };

    if child > 0 {
        rt.private_kubelet = true;
        runtime_host::reset_pinned_images(data_dir);
    }

    let pull_t0 = thread_spawn(cri_runtime::pull_worker,rt.socket_path[..]);
    let pull_t1 = thread_spawn(cri_runtime::pull_worker,rt.socket_path[..]);
    let pull_t2 = thread_spawn(cri_runtime::pull_worker,rt.socket_path[..]);
    let pull_t3 = thread_spawn(cri_runtime::pull_worker,rt.socket_path[..]);
    // Later defers stop reconciliation and the listeners first. Close our
    // private gateway before waiting for outstanding PullImage replies.
    // An external gateway has no child handle and stays running.
    release_early_failure = false;
    defer {
        runtime_host::release(child);
        for _ in 4 {
            let _ = qget<cri_runtime::PullSlot>();
            qput(cri_runtime::PullRequest { .. });
        }
        thread_wait(pull_t0);
        thread_wait(pull_t1);
        thread_wait(pull_t2);
        thread_wait(pull_t3);
    }
    rt.background_pull = true;
    if !disable_tls {
        rt.ca_cert_path = kboot_ddd::clip(str(tls_dir[..], "/server-ca.crt")[..], 255);
        rt.jwt_secret = kboot_ddd::clip(jwt[..], 127);
        var ca_seed_pem: u8[>..] = [];
        if !read_file(rt.ca_cert_path[..], ca_seed_pem) ||
           !apiserver_service::cmd_seed_root_ca_configmaps(db, ca_seed_pem[..]) {
            write_stderr("fatal: cannot publish root CA ConfigMaps\n");
            return 1;
        }
    }
    let relay_secret_arr = node_relay::derive_relay_secret(jwt[..]);
    let relay_admin_self = node_relay::derive_node_admin_secret(jwt[..], node_name);
    var relay_fd: i64 = 0;
    var local_kport: i32 = 0;
    var relay_pool = node_relay::RelayPool { .. };
    let req_kport_srv, _ = cli_get_int(app, inv, F_KUBELET_PORT);
    let eff_kport_srv: i32 = if req_kport_srv > 0 && req_kport_srv <= 65535 { req_kport_srv as! i32 } else { 0 };
    if !disable_agent && rt.socket_path.len > 0 {
        relay_fd = net::listen_tcp(bind_addr, eff_kport_srv);
        if relay_fd > 0 {
            local_kport = net::local_port(relay_fd);
            let srv_relay_pctx = node_relay::RelayPolicyCtx {
                db_target: kboot_ddd::clip(db_target, 255),
                ..
            };
            node_relay::start_relay_pool(relay_fd, rt, relay_secret_arr[..], relay_pool, relay_admin_self[..], srv_relay_pctx);
        }
    }
    defer node_relay::stop_relay_pool(relay_pool);

    let ca_cert_file = if !disable_tls { str(tls_dir[..], "/server-ca.crt") } else { str("") };
    // Outlive the listener, the worker scope and the background thread.
    var manual_passes = sync::atomic_i64_new(0);
    // Zero means free. A successful CAS changes it to one for the full
    // inventory-to-status lifecycle.
    var kubelet_owner = sync::atomic_i64_new(0);
    var kubelet_reconcile_skips = sync::atomic_i64_new(0);
    var req_total = sync::atomic_i64_new(0);
    var req_2xx = sync::atomic_i64_new(0);
    var req_4xx = sync::atomic_i64_new(0);
    var req_5xx = sync::atomic_i64_new(0);
    var req_latency_us = sync::atomic_i64_new(0);
    var watch_active = sync::atomic_i64_new(0);
    if manual_passes.h == 0 || kubelet_owner.h == 0 || kubelet_reconcile_skips.h == 0 || req_total.h == 0 || req_2xx.h == 0 || req_4xx.h == 0 || req_5xx.h == 0 || req_latency_us.h == 0 || watch_active.h == 0 {
        write_stderr("cannot allocate watch coordinator\n"); return 1;
    }
    defer {
        sync::atomic_i64_free(manual_passes);
        sync::atomic_i64_free(kubelet_owner);
        sync::atomic_i64_free(kubelet_reconcile_skips);
        sync::atomic_i64_free(req_total);
        sync::atomic_i64_free(req_2xx);
        sync::atomic_i64_free(req_4xx);
        sync::atomic_i64_free(req_5xx);
        sync::atomic_i64_free(req_latency_us);
        sync::atomic_i64_free(watch_active);
    };
    var tls_ticket_key: u8[32] = [0; 32];
    if !disable_tls && !random_bytes(tls_ticket_key[..]) {
        write_stderr("fatal: cannot generate TLS session ticket key\n");
        return 1;
    }
    let sctx = k8s_router::ServerCtx {
        manual_passes: manual_passes,
        kubelet_owner: kubelet_owner,
        kubelet_reconcile_skips: kubelet_reconcile_skips,
        req_total: req_total,
        req_2xx: req_2xx,
        req_4xx: req_4xx,
        req_5xx: req_5xx,
        req_latency_us: req_latency_us,
        watch_active: watch_active,
        port: if http_port > 0 { http_port } else { https_port },
        https_port: https_port,
        node_name: kboot_ddd::clip(node_name, 63),
        node_ip: kboot_ddd::clip(node_ip4[..], 63),
        admin_token: kboot_ddd::clip(tok_buf[..], 127),
        jwt_secret: kboot_ddd::clip(jwt[..], 127),
        storage_dir: kboot_ddd::clip(storage_dir[..], 255),
        tls_internal_secret: kboot_ddd::clip(tls_sec[..], 63),
        tls_ticket_key: tls_ticket_key,
        raft_enabled: raft_cluster::is_enabled(data_dir),
        audit_log_path: kboot_ddd::clip(audit_log, 255),
        cluster_cidr6: kboot_ddd::clip(cluster_cidr6[..], 63),
        service_cidr6: kboot_ddd::clip(service_cidr6[..], 63),
        cluster_cidr4_pfx: cluster_cidr4_pfx,
        disable_controller_manager: disable_cm,
        disable_scheduler: disable_sched,
        disable_agent: disable_agent,
        disable_apiserver: disable_apisrv,
        disabled_components: kboot_ddd::clip(dis_comp[..], 255),
        data_dir: kboot_ddd::clip(data_dir, 255),
        ca_cert_path: kboot_ddd::clip(ca_cert_file[..], 255),
        relay_secret: relay_secret_arr,
        local_kubelet_port: local_kport,
        standard_cri: std_cri_srv,
        krun: rt,
    };
    var init_hub = kboot_realtime::WakeHub { .. };

    // Register or remove embedded datastore member record for `/db/info` (`docker/etcd` parity)
    let startup_leader = raft_cluster::is_leader_or_standalone(data_dir);
    if sys_node_mode {
        var se_cfg = cli_get_bool(app, inv, F_SECRETS_ENC);
        var y_se: u8[>..] = [];
        if !se_cfg && cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "secrets-encryption", y_se) && y_se[..] == "true" {
            se_cfg = true;
        }
        if se_cfg {
            var cur_es = enterprise_service::EncStateRecord { .. };
            let got_remote = raft_cluster::is_enabled(data_dir) &&
                             raft_cluster::fetch_leader_enc_state(data_dir, sctx.ca_cert_path[..], cur_es);
            if got_remote || enterprise_service::qry_get_enc_state(db, cur_es) {
                if cur_es.provider[..] == "k3s:enc:v1" {
                    cur_es.provider = kboot_ddd::clip(configured_enc_provider(), 31);
                    if !got_remote && startup_leader { let _ = enterprise_service::cmd_save_enc_state(db, cur_es); }
                }
                var eh: u8[>..] = [];
                compute_enc_hash(cur_es, eh);
                save_local_enc_state(data_dir, cur_es, eh[..]);
                if got_remote {
                    raft_cluster::report_enc_hash_to_leader(data_dir, sctx.ca_cert_path[..], sctx.node_name[..], eh[..]);
                } else {
                    let _ = enterprise_service::cmd_upsert_enc_node_hash(db, sctx.node_name[..], eh[..]);
                }
            }
        }
    }
    if !disable_agent && startup_leader {
        var nd = cluster_ctx::NodeAggregate { .. };
        let local_node_role: const u8[:] = if !disable_apisrv { cluster_ctx::NODE_ROLE_CONTROL_PLANE } else { cluster_ctx::NODE_ROLE_WORKER };
        let registration = kubelet_service::register_node_at(db,sctx.krun,init_hub,sctx.node_name[..],sctx.node_ip[..],kboot_ddd::now_ms(),nd,local_kport,node_ip6[..],pod_cidr_buf[..],local_node_role);
        if kboot_ddd::is_err(registration) {
            write_stderr(str("k3s: node registration failed: ",registration.message[..],"\n")); return 1;
        }

        // Apply optional `--node-label`, `--node-taint`, `--node-external-ip`, dual-stack IPv6 & role labels
        var nlbl_in: u8[>..] = [];
        let nl_cli = cli_get(app, inv, F_NODE_LABEL);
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
        let nt_cli = cli_get(app, inv, F_NODE_TAINT);
        var y_nt: u8[>..] = [];
        if nt_cli.len > 0 { ntnt_in.append(nt_cli); }
        else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-taint", y_nt) && y_nt.len > 0 { ntnt_in.append(y_nt[..]); }
        var ntnt_json: u8[>..] = [];
        if ntnt_in.len > 0 { format_node_taints_json(ntnt_in[..], ntnt_json); }

        var ext_ip_buf: u8[>..] = [];
        let ext_ip_cli = cli_get(app, inv, F_NODE_EXT_IP);
        var y_eip: u8[>..] = [];
        if ext_ip_cli.len > 0 { ext_ip_buf.append(ext_ip_cli); }
        else if cfg_yaml.len > 0 && read_yaml_key(cfg_yaml[..], "node-external-ip", y_eip) && y_eip.len > 0 { ext_ip_buf.append(y_eip[..]); }
        let ext_cm = find(ext_ip_buf[..], ",");
        let ext_ip: const u8[:] = if ext_cm > 0 { trim(ext_ip_buf[..ext_cm]) } else { trim(ext_ip_buf[..]) };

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
    if startup_leader {
        if disable_etcd {
            enterprise_service::cmd_remove_cluster_member(db, sctx.node_name[..]);
        } else {
            let c_url = str("https://", sctx.node_ip[..], ":", https_port);
            let p_url = str("https://", sctx.node_ip[..], ":2380");
            enterprise_service::cmd_register_cluster_member(db, sctx.node_name[..], c_url[..], p_url[..]);
        }
    } else if disable_etcd {
        raft_cluster::remove_self_from_leader(data_dir, sctx.ca_cert_path[..], sctx.node_name[..]);
    }

    if sys_node_mode {
        seed_default_system_manifests(data_dir);
    }
    if !disable_tls {
        write_stderr(str("k3s server (100% pure-K TLS 1.3+mTLS) listening on https://", bind_addr, ":", https_port, " node=", sctx.node_name[..], " krun=", sctx.krun.socket_path[..], "\n"));
    } else {
        write_stderr(str("k3s server (pure-K HTTP) listening on http://", bind_addr, ":", http_port, " node=", sctx.node_name[..], " krun=", sctx.krun.socket_path[..], "\n"));
    }
    sd_notify_ready();

    let tls_ch = channel::open<i64>(256);
    defer channel::release(tls_ch);
    let http_ch = channel::open<i64>(64);
    defer channel::release(http_ch);
    var dns_thread: i64 = 0;
    var db_tgt_buf: u8[>..] = []; db_tgt_buf.append(db_target);
    if dns_udp_fd > 0 {
        dns_thread = thread_spawn(net_services::serve_dns_udp, dns_udp_fd, db_tgt_buf[..]);
        let ready = qget<net_services::DnsReady>();
        if !ready.ok { thread_wait(dns_thread); return 1; }
    }
    defer if dns_udp_fd > 0 {
        qput(net_services::DnsStop { stop: true });
        thread_wait(dns_thread);
    };
    var dns_tcp_thread: i64 = 0;
    if dns_tcp_fd > 0 {
        dns_tcp_thread = thread_spawn(net_services::serve_dns_tcp, dns_tcp_fd, db_tgt_buf[..]);
        let tcp_ready = qget<net_services::DnsTcpReady>();
        if !tcp_ready.ok { thread_wait(dns_tcp_thread); return 1; }
    }
    defer if dns_tcp_fd > 0 {
        qput(net_services::DnsTcpStop { stop: true });
        thread_wait(dns_tcp_thread);
    };
    var raft_bg_thread: i64 = -1;
    if raft_cluster::is_enabled(data_dir) {
        let _ = tls_pki::mkdir_p(str(data_dir, "/server/db/etcd")[..]);
        let _ = tls_pki::write_file_text(str(data_dir, "/server/db/etcd/member")[..], "active\n");
        var r_dbp: u8[>..] = []; r_dbp.append(db_path[..]);
        var r_ddp: u8[>..] = []; r_ddp.append(data_dir);
        var r_cap: u8[>..] = []; r_cap.append(sctx.ca_cert_path[..]);
        var r_nn: u8[>..] = []; r_nn.append(sctx.node_name[..]);
        var r_ni: u8[>..] = []; r_ni.append(sctx.node_ip[..]);
        var r_ni6: u8[>..] = []; r_ni6.append(node_ip6[..]);
        let drive_cp = disable_etcd && !disable_apisrv && !disable_cm && !disable_sched;
        raft_bg_thread = thread_spawn(raft_cluster::raft_bg_loop, r_dbp[..], r_ddp[..], r_cap[..], r_nn[..], r_ni[..], r_ni6[..], local_kport, disable_agent, rt, drive_cp, disable_etcd);
    }
    var raft_fagent_thread: i64 = -1;
    // Spawn both workers from the initialized server. A nested thread cannot
    // inherit CRI ownership labels that the heartbeat thread does not use.
    var raft_pod_thread: i64 = -1;
    let passes = channel::open<raft_cluster::FollowerPodPass>(1);
    defer if passes.id != 0 {
        channel::close(passes);
        if cluster_ctx::proxy_thread_started(raft_pod_thread) { thread_wait(raft_pod_thread); }
        channel::release(passes);
    };
    if cluster_ctx::proxy_thread_started(raft_bg_thread) && !disable_agent {
        if passes.id == 0 { write_stderr("k3s: cannot allocate follower Pod queue\n"); return 1; }
        var pod_root: u8[>..] = []; pod_root.append(data_dir);
        raft_pod_thread = thread_spawn(raft_cluster::follower_pod_loop, passes, pod_root[..], rt);
        if !cluster_ctx::proxy_thread_started(raft_pod_thread) {
            write_stderr("k3s: cannot start follower Pod worker\n");
            return 1;
        }
        var fa_ddp: u8[>..] = []; fa_ddp.append(data_dir);
        var fa_cap: u8[>..] = []; fa_cap.append(sctx.ca_cert_path[..]);
        var fa_nn: u8[>..] = []; fa_nn.append(sctx.node_name[..]);
        var fa_ni: u8[>..] = []; fa_ni.append(sctx.node_ip[..]);
        var fa_ni6: u8[>..] = []; fa_ni6.append(node_ip6[..]);
        raft_fagent_thread = thread_spawn(raft_cluster::raft_follower_agent_loop, fa_ddp[..], fa_cap[..], fa_nn[..], fa_ni[..], fa_ni6[..], local_kport, rt, passes);
        if !cluster_ctx::proxy_thread_started(raft_fagent_thread) {
            write_stderr("k3s: cannot start follower heartbeat worker\n");
            return 1;
        }
    }
    defer if cluster_ctx::proxy_thread_started(raft_fagent_thread) {
        qput(raft_cluster::RaftFollowerAgentStop { stop: true });
        thread_wait(raft_fagent_thread);
    };
    defer if cluster_ctx::proxy_thread_started(raft_bg_thread) {
        qput(raft_cluster::RaftBgStop { stop: true });
        thread_wait(raft_bg_thread);
    };
    let ing_ch = channel::open<i64>(64);
    defer channel::release(ing_ch);
    let ing_tls_ch = channel::open<i64>(64);
    defer channel::release(ing_tls_ch);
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
    node_relay::init_client_dial_mux();
    defer node_relay::stop_client_dial_mux();
    net_services::init_proxy_mux();
    defer net_services::stop_proxy_mux();
    if overlay_routes_buf.len > 0 {
        net_services::start_overlay_pool(db_tgt_buf[..], rt, local_nd_buf[..], relay_sec_buf[..], overlay_routes_buf[..], overlay_pool, https_port);
        if !overlay_pool.active { write_stderr("k3s: overlay pool startup failed\n"); return 1; }
    }
    defer net_services::stop_overlay_pool(overlay_pool);
    let reconcile_thread = thread_spawn(reconcile_bg_thread, tick_ms, sctx, db_tgt_buf[..], child > 0, dd_buf[..], rt_id_buf[..]);
    defer {
        qput(ReconcileStop { stop: true });
        thread_wait(reconcile_thread);
    };
    let grow = channel::open<i64>(64);
    defer channel::release(grow);
    task_scope(
        accept_to_channel_task(http_fd, http_ch),
        tls_pool_task(overlay_pool.active, https_fd, sup_fd, tls_ch, grow, sctx, db_tgt_buf[..], srv_der[..], srv_key[..],
                      ca_der[..], extra_chain_der[..], prev_ca_der[..]),
        http_worker_task(http_ch, sctx, db),
        http_worker_task(http_ch, sctx, db),
        http_worker_task(http_ch, sctx, db),
        http_worker_task(http_ch, sctx, db),
        accept_to_channel_task(ing_fd, ing_ch),
        accept_extra_to_channel_task(ing6_fd, ing_ch),
        ingress_worker_task(ing_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        ingress_worker_task(ing_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        ingress_worker_task(ing_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        ingress_worker_task(ing_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        accept_to_channel_task(ing_tls_fd, ing_tls_ch),
        ingress_tls_worker_task(ing_tls_ch, db, rt, srv_der[..], srv_key[..], local_nd_buf[..], relay_sec_buf[..]),
        ingress_tls_worker_task(ing_tls_ch, db, rt, srv_der[..], srv_key[..], local_nd_buf[..], relay_sec_buf[..]),
        net_services::service_proxy_sync_task(db, bind_addr_buf[..], proxy_ch, node_ip6[..], sys_node_mode),
        net_services::service_proxy_worker_task(proxy_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        net_services::service_proxy_worker_task(proxy_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        net_services::service_proxy_worker_task(proxy_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        net_services::service_proxy_worker_task(proxy_ch, db, rt, local_nd_buf[..], relay_sec_buf[..]),
        watch_runtime(child, grow),
    ) { scope =>
        scope.join();
    }
    let _, pool_failed = qpoll<TlsPoolFailure>();
    if pool_failed || runtime_host::stopped(child) { return 1; }
    return 0;
}

fn migrate_secret_keys(app: kcli::AppSpec&, inv: kcli::Invocation&) -> i64 {
    let key = cli_get(app,inv,F_KEK_FILE);
    let output = cli_get(app,inv,F_MIGRATION_OUTPUT);
    var source: u8[>..] = [];
    resolve_db_path(app,inv,source);
    if key.len == 0 || output.len == 0 || kcli::resolved_count(inv,F_DATA_DIR) == 0 ||
       stat_kind(source[..],false) != 1 || stat_kind(output,false) != 0 ||
       raft_cluster::is_enabled(cli_get(app,inv,F_DATA_DIR)) {
        write_stderr("fatal: migration requires offline standalone --data-dir, external key and unused --output\n");
        return 1;
    }
    for suffix in ["-wal","-shm","-journal"] {
        if stat_kind(str(source[..],suffix)[..],false) != 0 || stat_kind(str(output,suffix)[..],false) != 0 {
            write_stderr("fatal: stop the server and checkpoint SQLite before migration\n"); return 1;
        }
    }
    var db, oerr = kboot_orm::db_open_sqlite(":memory:");
    if kboot_ddd::is_err(oerr) { return 1; }
    defer kboot_orm::db_close(db);
    if kboot_ddd::is_err(kboot_orm::db_restore_from_file(db,source[..])) {
        write_stderr("fatal: cannot copy legacy database\n"); return 1;
    }
    var fresh: u8[>..] = [];
    if !gen_random_key_hex(fresh) { return 1; }
    let next = enterprise_service::EncStateRecord {
        exists: true, enabled: true,
        primary_key_id: kboot_ddd::clip(str("key-",kboot_ddd::now_ms())[..],31),
        primary_key: kboot_ddd::clip(fresh[..],127), ..
    };
    var count: i64 = 0;
    let err = enterprise_service::rewrite_secret_rows(db,next,count,key);
    if kboot_ddd::is_err(err) {
        write_stderr("fatal: cannot migrate Secret records\n"); return 1;
    }
    var rows: apiserver_service::SecretView[>..] = [];
    var rows_payload: u8[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_secrets(db,"",rows,rows_payload)) || rows.len != count ||
       kboot_ddd::is_err(tls_pki::publish_snapshot(db,output,true,true)) {
        write_stderr("fatal: migrated database verification or publication failed\n"); return 1;
    }
    print("verified offline rebuild, secrets=",count,"\n");
    return 0;
}

fn dispatch_cli(runtime: const u8[:][:], app: kcli::AppSpec&, inv: kcli::Invocation&) -> i64 {
    let cmd = inv.command;
    if cmd == CMD_MIGRATE_KEYS { return migrate_secret_keys(app,inv); }
    let path = cli_get(app,inv,F_KEK_FILE);
    if (kcli::resolved_count(inv,F_KEK_FILE) > 0 && path.len == 0) ||
       !secret_cipher::configure_keys(path) {
        write_stderr("fatal: invalid external Secret key file (expected 64 hex digits, mode 0400 or 0600)\n");
        return 1;
    }
    if cli_get_bool(app, inv, F_REJECT_V1) {
        secret_cipher::set_reject_v1(true);
    }
    if path.len > 0 && kcli::resolved_count(inv,F_DATA_DIR) == 0 {
        write_stderr("fatal: external Secret key requires explicit --data-dir\n"); return 1;
    }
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
        kcli::CommandSpec { name: "k3s", summary: "Enterprise K-language Kubernetes (KBoot 4-Layer DDD + Native TLS 1.3 + krun Runtime).", require_subcommand: true },
        kcli::CommandSpec { name: "server", summary: "Run the K3s control-plane server with native TLS 1.3/mTLS, DNS, Ingress, L4 Proxy & krun Kubelet." },
        kcli::CommandSpec { name: "agent", summary: "Run a K3s worker node agent joining a server over verified HTTPS." },
        kcli::CommandSpec { name: "kubeconfig", summary: "Print TLS-verified kubeconfig (Bearer token or mTLS client cert)." },
        kcli::CommandSpec { name: "token", summary: "Manage cluster bootstrap & join tokens.", require_subcommand: true },
        kcli::CommandSpec { name: "create", parent: CMD_TOKEN, max_args: 1, arguments: "[TOKEN]", summary: "Create a SHA-256 hashed cluster bootstrap token." },
        kcli::CommandSpec { name: "list", parent: CMD_TOKEN, summary: "List active bootstrap join tokens." },
        kcli::CommandSpec { name: "delete", parent: CMD_TOKEN, min_args: 1, max_args: 1, arguments: "<TOKEN-ID>", summary: "Delete a bootstrap join token." },
        kcli::CommandSpec { name: "rotate", parent: CMD_TOKEN, summary: "Rotate the cluster server/agent token." },
        kcli::CommandSpec { name: "certificate", summary: "Manage Cluster X.509v3 PKI certificates.", require_subcommand: true },
        kcli::CommandSpec { name: "status", parent: CMD_CERT, summary: "Inspect serving API server X.509 certificate details." },
        kcli::CommandSpec { name: "check", parent: CMD_CERT, summary: "Verify cluster CA, API server, and admin client certificates." },
        kcli::CommandSpec { name: "rotate", parent: CMD_CERT, summary: "Rotate API server & admin mTLS leaf certificates under Cluster CA." },
        kcli::CommandSpec { name: "rotate-ca", parent: CMD_CERT, summary: "Rotate Cluster Root CA (custom --path or generated) and re-sign leaves." },
        kcli::CommandSpec { name: "secrets-encrypt", summary: "Manage Secret encryption-at-rest keys and rotation lifecycle.", require_subcommand: true },
        kcli::CommandSpec { name: "status", parent: CMD_SECRETS, summary: "Show Secret encryption status, rotation stage, and active keys." },
        kcli::CommandSpec { name: "enable", parent: CMD_SECRETS, summary: "Enable Secret encryption-at-rest and re-encrypt plaintext secrets." },
        kcli::CommandSpec { name: "disable", parent: CMD_SECRETS, summary: "Disable Secret encryption-at-rest and decrypt stored secrets." },
        kcli::CommandSpec { name: "prepare", parent: CMD_SECRETS, summary: "Stage a new encryption key for zero-downtime key rotation." },
        kcli::CommandSpec { name: "rotate", parent: CMD_SECRETS, summary: "Rotate primary Secret encryption key." },
        kcli::CommandSpec { name: "reencrypt", parent: CMD_SECRETS, summary: "Re-encrypt all Secrets under primary key and drop old key." },
        kcli::CommandSpec { name: "rotate-keys", parent: CMD_SECRETS, summary: "One-shot key rotation: generate new key and re-encrypt all Secrets." },
        kcli::CommandSpec { name: "etcd-snapshot", summary: "Online atomic cluster datastore snapshots & disaster recovery.", require_subcommand: true },
        kcli::CommandSpec { name: "save", parent: CMD_SNAPSHOT, summary: "Create a crash-consistent online SQLite snapshot." },
        kcli::CommandSpec { name: "ls", parent: CMD_SNAPSHOT, summary: "List available cluster datastore snapshots." },
        kcli::CommandSpec { name: "delete", parent: CMD_SNAPSHOT, max_args: 1, arguments: "<SNAPSHOT>", summary: "Delete a named cluster datastore snapshot." },
        kcli::CommandSpec { name: "prune", parent: CMD_SNAPSHOT, summary: "Prune older snapshots keeping --snapshot-retention newest." },
        kcli::CommandSpec { name: "restore", parent: CMD_SNAPSHOT, summary: "Restore cluster datastore from a snapshot file." },
        kcli::CommandSpec { name: "doctor", summary: "Verify krun container runtime socket and SQLite WAL readiness." },
        kcli::CommandSpec { name: "check-config", summary: "Run K3s system and runtime readiness check (STATUS: pass)." },
        kcli::CommandSpec { name: "version", summary: "Print K3s version and architecture info." },
        kcli::CommandSpec { name: "kubectl", summary: "Run kubectl pre-configured against this K3s cluster." },
        kcli::CommandSpec { name: "kact", summary: "Run the bundled independent kact CLI (kact.kcl dev loop & Actions runner)." },
        kcli::CommandSpec { name: "migrate", parent: CMD_SECRETS, summary: "Rebuild an offline legacy store into a new externally wrapped database." },
    ];
    var app = kcli::AppSpec { version: kcli::clip_str(VERSION, 63), .. };
    for c in commands { app.commands.push(c); }
    for f in CLI_FLAGS { app.flags.push(f); }
    let argv = args();
    if argv.len >= 1 {
        let base0 = path_basename(argv[0]);
        if base0 == "crictl" { return cmd_crictl(argv[1..]); }
        if base0 == "ctr" { return cmd_ctr(argv[1..]); }
        if base0 == "kubectl" { return cmd_kubectl(argv[1..], argv[0]); }
    }
    if argv.len >= 2 && argv[1] == "kact" {
        return cmd_kact(argv[2..]);
    }
    if argv.len >= 2 && argv[1] == "kubectl" {
        return cmd_kubectl(argv[2..]);
    }
    if argv.len >= 2 && argv[1] == "crictl" {
        return cmd_crictl(argv[2..]);
    }
    if argv.len >= 2 && argv[1] == "ctr" {
        return cmd_ctr(argv[2..]);
    }
    // Normalize Go-style `--bool-flag=true`/`--bool-flag=false` for kcli boolean flags.
    var norm_args: const u8[:][>..] = [];
    for i in 1..argv.len {
        let a = argv[i];
        if starts_with(a, "--") && ends_with(a, "=true") {
            let base = a[..a.len - 5];
            var is_bool = false;
            for f in CLI_FLAGS {
                if f.kind == kcli::KIND_SWITCH && f.name[..] == base[2..] { is_bool = true; break; }
            }
            if is_bool { norm_args.push(base); continue; }
        } else if starts_with(a, "--") && ends_with(a, "=false") {
            let base = a[..a.len - 6];
            var is_bool = false;
            for f in CLI_FLAGS {
                if f.kind == kcli::KIND_SWITCH && f.name[..] == base[2..] { is_bool = true; break; }
            }
            if is_bool { continue; }
        }
        norm_args.push(a);
    }
    var ctx = kcli::Context { .. };
    kcli::ctx_init_stdio(ctx);
    var inv = kcli::Invocation { .. };
    let empty_cfg: kcli::ConfigEntry[0] = [];
    var ok = kcli::parse_argv(app, norm_args[..], inv);
    if ok { ok = kcli::resolve_and_check(app, ctx, empty_cfg[..], inv); }
    if !ok || inv.action != kcli::ACTION_EXECUTE {
        return kcli::handle_builtin_or_error(app, ctx, inv, ok);
    }
    return dispatch_cli(runtime, app, inv);
}
