// Infrastructure: SQLite3 WAL Kubernetes Resource Store (Kine-style + KBoot Outbox/Locks)

namespace schema;

import std;
import kboot;
import kboot_ddd;
import kboot_orm;

fn migrate_all(db: const kboot_orm::Db&) -> kboot_ddd::DomainError {
    let e0 = kboot::bootstrap_storage(db);
    if kboot_ddd::is_err(e0) { return e0; }

    let ddl = """
CREATE TABLE IF NOT EXISTS kk3s_seq (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    rv INTEGER NOT NULL DEFAULT 1
);
INSERT OR IGNORE INTO kk3s_seq (id, rv) VALUES (1, 1);

CREATE TABLE IF NOT EXISTS kk3s_namespaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    phase TEXT NOT NULL DEFAULT 'Active',
    psa_enforce TEXT NOT NULL DEFAULT 'baseline',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kk3s_nodes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    internal_ip TEXT NOT NULL,
    runtime_version TEXT NOT NULL,
    kubelet_version TEXT NOT NULL,
    os_image TEXT NOT NULL,
    arch TEXT NOT NULL,
    ready INTEGER NOT NULL DEFAULT 1,
    schedulable INTEGER NOT NULL DEFAULT 1,
    capacity_pods INTEGER NOT NULL DEFAULT 110,
    lease_expires_at_ms INTEGER NOT NULL,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kk3s_pods (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    image TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '',
    args TEXT NOT NULL DEFAULT '',
    env_json TEXT NOT NULL DEFAULT '{}',
    labels_json TEXT NOT NULL DEFAULT '{}',
    configmap_ref TEXT NOT NULL DEFAULT '',
    secret_ref TEXT NOT NULL DEFAULT '',
    container_port INTEGER NOT NULL DEFAULT 0,
    host_port INTEGER NOT NULL DEFAULT 0,
    restart_policy TEXT NOT NULL DEFAULT 'Always',
    phase TEXT NOT NULL DEFAULT 'Pending',
    node_name TEXT NOT NULL DEFAULT '',
    kiri_container_id TEXT NOT NULL DEFAULT '',
    pod_ip TEXT NOT NULL DEFAULT '',
    owner_uid TEXT NOT NULL DEFAULT '',
    finalizer TEXT NOT NULL DEFAULT 'kk3s.io/kiri-cleanup',
    deletion_timestamp_ms INTEGER NOT NULL DEFAULT 0,
    restart_count INTEGER NOT NULL DEFAULT 0,
    exit_code INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);
CREATE INDEX IF NOT EXISTS idx_kk3s_pods_ns ON kk3s_pods(namespace);
CREATE INDEX IF NOT EXISTS idx_kk3s_pods_owner ON kk3s_pods(owner_uid);
CREATE INDEX IF NOT EXISTS idx_kk3s_pods_phase ON kk3s_pods(phase);

CREATE TABLE IF NOT EXISTS kk3s_deployments (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    replicas INTEGER NOT NULL DEFAULT 1,
    image TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '',
    args TEXT NOT NULL DEFAULT '',
    env_json TEXT NOT NULL DEFAULT '{}',
    configmap_ref TEXT NOT NULL DEFAULT '',
    secret_ref TEXT NOT NULL DEFAULT '',
    container_port INTEGER NOT NULL DEFAULT 0,
    selector_key TEXT NOT NULL DEFAULT 'app',
    selector_val TEXT NOT NULL DEFAULT '',
    generation INTEGER NOT NULL DEFAULT 1,
    observed_generation INTEGER NOT NULL DEFAULT 0,
    ready_replicas INTEGER NOT NULL DEFAULT 0,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS kk3s_configmaps (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    data_json TEXT NOT NULL DEFAULT '{}',
    immutable INTEGER NOT NULL DEFAULT 0,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS kk3s_secrets (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    secret_type TEXT NOT NULL DEFAULT 'Opaque',
    encrypted_blob TEXT NOT NULL,
    key_id TEXT NOT NULL DEFAULT 'k1',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS kk3s_services (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    service_type TEXT NOT NULL DEFAULT 'ClusterIP',
    cluster_ip TEXT NOT NULL UNIQUE,
    port INTEGER NOT NULL,
    target_port INTEGER NOT NULL,
    selector_key TEXT NOT NULL DEFAULT 'app',
    selector_val TEXT NOT NULL DEFAULT '',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS kk3s_endpoints (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    addresses_json TEXT NOT NULL DEFAULT '[]',
    port INTEGER NOT NULL DEFAULT 80,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);
""";
    let e1 = kboot_orm::db_exec(db, ddl);
    if kboot_ddd::is_err(e1) { return e1; }

    // Seed system namespaces & kubernetes Service (idempotent)
    let now = kboot_ddd::now_ms();
    let sys_ns: const u8[:][4] = ["default", "kube-system", "kube-public", "kube-node-lease"];
    for i in 4 {
        let stmt, perr = kboot_orm::db_prepare(db, "INSERT OR IGNORE INTO kk3s_namespaces (id, name, phase, psa_enforce, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, 'Active', 'baseline', 1, 1, ?, ?)");
        if kboot_ddd::is_err(perr) { return perr; }
        let id = str("ns_sys_", sys_ns[i]);
        let _ = kboot_orm::sqlite_bind_text(stmt, 1, id[..]);
        let _ = kboot_orm::sqlite_bind_text(stmt, 2, sys_ns[i]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 3, now);
        let _ = kboot_orm::sqlite_bind_int(stmt, 4, now);
        let _ = kboot_orm::sqlite_step(stmt);
        kboot_orm::sqlite_finalize(stmt);
    }
    let s_stmt, serr = kboot_orm::db_prepare(db, "INSERT OR IGNORE INTO kk3s_services (id, namespace, name, service_type, cluster_ip, port, target_port, selector_key, selector_val, rv, version, created_at_ms, updated_at_ms) VALUES ('svc_sys_kubernetes', 'default', 'kubernetes', 'ClusterIP', '10.43.0.1', 443, 6443, 'component', 'apiserver', 1, 1, ?, ?)");
    if kboot_ddd::is_err(serr) { return serr; }
    let _ = kboot_orm::sqlite_bind_int(s_stmt, 1, now);
    let _ = kboot_orm::sqlite_bind_int(s_stmt, 2, now);
    let _ = kboot_orm::sqlite_step(s_stmt);
    kboot_orm::sqlite_finalize(s_stmt);

    return kboot_ddd::ok_err();
}

// Atomically bump and return the monotonic cluster-wide resourceVersion.
fn next_rv(db: const kboot_orm::Db&) -> i64, kboot_ddd::DomainError {
    let e1 = kboot_orm::db_exec(db, "UPDATE kk3s_seq SET rv = rv + 1 WHERE id = 1");
    if kboot_ddd::is_err(e1) { return 0, e1; }
    let stmt, err = kboot_orm::db_prepare(db, "SELECT rv FROM kk3s_seq WHERE id = 1");
    if kboot_ddd::is_err(err) { return 0, err; }
    var rv: i64 = 1;
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        rv = kboot_orm::sqlite_col_int(stmt, 0);
    }
    kboot_orm::sqlite_finalize(stmt);
    return rv, kboot_ddd::ok_err();
}

fn current_rv(db: const kboot_orm::Db&) -> i64 {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT rv FROM kk3s_seq WHERE id = 1");
    if kboot_ddd::is_err(err) { return 1; }
    var rv: i64 = 1;
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        rv = kboot_orm::sqlite_col_int(stmt, 0);
    }
    kboot_orm::sqlite_finalize(stmt);
    return rv;
}
