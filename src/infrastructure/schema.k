// Infrastructure: SQLite3 WAL Kubernetes Resource Store (Kine-style + KBoot Outbox/Locks)

namespace schema;

import std;
import kboot_ddd;
import kboot_orm;

fn migrate_all(db: const kboot_orm::Db&) -> kboot_ddd::DomainError {
    let e0 = kboot_orm::init_framework_tables(db);
    if kboot_ddd::is_err(e0) { return e0; }
    let e0b = kboot_orm::init_cache_and_lock_tables(db);
    if kboot_ddd::is_err(e0b) { return e0b; }

    let ddl = """
CREATE TABLE IF NOT EXISTS k3s_seq (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    rv INTEGER NOT NULL DEFAULT 1
);
INSERT OR IGNORE INTO k3s_seq (id, rv) VALUES (1, 1);

CREATE TABLE IF NOT EXISTS k3s_namespaces (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    phase TEXT NOT NULL DEFAULT 'Active',
    psa_enforce TEXT NOT NULL DEFAULT 'baseline',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS k3s_nodes (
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

CREATE TABLE IF NOT EXISTS k3s_pods (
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
    finalizer TEXT NOT NULL DEFAULT 'k3s.io/kiri-cleanup',
    deletion_timestamp_ms INTEGER NOT NULL DEFAULT 0,
    restart_count INTEGER NOT NULL DEFAULT 0,
    exit_code INTEGER NOT NULL DEFAULT 0,
    message TEXT NOT NULL DEFAULT '',
    pvc_name TEXT NOT NULL DEFAULT '',
    mount_path TEXT NOT NULL DEFAULT '',
    template_hash TEXT NOT NULL DEFAULT '',
    liveness_cmd TEXT NOT NULL DEFAULT '',
    backoff_until_ms INTEGER NOT NULL DEFAULT 0,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);
CREATE INDEX IF NOT EXISTS idx_k3s_pods_ns ON k3s_pods(namespace);
CREATE INDEX IF NOT EXISTS idx_k3s_pods_owner ON k3s_pods(owner_uid);
CREATE INDEX IF NOT EXISTS idx_k3s_pods_phase ON k3s_pods(phase);

CREATE TABLE IF NOT EXISTS k3s_deployments (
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
    template_hash TEXT NOT NULL DEFAULT 'v1',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_configmaps (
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

CREATE TABLE IF NOT EXISTS k3s_secrets (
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

CREATE TABLE IF NOT EXISTS k3s_services (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    service_type TEXT NOT NULL DEFAULT 'ClusterIP',
    cluster_ip TEXT NOT NULL UNIQUE,
    port INTEGER NOT NULL,
    target_port INTEGER NOT NULL,
    node_port INTEGER NOT NULL DEFAULT 0,
    port_name TEXT NOT NULL DEFAULT '',
    selector_key TEXT NOT NULL DEFAULT 'app',
    selector_val TEXT NOT NULL DEFAULT '',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_endpoints (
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

CREATE TABLE IF NOT EXISTS k3s_roles (
    id TEXT PRIMARY KEY,
    cluster_scoped INTEGER NOT NULL DEFAULT 0,
    namespace TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    verbs_csv TEXT NOT NULL DEFAULT 'get,list',
    resources_csv TEXT NOT NULL DEFAULT 'pods',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(cluster_scoped, namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_role_bindings (
    id TEXT PRIMARY KEY,
    cluster_scoped INTEGER NOT NULL DEFAULT 0,
    namespace TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    role_name TEXT NOT NULL,
    subject_name TEXT NOT NULL,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(cluster_scoped, namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_service_accounts (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    automount_token INTEGER NOT NULL DEFAULT 1,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_resource_quotas (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    hard_pods INTEGER NOT NULL DEFAULT 0,
    hard_secrets INTEGER NOT NULL DEFAULT 0,
    hard_configmaps INTEGER NOT NULL DEFAULT 0,
    hard_pvcs INTEGER NOT NULL DEFAULT 0,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_daemonsets (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    image TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '',
    args TEXT NOT NULL DEFAULT '',
    env_json TEXT NOT NULL DEFAULT '{}',
    selector_key TEXT NOT NULL DEFAULT 'app',
    selector_val TEXT NOT NULL DEFAULT '',
    container_port INTEGER NOT NULL DEFAULT 0,
    desired_scheduled INTEGER NOT NULL DEFAULT 0,
    ready_count INTEGER NOT NULL DEFAULT 0,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_jobs (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    image TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '',
    args TEXT NOT NULL DEFAULT '',
    env_json TEXT NOT NULL DEFAULT '{}',
    completions INTEGER NOT NULL DEFAULT 1,
    parallelism INTEGER NOT NULL DEFAULT 1,
    backoff_limit INTEGER NOT NULL DEFAULT 3,
    active INTEGER NOT NULL DEFAULT 0,
    succeeded INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'Active',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_cronjobs (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    schedule TEXT NOT NULL DEFAULT '*/1 * * * *',
    image TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '',
    args TEXT NOT NULL DEFAULT '',
    concurrency_policy TEXT NOT NULL DEFAULT 'Allow',
    suspend INTEGER NOT NULL DEFAULT 0,
    last_schedule_minute INTEGER NOT NULL DEFAULT 0,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_pvcs (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    storage_class TEXT NOT NULL DEFAULT 'local-path',
    access_mode TEXT NOT NULL DEFAULT 'ReadWriteOnce',
    capacity_mb INTEGER NOT NULL DEFAULT 1024,
    phase TEXT NOT NULL DEFAULT 'Pending',
    volume_name TEXT NOT NULL DEFAULT '',
    host_path TEXT NOT NULL DEFAULT '',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_ingresses (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    path_prefix TEXT NOT NULL DEFAULT '/',
    service_name TEXT NOT NULL,
    service_port INTEGER NOT NULL DEFAULT 80,
    ingress_class TEXT NOT NULL DEFAULT 'k3s',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_crds (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    group_name TEXT NOT NULL,
    api_version TEXT NOT NULL DEFAULT 'v1',
    plural TEXT NOT NULL,
    kind TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT 'Namespaced',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(group_name, api_version, plural)
);

CREATE TABLE IF NOT EXISTS k3s_custom_objects (
    id TEXT PRIMARY KEY,
    group_name TEXT NOT NULL,
    api_version TEXT NOT NULL,
    plural TEXT NOT NULL,
    kind TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT 'default',
    name TEXT NOT NULL,
    spec_json TEXT NOT NULL DEFAULT '{}',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(group_name, api_version, plural, namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_events (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL DEFAULT 'default',
    involved_kind TEXT NOT NULL,
    involved_name TEXT NOT NULL,
    reason TEXT NOT NULL,
    message TEXT NOT NULL,
    event_type TEXT NOT NULL DEFAULT 'Normal',
    count INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_k3s_events_ns ON k3s_events(namespace, created_at_ms DESC);

CREATE TABLE IF NOT EXISTS k3s_join_tokens (
    id TEXT PRIMARY KEY,
    token_id TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'system:nodes',
    description TEXT NOT NULL DEFAULT '',
    expires_at_ms INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS k3s_network_policies (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    pod_selector_json TEXT NOT NULL DEFAULT '{}',
    policy_types_json TEXT NOT NULL DEFAULT '["Ingress"]',
    spec_json TEXT NOT NULL DEFAULT '{}',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_storage_classes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    provisioner TEXT NOT NULL DEFAULT 'rancher.io/local-path',
    reclaim_policy TEXT NOT NULL DEFAULT 'Delete',
    volume_binding_mode TEXT NOT NULL DEFAULT 'WaitForFirstConsumer',
    is_default INTEGER NOT NULL DEFAULT 1,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS k3s_enc_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 1,
    stage TEXT NOT NULL DEFAULT 'reencrypt_finished',
    provider TEXT NOT NULL DEFAULT 'aescbc',
    primary_key_id TEXT NOT NULL DEFAULT 'k1',
    primary_key TEXT NOT NULL DEFAULT '',
    prev_key_id TEXT NOT NULL DEFAULT '',
    prev_key TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);
""";
    let e1 = kboot_orm::db_exec(db, ddl);
    if kboot_ddd::is_err(e1) { return e1; }

    // Idempotent column upgrades for existing databases
    let _ = kboot_orm::db_exec(db, "ALTER TABLE k3s_services ADD COLUMN node_port INTEGER NOT NULL DEFAULT 0");
    let _ = kboot_orm::db_exec(db, "ALTER TABLE k3s_services ADD COLUMN port_name TEXT NOT NULL DEFAULT ''");
    let _ = kboot_orm::db_exec(db, "ALTER TABLE k3s_join_tokens ADD COLUMN token_id TEXT NOT NULL DEFAULT ''");
    let _ = kboot_orm::db_exec(db, "ALTER TABLE k3s_join_tokens ADD COLUMN description TEXT NOT NULL DEFAULT ''");
    let _ = kboot_orm::db_exec(db, "ALTER TABLE k3s_nodes ADD COLUMN labels_json TEXT NOT NULL DEFAULT '{}'");
    let _ = kboot_orm::db_exec(db, "ALTER TABLE k3s_nodes ADD COLUMN taints_json TEXT NOT NULL DEFAULT '[]'");
    let _ = kboot_orm::db_exec(db, "ALTER TABLE k3s_nodes ADD COLUMN external_ip TEXT NOT NULL DEFAULT ''");

    // Seed system namespaces & kubernetes Service (idempotent)
    let now = kboot_ddd::now_ms();
    let sys_ns: const u8[:][4] = ["default", "kube-system", "kube-public", "kube-node-lease"];
    for i in 4 {
        let stmt, perr = kboot_orm::db_prepare(db, "INSERT OR IGNORE INTO k3s_namespaces (id, name, phase, psa_enforce, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, 'Active', 'baseline', 1, 1, ?, ?)");
        if kboot_ddd::is_err(perr) { return perr; }
        let id = str("ns_sys_", sys_ns[i]);
        let _ = kboot_orm::sqlite_bind_text(stmt, 1, id[..]);
        let _ = kboot_orm::sqlite_bind_text(stmt, 2, sys_ns[i]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 3, now);
        let _ = kboot_orm::sqlite_bind_int(stmt, 4, now);
        let _ = kboot_orm::sqlite_step(stmt);
        kboot_orm::sqlite_finalize(stmt);

        let sa_stmt, sa_err = kboot_orm::db_prepare(db, "INSERT OR IGNORE INTO k3s_service_accounts (id, namespace, name, automount_token, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, 'default', 1, 1, 1, ?, ?)");
        if !kboot_ddd::is_err(sa_err) {
            let sid = str("sa_sys_", sys_ns[i]);
            let _ = kboot_orm::sqlite_bind_text(sa_stmt, 1, sid[..]);
            let _ = kboot_orm::sqlite_bind_text(sa_stmt, 2, sys_ns[i]);
            let _ = kboot_orm::sqlite_bind_int(sa_stmt, 3, now);
            let _ = kboot_orm::sqlite_bind_int(sa_stmt, 4, now);
            let _ = kboot_orm::sqlite_step(sa_stmt);
            kboot_orm::sqlite_finalize(sa_stmt);
        }
    }
    let s_stmt, serr = kboot_orm::db_prepare(db, "INSERT OR IGNORE INTO k3s_services (id, namespace, name, service_type, cluster_ip, port, target_port, selector_key, selector_val, rv, version, created_at_ms, updated_at_ms) VALUES ('svc_sys_kubernetes', 'default', 'kubernetes', 'ClusterIP', '10.43.0.1', 443, 6443, 'component', 'apiserver', 1, 1, ?, ?)");
    if kboot_ddd::is_err(serr) { return serr; }
    let _ = kboot_orm::sqlite_bind_int(s_stmt, 1, now);
    let _ = kboot_orm::sqlite_bind_int(s_stmt, 2, now);
    let _ = kboot_orm::sqlite_step(s_stmt);
    kboot_orm::sqlite_finalize(s_stmt);

    // Seed default local-path StorageClass (matching K3s default)
    let sc_stmt, sc_err = kboot_orm::db_prepare(db, "INSERT OR IGNORE INTO k3s_storage_classes (id, name, provisioner, reclaim_policy, volume_binding_mode, is_default, rv, version, created_at_ms, updated_at_ms) VALUES ('sc_local_path', 'local-path', 'rancher.io/local-path', 'Delete', 'WaitForFirstConsumer', 1, 1, 1, ?, ?)");
    if !kboot_ddd::is_err(sc_err) {
        let _ = kboot_orm::sqlite_bind_int(sc_stmt, 1, now);
        let _ = kboot_orm::sqlite_bind_int(sc_stmt, 2, now);
        let _ = kboot_orm::sqlite_step(sc_stmt);
        kboot_orm::sqlite_finalize(sc_stmt);
    }

    return kboot_ddd::ok_err();
}

// Atomically bump and return the monotonic cluster-wide resourceVersion.
fn next_rv(db: const kboot_orm::Db&) -> i64, kboot_ddd::DomainError {
    let e1 = kboot_orm::db_exec(db, "UPDATE k3s_seq SET rv = rv + 1 WHERE id = 1");
    if kboot_ddd::is_err(e1) { return 0, e1; }
    let stmt, err = kboot_orm::db_prepare(db, "SELECT rv FROM k3s_seq WHERE id = 1");
    if kboot_ddd::is_err(err) { return 0, err; }
    var rv: i64 = 1;
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        rv = kboot_orm::sqlite_col_int(stmt, 0);
    }
    kboot_orm::sqlite_finalize(stmt);
    return rv, kboot_ddd::ok_err();
}

fn current_rv(db: const kboot_orm::Db&) -> i64 {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT rv FROM k3s_seq WHERE id = 1");
    if kboot_ddd::is_err(err) { return 1; }
    var rv: i64 = 1;
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        rv = kboot_orm::sqlite_col_int(stmt, 0);
    }
    kboot_orm::sqlite_finalize(stmt);
    return rv;
}
