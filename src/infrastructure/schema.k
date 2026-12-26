// Infrastructure: SQLite3 WAL Kubernetes Resource Store (Kine-style + KBoot Outbox/Locks)

namespace schema;

import std;
import sync;
import kboot_ddd;
import kboot_orm;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;

fn bind_security(stmt: u64, col: i32, sc: const workload_ctx::PodSecurityPosture&) {
    let _ = kboot_orm::sqlite_bind_int(stmt,col,sc.uid);
    let _ = kboot_orm::sqlite_bind_int(stmt,col+1,sc.gid);
    let _ = kboot_orm::sqlite_bind_int(stmt,col+2,if sc.run_as_non_root { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt,col+3,if sc.deny_escalation { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt,col+4,if sc.read_only_root_fs { 1 } else { 0 });
}

fn read_security(stmt: u64, col: i32) -> workload_ctx::PodSecurityPosture {
    return workload_ctx::PodSecurityPosture {
        run_as_non_root: kboot_orm::sqlite_col_int(stmt,col+2) != 0,
        uid: kboot_orm::sqlite_col_int(stmt,col),
        gid: kboot_orm::sqlite_col_int(stmt,col+1),
        deny_escalation: kboot_orm::sqlite_col_int(stmt,col+3) != 0,
        read_only_root_fs: kboot_orm::sqlite_col_int(stmt,col+4) != 0,
        ..
    };
}

fn migrate_all(db: const kboot_orm::Db&) -> kboot_ddd::DomainError {
    if db.driver[..] != "postgres" {
        let _ = kboot_orm::db_exec(db, "PRAGMA busy_timeout=15000;");
        // Enable incremental auto_vacuum on brand-new stores before tables are created.
        let st_chk, e_chk = kboot_orm::db_prepare(db, "SELECT count(*) FROM sqlite_master");
        if !kboot_ddd::is_err(e_chk) {
            var ntables: i64 = 1;
            if kboot_orm::sqlite_step(st_chk) == kboot_orm::SQLITE_ROW {
                ntables = kboot_orm::sqlite_col_int(st_chk, 0);
            }
            kboot_orm::sqlite_finalize(st_chk);
            if ntables == 0 {
                let _ = kboot_orm::db_exec(db, "PRAGMA auto_vacuum=INCREMENTAL; VACUUM;");
            }
        }
    }
    let begin = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(begin) { return begin; }
    var committed = false;
    defer { if !committed { let _ = kboot_orm::db_rollback(db); } }
    let e0 = kboot_orm::init_framework_tables(db);
    if kboot_ddd::is_err(e0) { return e0; }
    let e0b = kboot_orm::init_cache_and_lock_tables(db);
    if kboot_ddd::is_err(e0b) { return e0b; }

    let ddl = """
CREATE TABLE IF NOT EXISTS k3s_seq (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    rv INTEGER NOT NULL DEFAULT 1
);
INSERT INTO k3s_seq (id, rv) VALUES (1, 1) ON CONFLICT(id) DO NOTHING;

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
    labels_json TEXT NOT NULL DEFAULT '{}',
    taints_json TEXT NOT NULL DEFAULT '[]',
    external_ip TEXT NOT NULL DEFAULT '',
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
    annotations_json TEXT NOT NULL DEFAULT '{}',
    name TEXT NOT NULL,
    image TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '',
    args TEXT NOT NULL DEFAULT '',
    run_uid INTEGER NOT NULL,
    run_gid INTEGER NOT NULL,
    non_root INTEGER NOT NULL,
    deny_escalation INTEGER NOT NULL,
    read_only_root INTEGER NOT NULL,
    env_json TEXT NOT NULL DEFAULT '{}',
    labels_json TEXT NOT NULL DEFAULT '{}',
    configmap_ref TEXT NOT NULL DEFAULT '',
    secret_ref TEXT NOT NULL DEFAULT '',
    container_port INTEGER NOT NULL DEFAULT 0,
    host_port INTEGER NOT NULL DEFAULT 0,
    restart_policy TEXT NOT NULL DEFAULT 'Always',
    phase TEXT NOT NULL DEFAULT 'Pending',
    node_name TEXT NOT NULL DEFAULT '',
    node_uid TEXT NOT NULL DEFAULT '' CHECK ((length(node_name) > 0) = (length(node_uid) > 0)),
    runtime_container_id TEXT NOT NULL DEFAULT '',
    pod_ip TEXT NOT NULL DEFAULT '',
    owner_uid TEXT NOT NULL DEFAULT '',
    finalizer TEXT NOT NULL DEFAULT 'k3s.io/runtime-cleanup',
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
CREATE INDEX IF NOT EXISTS idx_k3s_pods_node_uid ON k3s_pods(node_uid) WHERE node_uid != '';
CREATE INDEX IF NOT EXISTS idx_k3s_pods_running_ip ON k3s_pods(pod_ip)
    WHERE deletion_timestamp_ms = 0 AND phase = 'Running';
CREATE INDEX IF NOT EXISTS idx_k3s_pods_active_node ON k3s_pods(node_name)
    WHERE deletion_timestamp_ms = 0 AND phase != 'Succeeded' AND phase != 'Failed';

CREATE TABLE IF NOT EXISTS k3s_deployments (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    replicas INTEGER NOT NULL DEFAULT 1,
    image TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '',
    args TEXT NOT NULL DEFAULT '',
    run_uid INTEGER NOT NULL,
    run_gid INTEGER NOT NULL,
    non_root INTEGER NOT NULL,
    deny_escalation INTEGER NOT NULL,
    read_only_root INTEGER NOT NULL,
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

CREATE TRIGGER IF NOT EXISTS k3s_deployment_status_rv
AFTER UPDATE OF ready_replicas,observed_generation ON k3s_deployments
WHEN OLD.ready_replicas != NEW.ready_replicas OR OLD.observed_generation != NEW.observed_generation
BEGIN
    UPDATE k3s_seq SET rv=rv+1 WHERE id=1 AND rv BETWEEN 0 AND 9223372036854775806;
    SELECT CASE WHEN changes()!=1 THEN RAISE(ABORT,'cannot advance deployment revision') END;
    UPDATE k3s_deployments SET rv=(SELECT rv FROM k3s_seq WHERE id=1) WHERE id=NEW.id;
END;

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
    labels_json TEXT NOT NULL DEFAULT '{}',
    annotations_json TEXT NOT NULL DEFAULT '{}',
    name TEXT NOT NULL,
    service_type TEXT NOT NULL DEFAULT 'ClusterIP',
    cluster_slot INTEGER NOT NULL CHECK(cluster_slot = -1 OR (cluster_slot BETWEEN 0 AND 65015 AND ((cluster_slot=0)=(namespace='default' AND name='kubernetes') AND (cluster_slot=0)=(id='svc_sys_kubernetes')))),
    port INTEGER NOT NULL,
    target_port INTEGER NOT NULL,
    node_port INTEGER NOT NULL DEFAULT 0 CHECK(
        (service_type IN ('ClusterIP','ExternalName') AND node_port=0) OR
        (service_type IN ('NodePort','LoadBalancer') AND node_port BETWEEN 30000 AND 32767)),
    port_name TEXT NOT NULL DEFAULT '',
    ports_json TEXT NOT NULL DEFAULT '',
    selector_key TEXT NOT NULL DEFAULT 'app',
    selector_val TEXT NOT NULL DEFAULT '',
    external_traffic_policy TEXT NOT NULL DEFAULT 'Cluster',
    external_ips TEXT NOT NULL DEFAULT '',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE UNIQUE INDEX IF NOT EXISTS k3s_service_slot_pos ON k3s_services(cluster_slot) WHERE cluster_slot>=0;
CREATE UNIQUE INDEX IF NOT EXISTS k3s_node_port ON k3s_services(node_port) WHERE node_port>0;
CREATE UNIQUE INDEX IF NOT EXISTS k3s_lb_port ON k3s_services(port) WHERE service_type='LoadBalancer';
CREATE VIEW IF NOT EXISTS k3s_listeners AS
    SELECT node_port AS listen_port, id AS service_id FROM k3s_services WHERE node_port>0
    UNION ALL
    SELECT port, id FROM k3s_services WHERE service_type='LoadBalancer' AND port<>node_port;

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
    rules_json TEXT NOT NULL DEFAULT '',
    labels_json TEXT NOT NULL DEFAULT '{}',
    aggregation_json TEXT NOT NULL DEFAULT '',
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
    subjects_json TEXT NOT NULL DEFAULT '',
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
    labels_json TEXT NOT NULL DEFAULT '{}',
    annotations_json TEXT NOT NULL DEFAULT '{}',
    name TEXT NOT NULL,
    image TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '',
    args TEXT NOT NULL DEFAULT '',
    run_uid INTEGER NOT NULL,
    run_gid INTEGER NOT NULL,
    non_root INTEGER NOT NULL,
    deny_escalation INTEGER NOT NULL,
    read_only_root INTEGER NOT NULL,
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

CREATE TABLE IF NOT EXISTS k3s_statefulsets (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    service_name TEXT NOT NULL DEFAULT '',
    replicas INTEGER NOT NULL DEFAULT 1,
    ready_replicas INTEGER NOT NULL DEFAULT 0,
    current_replicas INTEGER NOT NULL DEFAULT 0,
    image TEXT NOT NULL,
    command TEXT NOT NULL DEFAULT '',
    args TEXT NOT NULL DEFAULT '',
    run_uid INTEGER NOT NULL,
    run_gid INTEGER NOT NULL,
    non_root INTEGER NOT NULL,
    deny_escalation INTEGER NOT NULL,
    read_only_root INTEGER NOT NULL,
    env_json TEXT NOT NULL DEFAULT '{}',
    selector_key TEXT NOT NULL DEFAULT 'app',
    selector_val TEXT NOT NULL DEFAULT '',
    container_port INTEGER NOT NULL DEFAULT 0,
    vct_name TEXT NOT NULL DEFAULT '',
    vct_mount_path TEXT NOT NULL DEFAULT '',
    vct_storage_mb INTEGER NOT NULL DEFAULT 64,
    update_partition INTEGER NOT NULL DEFAULT 0,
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
    run_uid INTEGER NOT NULL,
    run_gid INTEGER NOT NULL,
    non_root INTEGER NOT NULL,
    deny_escalation INTEGER NOT NULL,
    read_only_root INTEGER NOT NULL,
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
    run_uid INTEGER NOT NULL,
    run_gid INTEGER NOT NULL,
    non_root INTEGER NOT NULL,
    deny_escalation INTEGER NOT NULL,
    read_only_root INTEGER NOT NULL,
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
    labels_json TEXT NOT NULL DEFAULT '{}',
    annotations_json TEXT NOT NULL DEFAULT '{}',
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

CREATE TABLE IF NOT EXISTS k3s_pvc_reclaims (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    host_path TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS k3s_queue_pvc_reclaim
AFTER DELETE ON k3s_pvcs WHEN OLD.phase='Bound' AND OLD.host_path<>''
BEGIN
    INSERT INTO k3s_pvc_reclaims(id, namespace, name, host_path)
    VALUES(OLD.id, OLD.namespace, OLD.name, OLD.host_path);
END;

CREATE TABLE IF NOT EXISTS k3s_ingresses (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    labels_json TEXT NOT NULL DEFAULT '{}',
    annotations_json TEXT NOT NULL DEFAULT '{}',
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
    required_csv TEXT NOT NULL DEFAULT '',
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
    status_json TEXT NOT NULL DEFAULT '',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(group_name, api_version, plural, namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_generic_docs (
    id TEXT PRIMARY KEY,
    gvk_key TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    body_json TEXT NOT NULL,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(gvk_key, namespace, name)
);
CREATE INDEX IF NOT EXISTS idx_k3s_gdocs_ns ON k3s_generic_docs(gvk_key, namespace);
CREATE TABLE IF NOT EXISTS k3s_watch_events (
    rv INTEGER NOT NULL,
    gvk_key TEXT NOT NULL,
    namespace TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    ev_type TEXT NOT NULL,
    obj_json TEXT NOT NULL,
    PRIMARY KEY (rv, gvk_key)
);
CREATE INDEX IF NOT EXISTS idx_k3s_wev_gvk ON k3s_watch_events(gvk_key, rv);
CREATE INDEX IF NOT EXISTS idx_k3s_wev_lookup ON k3s_watch_events(gvk_key, namespace, name, rv DESC);
INSERT INTO k3s_generic_docs (id,gvk_key,namespace,name,body_json,rv,version,created_at_ms,updated_at_ms) VALUES
    ('gdoc_sys_servicecidr_kubernetes','networking.k8s.io/v1/servicecidrs','','kubernetes','{"apiVersion":"networking.k8s.io/v1","kind":"ServiceCIDR","metadata":{"name":"kubernetes","uid":"scidr_sys_kubernetes","resourceVersion":"1","creationTimestamp":"2026-01-01T00:00:00Z"},"spec":{"cidrs":["10.43.0.0/16"]},"status":{"conditions":[{"type":"Ready","status":"True","reason":"ServiceCIDRReady","message":"default ServiceCIDR is ready"}]}}',1,1,1700000000000,1700000000000),
    ('gdoc_sys_ingclass_traefik','networking.k8s.io/v1/ingressclasses','','traefik','{"apiVersion":"networking.k8s.io/v1","kind":"IngressClass","metadata":{"name":"traefik","uid":"ingc_sys_traefik","resourceVersion":"1","creationTimestamp":"2026-01-01T00:00:00Z","annotations":{"ingressclass.kubernetes.io/is-default-class":"true"}},"spec":{"controller":"traefik.io/ingress-controller"}}',1,1,1700000000000,1700000000000),
    ('gdoc_sys_runtimeclass_krun','node.k8s.io/v1/runtimeclasses','','krun','{"apiVersion":"node.k8s.io/v1","kind":"RuntimeClass","metadata":{"name":"krun","uid":"rc_krun","resourceVersion":"1","creationTimestamp":"2026-01-01T00:00:00Z"},"handler":"krun"}',1,1,1700000000000,1700000000000),
    ('gdoc_sys_storageclass_localpath','storage.k8s.io/v1/storageclasses','','local-path','{"apiVersion":"storage.k8s.io/v1","kind":"StorageClass","metadata":{"name":"local-path","uid":"sc_local_path","resourceVersion":"1","creationTimestamp":"2026-01-01T00:00:00Z","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}},"provisioner":"rancher.io/local-path","reclaimPolicy":"Delete","volumeBindingMode":"WaitForFirstConsumer"}',1,1,1700000000000,1700000000000)
ON CONFLICT(gvk_key,namespace,name) DO NOTHING;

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
CREATE INDEX IF NOT EXISTS idx_k3s_events_time ON k3s_events(created_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_k3s_events_lookup ON k3s_events(namespace, involved_name, reason);

CREATE TABLE IF NOT EXISTS k3s_join_tokens (
    id TEXT PRIMARY KEY,
    token_id TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL,
    node_name TEXT NOT NULL CHECK (node_name = '' OR role = 'system:nodes'),
    node_uid TEXT NOT NULL CHECK (node_uid = '' OR (role = 'system:nodes' AND length(node_name) > 0)),
    description TEXT NOT NULL DEFAULT '',
    expires_at_ms INTEGER NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS k3s_network_policies (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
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

CREATE TABLE IF NOT EXISTS k3s_raft_log (
    idx INTEGER PRIMARY KEY,
    term INTEGER NOT NULL,
    rv INTEGER NOT NULL DEFAULT 0,
    committed INTEGER NOT NULL DEFAULT 0,
    applied INTEGER NOT NULL DEFAULT 0,
    created_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS k3s_enc_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 1,
    stage TEXT NOT NULL DEFAULT 'reencrypt_finished',
    provider TEXT NOT NULL DEFAULT 'k3s:enc:v1',
    primary_key_id TEXT NOT NULL DEFAULT 'k1',
    primary_key TEXT NOT NULL DEFAULT '',
    prev_key_id TEXT NOT NULL DEFAULT '',
    prev_key TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS k3s_enc_nodes (
    node_name TEXT PRIMARY KEY,
    hash TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS k3s_hpas (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    target_kind TEXT NOT NULL DEFAULT 'Deployment',
    target_name TEXT NOT NULL,
    min_replicas INTEGER NOT NULL DEFAULT 1,
    max_replicas INTEGER NOT NULL DEFAULT 10,
    target_cpu_pct INTEGER NOT NULL DEFAULT 80,
    target_mem_mib INTEGER NOT NULL DEFAULT 0,
    current_replicas INTEGER NOT NULL DEFAULT 0,
    desired_replicas INTEGER NOT NULL DEFAULT 0,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_pdbs (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    min_available INTEGER NOT NULL DEFAULT -1,
    max_unavailable INTEGER NOT NULL DEFAULT -1,
    selector_key TEXT NOT NULL DEFAULT 'app',
    selector_val TEXT NOT NULL DEFAULT '',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_limit_ranges (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    spec_json TEXT NOT NULL DEFAULT '{}',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_cluster_members (
    name TEXT PRIMARY KEY,
    client_url TEXT NOT NULL DEFAULT '',
    peer_url TEXT NOT NULL DEFAULT '',
    is_learner INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS k3s_leases (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    holder_identity TEXT NOT NULL DEFAULT '',
    lease_duration_seconds INTEGER NOT NULL DEFAULT 15,
    acquire_time TEXT NOT NULL DEFAULT '',
    renew_time TEXT NOT NULL DEFAULT '',
    lease_transitions INTEGER NOT NULL DEFAULT 0,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name)
);

CREATE TABLE IF NOT EXISTS k3s_priority_classes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    value INTEGER NOT NULL DEFAULT 0,
    global_default INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT '',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS k3s_ingress_classes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    controller TEXT NOT NULL DEFAULT 'traefik.io/ingress-controller',
    is_default INTEGER NOT NULL DEFAULT 0,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS k3s_api_services (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    group_name TEXT NOT NULL DEFAULT '',
    api_version TEXT NOT NULL DEFAULT 'v1',
    service_ns TEXT NOT NULL DEFAULT '',
    service_name TEXT NOT NULL DEFAULT '',
    service_port INTEGER NOT NULL DEFAULT 443,
    group_priority INTEGER NOT NULL DEFAULT 100,
    version_priority INTEGER NOT NULL DEFAULT 100,
    ca_bundle_b64 TEXT NOT NULL DEFAULT '',
    insecure_skip_tls_verify INTEGER NOT NULL DEFAULT 0,
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS k3s_runtime_classes (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    handler TEXT NOT NULL DEFAULT 'krun',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS k3s_admission_webhooks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL DEFAULT 'ValidatingWebhookConfiguration',
    url TEXT NOT NULL,
    resource TEXT NOT NULL DEFAULT 'pods',
    failure_policy TEXT NOT NULL DEFAULT 'Fail',
    rv INTEGER NOT NULL DEFAULT 1,
    version INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS k3s_deployment_revisions (
    id TEXT PRIMARY KEY,
    namespace TEXT NOT NULL,
    name TEXT NOT NULL,
    revision INTEGER NOT NULL,
    image TEXT NOT NULL,
    args TEXT NOT NULL DEFAULT '',
    extra_json TEXT NOT NULL DEFAULT '',
    replicas INTEGER NOT NULL DEFAULT 1,
    created_at_ms INTEGER NOT NULL,
    UNIQUE(namespace, name, revision)
);
""";
    let e1 = kboot_orm::db_exec(db, ddl);
    if kboot_ddd::is_err(e1) { return e1; }

    // Reject incompatible stores before serving requests.
    let shape = kboot_orm::db_exec(db, "SELECT run_uid, run_gid, non_root, deny_escalation, read_only_root FROM k3s_pods WHERE 0 UNION ALL SELECT run_uid, run_gid, non_root, deny_escalation, read_only_root FROM k3s_deployments WHERE 0 UNION ALL SELECT run_uid, run_gid, non_root, deny_escalation, read_only_root FROM k3s_daemonsets WHERE 0 UNION ALL SELECT run_uid, run_gid, non_root, deny_escalation, read_only_root FROM k3s_jobs WHERE 0 UNION ALL SELECT run_uid, run_gid, non_root, deny_escalation, read_only_root FROM k3s_cronjobs WHERE 0");
    if kboot_ddd::is_err(shape) { return shape; }

    // Pre-name stores always exposed "main". The default also lets earlier
    // releases insert Pods when rolling back against the upgraded store.
    let names = kboot_orm::db_exec(db, "SELECT container_name FROM k3s_pods WHERE 0");
    if kboot_ddd::is_err(names) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_pods ADD COLUMN container_name TEXT NOT NULL DEFAULT 'main'");
        if kboot_ddd::is_err(added) { return added; }
    }

    // Existing and rollback-created rows use the original scalar template.
    for table in ["k3s_pods","k3s_deployments"] {
        let shape_extra = kboot_orm::db_exec(db,str("SELECT template_extra FROM ",table," WHERE 0"));
        if kboot_ddd::is_err(shape_extra) {
            let added = kboot_orm::db_exec(db,str("ALTER TABLE ",table," ADD COLUMN template_extra TEXT NOT NULL DEFAULT '' CHECK(length(template_extra)<=65535)"));
            if kboot_ddd::is_err(added) { return added; }
        }
    }

    let ports = kboot_orm::db_exec(db, "SELECT ports_json FROM k3s_services WHERE 0");
    if kboot_ddd::is_err(ports) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_services ADD COLUMN ports_json TEXT NOT NULL DEFAULT ''");
        if kboot_ddd::is_err(added) { return added; }
    }
    let svc_etp = kboot_orm::db_exec(db, "SELECT external_traffic_policy FROM k3s_services WHERE 0");
    if kboot_ddd::is_err(svc_etp) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_services ADD COLUMN external_traffic_policy TEXT NOT NULL DEFAULT 'Cluster'");
        if kboot_ddd::is_err(added) { return added; }
    }
    let rb_kind = kboot_orm::db_exec(db, "SELECT role_ref_kind FROM k3s_role_bindings WHERE 0");
    if kboot_ddd::is_err(rb_kind) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_role_bindings ADD COLUMN role_ref_kind TEXT NOT NULL DEFAULT ''");
        if kboot_ddd::is_err(added) { return added; }
    }
    let svc_eip = kboot_orm::db_exec(db, "SELECT external_ips FROM k3s_services WHERE 0");
    if kboot_ddd::is_err(svc_eip) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_services ADD COLUMN external_ips TEXT NOT NULL DEFAULT ''");
        if kboot_ddd::is_err(added) { return added; }
    }
    let role_rules = kboot_orm::db_exec(db, "SELECT rules_json FROM k3s_roles WHERE 0");
    if kboot_ddd::is_err(role_rules) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_roles ADD COLUMN rules_json TEXT NOT NULL DEFAULT ''");
        if kboot_ddd::is_err(added) { return added; }
    }
    let rb_subjs = kboot_orm::db_exec(db, "SELECT subjects_json FROM k3s_role_bindings WHERE 0");
    if kboot_ddd::is_err(rb_subjs) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_role_bindings ADD COLUMN subjects_json TEXT NOT NULL DEFAULT ''");
        if kboot_ddd::is_err(added) { return added; }
    }
    let nd_ip6 = kboot_orm::db_exec(db, "SELECT internal_ip6 FROM k3s_nodes WHERE 0");
    if kboot_ddd::is_err(nd_ip6) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_nodes ADD COLUMN internal_ip6 TEXT NOT NULL DEFAULT ''");
        if kboot_ddd::is_err(added) { return added; }
    }
    let nd_cidr = kboot_orm::db_exec(db, "SELECT pod_cidr FROM k3s_nodes WHERE 0");
    if kboot_ddd::is_err(nd_cidr) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_nodes ADD COLUMN pod_cidr TEXT NOT NULL DEFAULT ''");
        if kboot_ddd::is_err(added) { return added; }
    }
    let nd_kp = kboot_orm::db_exec(db, "SELECT kubelet_port FROM k3s_nodes WHERE 0");
    if kboot_ddd::is_err(nd_kp) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_nodes ADD COLUMN kubelet_port INTEGER NOT NULL DEFAULT 0");
        if kboot_ddd::is_err(added) { return added; }
    }
    let pod_ip6 = kboot_orm::db_exec(db, "SELECT pod_ip6 FROM k3s_pods WHERE 0");
    if kboot_ddd::is_err(pod_ip6) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_pods ADD COLUMN pod_ip6 TEXT NOT NULL DEFAULT ''");
        if kboot_ddd::is_err(added) { return added; }
    }
    let pod_rdy = kboot_orm::db_exec(db, "SELECT ready FROM k3s_pods WHERE 0");
    if kboot_ddd::is_err(pod_rdy) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_pods ADD COLUMN ready INTEGER NOT NULL DEFAULT 1");
        if kboot_ddd::is_err(added) { return added; }
    }
    let sec_imm = kboot_orm::db_exec(db, "SELECT immutable FROM k3s_secrets WHERE 0");
    if kboot_ddd::is_err(sec_imm) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_secrets ADD COLUMN immutable INTEGER NOT NULL DEFAULT 0");
        if kboot_ddd::is_err(added) { return added; }
    }
    let sec_labels = kboot_orm::db_exec(db, "SELECT labels_json FROM k3s_secrets WHERE 0");
    if kboot_ddd::is_err(sec_labels) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_secrets ADD COLUMN labels_json TEXT NOT NULL DEFAULT '{}'");
        if kboot_ddd::is_err(added) { return added; }
    }
    let svc_itp = kboot_orm::db_exec(db, "SELECT internal_traffic_policy FROM k3s_services WHERE 0");
    if kboot_ddd::is_err(svc_itp) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_services ADD COLUMN internal_traffic_policy TEXT NOT NULL DEFAULT 'Cluster'");
        if kboot_ddd::is_err(added) { return added; }
    }
    let svc_lbsr = kboot_orm::db_exec(db, "SELECT lb_source_ranges_json FROM k3s_services WHERE 0");
    if kboot_ddd::is_err(svc_lbsr) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_services ADD COLUMN lb_source_ranges_json TEXT NOT NULL DEFAULT '[]'");
        if kboot_ddd::is_err(added) { return added; }
    }
    let svc_ifp = kboot_orm::db_exec(db, "SELECT ip_family_policy FROM k3s_services WHERE 0");
    if kboot_ddd::is_err(svc_ifp) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_services ADD COLUMN ip_family_policy TEXT NOT NULL DEFAULT 'SingleStack'");
        if kboot_ddd::is_err(added) { return added; }
    }
    let svc_ifam = kboot_orm::db_exec(db, "SELECT ip_families_json FROM k3s_services WHERE 0");
    if kboot_ddd::is_err(svc_ifam) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_services ADD COLUMN ip_families_json TEXT NOT NULL DEFAULT '[\"IPv4\"]'");
        if kboot_ddd::is_err(added) { return added; }
    }
    let role_lbl = kboot_orm::db_exec(db, "SELECT labels_json FROM k3s_roles WHERE 0");
    if kboot_ddd::is_err(role_lbl) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_roles ADD COLUMN labels_json TEXT NOT NULL DEFAULT '{}'");
        if kboot_ddd::is_err(added) { return added; }
    }
    let role_agg = kboot_orm::db_exec(db, "SELECT aggregation_json FROM k3s_roles WHERE 0");
    if kboot_ddd::is_err(role_agg) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_roles ADD COLUMN aggregation_json TEXT NOT NULL DEFAULT ''");
        if kboot_ddd::is_err(added) { return added; }
    }
    let svc_ip6 = kboot_orm::db_exec(db, "SELECT cluster_ip6 FROM k3s_services WHERE 0");
    if kboot_ddd::is_err(svc_ip6) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_services ADD COLUMN cluster_ip6 TEXT NOT NULL DEFAULT ''");
        if kboot_ddd::is_err(added) { return added; }
    }
    let as_cab = kboot_orm::db_exec(db, "SELECT ca_bundle_b64 FROM k3s_api_services WHERE 0");
    if kboot_ddd::is_err(as_cab) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_api_services ADD COLUMN ca_bundle_b64 TEXT NOT NULL DEFAULT ''");
        if kboot_ddd::is_err(added) { return added; }
    }
    let as_ins = kboot_orm::db_exec(db, "SELECT insecure_skip_tls_verify FROM k3s_api_services WHERE 0");
    if kboot_ddd::is_err(as_ins) {
        let added = kboot_orm::db_exec(db, "ALTER TABLE k3s_api_services ADD COLUMN insecure_skip_tls_verify INTEGER NOT NULL DEFAULT 0");
        if kboot_ddd::is_err(added) { return added; }
    }

    // One transaction publishes the complete schema and all bootstrap records.
    let seed = kboot_orm::db_exec(db, """
WITH system(name) AS (VALUES ('default'),('kube-system'),('kube-public'),('kube-node-lease'))
INSERT INTO k3s_namespaces (id,name,created_at_ms,updated_at_ms)
SELECT 'ns_sys_'||name,name,strftime('%s','now')*1000,strftime('%s','now')*1000 FROM system WHERE true
ON CONFLICT(name) DO NOTHING;

INSERT INTO k3s_service_accounts (id,namespace,name,created_at_ms,updated_at_ms)
SELECT 'sa_sys_'||name,name,'default',created_at_ms,created_at_ms FROM k3s_namespaces
WHERE name IN ('default','kube-system','kube-public','kube-node-lease')
ON CONFLICT(namespace,name) DO NOTHING;

INSERT INTO k3s_services (id,namespace,name,cluster_slot,port,target_port,selector_key,selector_val,created_at_ms,updated_at_ms)
VALUES ('svc_sys_kubernetes','default','kubernetes',0,443,6443,'component','apiserver',strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(id) DO NOTHING;

INSERT INTO k3s_storage_classes (id,name,provisioner,reclaim_policy,volume_binding_mode,is_default,rv,version,created_at_ms,updated_at_ms)
VALUES ('sc_local_path','local-path','rancher.io/local-path','Delete','WaitForFirstConsumer',1,1,1,strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(name) DO NOTHING;

INSERT INTO k3s_crds (id,name,group_name,api_version,plural,kind,scope,rv,version,created_at_ms,updated_at_ms)
VALUES ('crd_helmcharts','helmcharts.helm.cattle.io','helm.cattle.io','v1','helmcharts','HelmChart','Namespaced',1,1,strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(name) DO NOTHING;

INSERT INTO k3s_crds (id,name,group_name,api_version,plural,kind,scope,rv,version,created_at_ms,updated_at_ms)
VALUES ('crd_helmchartconfigs','helmchartconfigs.helm.cattle.io','helm.cattle.io','v1','helmchartconfigs','HelmChartConfig','Namespaced',1,1,strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(name) DO NOTHING;

INSERT INTO k3s_crds (id,name,group_name,api_version,plural,kind,scope,rv,version,created_at_ms,updated_at_ms)
VALUES ('crd_gateways','gateways.gateway.networking.k8s.io','gateway.networking.k8s.io','v1','gateways','Gateway','Namespaced',1,1,strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(name) DO NOTHING;

INSERT INTO k3s_crds (id,name,group_name,api_version,plural,kind,scope,rv,version,created_at_ms,updated_at_ms)
VALUES ('crd_httproutes','httproutes.gateway.networking.k8s.io','gateway.networking.k8s.io','v1','httproutes','HTTPRoute','Namespaced',1,1,strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(name) DO NOTHING;

INSERT INTO k3s_crds (id,name,group_name,api_version,plural,kind,scope,rv,version,created_at_ms,updated_at_ms)
VALUES ('crd_gatewayclasses','gatewayclasses.gateway.networking.k8s.io','gateway.networking.k8s.io','v1','gatewayclasses','GatewayClass','Cluster',1,1,strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(name) DO NOTHING;

INSERT INTO k3s_priority_classes (id,name,value,global_default,description,rv,version,created_at_ms,updated_at_ms)
VALUES ('pc_cluster_crit','system-cluster-critical',2000000000,0,'Used for system critical pods that must run in the cluster',1,1,strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(name) DO NOTHING;

INSERT INTO k3s_priority_classes (id,name,value,global_default,description,rv,version,created_at_ms,updated_at_ms)
VALUES ('pc_node_crit','system-node-critical',2000001000,0,'Used for system critical pods that must not be moved from their current node',1,1,strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(name) DO NOTHING;

INSERT INTO k3s_ingress_classes (id,name,controller,is_default,rv,version,created_at_ms,updated_at_ms)
VALUES ('ic_traefik','traefik','traefik.io/ingress-controller',1,1,1,strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(name) DO NOTHING;

INSERT INTO k3s_runtime_classes (id,name,handler,rv,version,created_at_ms,updated_at_ms)
VALUES ('rc_krun','krun','krun',1,1,strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(name) DO NOTHING;

INSERT INTO k3s_api_services (id,name,group_name,api_version,service_ns,service_name,service_port,group_priority,version_priority,rv,version,created_at_ms,updated_at_ms)
VALUES ('as_metrics','v1beta1.metrics.k8s.io','metrics.k8s.io','v1beta1','kube-system','metrics-server',443,100,100,1,1,strftime('%s','now')*1000,strftime('%s','now')*1000)
ON CONFLICT(name) DO NOTHING;
""");
    if kboot_ddd::is_err(seed) { return seed; }
    let finish = kboot_orm::db_commit(db);
    committed = !kboot_ddd::is_err(finish);
    return finish;
}

var g_write_epoch: sync::AtomicI64 = sync::AtomicI64 { .. };
var g_raft_durability: sync::AtomicI64 = sync::AtomicI64 { .. };

fn init_write_epoch() {
    if g_write_epoch.h == 0 {
        g_write_epoch = sync::atomic_i64_new(1);
    }
    if g_raft_durability.h == 0 {
        g_raft_durability = sync::atomic_i64_new(0);
    }
}

fn set_raft_durability_default(enabled: bool) {
    init_write_epoch();
    if g_raft_durability.h != 0 {
        sync::atomic_i64_store(g_raft_durability, if enabled { 1 } else { 0 });
    }
}

fn raft_durability_enabled() -> bool {
    return g_raft_durability.h != 0 && sync::atomic_i64_load(g_raft_durability) != 0;
}

fn bump_write_epoch() {
    if g_write_epoch.h != 0 {
        let _ = sync::atomic_i64_fetch_add(g_write_epoch, 1);
    }
}

fn write_epoch() -> i64 {
    if g_write_epoch.h == 0 { return 0; }
    return sync::atomic_i64_load(g_write_epoch);
}

// Enable strict WAL fsync durability (`PRAGMA synchronous=FULL`) for Raft HA servers so power loss
// cannot roll back SQLite commits behind persisted `raft-meta.json`.
fn enable_raft_durability(db: const kboot_orm::Db&) -> bool {
    set_raft_durability_default(true);
    if db.driver[..] == "postgres" { return true; }
    return !kboot_ddd::is_err(kboot_orm::db_exec(db, "PRAGMA synchronous=FULL;"));
}

// Bound per-connection SQLite page cache + WAL size and enforce per-connection Raft durability.
fn configure_connection(db: const kboot_orm::Db&, cache_kib: i64 = 512, force_raft_durable: bool = false) -> bool {
    if db.driver[..] == "postgres" { return true; }
    let eff_kib = if cache_kib >= 128 && cache_kib <= 8192 { cache_kib } else { 512 };
    let prag = str("PRAGMA cache_size=-", eff_kib, "; PRAGMA journal_size_limit=8388608;");
    if kboot_ddd::is_err(kboot_orm::db_exec(db, prag[..])) { return false; }
    if force_raft_durable || raft_durability_enabled() {
        if kboot_ddd::is_err(kboot_orm::db_exec(db, "PRAGMA synchronous=FULL;")) { return false; }
    }
    return true;
}

fn shrink_conn_memory(db: const kboot_orm::Db&) {
    if db.driver[..] != "postgres" {
        let _ = kboot_orm::db_exec(db, "PRAGMA shrink_memory;");
    }
}

// Prune tables that otherwise grow monotonically across 72h+ soak runs.
fn prune_unbounded_tables(db: const kboot_orm::Db&, keep_outbox: i64 = 1024, keep_raft_log: i64 = 512, keep_dep_revs: i64 = 10) {
    if keep_outbox >= 0 {
        let st, pe = kboot_orm::db_prepare(db, "DELETE FROM _kboot_outbox WHERE rowid <= COALESCE((SELECT MAX(rowid) FROM _kboot_outbox), 0) - ?");
        if !kboot_ddd::is_err(pe) {
            let _ = kboot_orm::sqlite_bind_int(st, 1, keep_outbox);
            let _ = kboot_orm::sqlite_step(st);
            kboot_orm::sqlite_finalize(st);
        }
    }
    if keep_raft_log >= 0 {
        let st, pe = kboot_orm::db_prepare(db, "DELETE FROM k3s_raft_log WHERE committed = 1 AND applied = 1 AND idx <= COALESCE((SELECT MAX(idx) FROM k3s_raft_log WHERE committed = 1 AND applied = 1), 0) - ?");
        if !kboot_ddd::is_err(pe) {
            let _ = kboot_orm::sqlite_bind_int(st, 1, keep_raft_log);
            let _ = kboot_orm::sqlite_step(st);
            kboot_orm::sqlite_finalize(st);
        }
    }
    let _ = kboot_orm::db_exec(db, "DELETE FROM k3s_deployment_revisions WHERE NOT EXISTS (SELECT 1 FROM k3s_deployments d WHERE d.namespace = k3s_deployment_revisions.namespace AND d.name = k3s_deployment_revisions.name)");
    if keep_dep_revs > 0 {
        let st, pe = kboot_orm::db_prepare(db, "DELETE FROM k3s_deployment_revisions WHERE revision < (SELECT MAX(r2.revision) - ? FROM k3s_deployment_revisions r2 WHERE r2.namespace = k3s_deployment_revisions.namespace AND r2.name = k3s_deployment_revisions.name)");
        if !kboot_ddd::is_err(pe) {
            let _ = kboot_orm::sqlite_bind_int(st, 1, keep_dep_revs - 1);
            let _ = kboot_orm::sqlite_step(st);
            kboot_orm::sqlite_finalize(st);
        }
    }
}

// Atomically bump and return the monotonic cluster-wide resourceVersion.
fn next_rv(db: const kboot_orm::Db&) -> i64, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db,
        "UPDATE k3s_seq SET rv=rv+1 WHERE id=1 AND rv BETWEEN 0 AND 9223372036854775806 RETURNING rv");
    if kboot_ddd::is_err(err) { return 0,err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        return 0,kboot_ddd::err_infra("resource_version","cannot advance the cluster revision");
    }
    let rv = kboot_orm::sqlite_col_int(stmt,0);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return 0,kboot_ddd::err_infra("resource_version","cannot commit the cluster revision");
    }
    bump_write_epoch();
    return rv,kboot_ddd::ok_err();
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

fn secure_secret_rewrite(db: const kboot_orm::Db&) -> bool {
    let stmt, err = kboot_orm::db_prepare(db,"PRAGMA secure_delete=ON");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    return kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW &&
        kboot_orm::sqlite_col_int(stmt,0) == 1 && kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
}

// Savepoint-aware transaction helpers so unified ?dryRun=All and nested commands stay atomic.
fn tx_begin(db: const kboot_orm::Db&) -> bool, kboot_ddd::DomainError {
    if db.driver[..] == "postgres" || kboot_orm::orm_in_autocommit(db.handle) {
        return true, kboot_orm::db_begin(db);
    }
    return false, kboot_orm::db_exec(db, "SAVEPOINT k3s_sp");
}

fn tx_commit(db: const kboot_orm::Db&, own_tx: bool) -> kboot_ddd::DomainError {
    if own_tx { return kboot_orm::db_commit(db); }
    return kboot_orm::db_exec(db, "RELEASE SAVEPOINT k3s_sp");
}

fn tx_rollback(db: const kboot_orm::Db&, own_tx: bool) {
    if own_tx {
        let _ = kboot_orm::db_rollback(db);
    } else {
        let _ = kboot_orm::db_exec(db, "ROLLBACK TO SAVEPOINT k3s_sp; RELEASE SAVEPOINT k3s_sp");
    }
}

fn dry_run_begin(db: const kboot_orm::Db&) -> bool {
    if db.driver[..] == "postgres" { return !kboot_ddd::is_err(kboot_orm::db_begin(db)); }
    if !kboot_orm::orm_in_autocommit(db.handle) { return false; }
    return !kboot_ddd::is_err(kboot_orm::db_exec(db, "BEGIN IMMEDIATE"));
}

fn dry_run_rollback(db: const kboot_orm::Db&) {
    if db.driver[..] == "postgres" || !kboot_orm::orm_in_autocommit(db.handle) {
        let _ = kboot_orm::db_exec(db, "ROLLBACK");
    }
}

fn secret_checkpoint_attempt(db: const kboot_orm::Db&, retries: i64, retry_busy: bool&) -> bool {
    retry_busy = false;
    let stmt, err = kboot_orm::db_prepare(db,"PRAGMA wal_checkpoint(TRUNCATE)");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW { return false; }
    let busy = kboot_orm::sqlite_col_int(stmt,0);
    let frames = kboot_orm::sqlite_col_int(stmt,1);
    let copied = kboot_orm::sqlite_col_int(stmt,2);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE { return false; }
    retry_busy = cluster_ctx::retry_secret_checkpoint(busy,frames,copied,retries);
    return cluster_ctx::secret_wal_cleared(busy,frames,copied);
}

fn truncate_secret_wal(db: const kboot_orm::Db&) -> bool {
    let started = clock_ns() / 1000000;
    var retries: i64 = 0;
    loop {
        var retry_busy = false;
        if secret_checkpoint_attempt(db,retries,retry_busy) { return true; }
        if !retry_busy || !cluster_ctx::checkpoint_retry_window(started,clock_ns() / 1000000) { return false; }
        sleep_ms(10);
        if !cluster_ctx::checkpoint_retry_window(started,clock_ns() / 1000000) { return false; }
        retries += 1;
    }
}

// Opportunistically move WAL sync work off API writers. Escalates to TRUNCATE when WAL exceeds 4096 frames (~16 MiB).
fn checkpoint_idle(db: const kboot_orm::Db&) {
    if db.driver[..] != "postgres" && kboot_orm::orm_in_autocommit(db.handle) {
        let stmt, err = kboot_orm::db_prepare(db, "PRAGMA wal_checkpoint(PASSIVE)");
        if kboot_ddd::is_err(err) { return; }
        var frames: i64 = 0;
        if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
            frames = kboot_orm::sqlite_col_int(stmt, 1);
        }
        kboot_orm::sqlite_finalize(stmt);
        if frames > 4096 {
            let _ = kboot_orm::db_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)");
        }
        let _ = kboot_orm::db_exec(db, "PRAGMA incremental_vacuum(64); PRAGMA shrink_memory;");
    }
}
