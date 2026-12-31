// Application Layer: Kubernetes API Server CQRS Command & Query Handlers
// Every mutation runs inside SQLite BEGIN IMMEDIATE + KBoot UnitOfWork + Outbox + WakeHub.

namespace apiserver_service;

import std;
import json;
import base64;
import src.infrastructure.pod_wire;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.enterprise_ctx;
import src.domain.workload_ctx;
import src.domain.config_ctx;
import src.infrastructure.schema;
import src.infrastructure.secret_cipher;
import src.application.generic_store;

fn record_pod_watch_ref(db: const kboot_orm::Db&, rv: i64, ev_type: const u8[:],
                        ns: const u8[:], name: const u8[:], uid: const u8[:], labels_json: const u8[:]) {
    var doc: u8[>..] = [];
    doc.append("{\"__k3s_pod_ref__\":true,\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":");
    json::format_string(doc, name);
    doc.append(",\"namespace\":"); json::format_string(doc, ns);
    doc.append(",\"uid\":"); json::format_string(doc, uid);
    format(doc, ",\"resourceVersion\":\"", rv, "\"");
    if labels_json.len > 2 { doc.append(",\"labels\":"); doc.append(labels_json); }
    doc.append("}}");
    generic_store::record_watch_event(db, rv, "core/v1/pods", ns, name, ev_type, doc[..]);
}

fn record_secret_watch_ref(db: const kboot_orm::Db&, rv: i64, ev_type: const u8[:],
                           ns: const u8[:], name: const u8[:], uid: const u8[:],
                           secret_type: const u8[:], labels_json: const u8[:]) {
    // Metadata-only sentinel: NEVER write decrypted Secret data to k3s_watch_events!
    var doc: u8[>..] = [];
    doc.append("{\"__k3s_secret_ref__\":true,\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"name\":");
    json::format_string(doc, name);
    doc.append(",\"namespace\":"); json::format_string(doc, ns);
    doc.append(",\"uid\":"); json::format_string(doc, uid);
    format(doc, ",\"resourceVersion\":\"", rv, "\"");
    if labels_json.len > 2 { doc.append(",\"labels\":"); doc.append(labels_json); }
    doc.append("},\"type\":"); json::format_string(doc, if secret_type.len > 0 { secret_type } else { "Opaque" });
    doc.append(",\"data\":{}}");
    generic_store::record_watch_event(db, rv, "core/v1/secrets", ns, name, ev_type, doc[..]);
}

fn record_node_watch_ref(db: const kboot_orm::Db&, rv: i64, ev_type: const u8[:],
                         name: const u8[:], uid: const u8[:], labels_json: const u8[:]) {
    var doc: u8[>..] = [];
    doc.append("{\"__k3s_node_ref__\":true,\"apiVersion\":\"v1\",\"kind\":\"Node\",\"metadata\":{\"name\":");
    json::format_string(doc, name);
    doc.append(",\"uid\":"); json::format_string(doc, uid);
    format(doc, ",\"resourceVersion\":\"", rv, "\"");
    if labels_json.len > 2 { doc.append(",\"labels\":"); doc.append(labels_json); }
    doc.append("}}");
    generic_store::record_watch_event(db, rv, "core/v1/nodes", "", name, ev_type, doc[..]);
}

// ---------------------------------------------------------------------------
// Transactional UoW Commit Helper (SQLite + Outbox + WakeHub)
// ---------------------------------------------------------------------------

enum CoreResource {
    Services,
    ConfigMaps,
    Secrets,
}

enum MetaResource {
    Pods,
    Pvcs,
    Services,
    DaemonSets,
    Ingresses,
}

fn commit_uow(db: const kboot_orm::Db&,
              events: kboot_ddd::EventCollector&, hub: kboot_realtime::WakeHub&,
              watch_channel: const u8[:], own_tx: bool = true) -> kboot_ddd::DomainError {
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let _ = kboot_ddd::uow_stage_events(uow, events);
    let _, ef = kboot_orm::flush_uow_outbox(db, uow);
    if kboot_ddd::is_err(ef) {
        schema::tx_rollback(db, own_tx);
        kboot_ddd::uow_rollback(uow);
        return ef;
    }
    let ec = schema::tx_commit(db, own_tx);
    if kboot_ddd::is_err(ec) {
        schema::tx_rollback(db, own_tx);
        kboot_ddd::uow_rollback(uow);
        return ec;
    }
    let _ = kboot_ddd::uow_commit(uow);
    for i in uow.outbox_records.len {
        let rec = uow.outbox_records[i];
        let payload = kboot_ddd::uow_outbox_payload(uow, i);
        let channel = if rec.aggregate_type[..] == "Pod" { "pods" } else { watch_channel };
        let _ = kboot_realtime::hub_publish(hub, channel, rec.event_type[..], payload);
    }
    return kboot_ddd::ok_err();
}

fn col_str(stmt: u64, col: i32, out: u8[>..]&) {
    out.clear();
    kboot_orm::stmt_text(stmt, col, out);
}

// ---------------------------------------------------------------------------
// Namespace Commands & Queries
// ---------------------------------------------------------------------------

@kboot_ddd::QueryHandlerSync("GetNamespace")
fn qry_get_namespace(db: const kboot_orm::Db&, name: const u8[:],
                     out: cluster_ctx::NamespaceAggregate&) -> bool, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, name, phase, psa_enforce, version, created_at_ms, updated_at_ms FROM k3s_namespaces WHERE name = ?");
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    let rc = kboot_orm::sqlite_step(stmt);
    if rc != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false, kboot_ddd::ok_err();
    }
    var id: u8[>..] = []; col_str(stmt, 0, id);
    var nm: u8[>..] = []; col_str(stmt, 1, nm);
    var ph: u8[>..] = []; col_str(stmt, 2, ph);
    var psa: u8[>..] = []; col_str(stmt, 3, psa);
    let ver = kboot_orm::sqlite_col_int(stmt, 4);
    let c_at = kboot_orm::sqlite_col_int(stmt, 5);
    let u_at = kboot_orm::sqlite_col_int(stmt, 6);
    kboot_orm::sqlite_finalize(stmt);
    out = cluster_ctx::NamespaceAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        name: kboot_ddd::clip(nm[..], 63),
        phase: kboot_ddd::clip(ph[..], 15),
        psa_enforce: kboot_ddd::clip(psa[..], 15),
    };
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("ListNamespaces")
fn qry_list_namespaces(db: const kboot_orm::Db&, out: cluster_ctx::NamespaceAggregate[>..]&) -> kboot_ddd::DomainError {
    let _, err = qry_namespace_snapshot(db,out);
    return err;
}

// One statement pins the revision and all rows to the same read snapshot.
// The sequence row is still present when the namespace table is empty.
fn qry_namespace_snapshot(db: const kboot_orm::Db&, out: cluster_ctx::NamespaceAggregate[>..]&) -> i64, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, """
        SELECT n.id,n.name,n.phase,n.psa_enforce,n.version,n.created_at_ms,n.updated_at_ms,
               s.rv,CASE WHEN n.name IS NULL THEN 1 ELSE 0 END
        FROM k3s_seq s LEFT JOIN k3s_namespaces n ON 1=1 WHERE s.id=1 ORDER BY n.name ASC
    """);
    if kboot_ddd::is_err(err) { return 0,err; }
    defer kboot_orm::sqlite_finalize(stmt);
    var rv: i64 = 0;
    var id: u8[>..] = []; var nm: u8[>..] = [];
    var ph: u8[>..] = []; var psa: u8[>..] = [];
    loop {
        let rc = kboot_orm::sqlite_step(stmt);
        if rc == kboot_orm::SQLITE_DONE && rv > 0 { return rv,kboot_ddd::ok_err(); }
        if rc != kboot_orm::SQLITE_ROW {
            return 0,kboot_ddd::err_infra("namespace_scan","cannot complete namespace list");
        }
        let current = kboot_orm::sqlite_col_int(stmt,7);
        if !cluster_ctx::namespace_snapshot_valid(rv,current) {
            return 0,kboot_ddd::err_infra("namespace_revision","invalid namespace list revision");
        }
        rv = current;
        if kboot_orm::sqlite_col_int(stmt,8) == 1 { continue; }
        id.clear(); nm.clear(); ph.clear(); psa.clear();
        if kboot_orm::sqlite_col_text(stmt,0,id) != 1 || id.len == 0 || id.len > 63 ||
           kboot_orm::sqlite_col_text(stmt,1,nm) != 1 || nm.len == 0 || nm.len > 63 ||
           kboot_orm::sqlite_col_text(stmt,2,ph) != 1 || (ph[..] != "Active" && ph[..] != "Terminating") ||
           kboot_orm::sqlite_col_text(stmt,3,psa) != 1 || !cluster_ctx::psa_level_valid(psa[..]) {
            return 0,kboot_ddd::err_infra("namespace_row","invalid stored namespace");
        }
        out.push(cluster_ctx::NamespaceAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..],kboot_orm::sqlite_col_int(stmt,4),
                  kboot_orm::sqlite_col_int(stmt,5),kboot_orm::sqlite_col_int(stmt,6),0),
            name: kboot_ddd::clip(nm[..],63),
            phase: kboot_ddd::clip(ph[..],15),
            psa_enforce: kboot_ddd::clip(psa[..],15),
        });
    }
}

@kboot_ddd::CommandHandlerSync("CreateNamespace")
fn cmd_create_namespace(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        name: const u8[:], psa_enforce: const u8[:],
                        corr: const kboot_ddd::CorrelationContext&,
                        out: cluster_ctx::NamespaceAggregate&) -> kboot_ddd::DomainError {
    var existing = cluster_ctx::NamespaceAggregate { .. };
    let found, qerr = qry_get_namespace(db, name, existing);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if found { return kboot_ddd::err_conflict("namespace_exists", name); }

    var events = kboot_ddd::EventCollector { .. };
    let ns, derr = cluster_ctx::namespace_create(name, psa_enforce, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_namespaces (id, name, phase, psa_enforce, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, ns.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, ns.phase[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, ns.psa_enforce[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, ns.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, ns.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, ns.meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_conflict("namespace_exists", name);
    }
    // Auto-create default ServiceAccount in every new Namespace (K8s parity)
    let sa_st, sa_err = kboot_orm::db_prepare(db, "INSERT INTO k3s_service_accounts (id, namespace, name, automount_token, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, 'default', 1, ?, 1, ?, ?)");
    if kboot_ddd::is_err(sa_err) { return sa_err; }
    let sid = str("sa_def_", ns.meta.id[..]);
    let saved = kboot_orm::sqlite_bind_text(sa_st, 1, sid[..]) == 0 &&
                kboot_orm::sqlite_bind_text(sa_st, 2, ns.name[..]) == 0 &&
                kboot_orm::sqlite_bind_int(sa_st, 3, rv) == 0 &&
                kboot_orm::sqlite_bind_int(sa_st, 4, ns.meta.created_at_ms) == 0 &&
                kboot_orm::sqlite_bind_int(sa_st, 5, ns.meta.updated_at_ms) == 0 &&
                kboot_orm::sqlite_step(sa_st) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(sa_st);
    if !saved || kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_infra("namespace_account","cannot create default service account");
    }
    // Auto-create kube-root-ca.crt ConfigMap in every new Namespace (K8s root_ca_cert_publisher parity)
    var ca_data: u8[>..] = [];
    let ca_q, ca_qerr = kboot_orm::db_prepare(db, "SELECT data_json FROM k3s_configmaps WHERE namespace = 'kube-system' AND name = 'kube-root-ca.crt'");
    if kboot_ddd::is_err(ca_qerr) { return ca_qerr; }
    let ca_rc = kboot_orm::sqlite_step(ca_q);
    if ca_rc == kboot_orm::SQLITE_ROW { col_str(ca_q,0,ca_data); }
    kboot_orm::sqlite_finalize(ca_q);
    // During bootstrap the publisher has not created the source yet.
    if ca_rc == kboot_orm::SQLITE_DONE { ca_data.append("{\"ca.crt\":\"\"}"); }
    else if ca_rc != kboot_orm::SQLITE_ROW || !config_ctx::valid_configmap_data(ca_data[..]) {
        return kboot_ddd::err_infra("namespace_ca","cannot read root CA ConfigMap");
    }
    let cm_st, cm_err = kboot_orm::db_prepare(db, "INSERT INTO k3s_configmaps (id, namespace, name, data_json, immutable, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, 'kube-root-ca.crt', ?, 0, ?, 1, ?, ?)");
    if kboot_ddd::is_err(cm_err) { return cm_err; }
    let cmid = str("cm_ca_", ns.meta.id[..]);
    let published = kboot_orm::sqlite_bind_text(cm_st,1,cmid[..]) == 0 &&
                    kboot_orm::sqlite_bind_text(cm_st,2,ns.name[..]) == 0 &&
                    kboot_orm::sqlite_bind_text(cm_st,3,ca_data[..]) == 0 &&
                    kboot_orm::sqlite_bind_int(cm_st,4,rv) == 0 &&
                    kboot_orm::sqlite_bind_int(cm_st,5,ns.meta.created_at_ms) == 0 &&
                    kboot_orm::sqlite_bind_int(cm_st,6,ns.meta.updated_at_ms) == 0 &&
                    kboot_orm::sqlite_step(cm_st) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(cm_st);
    if !published || kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_infra("namespace_ca","cannot publish root CA ConfigMap");
    }
    committing = true;
    let ec = commit_uow(db, events, hub, "namespaces", own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    out = ns;
    return kboot_ddd::ok_err();
}

// Publish one complete CA bundle or roll back the whole startup transaction.
// Verify the stored values as well so an ignored trigger cannot signal success.
fn cmd_seed_root_ca_configmaps(db: const kboot_orm::Db&, ca_pem: const u8[:]) -> bool {
    if ca_pem.len == 0 || !config_ctx::configmap_value_fits(0,ca_pem.len) { return false; }
    var data_j: u8[>..] = [];
    data_j.append("{\"ca.crt\":");
    json::format_string(data_j, ca_pem);
    data_j.push('}');
    let own_tx, berr = schema::tx_begin(db);
    if kboot_ddd::is_err(berr) { return false; }
    let ok = publish_root_ca(db,data_j[..]);
    if !ok || kboot_ddd::is_err(schema::tx_commit(db, own_tx)) {
        schema::tx_rollback(db, own_tx);
        return false;
    }
    return true;
}

fn publish_root_ca(db: const kboot_orm::Db&, data: const u8[:]) -> bool {
    let now = kboot_ddd::now_ms();
    let st, err = kboot_orm::db_prepare(db, """
        INSERT INTO k3s_configmaps (id,namespace,name,data_json,immutable,rv,version,created_at_ms,updated_at_ms)
        SELECT 'cm_ca_' || id,name,'kube-root-ca.crt',?,0,1,1,?,? FROM k3s_namespaces WHERE 1=1
        ON CONFLICT(namespace,name) DO UPDATE SET data_json=excluded.data_json,updated_at_ms=excluded.updated_at_ms
        WHERE k3s_configmaps.immutable=0 AND k3s_configmaps.data_json<>excluded.data_json
    """);
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    if kboot_orm::sqlite_bind_text(st,1,data) != 0 || kboot_orm::sqlite_bind_int(st,2,now) != 0 ||
       kboot_orm::sqlite_bind_int(st,3,now) != 0 || kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_DONE { return false; }
    if kboot_orm::sqlite_changes(db.handle) > 0 {
        let _, _ = schema::next_rv(db);
    }
    let check, ce = kboot_orm::db_prepare(db, """
        SELECT 1 FROM k3s_namespaces n WHERE NOT EXISTS (
            SELECT 1 FROM k3s_configmaps c WHERE c.namespace=n.name AND c.name='kube-root-ca.crt' AND c.data_json=?
        ) LIMIT 1
    """);
    if kboot_ddd::is_err(ce) { return false; }
    defer kboot_orm::sqlite_finalize(check);
    return kboot_orm::sqlite_bind_text(check,1,data) == 0 && kboot_orm::sqlite_step(check) == kboot_orm::SQLITE_DONE;
}

// The caller holds the write transaction. Keep the namespace name reserved
// until the final Pod's identity-checked runtime acknowledgement commits.
// Conditions are private SQL constants. Names are always bound separately.
fn scope_empty(db: const kboot_orm::Db&, condition: const u8[:], ns: const u8[:], name: const u8[:]) -> bool {
    let sql = str("SELECT 1 FROM ",condition," LIMIT 1");
    let stmt, err = kboot_orm::db_prepare(db,sql[..]);
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    return kboot_orm::sqlite_bind_text(stmt,1,ns) == 0 &&
           (name.len == 0 || kboot_orm::sqlite_bind_text(stmt,2,name) == 0) &&
           kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
}

fn clear_scope(db: const kboot_orm::Db&, condition: const u8[:], ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let sql = str("DELETE FROM ",condition);
    let stmt, err = kboot_orm::db_prepare(db,sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    let saved = kboot_orm::sqlite_bind_text(stmt,1,ns) == 0 &&
                (name.len == 0 || kboot_orm::sqlite_bind_text(stmt,2,name) == 0) &&
                kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(stmt);
    if !saved || !scope_empty(db,condition,ns,name) {
        return kboot_ddd::err_infra("cleanup","incomplete resource deletion");
    }
    return kboot_ddd::ok_err();
}

fn namespace_has_finalized_children(db: const kboot_orm::Db&, name: const u8[:]) -> bool {
    let is_pg = db.driver[..] == "postgres";
    let g_sql: const u8[:] = if is_pg {
        "SELECT body_json FROM k3s_generic_docs WHERE namespace=? AND gvk_key NOT LIKE '_internal/%' AND STRPOS(body_json,'\"finalizers\"')>0"
    } else {
        "SELECT body_json FROM k3s_generic_docs WHERE namespace=? AND gvk_key NOT LIKE '_internal/%' AND instr(body_json,'\"finalizers\"')>0"
    };
    let g_st, g_err = kboot_orm::db_prepare(db, g_sql);
    if !kboot_ddd::is_err(g_err) {
        defer kboot_orm::sqlite_finalize(g_st);
        let _ = kboot_orm::sqlite_bind_text(g_st, 1, name);
        var bj: u8[>..] = [];
        while kboot_orm::sqlite_step(g_st) == kboot_orm::SQLITE_ROW {
            col_str(g_st, 0, bj);
            if generic_store::doc_has_finalizers(bj[..]) { return true; }
        }
    }
    let c_sql: const u8[:] = if is_pg {
        "SELECT spec_json FROM k3s_custom_objects WHERE namespace=? AND STRPOS(spec_json,'\"finalizers\"')>0"
    } else {
        "SELECT spec_json FROM k3s_custom_objects WHERE namespace=? AND instr(spec_json,'\"finalizers\"')>0"
    };
    let c_st, c_err = kboot_orm::db_prepare(db, c_sql);
    if !kboot_ddd::is_err(c_err) {
        defer kboot_orm::sqlite_finalize(c_st);
        let _ = kboot_orm::sqlite_bind_text(c_st, 1, name);
        var sj: u8[>..] = [];
        while kboot_orm::sqlite_step(c_st) == kboot_orm::SQLITE_ROW {
            col_str(c_st, 0, sj);
            if generic_store::doc_has_finalizers(sj[..]) { return true; }
        }
    }
    var ov: u8[>..] = [];
    let has_ov, _ = generic_store::qry_get(db, "core/v1/namespaces_ov", "", name, ov);
    if has_ov && ov.len > 2 {
        var cn: json::Node[>..] = []; var cb: u8[>..] = [];
        let cr, ce = json::parse(ov[..], cn, cb);
        let sf = if ce.len == 0 && cr { json::member(json::member(cr, "spec"), "finalizers") } else { null };
        if sf && sf.first {
            var fi .= sf.first;
            while fi {
                let fs, fok = json::as_string(fi);
                if fok && fs.len > 0 && fs != "kubernetes" { return true; }
                fi .= fi.next;
            }
        }
    }
    return false;
}

fn purge_empty_namespace(db: const kboot_orm::Db&, name: const u8[:]) -> kboot_ddd::DomainError {
    if !scope_empty(db, "k3s_pods WHERE namespace=?", name, "") || namespace_has_finalized_children(db, name) {
        return kboot_ddd::ok_err();
    }
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found, qerr = qry_get_namespace(db, name, ns);
    if kboot_ddd::is_err(qerr) || !found || ns.phase[..] != "Terminating" {
        return kboot_ddd::ok_err();
    }
    let ns_tables: const u8[:][25] = [
        "k3s_custom_objects WHERE namespace = ?",
        "k3s_generic_docs WHERE namespace = ?",
        "k3s_watch_events WHERE namespace = ?",
        "k3s_events WHERE namespace = ?",
        "k3s_deployments WHERE namespace = ?",
        "k3s_deployment_revisions WHERE namespace = ?",
        "k3s_services WHERE namespace = ?",
        "k3s_endpoints WHERE namespace = ?",
        "k3s_configmaps WHERE namespace = ?",
        "k3s_secrets WHERE namespace = ?",
        "k3s_service_accounts WHERE namespace = ?",
        "k3s_roles WHERE namespace = ? AND cluster_scoped = 0",
        "k3s_role_bindings WHERE namespace = ? AND cluster_scoped = 0",
        "k3s_resource_quotas WHERE namespace = ?",
        "k3s_daemonsets WHERE namespace = ?",
        "k3s_statefulsets WHERE namespace = ?",
        "k3s_hpas WHERE namespace = ?",
        "k3s_pdbs WHERE namespace = ?",
        "k3s_limit_ranges WHERE namespace = ?",
        "k3s_leases WHERE namespace = ?",
        "k3s_jobs WHERE namespace = ?",
        "k3s_cronjobs WHERE namespace = ?",
        "k3s_pvcs WHERE namespace = ?",
        "k3s_ingresses WHERE namespace = ?",
        "k3s_network_policies WHERE namespace = ?",
    ];
    for sql in ns_tables {
        let err = clear_scope(db, sql, name, "");
        if kboot_ddd::is_err(err) { return err; }
    }
    return clear_scope(db,"k3s_namespaces WHERE name = ?1 AND phase = 'Terminating' AND NOT EXISTS (SELECT 1 FROM k3s_pods WHERE namespace = ?1)",name,"");
}

@kboot_ddd::CommandHandlerSync("DeleteNamespace")
fn cmd_delete_namespace(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        name: const u8[:], corr: const kboot_ddd::CorrelationContext&,
                        uid: const u8[:], version: const u8[:]) -> kboot_ddd::DomainError {
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found, qerr = qry_get_namespace(db, name, ns);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("namespace", name); }
    if (uid.len > 0 && uid != ns.meta.id[..]) || (version.len > 0 && version != str(ns.meta.version)[..]) {
        return kboot_ddd::err_conflict("preconditions", "delete preconditions failed");
    }

    var events = kboot_ddd::EventCollector { .. };
    let derr = cluster_ctx::namespace_mark_terminating(ns, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }
    if events.records.len == 0 {
        let own_tx0, eb0 = schema::tx_begin(db);
        if kboot_ddd::is_err(eb0) { return eb0; }
        let pe0 = purge_empty_namespace(db, name);
        if kboot_ddd::is_err(pe0) { schema::tx_rollback(db, own_tx0); return pe0; }
        return schema::tx_commit(db, own_tx0);
    }

    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let now = kboot_ddd::now_ms();
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_namespaces SET phase = 'Terminating', version = version+1, rv = ?, updated_at_ms = ? WHERE id = ? AND version = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let updated = kboot_orm::sqlite_bind_int(stmt,1,rv) == 0 &&
                  kboot_orm::sqlite_bind_int(stmt,2,now) == 0 &&
                  kboot_orm::sqlite_bind_text(stmt,3,ns.meta.id[..]) == 0 &&
                  kboot_orm::sqlite_bind_int(stmt,4,ns.meta.loaded_version) == 0 &&
                  kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(stmt);
    if !updated || kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_concurrency("namespace modified concurrently");
    }
    let mark, merr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET phase = 'Terminating', deletion_timestamp_ms = ?1, updated_at_ms = ?1, rv = ?2, version = version+1 WHERE namespace = ?3 AND deletion_timestamp_ms = 0");
    if kboot_ddd::is_err(merr) { return merr; }
    let marked = kboot_orm::sqlite_bind_int(mark,1,now) == 0 &&
                 kboot_orm::sqlite_bind_int(mark,2,rv) == 0 &&
                 kboot_orm::sqlite_bind_text(mark,3,name) == 0 &&
                 kboot_orm::sqlite_step(mark) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(mark);
    if !marked || !scope_empty(db,"k3s_pods WHERE namespace=? AND deletion_timestamp_ms=0",name,"") {
        return kboot_ddd::err_infra("namespace_cleanup","cannot mark namespace pods");
    }
    // Stamp deletionTimestamp on finalizer-bearing children in generic_docs/custom_objects so controllers can clean up.
    {
        let st_fc, fc_err = kboot_orm::db_prepare(db, "SELECT gvk_key, name, body_json FROM k3s_generic_docs WHERE namespace=? AND gvk_key NOT LIKE '_internal/%' AND body_json LIKE '%finalizers%'");
        if !kboot_ddd::is_err(fc_err) {
            let _ = kboot_orm::sqlite_bind_text(st_fc, 1, name);
            var fc_gvks: u8[..127][>..] = []; var fc_nms: u8[..127][>..] = [];
            var g: u8[>..] = []; var fnm: u8[>..] = []; var fb: u8[>..] = [];
            while kboot_orm::sqlite_step(st_fc) == kboot_orm::SQLITE_ROW {
                g.clear(); fnm.clear(); fb.clear();
                col_str(st_fc, 0, g); col_str(st_fc, 1, fnm); col_str(st_fc, 2, fb);
                if find(fb[..], "\"finalizers\":[") >= 0 && find(fb[..], "\"finalizers\":[]") < 0 && find(fb[..], "\"deletionTimestamp\"") < 0 {
                    fc_gvks.push(kboot_ddd::clip(g[..], 127));
                    fc_nms.push(kboot_ddd::clip(fnm[..], 127));
                }
            }
            kboot_orm::sqlite_finalize(st_fc);
            for fi in fc_gvks.len {
                var dout: u8[>..] = [];
                let _ = generic_store::cmd_delete(db, fc_gvks[fi][..], "Object", name, fc_nms[fi][..], dout);
            }
        }
    }
    // Defer PVC deletion until all Pods in the namespace have terminated (handled inside purge_empty_namespace).
    let purge_err = purge_empty_namespace(db,name);
    if kboot_ddd::is_err(purge_err) { return purge_err; }
    committing = true;
    return commit_uow(db, events, hub, "namespaces", own_tx);
}

// ---------------------------------------------------------------------------
// Node Commands & Queries
// ---------------------------------------------------------------------------

fn hydrate_node(stmt: u64) -> cluster_ctx::NodeAggregate {
    var id: u8[>..] = []; col_str(stmt, 0, id);
    var nm: u8[>..] = []; col_str(stmt, 1, nm);
    var ip: u8[>..] = []; col_str(stmt, 2, ip);
    var rt: u8[>..] = []; col_str(stmt, 3, rt);
    var kv: u8[>..] = []; col_str(stmt, 4, kv);
    var osi: u8[>..] = []; col_str(stmt, 5, osi);
    var arch: u8[>..] = []; col_str(stmt, 6, arch);
    let ready = kboot_orm::sqlite_col_int(stmt, 7) != 0;
    let sched = kboot_orm::sqlite_col_int(stmt, 8) != 0;
    let cap = kboot_orm::sqlite_col_int(stmt, 9);
    let exp = kboot_orm::sqlite_col_int(stmt, 10);
    let ver = kboot_orm::sqlite_col_int(stmt, 11);
    let c_at = kboot_orm::sqlite_col_int(stmt, 12);
    let u_at = kboot_orm::sqlite_col_int(stmt, 13);
    var lbls: u8[>..] = []; col_str(stmt, 14, lbls);
    var tnts: u8[>..] = []; col_str(stmt, 15, tnts);
    var eip: u8[>..] = []; col_str(stmt, 16, eip);
    var ip6: u8[>..] = []; col_str(stmt, 17, ip6);
    var pcidr: u8[>..] = []; col_str(stmt, 18, pcidr);
    let kport = kboot_orm::sqlite_col_int(stmt, 19);
    var role: u8[>..] = []; col_str(stmt, 20, role);
    let effective_role: const u8[:] = if cluster_ctx::node_role_valid(role[..]) { role[..] } else { cluster_ctx::NODE_ROLE_WORKER };
    return cluster_ctx::NodeAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        name: kboot_ddd::clip(nm[..], 63),
        internal_ip: kboot_ddd::clip(ip[..], 63),
        runtime_version: kboot_ddd::clip(rt[..], 63),
        kubelet_version: kboot_ddd::clip(kv[..], 31),
        os_image: kboot_ddd::clip(osi[..], 63),
        arch: kboot_ddd::clip(arch[..], 31),
        node_role: kboot_ddd::clip(effective_role, 31),
        ready: ready,
        schedulable: sched,
        capacity_pods: cap,
        lease_expires_at_ms: exp,
        labels_json: kboot_ddd::clip(if lbls.len >= 2 { lbls[..] } else { "{}" }, 511),
        taints_json: kboot_ddd::clip(if tnts.len >= 2 { tnts[..] } else { "[]" }, 511),
        external_ip: kboot_ddd::clip(eip[..], 63),
        internal_ip6: kboot_ddd::clip(ip6[..], 63),
        pod_cidr: kboot_ddd::clip(pcidr[..], 31),
        kubelet_port: kport,
    };
}

// Inclusive IPv4 bounds. Keep arithmetic in i64 so /0 spans 2^32 addresses.
fn pod_network_bounds(cidr: const u8[:], lo: i64&, hi: i64&) -> bool {
    let slash = find(cidr, "/");
    if slash <= 0 || slash+1 >= cidr.len || cidr.len-slash > 3 { return false; }
    for i in (slash+1)..cidr.len {
        if cidr[i] < '0' || cidr[i] > '9' { return false; }
    }
    let bits, ok = parse_int(cidr[slash+1..]);
    var ip: u32 = 0;
    if !ok || bits < 0 || bits > 32 || !enterprise_ctx::parse_ipv4_u32(cidr[..slash],ip) { return false; }
    let size = (1 as i64) << (32-bits);
    lo = ((ip as i64) / size) * size;
    hi = lo + size - 1;
    return true;
}

// Allocate the lowest unused /24 subnet in <pfx><slot>.0/24 (slot 1..254) for disjoint multi-node Pod CIDRs.
fn allocate_node_pod_cidr(db: const kboot_orm::Db&, out: u8[>..]&, pfx: const u8[:],
                          requested: const u8[:]) -> kboot_ddd::DomainError {
    out.clear();
    if requested.len > 31 || contains(requested, 0) {
        return kboot_ddd::err_validation("podCIDR", "invalid node Pod CIDR");
    }
    let eff_pfx: const u8[:] = if pfx.len > 0 { pfx } else { "10.88." };
    var req_lo: i64 = 0; var req_hi: i64 = 0;
    if requested.len > 0 && !pod_network_bounds(requested,req_lo,req_hi) {
        return kboot_ddd::err_validation("podCIDR", "invalid IPv4 subnet");
    }
    var pool: u32 = 0;
    if requested.len == 0 && !enterprise_ctx::parse_ipv4_u32(str(eff_pfx,"0.0")[..],pool) {
        return kboot_ddd::err_validation("podCIDR", "invalid IPv4 pool");
    }
    let pool_slot = (pool as i64) / 256;
    var used: bool[256] = [false; 256];
    let st, err = kboot_orm::db_prepare(db, "SELECT pod_cidr FROM k3s_nodes WHERE pod_cidr != ''");
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(st);
    while true {
        let rc = kboot_orm::sqlite_step(st);
        if rc == kboot_orm::SQLITE_DONE { break; }
        if rc != kboot_orm::SQLITE_ROW {
            return kboot_ddd::err_infra("pod_cidr_scan", "cannot complete node subnet scan");
        }
        var c: u8[>..] = []; col_str(st, 0, c);
        var lo: i64 = 0; var hi: i64 = 0;
        if !pod_network_bounds(c[..],lo,hi) {
            return kboot_ddd::err_infra("pod_cidr_scan", "invalid stored IPv4 subnet");
        }
        if requested.len > 0 {
            if req_lo <= hi && lo <= req_hi {
                return kboot_ddd::err_conflict("pod_cidr_in_use", requested);
            }
            continue;
        }
        // Include every /24 touched by a wider subnet or a partial allocation.
        let first = lo / 256 - pool_slot;
        let last = hi / 256 - pool_slot;
        var slot = if first < 1 { 1 } else { first };
        while slot <= last && slot <= 254 {
            used[slot] = true;
            slot += 1;
        }
    }
    if requested.len > 0 {
        out.append(requested);
        return kboot_ddd::ok_err();
    }
    for slot in 1..255 {
        if !used[slot] {
            format(out, eff_pfx, slot, ".0/24");
            return kboot_ddd::ok_err();
        }
    }
    return kboot_ddd::err_conflict("pod_cidr_exhausted", eff_pfx);
}

@kboot_ddd::QueryHandlerSync("GetNode")
fn qry_get_node(db: const kboot_orm::Db&, name: const u8[:],
                out: cluster_ctx::NodeAggregate&) -> bool, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, name, internal_ip, runtime_version, kubelet_version, os_image, arch, ready, schedulable, capacity_pods, lease_expires_at_ms, version, created_at_ms, updated_at_ms, labels_json, taints_json, external_ip, internal_ip6, pod_cidr, kubelet_port, node_role FROM k3s_nodes WHERE name = ?");
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false, kboot_ddd::ok_err();
    }
    out = hydrate_node(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("ListNodes")
fn qry_list_nodes(db: const kboot_orm::Db&, out: cluster_ctx::NodeAggregate[>..]&) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, name, internal_ip, runtime_version, kubelet_version, os_image, arch, ready, schedulable, capacity_pods, lease_expires_at_ms, version, created_at_ms, updated_at_ms, labels_json, taints_json, external_ip, internal_ip6, pod_cidr, kubelet_port, node_role FROM k3s_nodes ORDER BY name ASC");
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    var rc = kboot_orm::sqlite_step(stmt);
    while rc == kboot_orm::SQLITE_ROW {
        out.push(hydrate_node(stmt));
        rc = kboot_orm::sqlite_step(stmt);
    }
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("node_list","incomplete node inventory"); }
    return kboot_ddd::ok_err();
}

fn qry_count_node_pods(db: const kboot_orm::Db&, node_name: const u8[:]) -> i64, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT COUNT(*) FROM k3s_pods WHERE node_name = ? AND deletion_timestamp_ms = 0 AND phase != 'Succeeded' AND phase != 'Failed'");
    if kboot_ddd::is_err(err) { return 0,err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,node_name) != 0 || kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        return 0,kboot_ddd::err_infra("node_load","cannot count active Pods");
    }
    return kboot_orm::sqlite_col_int(stmt,0),kboot_ddd::ok_err();
}

// A first registration consumes an unbound grant. Renewals only read it.
// Both checks run under the same writer lock as the node mutation.
fn check_worker_grant(db: const kboot_orm::Db&, grant: const u8[:], node: const cluster_ctx::NodeAggregate&,
                      registering: bool, now: i64) -> bool {
    let sql = if registering {
        "UPDATE k3s_join_tokens SET node_uid=?3, node_name=?2 WHERE id=?1 AND (node_name=?2 OR node_name='') AND role='system:nodes' AND node_uid='' AND revoked=0 AND (expires_at_ms=0 OR expires_at_ms>?4)"
    } else {
        "SELECT 1 FROM k3s_join_tokens WHERE id=?1 AND node_name=?2 AND role='system:nodes' AND node_uid=?3 AND revoked=0 AND (expires_at_ms=0 OR expires_at_ms>?4)"
    };
    let stmt, err = kboot_orm::db_prepare(db,sql);
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,grant) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,2,node.name[..]) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,3,node.meta.id[..]) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,4,now) != 0 { return false; }
    let rc = kboot_orm::sqlite_step(stmt);
    if registering { return rc == kboot_orm::SQLITE_DONE && kboot_orm::sqlite_changes(db.handle) == 1; }
    return rc == kboot_orm::SQLITE_ROW;
}

@kboot_ddd::CommandHandlerSync("RegisterOrRenewNode")
fn cmd_register_or_renew_node(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                              name: const u8[:], ip: const u8[:], runtime_ver: const u8[:],
                              arch: const u8[:], lease_ttl_ms: i64, now_ms: i64,
                              corr: const kboot_ddd::CorrelationContext&,
                              out: cluster_ctx::NodeAggregate&, runtime_ready: bool,
                              worker_grant: const u8[:] = "",
                              kubelet_port: i64 = 0, ip6: const u8[:] = "",
                              req_pod_cidr: const u8[:] = "",
                              pod_cidr_pfx: const u8[:] = "10.88.",
                              external_ip: const u8[:] = "",
                              allow_standard_cri: bool = false,
                              node_role: const u8[:] = "") -> kboot_ddd::DomainError {
    let sep = find(runtime_ver, "://");
    let has_scheme = sep > 0 && sep + 3 < runtime_ver.len && runtime_ver.len <= 63 && !contains(runtime_ver, 0);
    let is_krun = has_scheme && runtime_ver[..sep] == "krun";
    if !cluster_ctx::cri_mode_accepts(allow_standard_cri, is_krun, has_scheme, has_scheme) {
        return kboot_ddd::err_validation("runtimeVersion", if allow_standard_cri { "<runtime>://<version> required" } else { "krun://<version> required" });
    }
    if ip.len > 63 || arch.len > 31 || contains(ip,0) || contains(arch,0) {
        return kboot_ddd::err_validation("node", "invalid node address or architecture");
    }
    if node_role.len > 0 && !cluster_ctx::node_role_valid(node_role) {
        return kboot_ddd::err_validation("nodeRole", "node role must be control_plane or worker");
    }
    var existing = cluster_ctx::NodeAggregate { .. };
    let found, qerr = qry_get_node(db, name, existing);
    if kboot_ddd::is_err(qerr) { return qerr; }

    var events = kboot_ddd::EventCollector { .. };
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }

    if found {
        if worker_grant.len > 0 && !check_worker_grant(db,worker_grant,existing,false,now_ms) {
            return kboot_ddd::err_forbidden("node credential no longer valid");
        }
        let lerr = cluster_ctx::node_renew_lease(existing, lease_ttl_ms, now_ms, runtime_ready);
        if kboot_ddd::is_err(lerr) { return lerr; }
        existing.runtime_version = kboot_ddd::clip(runtime_ver, 63);
        if ip.len > 0 { existing.internal_ip = ip; }
        if ip6.len > 0 { existing.internal_ip6 = kboot_ddd::clip(ip6, 63); }
        if external_ip.len > 0 { existing.external_ip = kboot_ddd::clip(external_ip, 63); }
        if arch.len > 0 { existing.arch = arch; }
        if node_role.len > 0 { existing.node_role = kboot_ddd::clip(node_role, 31); }
        if kubelet_port > 0 { existing.kubelet_port = kubelet_port; }
        if existing.pod_cidr.len == 0 {
            var ac: u8[>..] = [];
            let cidr_err = allocate_node_pod_cidr(db, ac, pod_cidr_pfx, req_pod_cidr);
            if kboot_ddd::is_err(cidr_err) { return cidr_err; }
            existing.pod_cidr = kboot_ddd::clip(ac[..], 31);
        }
        let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_nodes SET ready = ?, runtime_version = ?, lease_expires_at_ms = ?, rv = ?, version = ?, updated_at_ms = ?, internal_ip = ?, arch = ?, kubelet_port = ?, internal_ip6 = ?, pod_cidr = ?, external_ip = ?, node_role = ? WHERE id = ? AND version = ?");
        if kboot_ddd::is_err(perr) { return perr; }
        let _ = kboot_orm::sqlite_bind_int(stmt, 1, if runtime_ready { 1 } else { 0 });
        let _ = kboot_orm::sqlite_bind_text(stmt, 2, existing.runtime_version[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 3, existing.lease_expires_at_ms);
        let _ = kboot_orm::sqlite_bind_int(stmt, 4, rv);
        let _ = kboot_orm::sqlite_bind_int(stmt, 5, existing.meta.version);
        let _ = kboot_orm::sqlite_bind_int(stmt, 6, existing.meta.updated_at_ms);
        let _ = kboot_orm::sqlite_bind_text(stmt, 7, existing.internal_ip[..]);
        let _ = kboot_orm::sqlite_bind_text(stmt, 8, existing.arch[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 9, existing.kubelet_port);
        let _ = kboot_orm::sqlite_bind_text(stmt, 10, existing.internal_ip6[..]);
        let _ = kboot_orm::sqlite_bind_text(stmt, 11, existing.pod_cidr[..]);
        let _ = kboot_orm::sqlite_bind_text(stmt, 12, existing.external_ip[..]);
        let _ = kboot_orm::sqlite_bind_text(stmt, 13, existing.node_role[..]);
        let _ = kboot_orm::sqlite_bind_text(stmt, 14, existing.meta.id[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 15, existing.meta.loaded_version);
        let rc = kboot_orm::sqlite_step(stmt);
        kboot_orm::sqlite_finalize(stmt);
        if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
            return kboot_ddd::err_concurrency("node modified concurrently");
        }
        kboot_ddd::aggregate_mark_persisted(existing.meta);
        committing = true;
        let ec = commit_uow(db, events, hub, "nodes", own_tx);
        if kboot_ddd::is_err(ec) { return ec; }
        out = existing;
        return kboot_ddd::ok_err();
    }

    let effective_role: const u8[:] = if node_role.len > 0 { node_role } else { cluster_ctx::NODE_ROLE_WORKER };
    var node, nerr = cluster_ctx::node_register(name, ip, runtime_ver, arch, lease_ttl_ms, now_ms, events, corr, runtime_ready, effective_role);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if ip6.len > 0 { node.internal_ip6 = kboot_ddd::clip(ip6, 63); }
    if external_ip.len > 0 { node.external_ip = kboot_ddd::clip(external_ip, 63); }
    node.kubelet_port = kubelet_port;
    var alloc_cidr: u8[>..] = [];
    let cidr_err = allocate_node_pod_cidr(db, alloc_cidr, pod_cidr_pfx, req_pod_cidr);
    if kboot_ddd::is_err(cidr_err) { return cidr_err; }
    node.pod_cidr = kboot_ddd::clip(alloc_cidr[..], 31);

    if worker_grant.len > 0 && !check_worker_grant(db,worker_grant,node,true,now_ms) {
        return kboot_ddd::err_forbidden("node registration credential no longer valid");
    }
    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_nodes (id, name, internal_ip, runtime_version, kubelet_version, os_image, arch, ready, schedulable, capacity_pods, lease_expires_at_ms, rv, version, created_at_ms, updated_at_ms, internal_ip6, pod_cidr, kubelet_port, external_ip, node_role) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, node.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, node.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, node.internal_ip[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, node.runtime_version[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, node.kubelet_version[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, node.os_image[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, node.arch[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, if runtime_ready { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, node.capacity_pods);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, node.lease_expires_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 12, node.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 13, node.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 14, node.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 15, node.internal_ip6[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 16, node.pod_cidr[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 17, node.kubelet_port);
    let _ = kboot_orm::sqlite_bind_text(stmt, 18, node.external_ip[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 19, node.node_role[..]);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_conflict("node_exists", name);
    }
    committing = true;
    let ec = commit_uow(db, events, hub, "nodes", own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    out = node;
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Pod Commands & Queries
// ---------------------------------------------------------------------------

fn hydrate_pod(stmt: u64) -> workload_ctx::PodAggregate {
    var id: u8[>..] = []; col_str(stmt, 0, id);
    var ns: u8[>..] = []; col_str(stmt, 1, ns);
    var nm: u8[>..] = []; col_str(stmt, 2, nm);
    var img: u8[>..] = []; col_str(stmt, 3, img);
    var cmd: u8[>..] = []; col_str(stmt, 4, cmd);
    var args: u8[>..] = []; col_str(stmt, 5, args);
    var envj: u8[>..] = []; col_str(stmt, 6, envj);
    var lblj: u8[>..] = []; col_str(stmt, 7, lblj);
    var cmr: u8[>..] = []; col_str(stmt, 8, cmr);
    var secr: u8[>..] = []; col_str(stmt, 9, secr);
    let cp = kboot_orm::sqlite_col_int(stmt, 10);
    let hp = kboot_orm::sqlite_col_int(stmt, 11);
    var rp: u8[>..] = []; col_str(stmt, 12, rp);
    var ph: u8[>..] = []; col_str(stmt, 13, ph);
    var nn: u8[>..] = []; col_str(stmt, 14, nn);
    var cid: u8[>..] = []; col_str(stmt, 15, cid);
    var pip: u8[>..] = []; col_str(stmt, 16, pip);
    var ow: u8[>..] = []; col_str(stmt, 17, ow);
    var fin: u8[>..] = []; col_str(stmt, 18, fin);
    let del_ts = kboot_orm::sqlite_col_int(stmt, 19);
    let rcnt = kboot_orm::sqlite_col_int(stmt, 20);
    let ecode = kboot_orm::sqlite_col_int(stmt, 21);
    var msg: u8[>..] = []; col_str(stmt, 22, msg);
    let ver = kboot_orm::sqlite_col_int(stmt, 23);
    let c_at = kboot_orm::sqlite_col_int(stmt, 24);
    let u_at = kboot_orm::sqlite_col_int(stmt, 25);
    var pvc: u8[>..] = []; col_str(stmt, 26, pvc);
    var mp: u8[>..] = []; col_str(stmt, 27, mp);
    var th: u8[>..] = []; col_str(stmt, 28, th);
    var liv: u8[>..] = []; col_str(stmt, 29, liv);
    let bko = kboot_orm::sqlite_col_int(stmt, 30);
    var nid: u8[>..] = []; col_str(stmt,32,nid);
    var cname: u8[>..] = []; col_str(stmt,38,cname);
    return workload_ctx::PodAggregate {
        container_name: kboot_ddd::clip(cname[..],63),
        security: schema::read_security(stmt,33),
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        annotations_json: kboot_ddd::clip(read_metadata(stmt,31)[..],4095),
        ns: kboot_ddd::clip(ns[..], 63),
        name: kboot_ddd::clip(nm[..], 253),
        image: kboot_ddd::clip(img[..], 255),
        command: kboot_ddd::clip(cmd[..], 1023),
        args: kboot_ddd::clip(args[..], 4095),
        env_json: kboot_ddd::clip(envj[..], 1023),
        labels_json: kboot_ddd::clip(lblj[..], 511),
        configmap_ref: kboot_ddd::clip(cmr[..], 63),
        secret_ref: kboot_ddd::clip(secr[..], 63),
        container_port: cp,
        host_port: hp,
        restart_policy: kboot_ddd::clip(rp[..], 15),
        phase: kboot_ddd::clip(ph[..], 31),
        node_name: kboot_ddd::clip(nn[..], 63),
        node_uid: kboot_ddd::clip(nid[..],63),
        runtime_container_id: kboot_ddd::clip(cid[..], 127),
        pod_ip: kboot_ddd::clip(pip[..], 63),
        owner_uid: kboot_ddd::clip(ow[..], 63),
        finalizer: kboot_ddd::clip(fin[..], 63),
        deletion_timestamp_ms: del_ts,
        restart_count: rcnt,
        exit_code: ecode,
        message: kboot_ddd::clip(msg[..], 255),
        pvc_name: kboot_ddd::clip(pvc[..], 63),
        mount_path: kboot_ddd::clip(mp[..], 127),
        template_hash: kboot_ddd::clip(th[..], 31),
        liveness_cmd: kboot_ddd::clip(liv[..], 255),
        backoff_until_ms: bko,
        extra: read_extra(stmt,39),
        pod_ip6: kboot_ddd::clip(read_metadata(stmt,40)[..], 63),
        owner_name: kboot_ddd::clip(read_metadata(stmt,41)[..], 63),
        ready: kboot_orm::sqlite_col_int(stmt, 42),
        rv: kboot_orm::sqlite_col_int(stmt, 43),
        managed_fields_json: kboot_ddd::clip(read_metadata(stmt, 44)[..], 4095),
    };
}

let POD_SELECT_COLS: const u8[:] = "SELECT id, namespace, name, image, command, args, env_json, labels_json, configmap_ref, secret_ref, container_port, host_port, restart_policy, phase, node_name, runtime_container_id, pod_ip, owner_uid, finalizer, deletion_timestamp_ms, restart_count, exit_code, message, version, created_at_ms, updated_at_ms, pvc_name, mount_path, template_hash, liveness_cmd, backoff_until_ms, annotations_json, node_uid, run_uid, run_gid, non_root, deny_escalation, read_only_root, container_name, template_extra, pod_ip6, CASE WHEN owner_uid='' THEN '' ELSE COALESCE((SELECT name FROM k3s_deployments WHERE id=k3s_pods.owner_uid),(SELECT name FROM k3s_daemonsets WHERE id=k3s_pods.owner_uid),(SELECT name FROM k3s_statefulsets WHERE id=k3s_pods.owner_uid),(SELECT name FROM k3s_jobs WHERE id=k3s_pods.owner_uid),(SELECT CASE WHEN gvk_key='v1/replicationcontrollers' THEN 'rc:'||name WHEN gvk_key='apps/v1/replicasets' THEN 'rs:'||name ELSE name END FROM k3s_generic_docs WHERE id=k3s_pods.owner_uid LIMIT 1),'') END, ready, rv, managed_fields_json FROM k3s_pods";

@kboot_ddd::QueryHandlerSync("GetPod")
fn qry_get_pod(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
               out: workload_ctx::PodAggregate&) -> bool, kboot_ddd::DomainError {
    let sql = str(POD_SELECT_COLS, " WHERE namespace = ? AND name = ?");
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false, kboot_ddd::ok_err();
    }
    out = hydrate_pod(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("ListPods")
fn qry_list_pods(db: const kboot_orm::Db&, ns: const u8[:],
                 out: workload_ctx::PodAggregate[>..]&, node_uid: const u8[:] = "") -> kboot_ddd::DomainError {
    let sql: u8[>..] = if node_uid.len > 0 {
        str(POD_SELECT_COLS, " WHERE node_uid = ?1",if ns.len > 0 { " AND namespace = ?2" } else { "" }," ORDER BY namespace, created_at_ms, name")
    } else if ns.len > 0 {
        str(POD_SELECT_COLS, " WHERE namespace = ? ORDER BY created_at_ms ASC, name ASC")
    } else {
        str(POD_SELECT_COLS, " ORDER BY namespace ASC, created_at_ms ASC, name ASC")
    };
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if (node_uid.len > 0 && kboot_orm::sqlite_bind_text(stmt,1,node_uid) != 0) ||
       (ns.len > 0 && kboot_orm::sqlite_bind_text(stmt,if node_uid.len > 0 { 2 } else { 1 },ns) != 0) {
        return kboot_ddd::err_infra("pod_list","cannot bind pod filter");
    }
    return read_pod_inventory(stmt,out);
}

// Read only routable candidates. The node name may be reused after deletion.
fn qry_endpoint_pods(db: const kboot_orm::Db&, now_ms: i64,
                     out: workload_ctx::PodAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql = str(POD_SELECT_COLS," WHERE phase='Running' AND ready!=0 AND deletion_timestamp_ms=0 AND pod_ip<>'' AND EXISTS (SELECT 1 FROM k3s_nodes n WHERE n.id=k3s_pods.node_uid AND n.name=k3s_pods.node_name AND n.ready=1 AND n.lease_expires_at_ms>=?) ORDER BY namespace,created_at_ms,name");
    let stmt, err = kboot_orm::db_prepare(db,sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_int(stmt,1,now_ms) != 0 { return kboot_ddd::err_infra("endpoints","cannot bind lease time"); }
    return read_pod_inventory(stmt,out);
}

fn cmd_set_pod_ready(db: const kboot_orm::Db&, pod_id: const u8[:], ready_val: i64, now_ms: i64) -> bool {
    let own_tx, berr = schema::tx_begin(db);
    if kboot_ddd::is_err(berr) { return false; }
    var pns: u8[>..] = []; var pnm: u8[>..] = []; var plbl: u8[>..] = [];
    {
        let qst, qerr = kboot_orm::db_prepare(db, "SELECT namespace, name, labels_json FROM k3s_pods WHERE id=?");
        if !kboot_ddd::is_err(qerr) {
            let _ = kboot_orm::sqlite_bind_text(qst, 1, pod_id);
            if kboot_orm::sqlite_step(qst) == kboot_orm::SQLITE_ROW {
                col_str(qst, 0, pns); col_str(qst, 1, pnm); col_str(qst, 2, plbl);
            }
            kboot_orm::sqlite_finalize(qst);
        }
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { schema::tx_rollback(db, own_tx); return false; }
    let st, err = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET ready=?, rv=?, version=version+1, updated_at_ms=? WHERE id=? AND phase='Running'");
    if kboot_ddd::is_err(err) { schema::tx_rollback(db, own_tx); return false; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, ready_val);
    let _ = kboot_orm::sqlite_bind_int(st, 2, rv);
    let _ = kboot_orm::sqlite_bind_int(st, 3, now_ms);
    let _ = kboot_orm::sqlite_bind_text(st, 4, pod_id);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE { schema::tx_rollback(db, own_tx); return false; }
    if kboot_orm::sqlite_changes(db.handle) > 0 && pnm.len > 0 {
        record_pod_watch_ref(db, rv, "MODIFIED", pns[..], pnm[..], pod_id, plbl[..]);
    }
    return !kboot_ddd::is_err(schema::tx_commit(db, own_tx));
}

fn cmd_restart_pod_liveness(db: const kboot_orm::Db&, pod_id: const u8[:], now_ms: i64) -> bool {
    let own_tx, berr = schema::tx_begin(db);
    if kboot_ddd::is_err(berr) { return false; }
    var pns: u8[>..] = []; var pnm: u8[>..] = []; var plbl: u8[>..] = []; var rp: u8[>..] = [];
    {
        let qst, qerr = kboot_orm::db_prepare(db, "SELECT namespace, name, labels_json, restart_policy FROM k3s_pods WHERE id=?");
        if !kboot_ddd::is_err(qerr) {
            let _ = kboot_orm::sqlite_bind_text(qst, 1, pod_id);
            if kboot_orm::sqlite_step(qst) == kboot_orm::SQLITE_ROW {
                col_str(qst, 0, pns); col_str(qst, 1, pnm); col_str(qst, 2, plbl); col_str(qst, 3, rp);
            }
            kboot_orm::sqlite_finalize(qst);
        }
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { schema::tx_rollback(db, own_tx); return false; }
    // Honor restartPolicy=Never: failed liveness/startup probe terminates container and transitions Pod to Failed (never restarts).
    let sql: const u8[:] = if rp[..] == "Never" {
        "UPDATE k3s_pods SET phase='Failed', runtime_container_id='', pod_ip='', ready=0, exit_code=137, message='Container failed liveness/startup probe (restartPolicy=Never)', rv=?, version=version+1, updated_at_ms=? WHERE id=? AND phase='Running' AND deletion_timestamp_ms=0"
    } else {
        "UPDATE k3s_pods SET phase='Scheduled', runtime_container_id='', pod_ip='', ready=1, restart_count=restart_count+1, message='Restarted by livenessProbe failure', rv=?, version=version+1, updated_at_ms=? WHERE id=? AND phase='Running' AND deletion_timestamp_ms=0"
    };
    let st, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { schema::tx_rollback(db, own_tx); return false; }
    let _ = kboot_orm::sqlite_bind_int(st, 1, rv);
    let _ = kboot_orm::sqlite_bind_int(st, 2, now_ms);
    let _ = kboot_orm::sqlite_bind_text(st, 3, pod_id);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE { schema::tx_rollback(db, own_tx); return false; }
    if kboot_orm::sqlite_changes(db.handle) > 0 && pnm.len > 0 {
        record_pod_watch_ref(db, rv, "MODIFIED", pns[..], pnm[..], pod_id, plbl[..]);
    }
    return !kboot_ddd::is_err(schema::tx_commit(db, own_tx));
}

fn qry_list_pods_for_node(db: const kboot_orm::Db&, node_name: const u8[:],
                          out: workload_ctx::PodAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql = str(POD_SELECT_COLS, " WHERE node_name = ? AND deletion_timestamp_ms = 0 AND phase != 'Succeeded' AND phase != 'Failed' ORDER BY created_at_ms ASC");
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt, 1, node_name) != 0 {
        return kboot_ddd::err_infra("pod_node", "cannot bind node");
    }
    return read_pod_inventory(stmt, out);
}

fn qry_list_pods_by_owner(db: const kboot_orm::Db&, owner_uid: const u8[:],
                          out: workload_ctx::PodAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql = str(POD_SELECT_COLS, " WHERE owner_uid = ? ORDER BY created_at_ms ASC, name ASC");
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,owner_uid) != 0 {
        return kboot_ddd::err_infra("pod_owner","cannot bind owner");
    }
    return read_pod_inventory(stmt,out);
}

// A short read cannot establish absence. In particular, orphan collection
// must never remove a sandbox on the strength of a partial inventory.
fn read_pod_inventory(stmt: u64, out: workload_ctx::PodAggregate[>..]&) -> kboot_ddd::DomainError {
    var rc = kboot_orm::sqlite_step(stmt);
    while rc == kboot_orm::SQLITE_ROW {
        out.push(hydrate_pod(stmt));
        rc = kboot_orm::sqlite_step(stmt);
    }
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("pod_list","incomplete pod inventory"); }
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("CreatePodExt")
fn cmd_create_pod_ext(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                      ns_name: const u8[:], name: const u8[:], image: const u8[:],
                      command: const u8[:], args: const u8[:], env_json: const u8[:],
                      labels_json: const u8[:], cm_ref: const u8[:], sec_ref: const u8[:],
                      container_port: i64, host_port: i64, restart_policy: const u8[:],
                      owner_uid: const u8[:], pvc_name: const u8[:], mount_path: const u8[:],
                      template_hash: const u8[:], liveness_cmd: const u8[:],
                      target_node: const u8[:],
                      posture: const workload_ctx::PodSecurityPosture&,
                      corr: const kboot_ddd::CorrelationContext&,
                      out: workload_ctx::PodAggregate&,
                      extra: const u8[:] = "", annotations_json: const u8[:] = "{}", target_uid: const u8[:] = "",
                      deployment_version: i64 = 0, container_name: const u8[:] = "main",
                      daemonset_version: i64 = 0, require_job: bool = false) -> kboot_ddd::DomainError {
    if annotations_json.len > 4095 { return kboot_ddd::err_validation("annotations", "annotations exceed 4095 byte limit"); }
    if extra.len > 65535 { return kboot_ddd::err_validation("spec", "pod spec exceeds 65535 byte limit"); }
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found_ns, nerr = qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !found_ns { return kboot_ddd::err_not_found("namespace", ns_name); }

    var existing = workload_ctx::PodAggregate { .. };
    let dup, qerr = qry_get_pod(db, ns_name, name, existing);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if dup { return kboot_ddd::err_conflict("pod_exists", name); }

    var events = kboot_ddd::EventCollector { .. };
    var pod, perr = workload_ctx::pod_create(
        ns, name, image, command, args, env_json, labels_json, cm_ref, sec_ref,
        container_port, host_port, restart_policy, owner_uid, posture, events, corr,
    );
    if kboot_ddd::is_err(perr) { return perr; }
    pod.pvc_name = kboot_ddd::clip(pvc_name, 63);
    pod.mount_path = kboot_ddd::clip(mount_path, 127);
    pod.template_hash = kboot_ddd::clip(template_hash, 31);
    pod.liveness_cmd = kboot_ddd::clip(liveness_cmd, 255);
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }

    // A Job reconciler can outlive the Job it read. Recheck the UID
    // after acquiring the SQLite writer, including on same-name recreation.
    if require_job {
        let owner, oe = kboot_orm::db_prepare(db,"SELECT 1 FROM k3s_jobs WHERE id=? AND namespace=?");
        if kboot_ddd::is_err(oe) { return oe; }
        let valid = kboot_orm::sqlite_bind_text(owner,1,owner_uid) == 0 &&
                    kboot_orm::sqlite_bind_text(owner,2,ns_name) == 0 &&
                    kboot_orm::sqlite_step(owner) == kboot_orm::SQLITE_ROW;
        kboot_orm::sqlite_finalize(owner);
        if !valid { return kboot_ddd::err_concurrency("job owner changed"); }
    }
    // A reconcile pass may still hold a deleted or superseded Deployment snapshot.
    // Negative deployment_version allows proportional scale-up of an older RS while still fencing on Deployment version.
    if daemonset_version != 0 {
        if target_node.len == 0 || owner_uid.len == 0 || deployment_version != 0 {
            return kboot_ddd::err_concurrency("invalid daemonset binding");
        }
        // The controller may have selected a target before a concurrent
        // deletion, rollout or another controller's successful placement.
        let placement, ge = kboot_orm::db_prepare(db,
            "SELECT version,EXISTS(SELECT 1 FROM k3s_pods WHERE owner_uid=?1 AND node_name=?3 AND deletion_timestamp_ms=0) FROM k3s_daemonsets WHERE id=?1 AND namespace=?2");
        if kboot_ddd::is_err(ge) { return ge; }
        let valid = kboot_orm::sqlite_bind_text(placement,1,owner_uid) == 0 &&
                    kboot_orm::sqlite_bind_text(placement,2,ns_name) == 0 &&
                    kboot_orm::sqlite_bind_text(placement,3,target_node) == 0 &&
                    kboot_orm::sqlite_step(placement) == kboot_orm::SQLITE_ROW &&
                    workload_ctx::can_place_daemon(daemonset_version,kboot_orm::sqlite_col_int(placement,0),
                                                   kboot_orm::sqlite_col_int(placement,1) != 0);
        kboot_orm::sqlite_finalize(placement);
        if !valid { return kboot_ddd::err_concurrency("daemonset owner or placement changed"); }
    } else if template_hash.len > 0 {
        let check_hash = deployment_version >= 0;
        let check_ver: i64 = if deployment_version < 0 { -deployment_version } else { deployment_version };
        let sql_own: const u8[:] = if check_hash {
            "SELECT 1 FROM k3s_deployments WHERE id=? AND namespace=? AND version=? AND template_hash=?"
        } else {
            "SELECT 1 FROM k3s_deployments WHERE id=? AND namespace=? AND version=?"
        };
        let owner, oe = kboot_orm::db_prepare(db, sql_own);
        if kboot_ddd::is_err(oe) { return oe; }
        let valid = kboot_orm::sqlite_bind_text(owner,1,owner_uid) == 0 &&
                    kboot_orm::sqlite_bind_text(owner,2,ns_name) == 0 &&
                    kboot_orm::sqlite_bind_int(owner,3,check_ver) == 0 &&
                    (!check_hash || kboot_orm::sqlite_bind_text(owner,4,template_hash) == 0) &&
                    kboot_orm::sqlite_step(owner) == kboot_orm::SQLITE_ROW;
        kboot_orm::sqlite_finalize(owner);
        if !valid {
            return kboot_ddd::err_concurrency("deployment owner changed");
        }
    }
    if target_node.len > 0 {
        var current = cluster_ctx::NodeAggregate { .. };
        let exists, err = qry_get_node(db,target_node,current);
        if !exists || kboot_ddd::is_err(err) || target_uid.len == 0 || current.meta.id[..] != target_uid {
            return kboot_ddd::err_concurrency("daemonset target changed");
        }
        // DaemonSets bypass the Pending queue AND tolerate node cordoning (`schedulable == false`).
        let load, count_err = qry_count_node_pods(db,target_node);
        if kboot_ddd::is_err(count_err) { return count_err; }
        let binding = workload_ctx::pod_schedule(pod,current,load,kboot_ddd::now_ms(),events,corr,daemonset_version != 0);
        if kboot_ddd::is_err(binding) { return binding; }
    }
    let init_ready: i64 = if find(extra, "\"readinessProbe\"") >= 0 { 0 } else { 1 };
    let stmt, serr = kboot_orm::db_prepare(db, "INSERT INTO k3s_pods (id, namespace, name, image, command, args, env_json, labels_json, configmap_ref, secret_ref, container_port, host_port, restart_policy, phase, node_name, runtime_container_id, pod_ip, owner_uid, finalizer, deletion_timestamp_ms, restart_count, exit_code, message, pvc_name, mount_path, template_hash, liveness_cmd, backoff_until_ms, rv, version, created_at_ms, updated_at_ms, annotations_json, node_uid, run_uid, run_gid, non_root, deny_escalation, read_only_root, container_name, template_extra, ready) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(serr) { return serr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, pod.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, pod.ns[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, pod.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, pod.image[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, pod.command[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, pod.args[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, pod.env_json[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, pod.labels_json[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 9, pod.configmap_ref[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 10, pod.secret_ref[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, pod.container_port);
    let _ = kboot_orm::sqlite_bind_int(stmt, 12, pod.host_port);
    let _ = kboot_orm::sqlite_bind_text(stmt, 13, pod.restart_policy[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 14, pod.phase[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 15, pod.node_name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 16, pod.runtime_container_id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 17, pod.pod_ip[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 18, pod.owner_uid[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 19, pod.finalizer[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 20, pod.deletion_timestamp_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 21, pod.restart_count);
    let _ = kboot_orm::sqlite_bind_int(stmt, 22, pod.exit_code);
    let _ = kboot_orm::sqlite_bind_text(stmt, 23, pod.message[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 24, pod.pvc_name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 25, pod.mount_path[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 26, pod.template_hash[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 27, pod.liveness_cmd[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 28, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 29, pod.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 30, pod.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 31, pod.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 32, annotations_json);
    let _ = kboot_orm::sqlite_bind_text(stmt, 33, pod.node_uid[..]);
    schema::bind_security(stmt,34,pod.security);
    let _ = kboot_orm::sqlite_bind_text(stmt,39,container_name);
    pod.container_name = kboot_ddd::clip(container_name,63);
    pod.extra = kboot_ddd::clip(extra,65535);
    let _ = kboot_orm::sqlite_bind_text(stmt,40,pod.extra[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt,41,init_ready);
    pod.ready = init_ready;
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_conflict("pod_exists", name);
    }
    pod.rv = rv;
    record_pod_watch_ref(db, rv, "ADDED", pod.ns[..], pod.name[..], pod.meta.id[..], pod.labels_json[..]);
    committing = true;
    let ec = commit_uow(db, events, hub, "pods", own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    pod.annotations_json = kboot_ddd::clip(annotations_json,4095);
    out = pod;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("CreatePod")
fn cmd_create_pod(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                  ns_name: const u8[:], name: const u8[:], image: const u8[:],
                  command: const u8[:], args: const u8[:], env_json: const u8[:],
                  labels_json: const u8[:], cm_ref: const u8[:], sec_ref: const u8[:],
                  container_port: i64, host_port: i64, restart_policy: const u8[:],
                  owner_uid: const u8[:], posture: const workload_ctx::PodSecurityPosture&,
                  corr: const kboot_ddd::CorrelationContext&,
                  out: workload_ctx::PodAggregate&) -> kboot_ddd::DomainError {
    return cmd_create_pod_ext(db, hub, ns_name, name, image, command, args, env_json, labels_json,
                              cm_ref, sec_ref, container_port, host_port, restart_policy, owner_uid,
                              "", "", "", "", "", posture, corr, out);
}

// Remote worker `k3s agent` status update (CAS-guarded, prevents zombie Running on Terminating pod!)
fn matches_pod_assignment(pod: const workload_ctx::PodAggregate&, uid: const u8[:],
                          node: const u8[:], version: i64, node_uid: const u8[:]) -> bool {
    return node_uid == pod.node_uid[..] && uid.len > 0 && pod.meta.id[..] == uid && node == pod.node_name[..] &&
           version > 0 && (pod.meta.loaded_version == version || (pod.rv > 0 && pod.rv == version));
}

// Record a Deployment watch update into k3s_watch_events so active watches observe readiness transitions immediately.
fn record_deployment_watch_event(db: const kboot_orm::Db&, dep: const workload_ctx::DeploymentAggregate&,
                                 ready_cnt: i64, obs_gen: i64, next_ver: i64, drv: i64) {
    let unavail: i64 = if dep.replicas > ready_cnt { dep.replicas - ready_cnt } else { 0 };
    let is_avail = ready_cnt >= dep.replicas;
    let st_reps: i64 = if obs_gen == 0 && ready_cnt == 0 { 0 } else { dep.replicas };
    let st_upd: i64 = if obs_gen >= dep.generation { st_reps } else { ready_cnt };
    var out: u8[>..] = [];
    out.append("{\"apiVersion\":\"apps/v1\",\"kind\":\"Deployment\",\"metadata\":{\"name\":");
    json::format_string(out, dep.name[..]);
    out.append(",\"namespace\":"); json::format_string(out, dep.ns[..]);
    out.append(",\"uid\":"); json::format_string(out, dep.meta.id[..]);
    if dep.extra.len > 2 && find(dep.extra[..], "\"metaLabels\":") >= 0 {
        var mn: json::Node[>..] = []; var mb: u8[>..] = [];
        let mr, me = json::parse(dep.extra[..], mn, mb);
        let ml = if me.len == 0 && mr { json::member(mr, "metaLabels") } else { null };
        if ml && ml.first { out.append(",\"labels\":"); generic_store::write_json(ml, out, 0); }
    }
    format(out, ",\"generation\":", dep.generation, ",\"resourceVersion\":\"", next_ver,
           "\"},\"spec\":{\"replicas\":", dep.replicas, ",\"selector\":{\"matchLabels\":{");
    json::format_string(out, dep.selector_key[..]);
    out.push(':');
    json::format_string(out, dep.selector_val[..]);
    out.append("}},\"template\":{\"metadata\":{\"labels\":{");
    json::format_string(out, dep.selector_key[..]);
    out.push(':');
    json::format_string(out, dep.selector_val[..]);
    var tgp_w: i64 = 30;
    if dep.extra.len > 2 && find(dep.extra[..], "\"terminationGracePeriodSeconds\":") >= 0 {
        var tn_w: json::Node[>..] = []; var tb_w: u8[>..] = [];
        let tr_w, te_w = json::parse(dep.extra[..], tn_w, tb_w);
        if te_w.len == 0 && tr_w {
            let tv_w, tok_w = json::as_i64(json::member(tr_w, "terminationGracePeriodSeconds"));
            if tok_w && tv_w >= 0 { tgp_w = tv_w; }
        }
    }
    format(out, "}},\"spec\":{\"terminationGracePeriodSeconds\":", tgp_w, ",\"containers\":[{\"name\":\"main\",\"image\":");
    json::format_string(out, dep.image[..]);
    format(out, "}]}}},\"status\":{\"observedGeneration\":", obs_gen,
           ",\"replicas\":", st_reps, ",\"updatedReplicas\":", st_upd,
           ",\"readyReplicas\":", ready_cnt, ",\"availableReplicas\":", ready_cnt,
           ",\"unavailableReplicas\":", unavail, ",\"conditions\":[{\"type\":\"Available\",\"status\":\"",
           if is_avail { "True" } else { "False" }, "\",\"reason\":\"",
           if is_avail { "MinimumReplicasAvailable" } else { "MinimumReplicasUnavailable" },
           "\"},{\"type\":\"Progressing\",\"status\":\"True\",\"reason\":\"",
           if is_avail { "NewReplicaSetAvailable" } else { "ReplicaSetUpdated" }, "\"}]}}");
    generic_store::record_watch_event(db, drv, "apps/v1/deployments", dep.ns[..], dep.name[..], "MODIFIED", out[..]);
}

// The kubelet runs after the controller count. Publish its phase changes
// and the owning Deployment count together, including remote observations.
fn refresh_deployment_ready(db: const kboot_orm::Db&, pod: const workload_ctx::PodAggregate&) -> kboot_ddd::DomainError {
    if pod.owner_uid.len == 0 { return kboot_ddd::ok_err(); }
    let dsql = str(DEP_SELECT_COLS, " WHERE id = ?");
    let qst, qerr = kboot_orm::db_prepare(db, dsql[..]);
    if kboot_ddd::is_err(qerr) { return qerr; }
    let _ = kboot_orm::sqlite_bind_text(qst, 1, pod.owner_uid[..]);
    let has_dep = kboot_orm::sqlite_step(qst) == kboot_orm::SQLITE_ROW;
    var dep = workload_ctx::DeploymentAggregate { .. };
    if has_dep { dep = hydrate_deployment(qst); }
    kboot_orm::sqlite_finalize(qst);
    if !has_dep { return kboot_ddd::ok_err(); }
    let ready_sql: const u8[:] = if db.driver[..] == "postgres" {
        "SELECT count(*) FROM k3s_pods p WHERE p.owner_uid=? AND p.deletion_timestamp_ms=0 AND p.phase='Running' AND (p.ready != 0 OR STRPOS(p.template_extra, '\"readinessProbe\"') = 0) AND (p.template_hash='' OR ?='' OR p.template_hash=?)"
    } else {
        "SELECT count(*) FROM k3s_pods p WHERE p.owner_uid=? AND p.deletion_timestamp_ms=0 AND p.phase='Running' AND (p.ready != 0 OR instr(p.template_extra, '\"readinessProbe\"') = 0) AND (p.template_hash='' OR ?='' OR p.template_hash=?)"
    };
    let cst, cerr = kboot_orm::db_prepare(db, ready_sql);
    if kboot_ddd::is_err(cerr) { return cerr; }
    let _ = kboot_orm::sqlite_bind_text(cst, 1, dep.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(cst, 2, dep.template_hash[..]);
    let _ = kboot_orm::sqlite_bind_text(cst, 3, dep.template_hash[..]);
    var new_ready: i64 = 0;
    if kboot_orm::sqlite_step(cst) == kboot_orm::SQLITE_ROW { new_ready = kboot_orm::sqlite_col_int(cst, 0); }
    kboot_orm::sqlite_finalize(cst);
    if new_ready == dep.ready_replicas { return kboot_ddd::ok_err(); }
    // Defer reporting full readiness if older owned ReplicaSets still need to be scaled down by reconcile_deployments.
    if new_ready >= dep.replicas && dep.replicas > 0 {
        let rst, rerr = kboot_orm::db_prepare(db, "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='apps/v1/replicasets' AND namespace=?");
        if !kboot_ddd::is_err(rerr) {
            let _ = kboot_orm::sqlite_bind_text(rst, 1, dep.ns[..]);
            var has_old_active = false;
            var rdoc: u8[>..] = [];
            while kboot_orm::sqlite_step(rst) == kboot_orm::SQLITE_ROW {
                rdoc.clear();
                let _ = kboot_orm::sqlite_col_text(rst, 0, rdoc);
                if find(rdoc[..], dep.meta.id[..]) < 0 { continue; }
                let hash_tag = str("\"pod-template-hash\":\"", dep.template_hash[..], "\"");
                if dep.template_hash.len > 0 && find(rdoc[..], hash_tag[..]) >= 0 { continue; }
                if find(rdoc[..], "\"replicas\":0") < 0 { has_old_active = true; break; }
            }
            kboot_orm::sqlite_finalize(rst);
            if has_old_active { return kboot_ddd::ok_err(); }
        }
    }
    let eff_ogen = if dep.observed_generation < dep.generation { dep.generation } else { dep.observed_generation };
    let drv, _ = schema::next_rv(db);
    let stmt, err = kboot_orm::db_prepare(db,
        "UPDATE k3s_deployments SET ready_replicas=?, observed_generation=?, rv=?, version=version+1, updated_at_ms=? WHERE id=?");
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_int(stmt, 1, new_ready) != 0 ||
       kboot_orm::sqlite_bind_int(stmt, 2, eff_ogen) != 0 ||
       kboot_orm::sqlite_bind_int(stmt, 3, drv) != 0 ||
       kboot_orm::sqlite_bind_int(stmt, 4, pod.meta.updated_at_ms) != 0 ||
       kboot_orm::sqlite_bind_text(stmt, 5, dep.meta.id[..]) != 0 ||
       kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_infra("deployment_status","cannot refresh Deployment readiness");
    }
    record_deployment_watch_event(db, dep, new_ready, eff_ogen, dep.meta.version + 1, drv);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("UpdatePodStatus")
fn cmd_update_pod_status(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         ns: const u8[:], name: const u8[:], phase: const u8[:],
                         container_id: const u8[:], pod_ip: const u8[:],
                         exit_code: i64, msg: const u8[:], expected_ver: i64, uid: const u8[:], node: const u8[:],
                         out: workload_ctx::PodAggregate&, node_uid: const u8[:],
                         corr: const kboot_ddd::CorrelationContext&,
                         pod_ip6: const u8[:] = "") -> kboot_ddd::DomainError {
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    var pod = workload_ctx::PodAggregate { .. };
    let found, qerr = qry_get_pod(db,ns,name,pod);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("pod",name); }
    if pod.deletion_timestamp_ms > 0 || node.len == 0 || node_uid.len == 0 ||
       !matches_pod_assignment(pod,uid,node,expected_ver,node_uid) {
        return kboot_ddd::err_concurrency("stale pod assignment");
    }
    var events = kboot_ddd::EventCollector { .. };
    let transition = workload_ctx::pod_observe(pod,phase,container_id,pod_ip,exit_code,msg,events,corr,kboot_ddd::now_ms());
    if kboot_ddd::is_err(transition) { return transition; }
    if pod_ip6.len > 0 && pod.pod_ip6.len == 0 {
        pod.pod_ip6 = kboot_ddd::clip(pod_ip6, 63);
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET phase=?, runtime_container_id=?, pod_ip=?, pod_ip6=?, exit_code=?, message=?, restart_count=?, backoff_until_ms=?, rv=?, version=?, updated_at_ms=? WHERE id=? AND version=? AND node_uid=? AND deletion_timestamp_ms=0");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,pod.phase[..]) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,2,pod.runtime_container_id[..]) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,3,pod.pod_ip[..]) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,4,pod.pod_ip6[..]) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,5,pod.exit_code) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,6,pod.message[..]) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,7,pod.restart_count) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,8,pod.backoff_until_ms) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,9,rv) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,10,pod.meta.version) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,11,pod.meta.updated_at_ms) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,12,uid) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,13,pod.meta.loaded_version) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,14,node_uid) != 0 ||
       kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_infra("pod_status","cannot persist Pod status");
    }
    if kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_concurrency("pod status update lost CAS race"); }
    pod.rv = rv;
    record_pod_watch_ref(db, rv, "MODIFIED", pod.ns[..], pod.name[..], pod.meta.id[..], pod.labels_json[..]);
    let refresh = refresh_deployment_ready(db,pod);
    if kboot_ddd::is_err(refresh) { return refresh; }
    committing = true;
    let ec = commit_uow(db,events,hub,"pods",own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    if pod.owner_uid.len > 0 {
        let _ = kboot_realtime::hub_publish(hub, "deployments", "MODIFIED", "{}");
    }
    out = pod;
    return kboot_ddd::ok_err();
}

fn cmd_set_pod_ip6(db: const kboot_orm::Db&, pod_uid: const u8[:], ip6: const u8[:]) {
    if pod_uid.len == 0 || ip6.len == 0 { return; }
    let st, err = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET pod_ip6=? WHERE id=? AND pod_ip6=''");
    if kboot_ddd::is_err(err) { return; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, ip6);
    let _ = kboot_orm::sqlite_bind_text(st, 2, pod_uid);
    let _ = kboot_orm::sqlite_step(st);
    if kboot_orm::sqlite_changes(db.handle) > 0 {
        let _, _ = schema::next_rv(db);
    }
}

// Remote worker `k3s agent` finalizer completion & Pod purge after container removal!
@kboot_ddd::CommandHandlerSync("FinalizePod")
fn cmd_finalize_pod(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                    ns: const u8[:], name: const u8[:],
                    uid: const u8[:], node: const u8[:], version: i64,
                    corr: const kboot_ddd::CorrelationContext&, node_uid: const u8[:],
                    runtime_cleaned: bool = true) -> kboot_ddd::DomainError {
    var pod = workload_ctx::PodAggregate { .. };
    let found, qerr = qry_get_pod(db, ns, name, pod);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::ok_err(); }
    if !matches_pod_assignment(pod,uid,node,version,node_uid) {
        return kboot_ddd::err_concurrency("stale cleanup acknowledgement");
    }
    var events = kboot_ddd::EventCollector { .. };
    let cleaned, cerr = workload_ctx::pod_complete_cleanup(pod, runtime_cleaned, events, corr);
    if kboot_ddd::is_err(cerr) || !cleaned || !workload_ctx::pod_can_purge(pod) {
        return kboot_ddd::err_invariant("finalizer_blocked", "pod cannot be purged before termination");
    }
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    let frv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }
    let has_user_fin = find(pod.extra[..], "\"_userFinalizers\":[") >= 0 && find(pod.extra[..], "\"_userFinalizers\":[]") < 0;
    if has_user_fin {
        let ust, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET finalizer='', runtime_container_id='', rv=?, version=version+1, updated_at_ms=? WHERE id = ? AND version = ? AND node_name = ? AND deletion_timestamp_ms > 0");
        if kboot_ddd::is_err(uerr) { return uerr; }
        let _ = kboot_orm::sqlite_bind_int(ust, 1, frv);
        let _ = kboot_orm::sqlite_bind_int(ust, 2, kboot_ddd::now_ms());
        let _ = kboot_orm::sqlite_bind_text(ust, 3, pod.meta.id[..]);
        let _ = kboot_orm::sqlite_bind_int(ust, 4, pod.meta.loaded_version);
        let _ = kboot_orm::sqlite_bind_text(ust, 5, node);
        let urc = kboot_orm::sqlite_step(ust);
        kboot_orm::sqlite_finalize(ust);
        if urc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
            return kboot_ddd::err_concurrency("cleanup lost CAS race");
        }
        record_pod_watch_ref(db, frv, "MODIFIED", pod.ns[..], pod.name[..], pod.meta.id[..], pod.labels_json[..]);
        committing = true;
        return commit_uow(db, events, hub, "pods", own_tx);
    }
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_pods WHERE id = ? AND version = ? AND node_name = ? AND deletion_timestamp_ms > 0");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, pod.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, pod.meta.loaded_version);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, node);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_concurrency("cleanup lost CAS race");
    }
    record_pod_watch_ref(db, frv, "DELETED", pod.ns[..], pod.name[..], pod.meta.id[..], pod.labels_json[..]);
    let purge_err = purge_empty_namespace(db,ns);
    if kboot_ddd::is_err(purge_err) { return purge_err; }
    committing = true;
    return commit_uow(db, events, hub, "pods", own_tx);
}

// Marks Pod Terminating (preserving finalizer until Kubelet removes the krun container!).
@kboot_ddd::CommandHandlerSync("DeletePod")
fn cmd_delete_pod(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                  ns: const u8[:], name: const u8[:], now_ms: i64,
                  corr: const kboot_ddd::CorrelationContext&,
                  out: workload_ctx::PodAggregate&,
                  uid: const u8[:], version: const u8[:], bump_generation: bool = false) -> kboot_ddd::DomainError {
    // Acquire the SQLite writer before reading the CAS version. A status
    // commit that wins the writer lock must be visible to this deletion.
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    var pod = workload_ctx::PodAggregate { .. };
    let found, qerr = qry_get_pod(db, ns, name, pod);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("pod", name); }
    if (uid.len > 0 && uid != pod.meta.id[..]) ||
       (version.len > 0 && version != str(pod.meta.version)[..] && !(pod.rv > 0 && version == str(pod.rv)[..])) {
        return kboot_ddd::err_conflict("preconditions", "delete preconditions failed");
    }

    var events = kboot_ddd::EventCollector { .. };
    if pod.deletion_timestamp_ms > 0 {
        let _ = workload_ctx::pod_request_delete(pod,now_ms,events,corr);
        out = pod;
        return kboot_ddd::ok_err();
    }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }

    let err = mark_pod_terminating(db,pod,now_ms,rv,events,corr,bump_generation);
    if kboot_ddd::is_err(err) { return err; }
    committing = true;
    let ec = commit_uow(db, events, hub, "pods", own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    out = pod;
    return kboot_ddd::ok_err();
}

// Rewrite only the internal generation. Preserve nested values verbatim.
fn advance_deletion_generation(pod: workload_ctx::PodAggregate&) -> bool {
    var next: u8[>..] = [];
    next.push('{');
    var current: i64 = 1;
    var seen = false;
    if pod.extra.len > 0 {
        var reader = json::reader(pod.extra[..]);
        json::each_member(reader) { key =>
            let start = reader.pos;
            json::skip_value(reader);
            if key == "_podGen" {
                if seen { return false; }
                seen = true;
                var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
                let node, err = json::parse(pod.extra[start..reader.pos],nodes,buf);
                if err.len > 0 || !node { return false; }
                let value, ok = json::as_i64(node);
                if !ok { return false; }
                current = value;
            } else {
                json::format_string(next,key);
                next.push(':');
                next.append(pod.extra[start..reader.pos]);
                next.push(',');
            }
        }
        if !json::finish(reader) { return false; }
    }
    let generation = workload_ctx::deletion_generation(current);
    if generation == 0 { return false; }
    format(next,"\"_podGen\":",generation,"}");
    if next.len > 65535 { return false; }
    pod.extra = kboot_ddd::clip(next[..],65535);
    return true;
}

// The caller owns the write transaction and publishes events only after commit.
fn mark_pod_terminating(db: const kboot_orm::Db&, pod: workload_ctx::PodAggregate&,
                        now_ms: i64, rv: i64, events: kboot_ddd::EventCollector&,
                        corr: const kboot_ddd::CorrelationContext&, bump_generation: bool = false) -> kboot_ddd::DomainError {
    if pod.deletion_timestamp_ms > 0 { return kboot_ddd::ok_err(); }
    if bump_generation && !advance_deletion_generation(pod) {
        return kboot_ddd::err_infra("pod_generation","cannot persist deletion generation");
    }
    let err = workload_ctx::pod_request_delete(pod,now_ms,events,corr);
    if kboot_ddd::is_err(err) { return err; }
    let stmt, perr = kboot_orm::db_prepare(db,
        "UPDATE k3s_pods SET phase='Terminating',deletion_timestamp_ms=?,message=?,rv=?,version=?,updated_at_ms=?,template_extra=? WHERE id=? AND version=? AND deletion_timestamp_ms=0");
    if kboot_ddd::is_err(perr) { return perr; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_int(stmt,1,pod.deletion_timestamp_ms) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,2,pod.message[..]) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,3,rv) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,4,pod.meta.version) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,5,pod.meta.updated_at_ms) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,6,pod.extra[..]) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,7,pod.meta.id[..]) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,8,pod.meta.loaded_version) != 0 ||
       kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE {
        return kboot_ddd::err_infra("pod_delete","cannot mark pod for cleanup");
    }
    if kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_concurrency("pod modified concurrently during delete");
    }
    pod.rv = rv;
    record_pod_watch_ref(db, rv, "MODIFIED", pod.ns[..], pod.name[..], pod.meta.id[..], pod.labels_json[..]);
    let refresh = refresh_deployment_ready(db,pod);
    if kboot_ddd::is_err(refresh) { return refresh; }
    kboot_ddd::aggregate_mark_persisted(pod.meta);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Deployment Commands & Queries
// ---------------------------------------------------------------------------

fn hydrate_deployment(stmt: u64) -> workload_ctx::DeploymentAggregate {
    var id: u8[>..] = []; col_str(stmt, 0, id);
    var ns: u8[>..] = []; col_str(stmt, 1, ns);
    var nm: u8[>..] = []; col_str(stmt, 2, nm);
    let reps = kboot_orm::sqlite_col_int(stmt, 3);
    var img: u8[>..] = []; col_str(stmt, 4, img);
    var cmd: u8[>..] = []; col_str(stmt, 5, cmd);
    var args: u8[>..] = []; col_str(stmt, 6, args);
    var envj: u8[>..] = []; col_str(stmt, 7, envj);
    var cmr: u8[>..] = []; col_str(stmt, 8, cmr);
    var secr: u8[>..] = []; col_str(stmt, 9, secr);
    let cp = kboot_orm::sqlite_col_int(stmt, 10);
    var sk: u8[>..] = []; col_str(stmt, 11, sk);
    var sv: u8[>..] = []; col_str(stmt, 12, sv);
    let gen = kboot_orm::sqlite_col_int(stmt, 13);
    let ogen = kboot_orm::sqlite_col_int(stmt, 14);
    let rrep = kboot_orm::sqlite_col_int(stmt, 15);
    let ver = kboot_orm::sqlite_col_int(stmt, 16);
    let c_at = kboot_orm::sqlite_col_int(stmt, 17);
    let u_at = kboot_orm::sqlite_col_int(stmt, 18);
    var th: u8[>..] = []; col_str(stmt, 19, th);
    return workload_ctx::DeploymentAggregate {
        security: schema::read_security(stmt,20),
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        ns: kboot_ddd::clip(ns[..], 63),
        name: kboot_ddd::clip(nm[..], 253),
        replicas: reps,
        image: kboot_ddd::clip(img[..], 255),
        command: kboot_ddd::clip(cmd[..], 1023),
        args: kboot_ddd::clip(args[..], 4095),
        env_json: kboot_ddd::clip(envj[..], 1023),
        configmap_ref: kboot_ddd::clip(cmr[..], 63),
        secret_ref: kboot_ddd::clip(secr[..], 63),
        container_port: cp,
        selector_key: kboot_ddd::clip(sk[..], 63),
        selector_val: kboot_ddd::clip(sv[..], 63),
        generation: gen,
        observed_generation: ogen,
        ready_replicas: rrep,
        template_hash: kboot_ddd::clip(if th.len > 0 { th[..] } else { "v1" }, 31),
        extra: read_extra(stmt,25),
    };
}

let DEP_SELECT_COLS: const u8[:] = "SELECT id, namespace, name, replicas, image, command, args, env_json, configmap_ref, secret_ref, container_port, selector_key, selector_val, generation, observed_generation, ready_replicas, version, created_at_ms, updated_at_ms, template_hash, run_uid, run_gid, non_root, deny_escalation, read_only_root, template_extra FROM k3s_deployments";

@kboot_ddd::QueryHandlerSync("GetDeployment")
fn qry_get_deployment(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                      out: workload_ctx::DeploymentAggregate&) -> bool, kboot_ddd::DomainError {
    let sql = str(DEP_SELECT_COLS, " WHERE namespace = ? AND name = ?");
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false, kboot_ddd::ok_err();
    }
    out = hydrate_deployment(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("ListDeployments")
fn qry_list_deployments(db: const kboot_orm::Db&, ns: const u8[:],
                        out: workload_ctx::DeploymentAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql: u8[>..] = if ns.len > 0 {
        str(DEP_SELECT_COLS, " WHERE namespace = ? ORDER BY name ASC")
    } else {
        str(DEP_SELECT_COLS, " ORDER BY namespace ASC, name ASC")
    };
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if ns.len > 0 && kboot_orm::sqlite_bind_text(stmt,1,ns) != 0 {
        return kboot_ddd::err_infra("deployment_bind","cannot bind Deployment namespace");
    }
    loop {
        let rc = kboot_orm::sqlite_step(stmt);
        if rc == kboot_orm::SQLITE_DONE { break; }
        if rc != kboot_orm::SQLITE_ROW { return kboot_ddd::err_infra("deployment_list","cannot list Deployments"); }
        out.push(hydrate_deployment(stmt));
    }
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("CreateDeployment")
fn cmd_create_deployment(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         ns_name: const u8[:], name: const u8[:], replicas: i64,
                         image: const u8[:], command: const u8[:], args: const u8[:],
                         env_json: const u8[:], cm_ref: const u8[:], sec_ref: const u8[:],
                         container_port: i64, sel_key: const u8[:], sel_val: const u8[:],
                         security: const workload_ctx::PodSecurityPosture&,
                         corr: const kboot_ddd::CorrelationContext&,
                         out: workload_ctx::DeploymentAggregate&, extra: const u8[:] = "") -> kboot_ddd::DomainError {
    if extra.len > 65535 { return kboot_ddd::err_validation("spec", "deployment template exceeds 65535 byte limit"); }
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found_ns, nerr = qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !found_ns { return kboot_ddd::err_not_found("namespace", ns_name); }

    var existing = workload_ctx::DeploymentAggregate { .. };
    let dup, qerr = qry_get_deployment(db, ns_name, name, existing);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if dup { return kboot_ddd::err_conflict("deployment_exists", name); }

    let psa = workload_ctx::spec_pod_security(ns.psa_enforce[..],security);
    if !psa.satisfied { return kboot_ddd::err_forbidden(psa.reason[..]); }
    var events = kboot_ddd::EventCollector { .. };
    var dep, derr = workload_ctx::deployment_create(
        ns, name, replicas, image, command, args, env_json, cm_ref, sec_ref,
        container_port, sel_key, sel_val, events, corr,
    );
    if kboot_ddd::is_err(derr) { return derr; }

    dep.security = security;
    dep.extra = kboot_ddd::clip(extra,65535);
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_deployments (id, namespace, name, replicas, image, command, args, env_json, configmap_ref, secret_ref, container_port, selector_key, selector_val, generation, observed_generation, ready_replicas, rv, version, created_at_ms, updated_at_ms, run_uid, run_gid, non_root, deny_escalation, read_only_root, template_extra) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, dep.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, dep.ns[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, dep.name[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, dep.replicas);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, dep.image[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, dep.command[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, dep.args[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, dep.env_json[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 9, dep.configmap_ref[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 10, dep.secret_ref[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, dep.container_port);
    let _ = kboot_orm::sqlite_bind_text(stmt, 12, dep.selector_key[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 13, dep.selector_val[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 14, dep.generation);
    let _ = kboot_orm::sqlite_bind_int(stmt, 15, dep.observed_generation);
    let _ = kboot_orm::sqlite_bind_int(stmt, 16, dep.ready_replicas);
    let _ = kboot_orm::sqlite_bind_int(stmt, 17, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 18, dep.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 19, dep.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 20, dep.meta.updated_at_ms);
    schema::bind_security(stmt,21,security);
    let _ = kboot_orm::sqlite_bind_text(stmt,26,extra);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_conflict("deployment_exists", name);
    }
    committing = true;
    let ec = commit_uow(db, events, hub, "deployments", own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    save_deployment_revision(db, dep);
    out = dep;
    return kboot_ddd::ok_err();
}

fn save_deployment_revision(db: const kboot_orm::Db&, dep: const workload_ctx::DeploymentAggregate&) {
    // Store full template snapshot (command, env_json, extra) inside extra_json so rollback restores everything.
    var snap_ex: u8[>..] = [];
    snap_ex.append("{\"_revCmd\":"); json::format_string(snap_ex, dep.command[..]);
    snap_ex.append(",\"_revEnv\":"); json::format_string(snap_ex, dep.env_json[..]);
    snap_ex.append(",\"_revExtra\":"); json::format_string(snap_ex, dep.extra[..]);
    snap_ex.push('}');
    let st, pe = kboot_orm::db_prepare(db, "INSERT INTO k3s_deployment_revisions (id,namespace,name,revision,image,args,extra_json,replicas,created_at_ms) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(namespace,name,revision) DO UPDATE SET id=excluded.id, image=excluded.image, args=excluded.args, extra_json=excluded.extra_json, replicas=excluded.replicas, created_at_ms=excluded.created_at_ms");
    if kboot_ddd::is_err(pe) { return; }
    let rid = str(dep.meta.id[..], "-rev-", dep.generation);
    let _ = kboot_orm::sqlite_bind_text(st, 1, rid[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 2, dep.ns[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 3, dep.name[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 4, dep.generation);
    let _ = kboot_orm::sqlite_bind_text(st, 5, dep.image[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 6, dep.args[..]);
    let _ = kboot_orm::sqlite_bind_text(st, 7, snap_ex[..]);
    let _ = kboot_orm::sqlite_bind_int(st, 8, dep.replicas);
    let _ = kboot_orm::sqlite_bind_int(st, 9, dep.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    // Keep deployment revision history bounded (spec.revisionHistoryLimit, defaulting to 10).
    var rhl: i64 = 10;
    if dep.extra.len > 2 && find(dep.extra[..], "\"revisionHistoryLimit\"") >= 0 {
        var rn: json::Node[>..] = []; var rb: u8[>..] = [];
        let rr, re = json::parse(dep.extra[..], rn, rb);
        let rv_n, rv_ok = json::as_i64(if re.len == 0 && rr { json::member(rr, "revisionHistoryLimit") } else { null });
        if rv_ok && rv_n >= 0 { rhl = rv_n; }
    }
    let st_p, pe_p = kboot_orm::db_prepare(db, "DELETE FROM k3s_deployment_revisions WHERE namespace=? AND name=? AND revision <= ?");
    if !kboot_ddd::is_err(pe_p) && dep.generation > rhl {
        let _ = kboot_orm::sqlite_bind_text(st_p, 1, dep.ns[..]);
        let _ = kboot_orm::sqlite_bind_text(st_p, 2, dep.name[..]);
        let _ = kboot_orm::sqlite_bind_int(st_p, 3, dep.generation - rhl);
        let _ = kboot_orm::sqlite_step(st_p);
        kboot_orm::sqlite_finalize(st_p);
    } else if !kboot_ddd::is_err(pe_p) {
        kboot_orm::sqlite_finalize(st_p);
    }
}

fn qry_deployment_revisions_json(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:], out: u8[>..]&) -> kboot_ddd::DomainError {
    let st, pe = kboot_orm::db_prepare(db, "SELECT revision,image,args,replicas,created_at_ms FROM k3s_deployment_revisions WHERE namespace=? AND name=? ORDER BY revision ASC");
    if kboot_ddd::is_err(pe) { return pe; }
    defer kboot_orm::sqlite_finalize(st);
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, name);
    out.append("{\"apiVersion\":\"apps/v1\",\"kind\":\"DeploymentRevisionList\",\"items\":[");
    var first = true;
    var img: u8[>..] = []; var args: u8[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        if !first { out.push(','); }
        first = false;
        let rev = kboot_orm::sqlite_col_int(st, 0);
        img.clear(); args.clear();
        let _ = kboot_orm::sqlite_col_text(st, 1, img);
        let _ = kboot_orm::sqlite_col_text(st, 2, args);
        let reps = kboot_orm::sqlite_col_int(st, 3);
        format(out, "{\"revision\":", rev, ",\"replicas\":", reps, ",\"image\":");
        json::format_string(out, img[..]);
        out.append(",\"args\":");
        json::format_string(out, args[..]);
        out.push('}');
    }
    out.append("]}");
    return kboot_ddd::ok_err();
}

fn cmd_rollback_deployment(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                           ns: const u8[:], name: const u8[:], target_rev: i64,
                           corr: const kboot_ddd::CorrelationContext&,
                           dep_out: workload_ctx::DeploymentAggregate&) -> kboot_ddd::DomainError {
    let found, qe = qry_get_deployment(db, ns, name, dep_out);
    if kboot_ddd::is_err(qe) { return qe; }
    if !found { return kboot_ddd::err_not_found("deployment", name); }
    let sql = if target_rev > 0 {
        "SELECT image,args,extra_json FROM k3s_deployment_revisions WHERE namespace=? AND name=? AND revision=?"
    } else {
        "SELECT image,args,extra_json FROM k3s_deployment_revisions WHERE namespace=? AND name=? AND revision<? ORDER BY revision DESC LIMIT 1"
    };
    let st, pe = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(pe) { return pe; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, name);
    let _ = kboot_orm::sqlite_bind_int(st, 3, if target_rev > 0 { target_rev } else { dep_out.generation });
    var img: u8[>..] = []; var args: u8[>..] = []; var rev_ex: u8[>..] = [];
    let has_row = kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW;
    if has_row {
        let _ = kboot_orm::sqlite_col_text(st, 0, img);
        let _ = kboot_orm::sqlite_col_text(st, 1, args);
        let _ = kboot_orm::sqlite_col_text(st, 2, rev_ex);
    }
    kboot_orm::sqlite_finalize(st);
    if !has_row { return kboot_ddd::err_not_found("revision", name); }
    var r_cmd: u8[>..] = []; var r_env: u8[>..] = []; var r_extra: u8[>..] = [];
    if rev_ex.len > 2 && find(rev_ex[..], "\"_revCmd\"") >= 0 {
        var rn: json::Node[>..] = []; var rb: u8[>..] = [];
        let rr, re = json::parse(rev_ex[..], rn, rb);
        if re.len == 0 && rr {
            let cs, cok = json::as_string(json::member(rr, "_revCmd")); if cok { r_cmd.append(cs); }
            let es, eok = json::as_string(json::member(rr, "_revEnv")); if eok { r_env.append(es); }
            let xs, xok = json::as_string(json::member(rr, "_revExtra")); if xok { r_extra.append(xs); }
        }
    } else {
        r_cmd.append(dep_out.command[..]);
        r_env.append(dep_out.env_json[..]);
        r_extra.append(rev_ex[..]);
    }
    return cmd_change_deployment(db, hub, dep_out, dep_out.replicas, img[..], args[..], corr, true, r_cmd[..], r_env[..], r_extra[..], true);
}

@kboot_ddd::CommandHandlerSync("ChangeDeployment")
fn deployment_command_fits(size: i64) -> bool
    ensures bounded: !result || (size >= 0 && size <= 4095)
    ensures accepts: size < 0 || size > 4095 || result
{
    return size >= 0 && size <= 4095;
}

fn cmd_change_deployment(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         dep: workload_ctx::DeploymentAggregate&, replicas: i64, image: const u8[:],
                         args: const u8[:], corr: const kboot_ddd::CorrelationContext&,
                         force_rollout: bool = false,
                         command: const u8[:] = "", env_json: const u8[:] = "",
                         extra_json: const u8[:] = "", apply_tpl_fields: bool = false) -> kboot_ddd::DomainError {
    var next = dep;
    if apply_tpl_fields {
        if !deployment_command_fits(command.len) { return kboot_ddd::err_validation("command","command too long"); }
        next.command = kboot_ddd::clip(command, 4095);
        next.env_json = kboot_ddd::clip(env_json, 1023);
        if extra_json.len > 0 { next.extra = kboot_ddd::clip(extra_json, 65535); }
    }
    var events = kboot_ddd::EventCollector { .. };
    let change = workload_ctx::deployment_change(next,replicas,image,args,events,corr,force_rollout);
    if kboot_ddd::is_err(change) { return change; }
    let own_tx, begin = schema::tx_begin(db);
    if kboot_ddd::is_err(begin) { return begin; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    let rv, re = schema::next_rv(db);
    if kboot_ddd::is_err(re) { return re; }
    let stmt, pe = kboot_orm::db_prepare(db,
        "UPDATE k3s_deployments SET replicas=?,image=?,command=?,args=?,env_json=?,template_extra=?,generation=?,template_hash=?,rv=?,version=?,updated_at_ms=? WHERE id=? AND version=?");
    if kboot_ddd::is_err(pe) { return pe; }
    let saved = kboot_orm::sqlite_bind_int(stmt,1,next.replicas) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,2,next.image[..]) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,3,next.command[..]) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,4,next.args[..]) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,5,next.env_json[..]) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,6,next.extra[..]) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,7,next.generation) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,8,next.template_hash[..]) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,9,rv) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,10,next.meta.version) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,11,next.meta.updated_at_ms) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,12,dep.meta.id[..]) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,13,dep.meta.version) == 0 &&
                kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(stmt);
    if !saved { return kboot_ddd::err_infra("deployment_write","cannot update deployment"); }
    if kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_concurrency("deployment changed"); }
    record_deployment_watch_event(db, next, next.ready_replicas, next.observed_generation, next.meta.version, rv);
    committing = true;
    let ec = commit_uow(db,events,hub,"deployments",own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    kboot_ddd::aggregate_mark_persisted(next.meta);
    save_deployment_revision(db, next);
    dep = next;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("DeleteDeployment")
fn cmd_delete_deployment(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         ns: const u8[:], name: const u8[:], now_ms: i64,
                         corr: const kboot_ddd::CorrelationContext&, uid: const u8[:],
                         version: const u8[:], orphan: bool = false) -> kboot_ddd::DomainError {
    let own_tx, begin = schema::tx_begin(db);
    if kboot_ddd::is_err(begin) { return begin; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    var dep = workload_ctx::DeploymentAggregate { .. };
    let found, qerr = qry_get_deployment(db,ns,name,dep);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("deployment",name); }
    if (uid.len > 0 && uid != dep.meta.id[..]) || (version.len > 0 && version != str(dep.meta.version)[..]) {
        return kboot_ddd::err_conflict("preconditions","deployment changed");
    }
    let rv, re = schema::next_rv(db);
    if kboot_ddd::is_err(re) { return re; }
    var events = kboot_ddd::EventCollector { .. };
    if !orphan {
        var owned: workload_ctx::PodAggregate[>..] = [];
        let read = qry_list_pods_by_owner(db,dep.meta.id[..],owned);
        if kboot_ddd::is_err(read) { return read; }
        for i in owned.len {
            let err = mark_pod_terminating(db,owned[i],now_ms,rv,events,corr);
            if kboot_ddd::is_err(err) { return err; }
        }
    }
    let stmt, pe = kboot_orm::db_prepare(db,"DELETE FROM k3s_deployments WHERE id=?");
    if kboot_ddd::is_err(pe) { return pe; }
    let saved = kboot_orm::sqlite_bind_text(stmt,1,dep.meta.id[..]) == 0 &&
                kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(stmt);
    if !saved { return kboot_ddd::err_infra("deployment_delete","cannot delete deployment"); }
    if kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_concurrency("deployment changed"); }
    let st_rev, pe_rev = kboot_orm::db_prepare(db, "DELETE FROM k3s_deployment_revisions WHERE namespace=? AND name=?");
    if !kboot_ddd::is_err(pe_rev) {
        let _ = kboot_orm::sqlite_bind_text(st_rev, 1, ns);
        let _ = kboot_orm::sqlite_bind_text(st_rev, 2, name);
        let _ = kboot_orm::sqlite_step(st_rev);
        kboot_orm::sqlite_finalize(st_rev);
    }
    kboot_ddd::aggregate_touch(dep.meta);
    let _ = kboot_ddd::collector_record(events,"workload.deployment.deleted","Deployment",dep.meta,corr,"{}");
    committing = true;
    return commit_uow(db,events,hub,"deployments",own_tx);
}

// ---------------------------------------------------------------------------
// ConfigMap, Secret (Encrypted-at-Rest), Service, and Endpoints
// ---------------------------------------------------------------------------

@kboot_ddd::QueryHandlerSync("GetConfigMap")
fn qry_get_configmap(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                     out: config_ctx::ConfigMapAggregate&) -> bool, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, data_json, immutable, version, created_at_ms, updated_at_ms, rv FROM k3s_configmaps WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(err) { return false, err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,ns) != 0 || kboot_orm::sqlite_bind_text(stmt,2,name) != 0 {
        return false,kboot_ddd::err_infra("configmap_bind","cannot bind ConfigMap identity");
    }
    let rc = kboot_orm::sqlite_step(stmt);
    if rc == kboot_orm::SQLITE_DONE { return false,kboot_ddd::ok_err(); }
    if rc != kboot_orm::SQLITE_ROW { return false,kboot_ddd::err_infra("configmap_read","cannot read ConfigMap"); }
    var id: u8[>..] = []; col_str(stmt,0,id);
    var dj: u8[>..] = []; col_str(stmt,1,dj);
    if !config_ctx::valid_configmap_data(dj[..]) {
        return false,kboot_ddd::err_infra("configmap_data","invalid stored ConfigMap");
    }
    let stored = config_ctx::ConfigMapAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], kboot_orm::sqlite_col_int(stmt,3),
            kboot_orm::sqlite_col_int(stmt,4), kboot_orm::sqlite_col_int(stmt,5), 0),
        ns: kboot_ddd::clip(ns,63),
        name: kboot_ddd::clip(name,253),
        immutable: kboot_orm::sqlite_col_int(stmt,2) != 0,
        rv: kboot_orm::sqlite_col_int(stmt,6),
    };
    out = copy(stored);
    out.data_json.append(dj[..]);
    return true,kboot_ddd::ok_err();
}

// Rows in a list share one payload buffer. Filtering moves offsets with metadata.
struct ConfigMapRow {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "",
    name: u8[..253] = "",
    immutable: bool = false,
    rv: i64 = 0,
    start: i64 = 0,
    end: i64 = 0,
}

@kboot_ddd::QueryHandlerSync("ListConfigMaps")
fn qry_list_configmaps(db: const kboot_orm::Db&, ns: const u8[:],
                       out: ConfigMapRow[>..]&, payload: u8[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT id, namespace, name, data_json, immutable, version, created_at_ms, updated_at_ms, rv FROM k3s_configmaps WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, data_json, immutable, version, created_at_ms, updated_at_ms, rv FROM k3s_configmaps ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if ns.len > 0 && kboot_orm::sqlite_bind_text(stmt,1,ns) != 0 {
        return kboot_ddd::err_infra("configmap_bind","cannot bind ConfigMap namespace");
    }
    var id: u8[>..] = []; var nss: u8[>..] = [];
    var nm: u8[>..] = []; var dj: u8[>..] = [];
    loop {
        let rc = kboot_orm::sqlite_step(stmt);
        if rc == kboot_orm::SQLITE_DONE { break; }
        if rc != kboot_orm::SQLITE_ROW { return kboot_ddd::err_infra("configmap_list","cannot list ConfigMaps"); }
        col_str(stmt,0,id); col_str(stmt,1,nss); col_str(stmt,2,nm); col_str(stmt,3,dj);
        if !config_ctx::valid_configmap_data(dj[..]) {
            return kboot_ddd::err_infra("configmap_data","invalid stored ConfigMap");
        }
        let imm = kboot_orm::sqlite_col_int(stmt, 4) != 0;
        let ver = kboot_orm::sqlite_col_int(stmt, 5);
        let c_at = kboot_orm::sqlite_col_int(stmt, 6);
        let u_at = kboot_orm::sqlite_col_int(stmt, 7);
        let cm_rv = kboot_orm::sqlite_col_int(stmt, 8);
        let start = payload.len;
        payload.append(dj[..]);
        out.push(ConfigMapRow {
            meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
            ns: kboot_ddd::clip(nss[..], 63),
            name: kboot_ddd::clip(nm[..], 253),
            immutable: imm,
            rv: cm_rv,
            start: start, end: payload.len,
        });
    }
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("WriteConfigMap")
fn cmd_write_configmap(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        ns_name: const u8[:], name: const u8[:],
                        data_json: const u8[:], immutable: bool,
                        corr: const kboot_ddd::CorrelationContext&,
                        out: config_ctx::ConfigMapAggregate&, update: bool = false,
                        record_watch: bool = false) -> kboot_ddd::DomainError {
    var existing = config_ctx::ConfigMapAggregate { .. };
    let found, qerr = qry_get_configmap(db, ns_name, name, existing);
    if kboot_ddd::is_err(qerr) { return qerr; }

    if !update && found { return kboot_ddd::err_conflict("configmap_exists",name); }
    if update && !found { return kboot_ddd::err_not_found("configmap",name); }
    if update && (existing.meta.id[..] != out.meta.id[..] || existing.meta.version != out.meta.version) {
        return kboot_ddd::err_concurrency("ConfigMap changed during update");
    }
    var events = kboot_ddd::EventCollector { .. };
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }

    if found {
        let uerr = config_ctx::configmap_update(existing, data_json, immutable, events, corr);
        if kboot_ddd::is_err(uerr) { return uerr; }
        let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_configmaps SET data_json = ?, immutable = ?, rv = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ?");
        if kboot_ddd::is_err(perr) { return perr; }
        let _ = kboot_orm::sqlite_bind_text(stmt, 1, existing.data_json[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 2, if existing.immutable { 1 } else { 0 });
        let _ = kboot_orm::sqlite_bind_int(stmt, 3, rv);
        let _ = kboot_orm::sqlite_bind_int(stmt, 4, existing.meta.version);
        let _ = kboot_orm::sqlite_bind_int(stmt, 5, existing.meta.updated_at_ms);
        let _ = kboot_orm::sqlite_bind_text(stmt, 6, existing.meta.id[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 7, existing.meta.loaded_version);
        let rc = kboot_orm::sqlite_step(stmt);
        kboot_orm::sqlite_finalize(stmt);
        if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
            return kboot_ddd::err_concurrency("configmap modified concurrently");
        }
        kboot_ddd::aggregate_mark_persisted(existing.meta);
        existing.rv = rv;
        committing = true;
        let ec = commit_uow(db, events, hub, "configmaps", own_tx);
        if kboot_ddd::is_err(ec) { return ec; }
        out = copy(existing);
        return kboot_ddd::ok_err();
    }

    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found_ns, nerr = qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !found_ns { return kboot_ddd::err_not_found("namespace", ns_name); }

    let cm, cerr = config_ctx::configmap_create(ns, name, data_json, immutable, events, corr);
    if kboot_ddd::is_err(cerr) { return cerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_configmaps (id, namespace, name, data_json, immutable, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, cm.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, cm.ns[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, cm.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, cm.data_json[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, if cm.immutable { 1 } else { 0 });
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, cm.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, cm.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, cm.meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_conflict("configmap_exists", name);
    }
    if record_watch {
        var ts: u8[>..] = [];
        generic_store::format_ts(cm.meta.created_at_ms, ts);
        var wdoc: u8[>..] = [];
        wdoc.append("{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":");
        json::format_string(wdoc, cm.name[..]);
        wdoc.append(",\"namespace\":"); json::format_string(wdoc, cm.ns[..]);
        wdoc.append(",\"uid\":"); json::format_string(wdoc, cm.meta.id[..]);
        format(wdoc, ",\"resourceVersion\":\"", rv, "\",\"creationTimestamp\":\"", ts[..], "\"},\"immutable\":");
        wdoc.append(if cm.immutable { "true" } else { "false" });
        wdoc.append(",\"data\":"); wdoc.append(cm.data_json[..]);
        wdoc.push('}');
        generic_store::record_watch_event(db, rv, "core/v1/configmaps", ns_name, name, "ADDED", wdoc[..]);
    }
    committing = true;
    let ec = commit_uow(db, events, hub, "configmaps", own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    out = copy(cm);
    out.rv = rv;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("WriteSecret")
fn cmd_write_secret(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                    ns_name: const u8[:], name: const u8[:], secret_type: const u8[:],
                    body: const u8[:], corr: const kboot_ddd::CorrelationContext&,
                    out: config_ctx::SecretAggregate&, update: bool = false,
                    immutable: bool = false, data_changed: bool = true) -> kboot_ddd::DomainError {
    // Serialize key selection with rotation and namespace teardown.
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found_ns, nerr = qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !found_ns { return kboot_ddd::err_not_found("namespace", ns_name); }

    let keys, ke = kboot_orm::db_prepare(db,"SELECT enabled, primary_key_id, primary_key FROM k3s_enc_state WHERE id=1");
    if kboot_ddd::is_err(ke) { return ke; }
    if kboot_orm::sqlite_step(keys) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(keys);
        return kboot_ddd::err_infra("enc_state","missing encryption state");
    }
    let encrypt = kboot_orm::sqlite_col_int(keys,0) != 0;
    var kid: u8[>..] = []; var key: u8[>..] = [];
    col_str(keys,1,kid); col_str(keys,2,key);
    kboot_orm::sqlite_finalize(keys);
    var blob: u8[>..] = [];
    var dek: u8[>..] = [];
    if !secret_cipher::open_key(kid[..],key[..],dek) || (secret_cipher::external_keys() && (!encrypt || dek.len != 64)) {
        return kboot_ddd::err_infra("enc_state","invalid Secret key");
    }
    if encrypt {
        var aad: u8[>..] = [];
        let eff_type: const u8[:] = if secret_type.len > 0 { secret_type } else { "Opaque" };
        secret_cipher::build_secret_aad(ns_name, name, eff_type, aad);
        let err = if secret_cipher::use_aead_v2() {
            secret_cipher::encrypt_secret_v2(dek[..], kid[..], body, aad[..], blob, secret_cipher::MAX_SECRET_BYTES)
        } else {
            secret_cipher::encrypt_secret(dek[..], kid[..], body, blob, secret_cipher::MAX_SECRET_BYTES)
        };
        if kboot_ddd::is_err(err) { return err; }
    } else {
        if body.len > secret_cipher::MAX_SECRET_BYTES {
            return kboot_ddd::err_validation("secret", "secret payload exceeds 1 MiB limit");
        }
        kid.clear(); kid.append("plain");
        blob.append(secret_cipher::PLAIN_PREFIX); blob.append(body);
    }
    var events = kboot_ddd::EventCollector { .. };
    var sec = config_ctx::SecretAggregate { .. };
    if update { sec = out; }
    if !config_ctx::secret_labels_valid(out.labels_json[..]) {
        return kboot_ddd::err_validation("labels","invalid Secret labels");
    }
    sec.labels_json = out.labels_json;
    sec.annotations_json = if out.annotations_json.len >= 2 { out.annotations_json } else { "{}" };
    sec.finalizers_json = if out.finalizers_json.len >= 2 { out.finalizers_json } else { "[]" };
    sec.owner_refs_json = if out.owner_refs_json.len >= 2 { out.owner_refs_json } else { "[]" };
    sec.managed_fields_json = if out.managed_fields_json.len >= 2 { out.managed_fields_json } else { "[]" };
    let se = config_ctx::secret_write(ns,name,secret_type,blob[..],kid[..],encrypt,events,corr,sec,immutable,data_changed);
    if kboot_ddd::is_err(se) { return se; }
    let rv, re = schema::next_rv(db);
    if kboot_ddd::is_err(re) { return re; }
    let sql: const u8[:] = if update {
        "UPDATE k3s_secrets SET encrypted_blob=?5,key_id=?6,rv=?7,version=?8,updated_at_ms=?10,immutable=?11,labels_json=?12,annotations_json=?13,finalizers_json=?14,owner_refs_json=?15,managed_fields_json=?16 WHERE id=?1 AND namespace=?2 AND name=?3 AND secret_type=?4 AND version=?9"
    } else {
        "INSERT INTO k3s_secrets (id,namespace,name,secret_type,encrypted_blob,key_id,rv,version,created_at_ms,updated_at_ms,immutable,labels_json,annotations_json,finalizers_json,owner_refs_json,managed_fields_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(namespace,name) DO NOTHING"
    };
    let stmt, pe = kboot_orm::db_prepare(db,sql);
    if kboot_ddd::is_err(pe) { return pe; }
    let saved = kboot_orm::sqlite_bind_text(stmt,1,sec.meta.id[..]) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,2,ns_name) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,3,name) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,4,sec.secret_type[..]) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,5,blob[..]) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,6,kid[..]) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,7,rv) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,8,sec.meta.version) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,9,if update { out.meta.version } else { sec.meta.created_at_ms }) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,10,sec.meta.updated_at_ms) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,11,if sec.immutable { 1 } else { 0 }) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,12,sec.labels_json[..]) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,13,sec.annotations_json[..]) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,14,sec.finalizers_json[..]) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,15,sec.owner_refs_json[..]) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,16,sec.managed_fields_json[..]) == 0 &&
                kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(stmt);
    if !saved { return kboot_ddd::err_infra("secret_write","failed saving Secret"); }
    if kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_conflict("secret",name); }
    sec.rv = rv;
    record_secret_watch_ref(db, rv, if update { "MODIFIED" } else { "ADDED" }, ns_name, name, sec.meta.id[..], sec.secret_type[..], sec.labels_json[..]);
    committing = true;
    let ec = commit_uow(db,events,hub,"secrets",own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    kboot_ddd::aggregate_mark_persisted(sec.meta);
    out = sec;
    return kboot_ddd::ok_err();
}

// Read each envelope and both active keys from the same SQLite snapshot.
let SECRET_SELECT: const u8[:] = "SELECT s.id,s.namespace,s.name,s.secret_type,s.encrypted_blob,s.key_id,s.version,s.created_at_ms,s.updated_at_ms,k.enabled,k.primary_key_id,k.primary_key,k.prev_key_id,k.prev_key,s.immutable,s.labels_json,s.annotations_json,s.finalizers_json,s.owner_refs_json,s.managed_fields_json,s.rv FROM k3s_secrets s LEFT JOIN k3s_enc_state k ON k.id=1 ";

fn secret_row(stmt: u64, meta_out: config_ctx::SecretAggregate&, plaintext_out: u8[>..]&) -> kboot_ddd::DomainError {
    var id: u8[>..] = []; col_str(stmt, 0, id);
    var nss: u8[>..] = []; col_str(stmt, 1, nss);
    var nm: u8[>..] = []; col_str(stmt, 2, nm);
    var st: u8[>..] = []; col_str(stmt, 3, st);
    var blob: u8[>..] = []; col_str(stmt, 4, blob);
    var kid: u8[>..] = []; col_str(stmt, 5, kid);
    let ver = kboot_orm::sqlite_col_int(stmt, 6);
    let c_at = kboot_orm::sqlite_col_int(stmt, 7);
    let u_at = kboot_orm::sqlite_col_int(stmt, 8);
    var pkid: u8[>..] = []; var pk: u8[>..] = []; var prev_id: u8[>..] = []; var prev: u8[>..] = [];
    col_str(stmt,10,pkid); col_str(stmt,11,pk); col_str(stmt,12,prev_id); col_str(stmt,13,prev);
    let encrypted = kboot_orm::sqlite_col_int(stmt,9) != 0;
    var primary: u8[>..] = []; var previous: u8[>..] = [];
    if !secret_cipher::open_key(pkid[..],pk[..],primary) ||
       !secret_cipher::open_key(prev_id[..],prev[..],previous) ||
       (secret_cipher::external_keys() && !encrypted) || primary.len < 16 || encrypted == starts_with(blob[..],secret_cipher::PLAIN_PREFIX) {
        return kboot_ddd::err_infra("enc_state","inconsistent Secret encryption state");
    }
    var aad: u8[>..] = [];
    secret_cipher::build_secret_aad(nss[..], nm[..], st[..], aad);
    let derr = secret_cipher::decrypt_secret_with_fallback(primary[..],pkid[..],previous[..],prev_id[..],blob[..],plaintext_out,aad[..]);
    if kboot_ddd::is_err(derr) { return derr; }
    var labels: u8[>..] = []; col_str(stmt,15,labels);
    if !config_ctx::secret_labels_valid(labels[..]) {
        return kboot_ddd::err_infra("secret_labels","invalid stored Secret labels");
    }
    var ann: u8[>..] = []; col_str(stmt,16,ann);
    var fin: u8[>..] = []; col_str(stmt,17,fin);
    var own: u8[>..] = []; col_str(stmt,18,own);
    var mfj: u8[>..] = []; col_str(stmt,19,mfj);
    let srv = kboot_orm::sqlite_col_int(stmt,20);
    meta_out = config_ctx::SecretAggregate {
        labels_json: kboot_ddd::clip(labels[..],511),
        annotations_json: kboot_ddd::clip(if ann.len >= 2 { ann[..] } else { "{}" }, 4095),
        finalizers_json: kboot_ddd::clip(if fin.len >= 2 { fin[..] } else { "[]" }, 511),
        owner_refs_json: kboot_ddd::clip(if own.len >= 2 { own[..] } else { "[]" }, 2047),
        managed_fields_json: kboot_ddd::clip(if mfj.len >= 2 { mfj[..] } else { "[]" }, 4095),
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        ns: kboot_ddd::clip(nss[..], 63),
        name: kboot_ddd::clip(nm[..], 253),
        secret_type: kboot_ddd::clip(st[..], 127),
        encrypted_blob: kboot_ddd::clip(blob[..], 255),
        key_id: kboot_ddd::clip(kid[..], 31),
        rv: srv,
        immutable: kboot_orm::sqlite_col_int(stmt, 14) != 0,
    };
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("GetSecretDecrypted")
fn qry_get_secret_decrypted(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                            meta_out: config_ctx::SecretAggregate&, plaintext_out: u8[>..]&) -> bool, kboot_ddd::DomainError {
    let sql = str(SECRET_SELECT,"WHERE s.namespace=? AND s.name=?");
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return false,err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,ns) != 0 || kboot_orm::sqlite_bind_text(stmt,2,name) != 0 {
        return false,kboot_ddd::err_infra("secret_bind","cannot bind Secret identity");
    }
    let rc = kboot_orm::sqlite_step(stmt);
    if rc == kboot_orm::SQLITE_DONE { return false,kboot_ddd::ok_err(); }
    if rc != kboot_orm::SQLITE_ROW { return false,kboot_ddd::err_infra("secret_read","cannot read Secret"); }
    let failure = secret_row(stmt,meta_out,plaintext_out);
    return !kboot_ddd::is_err(failure),failure;
}

fn is_valid_env_name(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for c in s {
        if c < 32 || c > 126 || c == '=' { return false; }
    }
    return true;
}

fn secret_plain_is_b64(plain: const u8[:]) -> bool {
    return find(plain, "\"__k3s_b64__\":\"1\"") >= 0;
}

fn decode_secret_map_value(is_b64: bool, raw_val: const u8[:], out: u8[>..]&) -> bool {
    if is_b64 {
        var tmp: u8[>..] = [];
        if !base64::decode(tmp, raw_val) { return false; }
        out.append(tmp[..]);
        return true;
    }
    out.append(raw_val);
    return true;
}

fn append_prefixed_kv(data_json: const u8[:], pfx: const u8[:], out: u8[>..]&, first: bool&, is_b64: bool = false) {
    if data_json.len < 2 { return; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(data_json, nodes, buf);
    if err.len > 0 || !root { return; }
    var cur .= root.first;
    while cur {
        if cur.key == "__k3s_b64__" || starts_with(cur.key, "__k3s_bin__:") { cur .= cur.next; continue; }
        let v, ok = json::as_string(cur);
        if ok && cur.key.len > 0 {
            var fk: u8[>..] = [];
            if pfx.len > 0 { fk.append(pfx); }
            fk.append(cur.key);
            if is_valid_env_name(fk[..]) {
                var dec: u8[>..] = [];
                if !decode_secret_map_value(is_b64, v, dec) { cur .= cur.next; continue; }
                if !first { out.push(','); }
                first = false;
                json::format_string(out, fk[..]);
                out.push(':');
                json::format_string(out, dec[..]);
            }
        }
        cur .= cur.next;
    }
}

fn mounts_volume(container: json::Node?, volume: const u8[:]) -> bool {
    let mounts = json::member(container,"volumeMounts");
    if !mounts { return false; }
    var m .= mounts.first;
    while m {
        if pod_wire::field(m,"name") == volume { return true; }
        m .= m.next;
    }
    return false;
}

fn group_mounts_volume(group: json::Node?, volume: const u8[:]) -> bool {
    if !group { return false; }
    var c .= group.first;
    while c {
        if mounts_volume(c,volume) { return true; }
        c .= c.next;
    }
    return false;
}

fn mounted_source(extra: json::Node?, volume: const u8[:], kind: const u8[:], object_name: const u8[:]) -> json::Node? {
    if !extra || volume.len == 0 || object_name.len == 0 || (kind != "configMap" && kind != "secret" && kind != "clusterTrustBundle") ||
       !(mounts_volume(extra,volume) || group_mounts_volume(json::member(extra,"sidecars"),volume) ||
          group_mounts_volume(json::member(extra,"initContainers"),volume)) { return null; }
    let volumes = json::member(extra,"volumes");
    if !volumes { return null; }
    var v .= volumes.first;
    while v {
        if pod_wire::field(v,"name") == volume {
            let direct = json::member(v,kind);
            if kind != "clusterTrustBundle" && direct && pod_wire::field(direct,if kind == "secret" { "secretName" } else { "name" }) == object_name {
                return direct;
            }
            let sources = json::member(json::member(v,"projected"),"sources");
            if !sources { return null; }
            var entry .= sources.first;
            while entry {
                let source = json::member(entry,kind);
                if source && pod_wire::field(source,if kind == "clusterTrustBundle" { "path" } else { "name" }) == object_name { return source; }
                entry .= entry.next;
            }
            return null;
        }
        v .= v.next;
    }
    return null;
}

fn projected_key(items: json::Node?, key: const u8[:]) -> bool {
    if !items { return true; }
    var item .= items.first;
    while item {
        if pod_wire::field(item,"key") == key { return true; }
        item .= item.next;
    }
    return false;
}

fn live_source_reader(db: const kboot_orm::Db&, node: const u8[:], node_uid: const u8[:]) -> bool {
    var worker = cluster_ctx::NodeAggregate { .. };
    let found, err = qry_get_node(db,node,worker);
    if kboot_ddd::is_err(err) { return false; }
    return cluster_ctx::may_read_pod_source(found,worker.meta.id[..] == node_uid,worker.ready,
        worker.lease_expires_at_ms,kboot_ddd::now_ms());
}

// Resolve the persisted volume and its keys in the same read transaction as
// the assignment. Never use a caller-supplied key list or expose the object metadata.
fn qry_volume_source(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                     uid: const u8[:], node: const u8[:], node_uid: const u8[:], version: i64,
                     volume: const u8[:], kind: const u8[:], object_name: const u8[:],
                     out: u8[>..]&, missing: bool&) -> bool {
    missing = false;
    if node_uid.len == 0 || node.len == 0 || kboot_ddd::is_err(kboot_orm::db_exec(db,"BEGIN;")) { return false; }
    defer { let _ = kboot_orm::db_rollback(db); }
    if !live_source_reader(db,node,node_uid) { return false; }
    var pod = workload_ctx::PodAggregate { .. };
    let found, err = qry_get_pod(db,ns,name,pod);
    if !found || kboot_ddd::is_err(err) { return false; }
    var space = cluster_ctx::NamespaceAggregate { .. };
    let active, nerr = qry_get_namespace(db,ns,space);
    if kboot_ddd::is_err(nerr) { return false; }
    var xn: json::Node[>..] = []; var xb: u8[>..] = [];
    let xr, xe = json::parse(pod.extra[..],xn,xb);
    if xe.len > 0 || !xr { return false; }
    let source = mounted_source(xr,volume,kind,object_name);
    if !workload_ctx::may_project_volume(matches_pod_assignment(pod,uid,node,version,node_uid),
        active && space.phase[..] == "Active",pod.phase[..] == "Scheduled",pod.phase[..] == "Running",
        pod.deletion_timestamp_ms != 0,source != null) { return false; }
    if kind == "clusterTrustBundle" {
        var pem: u8[>..] = [];
        if !resolve_trust_bundle(db,source,pem) { return false; }
        out.append("{\"data\":{"); json::format_string(out,object_name); out.push(':');
        json::format_string(out,pem[..]); out.append("}}");
        return true;
    }
    var plain: u8[>..] = [];
    if kind == "secret" {
        var sec = config_ctx::SecretAggregate { .. };
        let ok, serr = qry_get_secret_decrypted(db,ns,object_name,sec,plain);
        if kboot_ddd::is_err(serr) { return false; }
        if !ok { missing = true; return false; }
    } else {
        var cm = config_ctx::ConfigMapAggregate { .. };
        let ok, cerr = qry_get_configmap(db,ns,object_name,cm);
        if kboot_ddd::is_err(cerr) { return false; }
        if !ok { missing = true; return false; }
        plain.append(cm.data_json[..]);
    }
    var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
    let data, de = json::parse(plain[..],dn,dbuf);
    if de.len > 0 || !data { return false; }
    let items = json::member(source,"items");
    let sec_b64 = kind == "secret" && secret_plain_is_b64(plain[..]);
    out.append("{\"data\":{");
    var first = true;
    var kv .= data.first;
    while kv {
        if kind == "secret" && kv.key == "__k3s_b64__" { kv .= kv.next; continue; }
        let logical_k: const u8[:] = if kind != "secret" && starts_with(kv.key, "__k3s_bin__:") { kv.key[12..] } else { kv.key };
        if projected_key(items,logical_k) {
            let value, ok = json::as_string(kv);
            if !ok { return false; }
            if !first { out.push(','); }
            first = false;
            json::format_string(out,kv.key);
            out.push(':');
            if kind == "secret" {
                if sec_b64 {
                    json::format_string(out,value);
                } else {
                    var encoded: u8[>..] = [];
                    base64::encode(encoded,value);
                    json::format_string(out,encoded[..]);
                }
            } else { json::format_string(out,value); }
        }
        kv .= kv.next;
    }
    out.append("}}");
    return true;
}

// Resolve only references stored on the assigned Pod, in a single read snapshot.
fn qry_pod_environment(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                       uid: const u8[:], node: const u8[:], version: i64,
                       cm_env: u8[>..]&, sec_env: u8[>..]&, node_uid: const u8[:]) -> bool {
    if node_uid.len == 0 || node.len == 0 || kboot_ddd::is_err(kboot_orm::db_exec(db,"BEGIN;")) { return false; }
    defer { let _ = kboot_orm::db_rollback(db); }
    if !live_source_reader(db,node,node_uid) { return false; }
    var pod = workload_ctx::PodAggregate { .. };
    let found, err = qry_get_pod(db,ns,name,pod);
    let has_keyref = find(pod.env_json[..], "KeyRef") >= 0;
    let has_envfrom = find(pod.extra[..], "\"envFrom\"") >= 0;
    if !found || kboot_ddd::is_err(err) || !matches_pod_assignment(pod,uid,node,version,node_uid) ||
       pod.phase[..] != "Scheduled" || pod.deletion_timestamp_ms > 0 ||
       (pod.configmap_ref.len == 0 && pod.secret_ref.len == 0 && !has_keyref && !has_envfrom) { return false; }
    var space = cluster_ctx::NamespaceAggregate { .. };
    let active, nerr = qry_get_namespace(db,ns,space);
    if !active || kboot_ddd::is_err(nerr) || space.phase[..] != "Active" { return false; }
    var cm_out: u8[>..] = []; cm_out.push('{'); var cm_first = true;
    var sec_out: u8[>..] = []; sec_out.push('{'); var sec_first = true;
    if !has_envfrom {
        if pod.configmap_ref.len > 0 {
            var cm = config_ctx::ConfigMapAggregate { .. };
            let ok, cerr = qry_get_configmap(db, pod.ns[..], pod.configmap_ref[..], cm);
            if kboot_ddd::is_err(cerr) || !ok { return false; }
            append_prefixed_kv(cm.data_json[..], "", cm_out, cm_first);
        }
        if pod.secret_ref.len > 0 {
            var sec = config_ctx::SecretAggregate { .. };
            var plain: u8[>..] = [];
            let ok, serr = qry_get_secret_decrypted(db, pod.ns[..], pod.secret_ref[..], sec, plain);
            if kboot_ddd::is_err(serr) || !ok { return false; }
            append_prefixed_kv(plain[..], "", sec_out, sec_first, secret_plain_is_b64(plain[..]));
        }
    } else {
        var xn: json::Node[>..] = []; var xb: u8[>..] = [];
        let xr, xpe = json::parse(pod.extra[..], xn, xb);
        if xpe.len == 0 && xr {
            // Collect envFrom from main container, sidecars, and initContainers.
            var ef_lists: json::Node?[16] = [null; 16];
            var ef_cnt: i64 = 0;
            let efl0 = json::member(xr, "envFrom");
            if efl0 && ef_cnt < 16 { ef_lists[ef_cnt] .= efl0; ef_cnt += 1; }
            let sub_ks = ["sidecars", "initContainers"];
            for sk in sub_ks {
                let sl = json::member(xr, sk);
                if sl {
                    var sc .= sl.first;
                    while sc && ef_cnt < 16 {
                        let sef = json::member(sc, "envFrom");
                        if sef { ef_lists[ef_cnt] .= sef; ef_cnt += 1; }
                        sc .= sc.next;
                    }
                }
            }
            for efi in ef_cnt {
                let efl = ef_lists[efi];
                if !efl { continue; }
                var ef .= efl.first;
                while ef {
                    let pfx, _ = json::as_string(json::member(ef, "prefix"));
                    let cmr = json::member(ef, "configMapRef");
                    let scr = json::member(ef, "secretRef");
                    if cmr {
                        let rnm, _ = json::as_string(json::member(cmr, "name"));
                        let opt, _ = json::as_bool(json::member(cmr, "optional"));
                        var cm = config_ctx::ConfigMapAggregate { .. };
                        let ok, cerr = qry_get_configmap(db, pod.ns[..], rnm, cm);
                        if kboot_ddd::is_err(cerr) || (!ok && !opt) { return false; }
                        if ok { append_prefixed_kv(cm.data_json[..], pfx, cm_out, cm_first); }
                    } else if scr {
                        let rnm, _ = json::as_string(json::member(scr, "name"));
                        let opt, _ = json::as_bool(json::member(scr, "optional"));
                        var sec = config_ctx::SecretAggregate { .. };
                        var plain: u8[>..] = [];
                        let ok, serr = qry_get_secret_decrypted(db, pod.ns[..], rnm, sec, plain);
                        if kboot_ddd::is_err(serr) || (!ok && !opt) { return false; }
                        if ok { append_prefixed_kv(plain[..], pfx, sec_out, sec_first, secret_plain_is_b64(plain[..])); }
                    }
                    ef .= ef.next;
                }
            }
        }
    }
    if has_keyref {
        var en: json::Node[>..] = []; var eb: u8[>..] = [];
        let er, epe = json::parse(pod.env_json[..], en, eb);
        if epe.len == 0 && er {
            var ev .= er.first;
            while ev {
                let cmref = json::member(ev, "configMapKeyRef");
                let secref = json::member(ev, "secretKeyRef");
                if cmref {
                    let rnm, _ = json::as_string(json::member(cmref, "name"));
                    let rkey, _ = json::as_string(json::member(cmref, "key"));
                    let opt, _ = json::as_bool(json::member(cmref, "optional"));
                    var cm = config_ctx::ConfigMapAggregate { .. };
                    let ok, cerr = qry_get_configmap(db, pod.ns[..], rnm, cm);
                    if kboot_ddd::is_err(cerr) || (!ok && !opt) { return false; }
                    if ok {
                        var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
                        let dr, dpe = json::parse(cm.data_json[..], dn, dbuf);
                        var vok = false;
                        if dpe.len == 0 && dr {
                            let sv, sok = json::as_string(json::member(dr, rkey));
                            vok = sok;
                            if sok {
                                if !cm_first { cm_out.push(','); }
                                cm_first = false;
                                json::format_string(cm_out, ev.key); cm_out.push(':'); json::format_string(cm_out, sv);
                            }
                        }
                        if !vok && !opt { return false; }
                    }
                } else if secref {
                    let rnm, _ = json::as_string(json::member(secref, "name"));
                    let rkey, _ = json::as_string(json::member(secref, "key"));
                    let opt, _ = json::as_bool(json::member(secref, "optional"));
                    var sec = config_ctx::SecretAggregate { .. };
                    var plain: u8[>..] = [];
                    let ok, serr = qry_get_secret_decrypted(db, pod.ns[..], rnm, sec, plain);
                    if kboot_ddd::is_err(serr) || (!ok && !opt) { return false; }
                    if ok {
                        var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
                        let dr, dpe = json::parse(plain[..], dn, dbuf);
                        var vok = false;
                        if dpe.len == 0 && dr {
                            let sv, sok = json::as_string(json::member(dr, rkey));
                            var dec_sv: u8[>..] = [];
                            vok = sok && decode_secret_map_value(secret_plain_is_b64(plain[..]), sv, dec_sv);
                            if vok {
                                if !sec_first { sec_out.push(','); }
                                sec_first = false;
                                json::format_string(sec_out, ev.key); sec_out.push(':'); json::format_string(sec_out, dec_sv[..]);
                            }
                        }
                        if !vok && !opt { return false; }
                    }
                }
                ev .= ev.next;
            }
        }
    }
    cm_out.push('}'); sec_out.push('}');
    cm_env.append(cm_out[..]);
    sec_env.append(sec_out[..]);
    return true;
}

struct SecretView {
    secret: config_ctx::SecretAggregate = config_ctx::SecretAggregate { .. },
    start: i64 = 0,
    end: i64 = 0,
}

@kboot_ddd::QueryHandlerSync("ListSecrets")
fn qry_list_secrets(db: const kboot_orm::Db&, ns: const u8[:], out: SecretView[>..]&, payload: u8[>..]&) -> kboot_ddd::DomainError {
    let sql = str(SECRET_SELECT,if ns.len > 0 { "WHERE s.namespace=? ORDER BY s.name" } else { "ORDER BY s.namespace,s.name" });
    let stmt, err = kboot_orm::db_prepare(db,sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if ns.len > 0 && kboot_orm::sqlite_bind_text(stmt,1,ns) != 0 {
        return kboot_ddd::err_infra("secret_bind","cannot bind Secret namespace");
    }
    out.clear();
    payload.clear();
    loop {
        let rc = kboot_orm::sqlite_step(stmt);
        if rc == kboot_orm::SQLITE_DONE { break; }
        if rc != kboot_orm::SQLITE_ROW { return kboot_ddd::err_infra("secret_list","cannot list Secrets"); }
        var row = SecretView { .. };
        var pt: u8[>..] = [];
        let failure = secret_row(stmt,row.secret,pt);
        if kboot_ddd::is_err(failure) { return failure; }
        if pt.len > secret_cipher::MAX_SECRET_BYTES { return kboot_ddd::err_infra("secret_size","invalid stored Secret size"); }
        row.start = payload.len;
        payload.append(pt[..]);
        row.end = payload.len;
        out.push(row);
    }
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Service & Endpoints Commands & Queries
// ---------------------------------------------------------------------------

// The caller owns a BEGIN IMMEDIATE transaction. Read each sorted index
// once. A failed read cannot authorize allocation from a partial result.
fn first_free(db: const kboot_orm::Db&, sql: const u8[:], low: i64, high: i64) -> i64, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db,sql);
    if kboot_ddd::is_err(err) { return 0,err; }
    defer kboot_orm::sqlite_finalize(stmt);
    var candidate = low;
    while candidate <= high {
        let rc = kboot_orm::sqlite_step(stmt);
        if rc == kboot_orm::SQLITE_DONE { return candidate,kboot_ddd::ok_err(); }
        if rc != kboot_orm::SQLITE_ROW { return 0,kboot_ddd::err_infra("service_pool","cannot read reservations"); }
        let used = kboot_orm::sqlite_col_int(stmt,0);
        if used > candidate { return candidate,kboot_ddd::ok_err(); }
        if used == candidate { candidate += 1; }
    }
    return 0,kboot_ddd::ok_err();
}

fn reserve_ports(db: const kboot_orm::Db&, svc: config_ctx::ServiceAggregate&, requested: i64) -> kboot_ddd::DomainError {
    if svc.service_type[..] == "ClusterIP" || svc.service_type[..] == "ExternalName" {
        if requested != 0 { return kboot_ddd::err_validation("nodePort","ClusterIP cannot reserve a node port"); }
        return kboot_ddd::ok_err();
    }
    if requested != 0 && (requested < 30000 || requested > 32767) {
        return kboot_ddd::err_validation("nodePort","nodePort must be in 30000..32767");
    }
    var chosen = requested;
    if chosen == 0 {
        let free, err = first_free(db,"SELECT listen_port FROM k3s_listeners WHERE listen_port BETWEEN 30000 AND 32767 UNION SELECT port AS listen_port FROM k3s_services WHERE service_type='LoadBalancer' AND port BETWEEN 30000 AND 32767 ORDER BY listen_port",30000,32767);
        if kboot_ddd::is_err(err) { return err; }
        if free == 0 { return kboot_ddd::err_infra("service_pool","Service allocation pool exhausted"); }
        chosen = free;
    }
    // A LoadBalancer frontend inside the NodePort pool binds the same host
    // socket. Preserve shared service ports outside the pool.
    let lb = config_ctx::pool_frontend(svc.service_type[..] == "LoadBalancer", svc.port, chosen);
    let stmt, err = kboot_orm::db_prepare(db,"SELECT 1 FROM k3s_listeners WHERE listen_port IN (?,?) UNION ALL SELECT 1 FROM k3s_services WHERE service_type='LoadBalancer' AND port IN (?,?) LIMIT 1");
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_int(stmt,1,chosen) != 0 || kboot_orm::sqlite_bind_int(stmt,2,lb) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,3,chosen) != 0 || kboot_orm::sqlite_bind_int(stmt,4,lb) != 0 {
        return kboot_ddd::err_infra("service_ports","cannot check Service ports");
    }
    let rc = kboot_orm::sqlite_step(stmt);
    if rc == kboot_orm::SQLITE_ROW { return kboot_ddd::err_conflict("port_allocated","listener port already allocated"); }
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("service_ports","cannot read Service ports"); }
    svc.node_port = chosen;
    return kboot_ddd::ok_err();
}

fn read_service(stmt: u64, out: config_ctx::ServiceAggregate&) -> kboot_ddd::DomainError {
    var id: u8[>..] = []; col_str(stmt, 0, id);
    var nss: u8[>..] = []; col_str(stmt, 1, nss);
    var nm: u8[>..] = []; col_str(stmt, 2, nm);
    var st: u8[>..] = []; col_str(stmt, 3, st);
    var cip: u8[>..] = [];
    let cslot = kboot_orm::sqlite_col_int(stmt,4);
    if cslot == -1 {
        if st[..] != "ExternalName" { cip.append("None"); }
    } else if !config_ctx::cluster_ip_for_slot(cslot,cip) {
        return kboot_ddd::err_infra("service_slot","invalid Service slot");
    }
    let p = kboot_orm::sqlite_col_int(stmt, 5);
    let tp = kboot_orm::sqlite_col_int(stmt, 6);
    let np = kboot_orm::sqlite_col_int(stmt, 7);
    var pn: u8[>..] = []; col_str(stmt, 8, pn);
    var sk: u8[>..] = []; col_str(stmt, 9, sk);
    var sv: u8[>..] = []; col_str(stmt, 10, sv);
    let ver = kboot_orm::sqlite_col_int(stmt, 11);
    let c_at = kboot_orm::sqlite_col_int(stmt, 12);
    let u_at = kboot_orm::sqlite_col_int(stmt, 13);
    var etp: u8[>..] = []; col_str(stmt, 17, etp);
    var eips: u8[>..] = []; col_str(stmt, 18, eips);
    var itp: u8[>..] = []; col_str(stmt, 19, itp);
    var lbsr: u8[>..] = []; col_str(stmt, 20, lbsr);
    var ifp: u8[>..] = []; col_str(stmt, 21, ifp);
    var ifam: u8[>..] = []; col_str(stmt, 22, ifam);
    var cip6: u8[>..] = []; col_str(stmt, 23, cip6);
    out = config_ctx::ServiceAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        labels_json: kboot_ddd::clip(read_metadata(stmt,14)[..],511),
        annotations_json: kboot_ddd::clip(read_metadata(stmt,15)[..],4095),
        ns: kboot_ddd::clip(nss[..], 63),
        name: kboot_ddd::clip(nm[..], 63),
        service_type: kboot_ddd::clip(st[..], 31),
        cluster_ip: kboot_ddd::clip(cip[..], 31),
        port: p,
        target_port: tp,
        node_port: np,
        port_name: kboot_ddd::clip(pn[..], 31),
        ports_json: kboot_ddd::clip(read_metadata(stmt,16)[..],2047),
        selector_key: kboot_ddd::clip(sk[..], 63),
        selector_val: kboot_ddd::clip(sv[..], 63),
        external_traffic_policy: kboot_ddd::clip(if etp.len > 0 { etp[..] } else { "Cluster" }, 15),
        external_ips: kboot_ddd::clip(eips[..], 255),
        internal_traffic_policy: kboot_ddd::clip(if itp.len > 0 { itp[..] } else { "Cluster" }, 15),
        lb_source_ranges_json: kboot_ddd::clip(if lbsr.len >= 2 { lbsr[..] } else { "[]" }, 511),
        ip_family_policy: kboot_ddd::clip(if ifp.len > 0 { ifp[..] } else { "SingleStack" }, 31),
        ip_families_json: kboot_ddd::clip(if ifam.len >= 2 { ifam[..] } else { "[\"IPv4\"]" }, 63),
        cluster_ip6: kboot_ddd::clip(cip6[..], 63),
    };
    return kboot_ddd::ok_err();
}

// Compute node-aware LoadBalancer ingress IPs (`Local` -> Ready nodes hosting Ready endpoints; `Cluster` -> all Ready nodes).
fn qry_service_lb_ips(db: const kboot_orm::Db&, svc: const config_ctx::ServiceAggregate&, out_ips: u8[..63][>..]&) {
    out_ips.clear();
    if svc.service_type[..] != "LoadBalancer" { return; }
    if svc.external_traffic_policy[..] == "Local" {
        let lb_sql: const u8[:] = if db.driver[..] == "postgres" {
            "SELECT DISTINCT CASE WHEN n.external_ip != '' THEN n.external_ip ELSE n.internal_ip END FROM k3s_pods p JOIN k3s_nodes n ON n.name=p.node_name WHERE p.namespace=? AND p.phase='Running' AND p.deletion_timestamp_ms=0 AND n.ready=1 AND (p.labels_json::jsonb ->> ?)=? ORDER BY n.name ASC"
        } else {
            "SELECT DISTINCT CASE WHEN n.external_ip != '' THEN n.external_ip ELSE n.internal_ip END FROM k3s_pods p JOIN k3s_nodes n ON n.name=p.node_name WHERE p.namespace=? AND p.phase='Running' AND p.deletion_timestamp_ms=0 AND n.ready=1 AND json_extract(p.labels_json,'$.\"'||?||'\"')=? ORDER BY n.name ASC"
        };
        let st, err = kboot_orm::db_prepare(db, lb_sql);
        if !kboot_ddd::is_err(err) {
            let _ = kboot_orm::sqlite_bind_text(st, 1, svc.ns[..]);
            let _ = kboot_orm::sqlite_bind_text(st, 2, svc.selector_key[..]);
            let _ = kboot_orm::sqlite_bind_text(st, 3, svc.selector_val[..]);
            while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
                var ip: u8[>..] = []; col_str(st, 0, ip);
                if ip.len > 0 { out_ips.push(kboot_ddd::clip(ip[..], 63)); }
            }
            kboot_orm::sqlite_finalize(st);
        }
        return;
    }
    let st, err = kboot_orm::db_prepare(db, "SELECT CASE WHEN external_ip != '' THEN external_ip ELSE internal_ip END FROM k3s_nodes WHERE ready=1 ORDER BY name ASC");
    if !kboot_ddd::is_err(err) {
        while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
            var ip: u8[>..] = []; col_str(st, 0, ip);
            if ip.len > 0 { out_ips.push(kboot_ddd::clip(ip[..], 63)); }
        }
        kboot_orm::sqlite_finalize(st);
    }
}

@kboot_ddd::QueryHandlerSync("ListServices")
fn qry_list_services(db: const kboot_orm::Db&, ns: const u8[:],
                     out: config_ctx::ServiceAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT id, namespace, name, service_type, cluster_slot, port, target_port, node_port, port_name, selector_key, selector_val, version, created_at_ms, updated_at_ms, labels_json, annotations_json, ports_json, external_traffic_policy, external_ips, internal_traffic_policy, lb_source_ranges_json, ip_family_policy, ip_families_json, cluster_ip6 FROM k3s_services WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, service_type, cluster_slot, port, target_port, node_port, port_name, selector_key, selector_val, version, created_at_ms, updated_at_ms, labels_json, annotations_json, ports_json, external_traffic_policy, external_ips, internal_traffic_policy, lb_source_ranges_json, ip_family_policy, ip_families_json, cluster_ip6 FROM k3s_services ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if ns.len > 0 && kboot_orm::sqlite_bind_text(stmt,1,ns) != 0 {
        return kboot_ddd::err_infra("services","cannot bind namespace");
    }
    var rc = kboot_orm::sqlite_step(stmt);
    while rc == kboot_orm::SQLITE_ROW {
        var svc = config_ctx::ServiceAggregate { .. };
        let read_err = read_service(stmt,svc);
        if kboot_ddd::is_err(read_err) { return read_err; }
        out.push(svc);
        rc = kboot_orm::sqlite_step(stmt);
    }
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("services","cannot list Services"); }
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandlerSync("GetService")
fn qry_get_service(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                   out: config_ctx::ServiceAggregate&) -> bool, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db,"SELECT id, namespace, name, service_type, cluster_slot, port, target_port, node_port, port_name, selector_key, selector_val, version, created_at_ms, updated_at_ms, labels_json, annotations_json, ports_json, external_traffic_policy, external_ips, internal_traffic_policy, lb_source_ranges_json, ip_family_policy, ip_families_json, cluster_ip6 FROM k3s_services WHERE namespace=? AND name=?");
    if kboot_ddd::is_err(err) { return false,err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,ns) != 0 || kboot_orm::sqlite_bind_text(stmt,2,name) != 0 {
        return false,kboot_ddd::err_infra("service","cannot bind Service key");
    }
    let rc = kboot_orm::sqlite_step(stmt);
    if rc == kboot_orm::SQLITE_DONE { return false,kboot_ddd::ok_err(); }
    if rc != kboot_orm::SQLITE_ROW { return false,kboot_ddd::err_infra("service","cannot get Service"); }
    let read_err = read_service(stmt,out);
    return !kboot_ddd::is_err(read_err),read_err;
}

@kboot_ddd::CommandHandlerSync("CreateServiceExt")
fn cmd_create_service_ext(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                          ns_name: const u8[:], name: const u8[:], service_type: const u8[:],
                          port: i64, target_port: i64, node_port_in: i64, port_name: const u8[:],
                          sel_key: const u8[:], sel_val: const u8[:],
                          corr: const kboot_ddd::CorrelationContext&,
                          out: config_ctx::ServiceAggregate&,
                          labels_json: const u8[:] = "{}", annotations_json: const u8[:] = "{}",
                          requested_slot: i64 = 0, ports_json: const u8[:] = "",
                          external_traffic_policy: const u8[:] = "Cluster",
                          external_ips: const u8[:] = "",
                          internal_traffic_policy: const u8[:] = "Cluster",
                          lb_source_ranges_json: const u8[:] = "[]",
                          ip_family_policy: const u8[:] = "SingleStack",
                          ip_families_json: const u8[:] = "[\"IPv4\"]",
                          cluster_ip6: const u8[:] = "") -> kboot_ddd::DomainError {
    let own_tx, eb = schema::tx_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found_ns, nerr = qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !found_ns { return kboot_ddd::err_not_found("namespace", ns_name); }

    var slot = requested_slot;
    if service_type == "ExternalName" {
        slot = -1;
    } else if requested_slot == -1 {
        slot = -1;
    } else if requested_slot == 0 {
        let available, ip_err = first_free(db,"SELECT cluster_slot FROM k3s_services WHERE cluster_slot>0 ORDER BY cluster_slot",1,config_ctx::LAST_SERVICE_SLOT);
        if kboot_ddd::is_err(ip_err) { return ip_err; }
        slot = available;
    } else {
        let check, ip_err = kboot_orm::db_prepare(db,"SELECT 1 FROM k3s_services WHERE cluster_slot=?");
        if kboot_ddd::is_err(ip_err) { return ip_err; }
        let _ = kboot_orm::sqlite_bind_int(check,1,slot);
        let result = kboot_orm::sqlite_step(check);
        kboot_orm::sqlite_finalize(check);
        if result == kboot_orm::SQLITE_ROW { return kboot_ddd::err_validation("clusterIP","address already allocated"); }
        if result != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("service_pool","cannot read reservations"); }
    }

    var events = kboot_ddd::EventCollector { .. };
    var svc, serr = config_ctx::service_create(ns, name, service_type, slot, port, target_port, sel_key, sel_val, events, corr);
    if kboot_ddd::is_err(serr) { return serr; }
    let reservation = reserve_ports(db,svc,node_port_in);
    if kboot_ddd::is_err(reservation) { return reservation; }
    svc.port_name = kboot_ddd::clip(port_name, 31);
    svc.ports_json = kboot_ddd::clip(ports_json,2047);
    let eff_etp: const u8[:] = if external_traffic_policy == "Local" { "Local" } else { "Cluster" };
    let eff_itp: const u8[:] = if internal_traffic_policy == "Local" { "Local" } else { "Cluster" };
    let eff_lbsr: const u8[:] = if lb_source_ranges_json.len >= 2 { lb_source_ranges_json } else { "[]" };
    let eff_ifp: const u8[:] = if ip_family_policy.len > 0 { ip_family_policy } else { "SingleStack" };
    let eff_ifam: const u8[:] = if ip_families_json.len >= 2 { ip_families_json } else { "[\"IPv4\"]" };
    svc.external_traffic_policy = kboot_ddd::clip(eff_etp, 15);
    svc.external_ips = kboot_ddd::clip(external_ips, 255);
    svc.internal_traffic_policy = kboot_ddd::clip(eff_itp, 15);
    svc.lb_source_ranges_json = kboot_ddd::clip(eff_lbsr, 511);
    svc.ip_family_policy = kboot_ddd::clip(eff_ifp, 31);
    svc.ip_families_json = kboot_ddd::clip(eff_ifam, 63);
    svc.cluster_ip6 = kboot_ddd::clip(cluster_ip6, 63);

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_services (id, namespace, name, service_type, cluster_slot, port, target_port, node_port, port_name, selector_key, selector_val, rv, version, created_at_ms, updated_at_ms, labels_json, annotations_json, ports_json, external_traffic_policy, external_ips, internal_traffic_policy, lb_source_ranges_json, ip_family_policy, ip_families_json, cluster_ip6) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, svc.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, svc.ns[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, svc.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, svc.service_type[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, slot);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, svc.port);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, svc.target_port);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, svc.node_port);
    let _ = kboot_orm::sqlite_bind_text(stmt, 9, svc.port_name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 10, svc.selector_key[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 11, svc.selector_val[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 12, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 13, svc.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 14, svc.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 15, svc.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 16, labels_json);
    let _ = kboot_orm::sqlite_bind_text(stmt, 17, annotations_json);
    let _ = kboot_orm::sqlite_bind_text(stmt, 18, svc.ports_json[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 19, svc.external_traffic_policy[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 20, svc.external_ips[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 21, svc.internal_traffic_policy[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 22, svc.lb_source_ranges_json[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 23, svc.ip_family_policy[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 24, svc.ip_families_json[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 25, svc.cluster_ip6[..]);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_conflict("service_exists", name);
    }
    committing = true;
    let ec = commit_uow(db, events, hub, "services", own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    svc.labels_json = kboot_ddd::clip(labels_json,511);
    svc.annotations_json = kboot_ddd::clip(annotations_json,4095);
    out = svc;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandlerSync("CreateService")
fn cmd_create_service(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                      ns_name: const u8[:], name: const u8[:], service_type: const u8[:],
                      port: i64, target_port: i64, sel_key: const u8[:], sel_val: const u8[:],
                      corr: const kboot_ddd::CorrelationContext&,
                      out: config_ctx::ServiceAggregate&) -> kboot_ddd::DomainError {
    return cmd_create_service_ext(db, hub, ns_name, name, service_type, port, target_port, 0, "", sel_key, sel_val, corr, out);
}

// All three resource kinds have a single namespace/name identity and no
// runtime finalizer. Select only metadata, including when deleting a Secret.
fn cmd_delete_core(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                   kind_id: CoreResource, ns: const u8[:], name: const u8[:],
                   uid: const u8[:], version: const u8[:],
                   corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    let resource: const u8[:] = match kind_id {
        Services => "services",
        ConfigMaps => "configmaps",
        Secrets => "secrets",
    };
    let kind: const u8[:] = match kind_id {
        Services => "Service",
        ConfigMaps => "ConfigMap",
        Secrets => "Secret",
    };
    if resource == "services" && ns == "default" && name == "kubernetes" {
        return kboot_ddd::err_forbidden("cannot delete the Kubernetes API Service");
    }
    let own_tx, begin = schema::tx_begin(db);
    if kboot_ddd::is_err(begin) { return begin; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    var events = kboot_ddd::EventCollector { .. };
    let failure = stage_core_delete(db,resource,kind,ns,name,uid,version,corr,events);
    if kboot_ddd::is_err(failure) { return failure; }
    committing = true;
    return commit_uow(db,events,hub,resource,own_tx);
}

// Caller owns the transaction. Publish only after every selected row and
// its outbox event have committed together.
fn stage_core_delete(db: const kboot_orm::Db&, resource: const u8[:], kind: const u8[:],
                     ns: const u8[:], name: const u8[:], uid: const u8[:], version: const u8[:],
                     corr: const kboot_ddd::CorrelationContext&, events: kboot_ddd::EventCollector&) -> kboot_ddd::DomainError {
    let sql = str("SELECT id,version,rv FROM k3s_",resource," WHERE namespace=? AND name=?");
    let stmt, pe = kboot_orm::db_prepare(db,sql[..]);
    if kboot_ddd::is_err(pe) { return pe; }
    let bound = kboot_orm::sqlite_bind_text(stmt,1,ns) == 0 && kboot_orm::sqlite_bind_text(stmt,2,name) == 0;
    let rc = if bound { kboot_orm::sqlite_step(stmt) } else { 1 };
    var id: u8[>..] = []; var ver: i64 = 0; var res_rv: i64 = 0;
    if rc == kboot_orm::SQLITE_ROW { col_str(stmt,0,id); ver = kboot_orm::sqlite_col_int(stmt,1); res_rv = kboot_orm::sqlite_col_int(stmt,2); }
    kboot_orm::sqlite_finalize(stmt);
    if rc == kboot_orm::SQLITE_DONE { return kboot_ddd::err_not_found(kind,name); }
    if id.len == 0 || ver <= 0 { return kboot_ddd::err_infra("delete","cannot read resource identity"); }
    if (uid.len > 0 && uid != id[..]) || (version.len > 0 && version != str(ver)[..] && !(res_rv > 0 && version == str(res_rv)[..])) {
        return kboot_ddd::err_conflict("preconditions","resource changed");
    }
    let drv, re = schema::next_rv(db);
    if kboot_ddd::is_err(re) { return re; }
    var del_sec_type: u8[>..] = [];
    var del_sec_lbl: u8[>..] = [];
    if resource == "secrets" {
        let mst, merr = kboot_orm::db_prepare(db, "SELECT secret_type, labels_json FROM k3s_secrets WHERE id=?");
        if !kboot_ddd::is_err(merr) {
            let _ = kboot_orm::sqlite_bind_text(mst, 1, id[..]);
            if kboot_orm::sqlite_step(mst) == kboot_orm::SQLITE_ROW {
                col_str(mst, 0, del_sec_type); col_str(mst, 1, del_sec_lbl);
            }
            kboot_orm::sqlite_finalize(mst);
        }
    }
    let del = str("DELETE FROM k3s_",resource," WHERE id=? AND version=?");
    let write, we = kboot_orm::db_prepare(db,del[..]);
    if kboot_ddd::is_err(we) { return we; }
    let saved = kboot_orm::sqlite_bind_text(write,1,id[..]) == 0 &&
                kboot_orm::sqlite_bind_int(write,2,ver) == 0 &&
                kboot_orm::sqlite_step(write) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(write);
    if !saved { return kboot_ddd::err_infra("delete","cannot delete resource"); }
    if kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_concurrency("resource changed"); }
    if resource == "secrets" {
        record_secret_watch_ref(db, drv, "DELETED", ns, name, id[..], del_sec_type[..], del_sec_lbl[..]);
    }
    if resource == "services" {
        let ep = clear_scope(db,"k3s_endpoints WHERE namespace=? AND name=?",ns,name);
        if kboot_ddd::is_err(ep) { return ep; }
    }
    var meta = kboot_ddd::aggregate_reconstitute(id[..],ver,0,0,0);
    kboot_ddd::aggregate_touch(meta);
    let event = str("config.",resource[..resource.len-1],".deleted");
    let _ = kboot_ddd::collector_record(events,event[..],kind,meta,corr,"{}");
    return kboot_ddd::ok_err();
}

fn cmd_delete_secret_collection(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                                ns: const u8[:], labels: const u8[:], fields: const u8[:],
                                uid: const u8[:], version: const u8[:], dry_run: bool,
                                corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if ns.len == 0 { return kboot_ddd::err_validation("namespace","required"); }
    let own_tx, begin = schema::tx_begin(db);
    if kboot_ddd::is_err(begin) { return begin; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    var items: SecretView[>..] = [];
    var payload: u8[>..] = [];
    let err = qry_list_secrets(db,ns,items,payload);
    if kboot_ddd::is_err(err) { return err; }
    var events = kboot_ddd::EventCollector { .. };
    for i in items.len {
        let sec = items[i].secret;
        let lok, lm = config_ctx::secret_selector(labels,false,sec);
        let fok, fm = config_ctx::secret_selector(fields,true,sec);
        if !lok || !fok { return kboot_ddd::err_validation("selector","invalid Secret selector"); }
        let identity = sec.ns[..] == ns && sec.meta.id.len > 0 && sec.meta.version > 0 &&
                       (uid.len == 0 || uid == sec.meta.id[..]) &&
                       (version.len == 0 || version == str(sec.meta.version)[..] || (sec.rv > 0 && version == str(sec.rv)[..]));
        if lm && fm && !identity { return kboot_ddd::err_conflict("preconditions","resource changed"); }
        if !config_ctx::secret_delete_allowed(lm && fm,identity,dry_run) { continue; }
        let failure = stage_core_delete(db,"secrets","Secret",ns,sec.name[..],sec.meta.id[..],str(sec.meta.version)[..],corr,events);
        if kboot_ddd::is_err(failure) { return failure; }
    }
    if events.records.len == 0 { return kboot_ddd::ok_err(); }
    committing = true;
    return commit_uow(db,events,hub,"secrets",own_tx);
}

// The candidate is derived from one node snapshot. A heartbeat, deletion or
// recreation between load and commit invalidates the whole write.
fn cmd_write_node(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                  node: cluster_ctx::NodeAggregate&, remove: bool,
                  corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    let own_tx, begin = schema::tx_begin(db);
    if kboot_ddd::is_err(begin) { return begin; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    let rv, re = schema::next_rv(db);
    if kboot_ddd::is_err(re) { return re; }
    let sql = if remove {
        "DELETE FROM k3s_nodes WHERE id=?1 AND version=?2 AND NOT EXISTS (SELECT 1 FROM k3s_pods WHERE node_uid=?1)"
    } else {
        "UPDATE k3s_nodes SET schedulable=?3,labels_json=?4,taints_json=?5,external_ip=?6,rv=?7,updated_at_ms=?8,internal_ip6=?9,version=version+1 WHERE id=?1 AND version=?2"
    };
    let stmt, pe = kboot_orm::db_prepare(db,sql);
    if kboot_ddd::is_err(pe) { return pe; }
    var next = node.meta;
    kboot_ddd::aggregate_touch(next);
    let saved = kboot_orm::sqlite_bind_text(stmt,1,node.meta.id[..]) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,2,node.meta.version) == 0 &&
                (remove || (
                    kboot_orm::sqlite_bind_int(stmt,3,if node.schedulable { 1 } else { 0 }) == 0 &&
                    kboot_orm::sqlite_bind_text(stmt,4,node.labels_json[..]) == 0 &&
                    kboot_orm::sqlite_bind_text(stmt,5,node.taints_json[..]) == 0 &&
                    kboot_orm::sqlite_bind_text(stmt,6,node.external_ip[..]) == 0 &&
                    kboot_orm::sqlite_bind_int(stmt,7,rv) == 0 &&
                    kboot_orm::sqlite_bind_int(stmt,8,next.updated_at_ms) == 0 &&
                    kboot_orm::sqlite_bind_text(stmt,9,node.internal_ip6[..]) == 0)) &&
                kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(stmt);
    if !saved { return kboot_ddd::err_infra("node_write","failed saving node"); }
    if kboot_orm::sqlite_changes(db.handle) != 1 {
        return kboot_ddd::err_concurrency(if remove { "node changed or still owns pods" } else { "node changed" });
    }
    if remove {
        let revoke, err = kboot_orm::db_prepare(db,"DELETE FROM k3s_join_tokens WHERE node_name=? AND role='system:nodes'");
        if kboot_ddd::is_err(err) { return err; }
        let ok = kboot_orm::sqlite_bind_text(revoke,1,node.name[..]) == 0 &&
                 kboot_orm::sqlite_step(revoke) == kboot_orm::SQLITE_DONE;
        kboot_orm::sqlite_finalize(revoke);
        if !ok { return kboot_ddd::err_infra("node_revoke","failed retiring worker credentials"); }
    }
    var events = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::collector_record(events,if remove { "node.deleted" } else { "node.updated" },"node",next,corr,"{}");
    record_node_watch_ref(db, rv, if remove { "DELETED" } else { "MODIFIED" }, node.name[..], node.meta.id[..], node.labels_json[..]);
    committing = true;
    let ec = commit_uow(db,events,hub,"nodes",own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    kboot_ddd::aggregate_mark_persisted(next);
    node.meta = next;
    return kboot_ddd::ok_err();
}

struct EndpointRecord {
    id: u8[..63] = "",
    ns: u8[..63] = "",
    name: u8[..63] = "",
    port: i64 = 80,
    port_name: u8[..63] = "",
    version: i64 = 1,
    ports_json: u8[..2047] = "",
    // Byte offsets remain valid when the shared response buffer grows.
    address_start: i64 = 0,
    address_end: i64 = 0,
}

@kboot_ddd::QueryHandlerSync("ListEndpoints")
fn qry_list_endpoints(db: const kboot_orm::Db&, ns: const u8[:],
                      out: EndpointRecord[>..]&, addresses: u8[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT e.id, namespace, name, addresses_json, e.port, e.version, s.ports_json, s.port_name FROM k3s_endpoints e JOIN k3s_services s USING(namespace,name) WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT e.id, namespace, name, addresses_json, e.port, e.version, s.ports_json, s.port_name FROM k3s_endpoints e JOIN k3s_services s USING(namespace,name) ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    defer kboot_orm::sqlite_finalize(stmt);
    if ns.len > 0 && kboot_orm::sqlite_bind_text(stmt, 1, ns) != 0 {
        return kboot_ddd::err_infra("endpoints","cannot bind namespace");
    }
    var rc = kboot_orm::sqlite_step(stmt);
    while rc == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; col_str(stmt, 0, id);
        var nss: u8[>..] = []; col_str(stmt, 1, nss);
        var nm: u8[>..] = []; col_str(stmt, 2, nm);
        var aj: u8[>..] = []; col_str(stmt, 3, aj);
        let p = kboot_orm::sqlite_col_int(stmt, 4);
        let ver = kboot_orm::sqlite_col_int(stmt, 5);
        var pnm: u8[>..] = []; col_str(stmt, 7, pnm);
        let offset = addresses.len;
        addresses.append(aj[..]);
        out.push(EndpointRecord {
            id: kboot_ddd::clip(id[..], 63),
            ns: kboot_ddd::clip(nss[..], 63),
            name: kboot_ddd::clip(nm[..], 63),
            port: p,
            port_name: kboot_ddd::clip(pnm[..], 63),
            version: ver,
            ports_json: kboot_ddd::clip(read_metadata(stmt,6)[..],2047),
            address_start: offset, address_end: addresses.len,
        });
        rc = kboot_orm::sqlite_step(stmt);
    }
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("endpoints","incomplete endpoint list"); }
    return kboot_ddd::ok_err();
}

fn read_metadata(stmt: u64, col: i32) -> u8[..4095] {
    var raw: u8[>..] = [];
    col_str(stmt,col,raw);
    return kboot_ddd::clip(raw[..],4095);
}

fn read_extra(stmt: u64, col: i32) -> u8[..65535] {
    var raw: u8[>..] = [];
    col_str(stmt,col,raw);
    return kboot_ddd::clip(raw[..],65535);
}

// Only internal resource names reach the SQL identifier. UID and version fence
// a concurrent controller update or removal followed by same-name creation.
fn cmd_write_metadata(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                      kind_id: MetaResource, meta: kboot_ddd::AggregateMeta&,
                      labels: const u8[:], annotations: const u8[:],
                      corr: const kboot_ddd::CorrelationContext&,
                      ns: const u8[:] = "", name: const u8[:] = "") -> kboot_ddd::DomainError {
    let resource: const u8[:] = match kind_id {
        Pods => "pods",
        Pvcs => "pvcs",
        Services => "services",
        DaemonSets => "daemonsets",
        Ingresses => "ingresses",
    };
    if labels.len > 511 || annotations.len > 4095 {
        return kboot_ddd::err_validation("metadata","metadata too large");
    }
    let sql = str("UPDATE k3s_",resource," SET labels_json=?,annotations_json=?,rv=?,version=version+1,updated_at_ms=? WHERE id=? AND version=?",
                  if resource == "pods" { " AND deletion_timestamp_ms=0" } else { "" });
    let own_tx, begin = schema::tx_begin(db);
    if kboot_ddd::is_err(begin) { return begin; }
    var committing = false;
    defer { if !committing { schema::tx_rollback(db, own_tx); } }
    let rv, re = schema::next_rv(db);
    if kboot_ddd::is_err(re) { return re; }
    let stmt, pe = kboot_orm::db_prepare(db,sql[..]);
    if kboot_ddd::is_err(pe) { return pe; }
    var next = meta;
    kboot_ddd::aggregate_touch(next);
    let saved = kboot_orm::sqlite_bind_text(stmt,1,labels) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,2,annotations) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,3,rv) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,4,next.updated_at_ms) == 0 &&
                kboot_orm::sqlite_bind_text(stmt,5,meta.id[..]) == 0 &&
                kboot_orm::sqlite_bind_int(stmt,6,meta.version) == 0 &&
                kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE;
    kboot_orm::sqlite_finalize(stmt);
    if !saved { return kboot_ddd::err_infra("metadata","metadata write failed"); }
    if kboot_orm::sqlite_changes(db.handle) != 1 { return kboot_ddd::err_concurrency("resource changed"); }
    if resource == "pods" && ns.len > 0 && name.len > 0 {
        record_pod_watch_ref(db, rv, "MODIFIED", ns, name, meta.id[..], labels);
    }
    var events = kboot_ddd::EventCollector { .. };
    let _ = kboot_ddd::collector_record(events,"metadata.updated",resource,next,corr,"{}");
    committing = true;
    let ec = commit_uow(db,events,hub,resource,own_tx);
    if kboot_ddd::is_err(ec) { return ec; }
    kboot_ddd::aggregate_mark_persisted(next);
    meta = next;
    return kboot_ddd::ok_err();
}

// Select from the stored projection, never from a node-supplied selector.
fn resolve_trust_bundle(db: const kboot_orm::Db&, pctb: json::Node?, pem_out: u8[>..]&) -> bool {
    let cname_b = pod_wire::field(pctb, "name");
    let csigner = pod_wire::field(pctb, "signerName");
    let copt_v, copt_ok = json::as_bool(json::member(pctb, "optional"));
    let copt = copt_ok && copt_v;
    let selector = json::member(pctb,"labelSelector");
    if !workload_ctx::valid_trust_projection(cname_b.len > 0,csigner.len > 0,selector != null) { return false; }
    if selector {
        match selector.val { Obj => {}, _ => { return false; }, }
        var part .= selector.first;
        while part {
            if part.key == "matchLabels" {
                match part.val { Obj => {}, _ => { return false; }, }
            } else if part.key == "matchExpressions" {
                match part.val { Arr => {}, _ => { return false; }, }
            } else { return false; }
            part .= part.next;
        }
    }
    let sql: const u8[:] = if cname_b.len > 0 {
        "SELECT body_json FROM k3s_generic_docs WHERE (gvk_key='certificates.k8s.io/v1/clustertrustbundles' OR gvk_key='certificates.k8s.io/v1beta1/clustertrustbundles') AND name=?"
    } else {
        "SELECT body_json FROM k3s_generic_docs WHERE (gvk_key='certificates.k8s.io/v1/clustertrustbundles' OR gvk_key='certificates.k8s.io/v1beta1/clustertrustbundles') ORDER BY name ASC"
    };
    let st, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(st);
    if cname_b.len > 0 && kboot_orm::sqlite_bind_text(st,1,cname_b) != 0 { return false; }
    var doc: u8[>..] = [];
    while true {
        let rc = kboot_orm::sqlite_step(st);
        if rc == kboot_orm::SQLITE_DONE { break; }
        if rc != kboot_orm::SQLITE_ROW { return false; }
        doc.clear();
        let _ = kboot_orm::sqlite_col_text(st, 0, doc);
        var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
        let dr, dpe = json::parse(doc[..], dn, dbuf);
        if dpe.len != 0 || !dr { return false; }
        let spc = json::member(dr, "spec");
        var sel_ok = csigner.len == 0 || pod_wire::field(spc, "signerName") == csigner;
        if sel_ok && cname_b.len == 0 {
            let ctb_sel = json::member(pctb, "labelSelector");
            if !ctb_sel {
                sel_ok = false;
            } else {
                let ci_lbls = json::member(json::member(dr, "metadata"), "labels");
                let ml = json::member(ctb_sel, "matchLabels");
                if ml {
                    var mf .= ml.first;
                    while mf {
                        let mv, mok = json::as_string(mf);
                        if !mok || (!ci_lbls || !json::member(ci_lbls, mf.key) || pod_wire::field(ci_lbls, mf.key) != mv) { sel_ok = false; break; }
                        mf .= mf.next;
                    }
                }
                let me = json::member(ctb_sel, "matchExpressions");
                if sel_ok && me {
                    var ef .= me.first;
                    while ef {
                        let ek = pod_wire::field(ef, "key");
                        let eop = pod_wire::field(ef, "operator");
                        if ek.len == 0 || (eop != "In" && eop != "NotIn" && eop != "Exists" && eop != "DoesNotExist") { return false; }
                        let has_k = ci_lbls && json::member(ci_lbls, ek);
                        let got = if has_k { pod_wire::field(ci_lbls, ek) } else { "" };
                        if eop == "Exists" && !has_k { sel_ok = false; break; }
                        if eop == "DoesNotExist" && has_k { sel_ok = false; break; }
                        if eop == "In" || eop == "NotIn" {
                            var inv = false;
                            let evs = json::member(ef, "values");
                            if !evs || !evs.first { return false; }
                            match evs.val { Arr => {}, _ => { return false; }, }
                            if has_k {
                                var vi .= evs.first;
                                while vi {
                                    let vs, vok = json::as_string(vi);
                                    if !vok { return false; }
                                    if vs == got { inv = true; }
                                    vi .= vi.next;
                                }
                            }
                            if (eop == "In" && !inv) || (eop == "NotIn" && inv) { sel_ok = false; break; }
                        }
                        ef .= ef.next;
                    }
                }
            }
        }
        if sel_ok {
            let tb = pod_wire::field(spc, "trustBundle");
            if tb.len > 0 {
                if pem_out.len > 0 && pem_out[pem_out.len - 1] != '\n' { pem_out.push('\n'); }
                pem_out.append(tb);
            }
        }
    }
    return pem_out.len > 0 || copt;
}
