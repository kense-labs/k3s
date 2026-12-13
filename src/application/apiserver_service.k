// Application Layer: Kubernetes API Server CQRS Command & Query Handlers
// Every mutation runs inside SQLite BEGIN IMMEDIATE + KBoot UnitOfWork + Outbox + WakeHub.

namespace apiserver_service;

import std;
import json;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;
import src.domain.config_ctx;
import src.infrastructure.schema;
import src.infrastructure.secret_cipher;

// ---------------------------------------------------------------------------
// Transactional UoW Commit Helper (SQLite + Outbox + WakeHub)
// ---------------------------------------------------------------------------

fn commit_uow(db: const kboot_orm::Db&, uow: kboot_ddd::UnitOfWork&,
              events: kboot_ddd::EventCollector&, hub: kboot_realtime::WakeHub&,
              watch_channel: const u8[:]) -> kboot_ddd::DomainError {
    let es = kboot_ddd::uow_stage_events(uow, events);
    if kboot_ddd::is_err(es) {
        let _ = kboot_orm::db_rollback(db);
        kboot_ddd::uow_rollback(uow);
        return es;
    }
    let _, ef = kboot_orm::flush_uow_outbox(db, uow);
    if kboot_ddd::is_err(ef) {
        let _ = kboot_orm::db_rollback(db);
        kboot_ddd::uow_rollback(uow);
        return ef;
    }
    let ec = kboot_orm::db_commit(db);
    if kboot_ddd::is_err(ec) {
        let _ = kboot_orm::db_rollback(db);
        kboot_ddd::uow_rollback(uow);
        return ec;
    }
    let _ = kboot_ddd::uow_commit(uow);
    for i in uow.outbox_records.len {
        let rec = uow.outbox_records[i];
        let payload = kboot_ddd::uow_outbox_payload(uow, i);
        let _ = kboot_realtime::hub_publish(hub, watch_channel, rec.event_type[..], payload);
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

@kboot_ddd::QueryHandler("GetNamespace")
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

@kboot_ddd::QueryHandler("ListNamespaces")
fn qry_list_namespaces(db: const kboot_orm::Db&, out: cluster_ctx::NamespaceAggregate[>..]&) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, name, phase, psa_enforce, version, created_at_ms, updated_at_ms FROM k3s_namespaces ORDER BY name ASC");
    if kboot_ddd::is_err(err) { return err; }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; col_str(stmt, 0, id);
        var nm: u8[>..] = []; col_str(stmt, 1, nm);
        var ph: u8[>..] = []; col_str(stmt, 2, ph);
        var psa: u8[>..] = []; col_str(stmt, 3, psa);
        let ver = kboot_orm::sqlite_col_int(stmt, 4);
        let c_at = kboot_orm::sqlite_col_int(stmt, 5);
        let u_at = kboot_orm::sqlite_col_int(stmt, 6);
        out.push(cluster_ctx::NamespaceAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
            name: kboot_ddd::clip(nm[..], 63),
            phase: kboot_ddd::clip(ph[..], 15),
            psa_enforce: kboot_ddd::clip(psa[..], 15),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("CreateNamespace")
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

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_namespaces (id, name, phase, psa_enforce, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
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
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_conflict("namespace_exists", name);
    }
    // Auto-create default ServiceAccount in every new Namespace (K8s parity)
    let sa_st, sa_err = kboot_orm::db_prepare(db, "INSERT OR IGNORE INTO k3s_service_accounts (id, namespace, name, automount_token, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, 'default', 1, ?, 1, ?, ?)");
    if !kboot_ddd::is_err(sa_err) {
        let sid = str("sa_def_", ns.name[..]);
        let _ = kboot_orm::sqlite_bind_text(sa_st, 1, sid[..]);
        let _ = kboot_orm::sqlite_bind_text(sa_st, 2, ns.name[..]);
        let _ = kboot_orm::sqlite_bind_int(sa_st, 3, rv);
        let _ = kboot_orm::sqlite_bind_int(sa_st, 4, ns.meta.created_at_ms);
        let _ = kboot_orm::sqlite_bind_int(sa_st, 5, ns.meta.updated_at_ms);
        let _ = kboot_orm::sqlite_step(sa_st);
        kboot_orm::sqlite_finalize(sa_st);
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = commit_uow(db, uow, events, hub, "namespaces");
    if kboot_ddd::is_err(ec) { return ec; }
    out = ns;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("DeleteNamespace")
fn cmd_delete_namespace(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        name: const u8[:], corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found, qerr = qry_get_namespace(db, name, ns);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("namespace", name); }

    var events = kboot_ddd::EventCollector { .. };
    let derr = cluster_ctx::namespace_mark_terminating(ns, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_namespaces WHERE id = ? AND version = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, ns.meta.loaded_version);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_concurrency("namespace modified concurrently");
    }
    // Cascade-mark pods for finalizer cleanup and purge all namespace-scoped rows atomically
    let now_del = kboot_ddd::now_ms();
    let up_pods, upe = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET phase = 'Terminating', deletion_timestamp_ms = ? WHERE namespace = ? AND deletion_timestamp_ms = 0");
    if !kboot_ddd::is_err(upe) {
        let _ = kboot_orm::sqlite_bind_int(up_pods, 1, now_del);
        let _ = kboot_orm::sqlite_bind_text(up_pods, 2, name);
        let _ = kboot_orm::sqlite_step(up_pods);
        kboot_orm::sqlite_finalize(up_pods);
    }
    let ns_tables: const u8[:][15] = [
        "DELETE FROM k3s_deployments WHERE namespace = ?",
        "DELETE FROM k3s_services WHERE namespace = ?",
        "DELETE FROM k3s_endpoints WHERE namespace = ?",
        "DELETE FROM k3s_configmaps WHERE namespace = ?",
        "DELETE FROM k3s_secrets WHERE namespace = ?",
        "DELETE FROM k3s_service_accounts WHERE namespace = ?",
        "DELETE FROM k3s_roles WHERE namespace = ? AND cluster_scoped = 0",
        "DELETE FROM k3s_role_bindings WHERE namespace = ? AND cluster_scoped = 0",
        "DELETE FROM k3s_resource_quotas WHERE namespace = ?",
        "DELETE FROM k3s_daemonsets WHERE namespace = ?",
        "DELETE FROM k3s_jobs WHERE namespace = ?",
        "DELETE FROM k3s_cronjobs WHERE namespace = ?",
        "DELETE FROM k3s_pvcs WHERE namespace = ?",
        "DELETE FROM k3s_ingresses WHERE namespace = ?",
        "DELETE FROM k3s_network_policies WHERE namespace = ?",
    ];
    for ti in 15 {
        let ds, de = kboot_orm::db_prepare(db, ns_tables[ti]);
        if !kboot_ddd::is_err(de) {
            let _ = kboot_orm::sqlite_bind_text(ds, 1, name);
            let _ = kboot_orm::sqlite_step(ds);
            kboot_orm::sqlite_finalize(ds);
        }
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return commit_uow(db, uow, events, hub, "namespaces");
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
    return cluster_ctx::NodeAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        name: kboot_ddd::clip(nm[..], 63),
        internal_ip: kboot_ddd::clip(ip[..], 63),
        runtime_version: kboot_ddd::clip(rt[..], 63),
        kubelet_version: kboot_ddd::clip(kv[..], 31),
        os_image: kboot_ddd::clip(osi[..], 63),
        arch: kboot_ddd::clip(arch[..], 31),
        ready: ready,
        schedulable: sched,
        capacity_pods: cap,
        lease_expires_at_ms: exp,
        labels_json: kboot_ddd::clip(if lbls.len >= 2 { lbls[..] } else { "{}" }, 511),
        taints_json: kboot_ddd::clip(if tnts.len >= 2 { tnts[..] } else { "[]" }, 511),
        external_ip: kboot_ddd::clip(eip[..], 63),
    };
}

@kboot_ddd::QueryHandler("GetNode")
fn qry_get_node(db: const kboot_orm::Db&, name: const u8[:],
                out: cluster_ctx::NodeAggregate&) -> bool, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, name, internal_ip, runtime_version, kubelet_version, os_image, arch, ready, schedulable, capacity_pods, lease_expires_at_ms, version, created_at_ms, updated_at_ms, labels_json, taints_json, external_ip FROM k3s_nodes WHERE name = ?");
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

@kboot_ddd::QueryHandler("ListNodes")
fn qry_list_nodes(db: const kboot_orm::Db&, out: cluster_ctx::NodeAggregate[>..]&) -> kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, name, internal_ip, runtime_version, kubelet_version, os_image, arch, ready, schedulable, capacity_pods, lease_expires_at_ms, version, created_at_ms, updated_at_ms, labels_json, taints_json, external_ip FROM k3s_nodes ORDER BY name ASC");
    if kboot_ddd::is_err(err) { return err; }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        out.push(hydrate_node(stmt));
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn qry_count_node_pods(db: const kboot_orm::Db&, node_name: const u8[:]) -> i64 {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT COUNT(*) FROM k3s_pods WHERE node_name = ? AND deletion_timestamp_ms = 0 AND phase != 'Succeeded' AND phase != 'Failed'");
    if kboot_ddd::is_err(err) { return 0; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, node_name);
    var cnt: i64 = 0;
    if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        cnt = kboot_orm::sqlite_col_int(stmt, 0);
    }
    kboot_orm::sqlite_finalize(stmt);
    return cnt;
}

@kboot_ddd::CommandHandler("RegisterOrRenewNode")
fn cmd_register_or_renew_node(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                              name: const u8[:], ip: const u8[:], runtime_ver: const u8[:],
                              arch: const u8[:], lease_ttl_ms: i64, now_ms: i64,
                              corr: const kboot_ddd::CorrelationContext&,
                              out: cluster_ctx::NodeAggregate&) -> kboot_ddd::DomainError {
    var existing = cluster_ctx::NodeAggregate { .. };
    let found, qerr = qry_get_node(db, name, existing);
    if kboot_ddd::is_err(qerr) { return qerr; }

    var events = kboot_ddd::EventCollector { .. };
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    if found {
        let lerr = cluster_ctx::node_renew_lease(existing, lease_ttl_ms, now_ms);
        if kboot_ddd::is_err(lerr) { let _ = kboot_orm::db_rollback(db); return lerr; }
        if runtime_ver.len > 0 { existing.runtime_version = kboot_ddd::clip(runtime_ver, 63); }
        let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_nodes SET ready = 1, runtime_version = ?, lease_expires_at_ms = ?, rv = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ?");
        if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
        let _ = kboot_orm::sqlite_bind_text(stmt, 1, existing.runtime_version[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 2, existing.lease_expires_at_ms);
        let _ = kboot_orm::sqlite_bind_int(stmt, 3, rv);
        let _ = kboot_orm::sqlite_bind_int(stmt, 4, existing.meta.version);
        let _ = kboot_orm::sqlite_bind_int(stmt, 5, existing.meta.updated_at_ms);
        let _ = kboot_orm::sqlite_bind_text(stmt, 6, existing.meta.id[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 7, existing.meta.loaded_version);
        let rc = kboot_orm::sqlite_step(stmt);
        kboot_orm::sqlite_finalize(stmt);
        if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
            let _ = kboot_orm::db_rollback(db);
            return kboot_ddd::err_concurrency("node modified concurrently");
        }
        kboot_ddd::aggregate_mark_persisted(existing.meta);
        let _ = kboot_ddd::uow_mark_dirty(uow);
        let ec = commit_uow(db, uow, events, hub, "nodes");
        if kboot_ddd::is_err(ec) { return ec; }
        out = existing;
        return kboot_ddd::ok_err();
    }

    let node, nerr = cluster_ctx::node_register(name, ip, runtime_ver, arch, lease_ttl_ms, now_ms, events, corr);
    if kboot_ddd::is_err(nerr) { let _ = kboot_orm::db_rollback(db); return nerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_nodes (id, name, internal_ip, runtime_version, kubelet_version, os_image, arch, ready, schedulable, capacity_pods, lease_expires_at_ms, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, node.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, node.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, node.internal_ip[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, node.runtime_version[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, node.kubelet_version[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, node.os_image[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, node.arch[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, node.capacity_pods);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, node.lease_expires_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 11, node.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 12, node.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 13, node.meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_conflict("node_exists", name);
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = commit_uow(db, uow, events, hub, "nodes");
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
    return workload_ctx::PodAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        ns: kboot_ddd::clip(ns[..], 63),
        name: kboot_ddd::clip(nm[..], 63),
        image: kboot_ddd::clip(img[..], 255),
        command: kboot_ddd::clip(cmd[..], 255),
        args: kboot_ddd::clip(args[..], 511),
        env_json: kboot_ddd::clip(envj[..], 1023),
        labels_json: kboot_ddd::clip(lblj[..], 511),
        configmap_ref: kboot_ddd::clip(cmr[..], 63),
        secret_ref: kboot_ddd::clip(secr[..], 63),
        container_port: cp,
        host_port: hp,
        restart_policy: kboot_ddd::clip(rp[..], 15),
        phase: kboot_ddd::clip(ph[..], 31),
        node_name: kboot_ddd::clip(nn[..], 63),
        kiri_container_id: kboot_ddd::clip(cid[..], 127),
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
    };
}

let POD_SELECT_COLS: const u8[:] = "SELECT id, namespace, name, image, command, args, env_json, labels_json, configmap_ref, secret_ref, container_port, host_port, restart_policy, phase, node_name, kiri_container_id, pod_ip, owner_uid, finalizer, deletion_timestamp_ms, restart_count, exit_code, message, version, created_at_ms, updated_at_ms, pvc_name, mount_path, template_hash, liveness_cmd, backoff_until_ms FROM k3s_pods";

@kboot_ddd::QueryHandler("GetPod")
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

@kboot_ddd::QueryHandler("ListPods")
fn qry_list_pods(db: const kboot_orm::Db&, ns: const u8[:],
                 out: workload_ctx::PodAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql: u8[>..] = if ns.len > 0 {
        str(POD_SELECT_COLS, " WHERE namespace = ? ORDER BY created_at_ms ASC, name ASC")
    } else {
        str(POD_SELECT_COLS, " ORDER BY namespace ASC, created_at_ms ASC, name ASC")
    };
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        out.push(hydrate_pod(stmt));
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

fn qry_list_pods_by_owner(db: const kboot_orm::Db&, owner_uid: const u8[:],
                          out: workload_ctx::PodAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql = str(POD_SELECT_COLS, " WHERE owner_uid = ? ORDER BY created_at_ms ASC, name ASC");
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, owner_uid);
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        out.push(hydrate_pod(stmt));
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("CreatePodExt")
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
                      out: workload_ctx::PodAggregate&) -> kboot_ddd::DomainError {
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
    if target_node.len > 0 {
        pod.node_name = kboot_ddd::clip(target_node, 63);
        pod.phase = "Scheduled";
        pod.message = "pinned by daemonset";
    }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, serr = kboot_orm::db_prepare(db, "INSERT INTO k3s_pods (id, namespace, name, image, command, args, env_json, labels_json, configmap_ref, secret_ref, container_port, host_port, restart_policy, phase, node_name, kiri_container_id, pod_ip, owner_uid, finalizer, deletion_timestamp_ms, restart_count, exit_code, message, pvc_name, mount_path, template_hash, liveness_cmd, backoff_until_ms, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)");
    if kboot_ddd::is_err(serr) { let _ = kboot_orm::db_rollback(db); return serr; }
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
    let _ = kboot_orm::sqlite_bind_text(stmt, 16, pod.kiri_container_id[..]);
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
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_conflict("pod_exists", name);
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = commit_uow(db, uow, events, hub, "pods");
    if kboot_ddd::is_err(ec) { return ec; }
    out = pod;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("CreatePod")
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
@kboot_ddd::CommandHandler("UpdatePodStatus")
fn cmd_update_pod_status(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         ns: const u8[:], name: const u8[:], phase: const u8[:],
                         container_id: const u8[:], pod_ip: const u8[:],
                         exit_code: i64, msg: const u8[:], expected_ver: i64,
                         out: workload_ctx::PodAggregate&) -> kboot_ddd::DomainError {
    var pod = workload_ctx::PodAggregate { .. };
    let found, qerr = qry_get_pod(db, ns, name, pod);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("pod", name); }
    if pod.deletion_timestamp_ms > 0 {
        return kboot_ddd::err_concurrency("pod is terminating; refusing zombie status update");
    }
    if expected_ver > 0 && pod.meta.loaded_version != expected_ver {
        return kboot_ddd::err_concurrency("pod version mismatch (CAS 409)");
    }
    pod.phase = kboot_ddd::clip(phase, 31);
    if container_id.len > 0 { pod.kiri_container_id = kboot_ddd::clip(container_id, 127); }
    if pod_ip.len > 0 { pod.pod_ip = kboot_ddd::clip(pod_ip, 63); }
    pod.exit_code = exit_code;
    pod.message = kboot_ddd::clip(msg, 255);
    kboot_ddd::aggregate_touch(pod.meta);

    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET phase = ?, kiri_container_id = ?, pod_ip = ?, exit_code = ?, message = ?, rv = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ? AND deletion_timestamp_ms = 0");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, pod.phase[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, pod.kiri_container_id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, pod.pod_ip[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, pod.exit_code);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, pod.message[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, pod.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, pod.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 9, pod.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, pod.meta.loaded_version);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_concurrency("pod status update lost CAS race");
    }
    let ec = kboot_orm::db_commit(db);
    if kboot_ddd::is_err(ec) { return ec; }
    let _ = kboot_realtime::hub_publish(hub, "pods", "workload.pod.status", "{}");
    out = pod;
    return kboot_ddd::ok_err();
}

// Remote worker `k3s agent` finalizer completion & Pod purge after container removal!
@kboot_ddd::CommandHandler("FinalizePod")
fn cmd_finalize_pod(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                    ns: const u8[:], name: const u8[:],
                    corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var pod = workload_ctx::PodAggregate { .. };
    let found, qerr = qry_get_pod(db, ns, name, pod);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::ok_err(); }
    var events = kboot_ddd::EventCollector { .. };
    let cleaned, cerr = workload_ctx::pod_complete_cleanup(pod, true, events, corr);
    if kboot_ddd::is_err(cerr) || !cleaned || !workload_ctx::pod_can_purge(pod) {
        return kboot_ddd::err_invariant("finalizer_blocked", "pod cannot be purged before termination");
    }
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    let _, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }
    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_pods WHERE id = ? AND deletion_timestamp_ms > 0");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, pod.meta.id[..]);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return commit_uow(db, uow, events, hub, "pods");
}

// Marks Pod Terminating (preserving finalizer until Kubelet removes the Kiri container!).
@kboot_ddd::CommandHandler("DeletePod")
fn cmd_delete_pod(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                  ns: const u8[:], name: const u8[:], now_ms: i64,
                  corr: const kboot_ddd::CorrelationContext&,
                  out: workload_ctx::PodAggregate&) -> kboot_ddd::DomainError {
    var pod = workload_ctx::PodAggregate { .. };
    let found, qerr = qry_get_pod(db, ns, name, pod);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("pod", name); }

    if pod.deletion_timestamp_ms > 0 {
        out = pod;
        return kboot_ddd::ok_err();
    }
    var events = kboot_ddd::EventCollector { .. };
    let derr = workload_ctx::pod_request_delete(pod, now_ms, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET phase = 'Terminating', deletion_timestamp_ms = ?, message = ?, rv = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, pod.deletion_timestamp_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, pod.message[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, pod.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, pod.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, pod.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, pod.meta.loaded_version);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_concurrency("pod modified concurrently during delete");
    }
    kboot_ddd::aggregate_mark_persisted(pod.meta);
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = commit_uow(db, uow, events, hub, "pods");
    if kboot_ddd::is_err(ec) { return ec; }
    out = pod;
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
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        ns: kboot_ddd::clip(ns[..], 63),
        name: kboot_ddd::clip(nm[..], 63),
        replicas: reps,
        image: kboot_ddd::clip(img[..], 255),
        command: kboot_ddd::clip(cmd[..], 255),
        args: kboot_ddd::clip(args[..], 511),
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
    };
}

let DEP_SELECT_COLS: const u8[:] = "SELECT id, namespace, name, replicas, image, command, args, env_json, configmap_ref, secret_ref, container_port, selector_key, selector_val, generation, observed_generation, ready_replicas, version, created_at_ms, updated_at_ms, template_hash FROM k3s_deployments";

@kboot_ddd::QueryHandler("GetDeployment")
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

@kboot_ddd::QueryHandler("ListDeployments")
fn qry_list_deployments(db: const kboot_orm::Db&, ns: const u8[:],
                        out: workload_ctx::DeploymentAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql: u8[>..] = if ns.len > 0 {
        str(DEP_SELECT_COLS, " WHERE namespace = ? ORDER BY name ASC")
    } else {
        str(DEP_SELECT_COLS, " ORDER BY namespace ASC, name ASC")
    };
    let stmt, err = kboot_orm::db_prepare(db, sql[..]);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        out.push(hydrate_deployment(stmt));
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("CreateDeployment")
fn cmd_create_deployment(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         ns_name: const u8[:], name: const u8[:], replicas: i64,
                         image: const u8[:], command: const u8[:], args: const u8[:],
                         env_json: const u8[:], cm_ref: const u8[:], sec_ref: const u8[:],
                         container_port: i64, sel_key: const u8[:], sel_val: const u8[:],
                         corr: const kboot_ddd::CorrelationContext&,
                         out: workload_ctx::DeploymentAggregate&) -> kboot_ddd::DomainError {
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found_ns, nerr = qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !found_ns { return kboot_ddd::err_not_found("namespace", ns_name); }

    var existing = workload_ctx::DeploymentAggregate { .. };
    let dup, qerr = qry_get_deployment(db, ns_name, name, existing);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if dup { return kboot_ddd::err_conflict("deployment_exists", name); }

    var events = kboot_ddd::EventCollector { .. };
    let dep, derr = workload_ctx::deployment_create(
        ns, name, replicas, image, command, args, env_json, cm_ref, sec_ref,
        container_port, sel_key, sel_val, events, corr,
    );
    if kboot_ddd::is_err(derr) { return derr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_deployments (id, namespace, name, replicas, image, command, args, env_json, configmap_ref, secret_ref, container_port, selector_key, selector_val, generation, observed_generation, ready_replicas, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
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
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_conflict("deployment_exists", name);
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = commit_uow(db, uow, events, hub, "deployments");
    if kboot_ddd::is_err(ec) { return ec; }
    out = dep;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("ScaleDeployment")
fn cmd_scale_deployment(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        ns: const u8[:], name: const u8[:], new_replicas: i64,
                        expected_version: i64, corr: const kboot_ddd::CorrelationContext&,
                        out: workload_ctx::DeploymentAggregate&) -> kboot_ddd::DomainError {
    var dep = workload_ctx::DeploymentAggregate { .. };
    let found, qerr = qry_get_deployment(db, ns, name, dep);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("deployment", name); }
    if expected_version > 0 && dep.meta.loaded_version != expected_version {
        return kboot_ddd::err_concurrency("deployment resourceVersion mismatch (CAS 409)");
    }

    var events = kboot_ddd::EventCollector { .. };
    let derr = workload_ctx::deployment_scale(dep, new_replicas, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_deployments SET replicas = ?, generation = ?, rv = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_int(stmt, 1, dep.replicas);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, dep.generation);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, dep.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, dep.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, dep.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, dep.meta.loaded_version);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_concurrency("deployment modified concurrently");
    }
    kboot_ddd::aggregate_mark_persisted(dep.meta);
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = commit_uow(db, uow, events, hub, "deployments");
    if kboot_ddd::is_err(ec) { return ec; }
    out = dep;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("RolloutDeployment")
fn cmd_update_deployment_image(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                               ns: const u8[:], name: const u8[:],
                               new_image: const u8[:], new_args: const u8[:],
                               expected_version: i64, corr: const kboot_ddd::CorrelationContext&,
                               out: workload_ctx::DeploymentAggregate&) -> kboot_ddd::DomainError {
    var dep = workload_ctx::DeploymentAggregate { .. };
    let found, qerr = qry_get_deployment(db, ns, name, dep);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("deployment", name); }
    if expected_version > 0 && dep.meta.loaded_version != expected_version {
        return kboot_ddd::err_concurrency("deployment resourceVersion mismatch (CAS 409)");
    }
    var events = kboot_ddd::EventCollector { .. };
    let derr = workload_ctx::deployment_update_image(dep, new_image, new_args, events, corr);
    if kboot_ddd::is_err(derr) { return derr; }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_deployments SET image = ?, args = ?, generation = ?, template_hash = ?, rv = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ?");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, dep.image[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, dep.args[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 3, dep.generation);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, dep.template_hash[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, dep.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, dep.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 8, dep.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, dep.meta.loaded_version);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_concurrency("deployment modified concurrently");
    }
    kboot_ddd::aggregate_mark_persisted(dep.meta);
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = commit_uow(db, uow, events, hub, "deployments");
    if kboot_ddd::is_err(ec) { return ec; }
    out = dep;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("DeleteDeployment")
fn cmd_delete_deployment(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         ns: const u8[:], name: const u8[:], now_ms: i64,
                         corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    var dep = workload_ctx::DeploymentAggregate { .. };
    let found, qerr = qry_get_deployment(db, ns, name, dep);
    if kboot_ddd::is_err(qerr) { return qerr; }
    if !found { return kboot_ddd::err_not_found("deployment", name); }

    // Mark all owned pods Terminating so kubelet cleanly stops & deletes their Kiri containers
    var owned: workload_ctx::PodAggregate[>..] = [];
    let _ = qry_list_pods_by_owner(db, dep.meta.id[..], owned);
    for i in owned.len {
        var dummy = workload_ctx::PodAggregate { .. };
        let _ = cmd_delete_pod(db, hub, owned[i].ns[..], owned[i].name[..], now_ms, corr, dummy);
    }

    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_deployments WHERE id = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, dep.meta.id[..]);
    let _ = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// ConfigMap, Secret (Encrypted-at-Rest), Service, and Endpoints
// ---------------------------------------------------------------------------

@kboot_ddd::QueryHandler("GetConfigMap")
fn qry_get_configmap(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                     out: config_ctx::ConfigMapAggregate&) -> bool, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, namespace, name, data_json, immutable, version, created_at_ms, updated_at_ms FROM k3s_configmaps WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false, kboot_ddd::ok_err();
    }
    var id: u8[>..] = []; col_str(stmt, 0, id);
    var nss: u8[>..] = []; col_str(stmt, 1, nss);
    var nm: u8[>..] = []; col_str(stmt, 2, nm);
    var dj: u8[>..] = []; col_str(stmt, 3, dj);
    let imm = kboot_orm::sqlite_col_int(stmt, 4) != 0;
    let ver = kboot_orm::sqlite_col_int(stmt, 5);
    let c_at = kboot_orm::sqlite_col_int(stmt, 6);
    let u_at = kboot_orm::sqlite_col_int(stmt, 7);
    kboot_orm::sqlite_finalize(stmt);
    out = config_ctx::ConfigMapAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        ns: kboot_ddd::clip(nss[..], 63),
        name: kboot_ddd::clip(nm[..], 63),
        data_json: kboot_ddd::clip(dj[..], 2047),
        immutable: imm,
    };
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("ListConfigMaps")
fn qry_list_configmaps(db: const kboot_orm::Db&, ns: const u8[:],
                       out: config_ctx::ConfigMapAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT id, namespace, name, data_json, immutable, version, created_at_ms, updated_at_ms FROM k3s_configmaps WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, data_json, immutable, version, created_at_ms, updated_at_ms FROM k3s_configmaps ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; col_str(stmt, 0, id);
        var nss: u8[>..] = []; col_str(stmt, 1, nss);
        var nm: u8[>..] = []; col_str(stmt, 2, nm);
        var dj: u8[>..] = []; col_str(stmt, 3, dj);
        let imm = kboot_orm::sqlite_col_int(stmt, 4) != 0;
        let ver = kboot_orm::sqlite_col_int(stmt, 5);
        let c_at = kboot_orm::sqlite_col_int(stmt, 6);
        let u_at = kboot_orm::sqlite_col_int(stmt, 7);
        out.push(config_ctx::ConfigMapAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
            ns: kboot_ddd::clip(nss[..], 63),
            name: kboot_ddd::clip(nm[..], 63),
            data_json: kboot_ddd::clip(dj[..], 2047),
            immutable: imm,
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("UpsertConfigMap")
fn cmd_upsert_configmap(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        ns_name: const u8[:], name: const u8[:],
                        data_json: const u8[:], immutable: bool,
                        corr: const kboot_ddd::CorrelationContext&,
                        out: config_ctx::ConfigMapAggregate&) -> kboot_ddd::DomainError {
    var existing = config_ctx::ConfigMapAggregate { .. };
    let found, qerr = qry_get_configmap(db, ns_name, name, existing);
    if kboot_ddd::is_err(qerr) { return qerr; }

    var events = kboot_ddd::EventCollector { .. };
    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    if found {
        let uerr = config_ctx::configmap_update(existing, data_json, immutable, events, corr);
        if kboot_ddd::is_err(uerr) { let _ = kboot_orm::db_rollback(db); return uerr; }
        let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_configmaps SET data_json = ?, immutable = ?, rv = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ?");
        if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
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
            let _ = kboot_orm::db_rollback(db);
            return kboot_ddd::err_concurrency("configmap modified concurrently");
        }
        kboot_ddd::aggregate_mark_persisted(existing.meta);
        let _ = kboot_ddd::uow_mark_dirty(uow);
        let ec = commit_uow(db, uow, events, hub, "configmaps");
        if kboot_ddd::is_err(ec) { return ec; }
        out = existing;
        return kboot_ddd::ok_err();
    }

    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found_ns, nerr = qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(nerr) { let _ = kboot_orm::db_rollback(db); return nerr; }
    if !found_ns { let _ = kboot_orm::db_rollback(db); return kboot_ddd::err_not_found("namespace", ns_name); }

    let cm, cerr = config_ctx::configmap_create(ns, name, data_json, immutable, events, corr);
    if kboot_ddd::is_err(cerr) { let _ = kboot_orm::db_rollback(db); return cerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_configmaps (id, namespace, name, data_json, immutable, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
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
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_conflict("configmap_exists", name);
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = commit_uow(db, uow, events, hub, "configmaps");
    if kboot_ddd::is_err(ec) { return ec; }
    out = cm;
    return kboot_ddd::ok_err();
}

fn load_db_enc_keys(db: const kboot_orm::Db&, enabled_out: bool&,
                    pkid_out: u8[>..]&, pkey_out: u8[>..]&,
                    okid_out: u8[>..]&, okey_out: u8[>..]&) -> bool {
    enabled_out = true;
    pkid_out.clear(); pkey_out.clear(); okid_out.clear(); okey_out.clear();
    let st, err = kboot_orm::db_prepare(db, "SELECT enabled, primary_key_id, primary_key, prev_key_id, prev_key FROM k3s_enc_state WHERE id = 1");
    if kboot_ddd::is_err(err) { return false; }
    if kboot_orm::sqlite_step(st) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(st);
        return false;
    }
    enabled_out = kboot_orm::sqlite_col_int(st, 0) != 0;
    col_str(st, 1, pkid_out);
    col_str(st, 2, pkey_out);
    col_str(st, 3, okid_out);
    col_str(st, 4, okey_out);
    kboot_orm::sqlite_finalize(st);
    return true;
}

@kboot_ddd::CommandHandler("CreateSecretEncrypted")
fn cmd_create_secret(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                     master_key: const u8[:], key_id: const u8[:],
                     ns_name: const u8[:], name: const u8[:], secret_type: const u8[:],
                     plaintext_data_json: const u8[:],
                     corr: const kboot_ddd::CorrelationContext&,
                     out: config_ctx::SecretAggregate&) -> kboot_ddd::DomainError {
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found_ns, nerr = qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !found_ns { return kboot_ddd::err_not_found("namespace", ns_name); }

    let body = if plaintext_data_json.len > 0 { plaintext_data_json } else { "{}" };
    if body[0] != '{' {
        return kboot_ddd::err_validation("data", "Secret data must be a JSON object");
    }

    var enc_enabled = true;
    var db_pkid: u8[>..] = []; var db_pkey: u8[>..] = [];
    var db_okid: u8[>..] = []; var db_okey: u8[>..] = [];
    let has_state = load_db_enc_keys(db, enc_enabled, db_pkid, db_pkey, db_okid, db_okey);
    let eff_key: const u8[:] = if has_state && db_pkey.len >= 16 { db_pkey[..] } else { master_key };
    let eff_kid: const u8[:] = if has_state && db_pkid.len > 0 { db_pkid[..] } else { key_id };

    var events = kboot_ddd::EventCollector { .. };
    var sec = config_ctx::SecretAggregate { .. };
    if has_state && !enc_enabled {
        var plain_blob: u8[>..] = [];
        plain_blob.append(secret_cipher::PLAIN_PREFIX);
        plain_blob.append(body);
        let s, serr = config_ctx::secret_create_plaintext(ns, name, secret_type, plain_blob[..], events, corr);
        if kboot_ddd::is_err(serr) { return serr; }
        sec = s;
    } else {
        var enc_blob: u8[>..] = [];
        let eenc = secret_cipher::encrypt_secret(eff_key, eff_kid, body, enc_blob);
        if kboot_ddd::is_err(eenc) { return eenc; }
        let s, serr = config_ctx::secret_create_encrypted(ns, name, secret_type, enc_blob[..], eff_kid, events, corr);
        if kboot_ddd::is_err(serr) { return serr; }
        sec = s;
    }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_secrets (id, namespace, name, secret_type, encrypted_blob, key_id, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, sec.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, sec.ns[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, sec.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, sec.secret_type[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, sec.encrypted_blob[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, sec.key_id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, sec.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 9, sec.meta.created_at_ms);
    let _ = kboot_orm::sqlite_bind_int(stmt, 10, sec.meta.updated_at_ms);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_conflict("secret_exists", name);
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = commit_uow(db, uow, events, hub, "secrets");
    if kboot_ddd::is_err(ec) { return ec; }
    out = sec;
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("GetSecretDecrypted")
fn qry_get_secret_decrypted(db: const kboot_orm::Db&, master_key: const u8[:],
                            ns: const u8[:], name: const u8[:],
                            meta_out: config_ctx::SecretAggregate&,
                            plaintext_out: u8[>..]&) -> bool, kboot_ddd::DomainError {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT id, namespace, name, secret_type, encrypted_blob, key_id, version, created_at_ms, updated_at_ms FROM k3s_secrets WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(err) { return false, err; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, name);
    if kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_ROW {
        kboot_orm::sqlite_finalize(stmt);
        return false, kboot_ddd::ok_err();
    }
    var id: u8[>..] = []; col_str(stmt, 0, id);
    var nss: u8[>..] = []; col_str(stmt, 1, nss);
    var nm: u8[>..] = []; col_str(stmt, 2, nm);
    var st: u8[>..] = []; col_str(stmt, 3, st);
    var blob: u8[>..] = []; col_str(stmt, 4, blob);
    var kid: u8[>..] = []; col_str(stmt, 5, kid);
    let ver = kboot_orm::sqlite_col_int(stmt, 6);
    let c_at = kboot_orm::sqlite_col_int(stmt, 7);
    let u_at = kboot_orm::sqlite_col_int(stmt, 8);
    kboot_orm::sqlite_finalize(stmt);

    var derr = kboot_ddd::ok_err();
    if starts_with(blob[..], secret_cipher::PLAIN_PREFIX) {
        plaintext_out.clear();
        plaintext_out.append(blob[secret_cipher::PLAIN_PREFIX.len..]);
    } else {
        var enc_en = true;
        var db_pkid: u8[>..] = []; var db_pkey: u8[>..] = [];
        var db_okid: u8[>..] = []; var db_okey: u8[>..] = [];
        if load_db_enc_keys(db, enc_en, db_pkid, db_pkey, db_okid, db_okey) && db_pkey.len >= 16 {
            derr = secret_cipher::decrypt_secret_with_fallback(db_pkey[..], "", db_okey[..], "", blob[..], plaintext_out);
            if kboot_ddd::is_err(derr) && master_key.len >= 16 {
                derr = secret_cipher::decrypt_secret(master_key, kid[..], blob[..], plaintext_out);
            }
        } else {
            derr = secret_cipher::decrypt_secret(master_key, kid[..], blob[..], plaintext_out);
        }
    }
    if kboot_ddd::is_err(derr) { return false, derr; }
    meta_out = config_ctx::SecretAggregate {
        meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
        ns: kboot_ddd::clip(nss[..], 63),
        name: kboot_ddd::clip(nm[..], 63),
        secret_type: kboot_ddd::clip(st[..], 63),
        encrypted_blob: kboot_ddd::clip(blob[..], 4095),
        key_id: kboot_ddd::clip(kid[..], 31),
    };
    return true, kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("ListSecrets")
fn qry_list_secrets(db: const kboot_orm::Db&, ns: const u8[:],
                    out: config_ctx::SecretAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT id, namespace, name, secret_type, encrypted_blob, key_id, version, created_at_ms, updated_at_ms FROM k3s_secrets WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, secret_type, encrypted_blob, key_id, version, created_at_ms, updated_at_ms FROM k3s_secrets ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; col_str(stmt, 0, id);
        var nss: u8[>..] = []; col_str(stmt, 1, nss);
        var nm: u8[>..] = []; col_str(stmt, 2, nm);
        var st: u8[>..] = []; col_str(stmt, 3, st);
        var blob: u8[>..] = []; col_str(stmt, 4, blob);
        var kid: u8[>..] = []; col_str(stmt, 5, kid);
        let ver = kboot_orm::sqlite_col_int(stmt, 6);
        let c_at = kboot_orm::sqlite_col_int(stmt, 7);
        let u_at = kboot_orm::sqlite_col_int(stmt, 8);
        out.push(config_ctx::SecretAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
            ns: kboot_ddd::clip(nss[..], 63),
            name: kboot_ddd::clip(nm[..], 63),
            secret_type: kboot_ddd::clip(st[..], 63),
            encrypted_blob: kboot_ddd::clip(blob[..], 4095),
            key_id: kboot_ddd::clip(kid[..], 31),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Service & Endpoints Commands & Queries
// ---------------------------------------------------------------------------

fn alloc_free_cluster_ip(db: const kboot_orm::Db&, out: u8[>..]&) -> bool {
    for slot in 1..2048 {
        var cand: u8[>..] = [];
        if !config_ctx::cluster_ip_for_slot(slot, cand) { return false; }
        let stmt, err = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_services WHERE cluster_ip = ?");
        if kboot_ddd::is_err(err) { return false; }
        let _ = kboot_orm::sqlite_bind_text(stmt, 1, cand[..]);
        let used = kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW;
        kboot_orm::sqlite_finalize(stmt);
        if !used {
            out.clear();
            out.append(cand[..]);
            return true;
        }
    }
    return false;
}

fn alloc_free_node_port(db: const kboot_orm::Db&) -> i64 {
    var p: i64 = 30000;
    while p <= 32767 {
        let stmt, err = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_services WHERE node_port = ?");
        if kboot_ddd::is_err(err) { return 0; }
        let _ = kboot_orm::sqlite_bind_int(stmt, 1, p);
        let used = kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW;
        kboot_orm::sqlite_finalize(stmt);
        if !used { return p; }
        p += 1;
    }
    return 0;
}

@kboot_ddd::QueryHandler("ListServices")
fn qry_list_services(db: const kboot_orm::Db&, ns: const u8[:],
                     out: config_ctx::ServiceAggregate[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT id, namespace, name, service_type, cluster_ip, port, target_port, node_port, port_name, selector_key, selector_val, version, created_at_ms, updated_at_ms FROM k3s_services WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, service_type, cluster_ip, port, target_port, node_port, port_name, selector_key, selector_val, version, created_at_ms, updated_at_ms FROM k3s_services ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; col_str(stmt, 0, id);
        var nss: u8[>..] = []; col_str(stmt, 1, nss);
        var nm: u8[>..] = []; col_str(stmt, 2, nm);
        var st: u8[>..] = []; col_str(stmt, 3, st);
        var cip: u8[>..] = []; col_str(stmt, 4, cip);
        let p = kboot_orm::sqlite_col_int(stmt, 5);
        let tp = kboot_orm::sqlite_col_int(stmt, 6);
        let np = kboot_orm::sqlite_col_int(stmt, 7);
        var pn: u8[>..] = []; col_str(stmt, 8, pn);
        var sk: u8[>..] = []; col_str(stmt, 9, sk);
        var sv: u8[>..] = []; col_str(stmt, 10, sv);
        let ver = kboot_orm::sqlite_col_int(stmt, 11);
        let c_at = kboot_orm::sqlite_col_int(stmt, 12);
        let u_at = kboot_orm::sqlite_col_int(stmt, 13);
        out.push(config_ctx::ServiceAggregate {
            meta: kboot_ddd::aggregate_reconstitute(id[..], ver, c_at, u_at, 0),
            ns: kboot_ddd::clip(nss[..], 63),
            name: kboot_ddd::clip(nm[..], 63),
            service_type: kboot_ddd::clip(st[..], 31),
            cluster_ip: kboot_ddd::clip(cip[..], 31),
            port: p,
            target_port: tp,
            node_port: np,
            port_name: kboot_ddd::clip(pn[..], 31),
            selector_key: kboot_ddd::clip(sk[..], 63),
            selector_val: kboot_ddd::clip(sv[..], 63),
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}

@kboot_ddd::QueryHandler("GetService")
fn qry_get_service(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:],
                   out: config_ctx::ServiceAggregate&) -> bool, kboot_ddd::DomainError {
    var list: config_ctx::ServiceAggregate[>..] = [];
    let err = qry_list_services(db, ns, list);
    if kboot_ddd::is_err(err) { return false, err; }
    for i in list.len {
        if list[i].name[..] == name { out = list[i]; return true, kboot_ddd::ok_err(); }
    }
    return false, kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("CreateServiceExt")
fn cmd_create_service_ext(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                          ns_name: const u8[:], name: const u8[:], service_type: const u8[:],
                          port: i64, target_port: i64, node_port_in: i64, port_name: const u8[:],
                          sel_key: const u8[:], sel_val: const u8[:],
                          corr: const kboot_ddd::CorrelationContext&,
                          out: config_ctx::ServiceAggregate&) -> kboot_ddd::DomainError {
    var ns = cluster_ctx::NamespaceAggregate { .. };
    let found_ns, nerr = qry_get_namespace(db, ns_name, ns);
    if kboot_ddd::is_err(nerr) { return nerr; }
    if !found_ns { return kboot_ddd::err_not_found("namespace", ns_name); }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    let eb = kboot_orm::db_begin(db);
    if kboot_ddd::is_err(eb) { return eb; }

    var cip: u8[>..] = [];
    if !alloc_free_cluster_ip(db, cip) {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_infra("ipam_exhausted", "no free ClusterIP in 10.43.0.0/16");
    }

    var events = kboot_ddd::EventCollector { .. };
    var svc, serr = config_ctx::service_create(ns, name, service_type, cip[..], port, target_port, sel_key, sel_val, events, corr);
    if kboot_ddd::is_err(serr) { let _ = kboot_orm::db_rollback(db); return serr; }
    var eff_np = node_port_in;
    if (svc.service_type[..] == "NodePort" || svc.service_type[..] == "LoadBalancer") && eff_np <= 0 {
        eff_np = alloc_free_node_port(db);
    }
    if eff_np > 0 && (eff_np < 30000 || eff_np > 32767) {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_validation("nodePort", "nodePort must be in 30000..32767");
    }
    svc.node_port = eff_np;
    svc.port_name = kboot_ddd::clip(port_name, 31);

    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return rerr; }

    let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_services (id, namespace, name, service_type, cluster_ip, port, target_port, node_port, port_name, selector_key, selector_val, rv, version, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return perr; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, svc.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, svc.ns[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, svc.name[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 4, svc.service_type[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 5, svc.cluster_ip[..]);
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
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE {
        let _ = kboot_orm::db_rollback(db);
        return kboot_ddd::err_conflict("service_exists", name);
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    let ec = commit_uow(db, uow, events, hub, "services");
    if kboot_ddd::is_err(ec) { return ec; }
    out = svc;
    return kboot_ddd::ok_err();
}

@kboot_ddd::CommandHandler("CreateService")
fn cmd_create_service(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                      ns_name: const u8[:], name: const u8[:], service_type: const u8[:],
                      port: i64, target_port: i64, sel_key: const u8[:], sel_val: const u8[:],
                      corr: const kboot_ddd::CorrelationContext&,
                      out: config_ctx::ServiceAggregate&) -> kboot_ddd::DomainError {
    return cmd_create_service_ext(db, hub, ns_name, name, service_type, port, target_port, 0, "", sel_key, sel_val, corr, out);
}

fn cmd_delete_service(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let st, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_services WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, name);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("svc_delete", "failed deleting service"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found("service", name); }
    let ep, epe = kboot_orm::db_prepare(db, "DELETE FROM k3s_endpoints WHERE namespace = ? AND name = ?");
    if !kboot_ddd::is_err(epe) {
        let _ = kboot_orm::sqlite_bind_text(ep, 1, ns);
        let _ = kboot_orm::sqlite_bind_text(ep, 2, name);
        let _ = kboot_orm::sqlite_step(ep);
        kboot_orm::sqlite_finalize(ep);
    }
    return kboot_ddd::ok_err();
}

fn cmd_delete_configmap(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let st, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_configmaps WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, name);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("cm_delete", "failed deleting configmap"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found("configmap", name); }
    return kboot_ddd::ok_err();
}

fn cmd_delete_secret(db: const kboot_orm::Db&, ns: const u8[:], name: const u8[:]) -> kboot_ddd::DomainError {
    let st, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_secrets WHERE namespace = ? AND name = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, ns);
    let _ = kboot_orm::sqlite_bind_text(st, 2, name);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("secret_delete", "failed deleting secret"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found("secret", name); }
    return kboot_ddd::ok_err();
}

fn cmd_delete_node(db: const kboot_orm::Db&, name: const u8[:]) -> kboot_ddd::DomainError {
    let st, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_nodes WHERE name = ?");
    if kboot_ddd::is_err(perr) { return perr; }
    let _ = kboot_orm::sqlite_bind_text(st, 1, name);
    let rc = kboot_orm::sqlite_step(st);
    kboot_orm::sqlite_finalize(st);
    if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("node_delete", "failed deleting node"); }
    if kboot_orm::sqlite_changes(db.handle) == 0 { return kboot_ddd::err_not_found("node", name); }
    return kboot_ddd::ok_err();
}

fn cmd_patch_node(db: const kboot_orm::Db&, name: const u8[:], set_sched: bool, schedulable: bool,
                  labels_json: const u8[:], taints_json: const u8[:], external_ip: const u8[:]) -> kboot_ddd::DomainError {
    if set_sched {
        let st, pe = kboot_orm::db_prepare(db, "UPDATE k3s_nodes SET schedulable = ?, version = version + 1, updated_at_ms = ? WHERE name = ?");
        if kboot_ddd::is_err(pe) { return pe; }
        let _ = kboot_orm::sqlite_bind_int(st, 1, if schedulable { 1 } else { 0 });
        let _ = kboot_orm::sqlite_bind_int(st, 2, kboot_ddd::now_ms());
        let _ = kboot_orm::sqlite_bind_text(st, 3, name);
        let rc = kboot_orm::sqlite_step(st);
        kboot_orm::sqlite_finalize(st);
        if rc != kboot_orm::SQLITE_DONE { return kboot_ddd::err_infra("node_patch", "failed updating node"); }
    }
    if labels_json.len >= 2 {
        let st, pe = kboot_orm::db_prepare(db, "UPDATE k3s_nodes SET labels_json = ?, version = version + 1 WHERE name = ?");
        if !kboot_ddd::is_err(pe) {
            let _ = kboot_orm::sqlite_bind_text(st, 1, labels_json);
            let _ = kboot_orm::sqlite_bind_text(st, 2, name);
            let _ = kboot_orm::sqlite_step(st);
            kboot_orm::sqlite_finalize(st);
        }
    }
    if taints_json.len >= 2 {
        let st, pe = kboot_orm::db_prepare(db, "UPDATE k3s_nodes SET taints_json = ?, version = version + 1 WHERE name = ?");
        if !kboot_ddd::is_err(pe) {
            let _ = kboot_orm::sqlite_bind_text(st, 1, taints_json);
            let _ = kboot_orm::sqlite_bind_text(st, 2, name);
            let _ = kboot_orm::sqlite_step(st);
            kboot_orm::sqlite_finalize(st);
        }
    }
    if external_ip.len > 0 {
        let st, pe = kboot_orm::db_prepare(db, "UPDATE k3s_nodes SET external_ip = ?, version = version + 1 WHERE name = ?");
        if !kboot_ddd::is_err(pe) {
            let _ = kboot_orm::sqlite_bind_text(st, 1, external_ip);
            let _ = kboot_orm::sqlite_bind_text(st, 2, name);
            let _ = kboot_orm::sqlite_step(st);
            kboot_orm::sqlite_finalize(st);
        }
    }
    return kboot_ddd::ok_err();
}

struct EndpointRecord {
    id: u8[..63] = "",
    ns: u8[..63] = "",
    name: u8[..63] = "",
    addresses_json: u8[..1023] = "[]",
    port: i64 = 80,
    version: i64 = 1,
}

@kboot_ddd::QueryHandler("ListEndpoints")
fn qry_list_endpoints(db: const kboot_orm::Db&, ns: const u8[:],
                      out: EndpointRecord[>..]&) -> kboot_ddd::DomainError {
    let sql = if ns.len > 0 {
        "SELECT id, namespace, name, addresses_json, port, version FROM k3s_endpoints WHERE namespace = ? ORDER BY name ASC"
    } else {
        "SELECT id, namespace, name, addresses_json, port, version FROM k3s_endpoints ORDER BY namespace ASC, name ASC"
    };
    let stmt, err = kboot_orm::db_prepare(db, sql);
    if kboot_ddd::is_err(err) { return err; }
    if ns.len > 0 { let _ = kboot_orm::sqlite_bind_text(stmt, 1, ns); }
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        var id: u8[>..] = []; col_str(stmt, 0, id);
        var nss: u8[>..] = []; col_str(stmt, 1, nss);
        var nm: u8[>..] = []; col_str(stmt, 2, nm);
        var aj: u8[>..] = []; col_str(stmt, 3, aj);
        let p = kboot_orm::sqlite_col_int(stmt, 4);
        let ver = kboot_orm::sqlite_col_int(stmt, 5);
        out.push(EndpointRecord {
            id: kboot_ddd::clip(id[..], 63),
            ns: kboot_ddd::clip(nss[..], 63),
            name: kboot_ddd::clip(nm[..], 63),
            addresses_json: kboot_ddd::clip(aj[..], 1023),
            port: p,
            version: ver,
        });
    }
    kboot_orm::sqlite_finalize(stmt);
    return kboot_ddd::ok_err();
}
