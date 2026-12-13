// Application Layer: Kube-Controller-Manager (Lease-Fenced Deployment, Node Lease & Endpoints Controllers)

namespace controller_service;

import std;
import json;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;
import src.domain.config_ctx;
import src.infrastructure.schema;
import src.application.apiserver_service;

fn label_matches(labels_json: const u8[:], key: const u8[:], val: const u8[:]) -> bool {
    if key.len == 0 || labels_json.len < 2 || labels_json[0] != '{' { return false; }
    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, err = json::parse(labels_json, nodes, buf);
    if err.len > 0 { return false; }
    let v, ok = json::as_string(json::member(root, key));
    return ok && v == val;
}

fn reconcile_node_leases(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         now_ms: i64, corr: const kboot_ddd::CorrelationContext&) -> i64 {
    var nodes: cluster_ctx::NodeAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_nodes(db, nodes)) { return 0; }
    var changed: i64 = 0;
    for i in nodes.len {
        var node = nodes[i];
        var events = kboot_ddd::EventCollector { .. };
        if !cluster_ctx::node_expire_if_stale(node, now_ms, events, corr) { continue; }
        var uow = kboot_ddd::UnitOfWork { .. };
        let _ = kboot_ddd::uow_begin(uow);
        if kboot_ddd::is_err(kboot_orm::db_begin(db)) { continue; }
        let rv, rerr = schema::next_rv(db);
        if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); continue; }
        let stmt, perr = kboot_orm::db_prepare(db, "UPDATE kk3s_nodes SET ready = 0, rv = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ?");
        if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); continue; }
        let _ = kboot_orm::sqlite_bind_int(stmt, 1, rv);
        let _ = kboot_orm::sqlite_bind_int(stmt, 2, node.meta.version);
        let _ = kboot_orm::sqlite_bind_int(stmt, 3, node.meta.updated_at_ms);
        let _ = kboot_orm::sqlite_bind_text(stmt, 4, node.meta.id[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 5, node.meta.loaded_version);
        let rc = kboot_orm::sqlite_step(stmt);
        kboot_orm::sqlite_finalize(stmt);
        if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
            let _ = kboot_orm::db_rollback(db);
            continue;
        }
        let _ = kboot_ddd::uow_mark_dirty(uow);
        if !kboot_ddd::is_err(apiserver_service::commit_uow(db, uow, events, hub, "nodes")) {
            changed += 1;
        }
    }
    return changed;
}

fn reconcile_deployments(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         lock: const kboot_orm::DistributedLock&, now_ms: i64,
                         corr: const kboot_ddd::CorrelationContext&) -> i64 {
    var deps: workload_ctx::DeploymentAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_deployments(db, "", deps)) { return 0; }
    var actions: i64 = 0;

    for di in deps.len {
        // Fence check before mutating replicas under leader lease
        if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
        let dep = deps[di];
        var owned: workload_ctx::PodAggregate[>..] = [];
        if kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db, dep.meta.id[..], owned)) {
            continue;
        }
        var active_indices: i64[>..] = [];
        var ready_cnt: i64 = 0;
        for pi in owned.len {
            let p = owned[pi];
            if p.deletion_timestamp_ms > 0 || p.phase[..] == "Terminating" || p.phase[..] == "Failed" {
                continue;
            }
            active_indices.push(pi);
            if p.phase[..] == "Running" { ready_cnt += 1; }
        }

        let delta = workload_ctx::deployment_reconcile_delta(dep.replicas, active_indices.len);
        if delta > 0 {
            var lbl: u8[>..] = [];
            lbl.push('{');
            json::format_string(lbl, dep.selector_key[..]);
            lbl.push(':');
            json::format_string(lbl, dep.selector_val[..]);
            lbl.push('}');
            let posture = workload_ctx::PodSecurityPosture { .. };
            for _ in delta {
                if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
                let tid = kboot_ddd::fast_trace_id_trc();
                var suf = tid[..];
                if suf.len > 6 { suf = suf[suf.len - 6..]; }
                var pname: u8[>..] = [];
                format(pname, dep.name[..], "-", suf);
                var created = workload_ctx::PodAggregate { .. };
                let cerr = apiserver_service::cmd_create_pod(
                    db, hub, dep.ns[..], pname[..], dep.image[..],
                    dep.command[..], dep.args[..], dep.env_json[..], lbl[..],
                    dep.configmap_ref[..], dep.secret_ref[..],
                    dep.container_port, 0, "Always", dep.meta.id[..], posture, corr, created,
                );
                if !kboot_ddd::is_err(cerr) { actions += 1; }
            }
        } else if delta < 0 {
            let excess = -delta;
            var rem = excess;
            var idx = active_indices.len - 1;
            while rem > 0 && idx >= 0 {
                if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
                let victim = owned[active_indices[idx]];
                var dummy = workload_ctx::PodAggregate { .. };
                if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, victim.ns[..], victim.name[..], now_ms, corr, dummy)) {
                    actions += 1;
                }
                rem -= 1;
                idx -= 1;
            }
        }

        // Update Deployment observed_generation and ready_replicas if changed
        if dep.ready_replicas != ready_cnt || dep.observed_generation != dep.generation {
            let stmt, perr = kboot_orm::db_prepare(db, "UPDATE kk3s_deployments SET ready_replicas = ?, observed_generation = ?, updated_at_ms = ? WHERE id = ?");
            if !kboot_ddd::is_err(perr) {
                let _ = kboot_orm::sqlite_bind_int(stmt, 1, ready_cnt);
                let _ = kboot_orm::sqlite_bind_int(stmt, 2, dep.generation);
                let _ = kboot_orm::sqlite_bind_int(stmt, 3, now_ms);
                let _ = kboot_orm::sqlite_bind_text(stmt, 4, dep.meta.id[..]);
                let _ = kboot_orm::sqlite_step(stmt);
                kboot_orm::sqlite_finalize(stmt);
            }
        }
    }
    return actions;
}

fn reconcile_endpoints(db: const kboot_orm::Db&, now_ms: i64) -> i64 {
    var svcs: config_ctx::ServiceAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_services(db, "", svcs)) { return 0; }
    var pods: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "", pods)) { return 0; }
    var updated: i64 = 0;

    for si in svcs.len {
        let svc = svcs[si];
        var addrs: u8[>..] = [];
        addrs.push('[');
        var ac: i64 = 0;
        if svc.ns[..] == "default" && svc.name[..] == "kubernetes" {
            addrs.append("{\"ip\":\"127.0.0.1\"}");
            ac = 1;
        } else {
            for pi in pods.len {
                let p = pods[pi];
                if p.ns[..] != svc.ns[..] || p.phase[..] != "Running" || p.deletion_timestamp_ms > 0 || p.pod_ip.len == 0 {
                    continue;
                }
                if label_matches(p.labels_json[..], svc.selector_key[..], svc.selector_val[..]) {
                    if ac > 0 { addrs.push(','); }
                    addrs.append("{\"ip\":");
                    json::format_string(addrs, p.pod_ip[..]);
                    addrs.append(",\"pod\":");
                    json::format_string(addrs, p.name[..]);
                    addrs.push('}');
                    ac += 1;
                }
            }
        }
        addrs.push(']');

        let ep_id = str("ep_", svc.ns[..], "_", svc.name[..]);
        let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO kk3s_endpoints (id, namespace, name, addresses_json, port, rv, version, updated_at_ms) VALUES (?, ?, ?, ?, ?, 1, 1, ?) ON CONFLICT(namespace, name) DO UPDATE SET addresses_json = excluded.addresses_json, port = excluded.port, version = version + 1, updated_at_ms = excluded.updated_at_ms");
        if !kboot_ddd::is_err(perr) {
            let _ = kboot_orm::sqlite_bind_text(stmt, 1, ep_id[..]);
            let _ = kboot_orm::sqlite_bind_text(stmt, 2, svc.ns[..]);
            let _ = kboot_orm::sqlite_bind_text(stmt, 3, svc.name[..]);
            let _ = kboot_orm::sqlite_bind_text(stmt, 4, addrs[..]);
            let _ = kboot_orm::sqlite_bind_int(stmt, 5, svc.target_port);
            let _ = kboot_orm::sqlite_bind_int(stmt, 6, now_ms);
            if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE { updated += 1; }
            kboot_orm::sqlite_finalize(stmt);
        }
    }
    return updated;
}

// Run one lease-fenced controller-manager reconciliation cycle.
fn reconcile_controllers_once(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                              now_ms: i64) -> i64 {
    var lock = kboot_orm::DistributedLock { .. };
    let acquired, lerr = kboot_orm::lock_acquire(db, "kk3s-controller-leader", 15000, now_ms, lock);
    if kboot_ddd::is_err(lerr) || !acquired {
        return 0;
    }
    let corr = kboot_ddd::correlation_new("controller", "kk3s-controller-manager", "cluster");
    let n1 = reconcile_node_leases(db, hub, now_ms, corr);
    let n2 = reconcile_deployments(db, hub, lock, now_ms, corr);
    let n3 = reconcile_endpoints(db, now_ms);
    let _, _ = kboot_orm::lock_release(db, lock);
    return n1 + n2 + n3;
}
