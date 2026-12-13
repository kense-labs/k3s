// Application Layer: Kube-Scheduler (Atomic CAS Pod-to-Node Binding)

namespace scheduler_service;

import std;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;
import src.infrastructure.schema;
import src.application.apiserver_service;

fn schedule_pending_pods_local(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                               local_node: const u8[:], now_ms: i64) -> i64 {
    var nodes: cluster_ctx::NodeAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_nodes(db, nodes)) || nodes.len == 0 {
        return 0;
    }
    var pods: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "", pods)) {
        return 0;
    }
    let corr = kboot_ddd::correlation_new("controller", "k3s-scheduler", "cluster");
    var scheduled_count: i64 = 0;

    for pi in pods.len {
        var pod = pods[pi];
        if pod.phase[..] != "Pending" || pod.deletion_timestamp_ms > 0 || pod.node_name.len > 0 {
            continue;
        }
        // Pick least-loaded Ready & schedulable Node (pinning local-path PVC pods to local_node)
        var best_idx: i64 = -1;
        var best_load: i64 = 999999;
        for ni in nodes.len {
            if pod.pvc_name.len > 0 && local_node.len > 0 && nodes[ni].name[..] != local_node { continue; }
            let load = apiserver_service::qry_count_node_pods(db, nodes[ni].name[..]);
            let spec = cluster_ctx::spec_node_schedulable(nodes[ni], load, now_ms);
            if spec.satisfied && load < best_load {
                best_load = load;
                best_idx = ni;
            }
        }
        if best_idx < 0 { continue; }

        var events = kboot_ddd::EventCollector { .. };
        let serr = workload_ctx::pod_schedule(pod, nodes[best_idx], best_load, now_ms, events, corr);
        if kboot_ddd::is_err(serr) { continue; }

        var uow = kboot_ddd::UnitOfWork { .. };
        let _ = kboot_ddd::uow_begin(uow);
        if kboot_ddd::is_err(kboot_orm::db_begin(db)) { continue; }

        let rv, rerr = schema::next_rv(db);
        if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); continue; }

        // Atomic CAS binding: guarantees single node binding even under concurrent schedulers
        let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET phase = 'Scheduled', node_name = ?, message = ?, rv = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ? AND phase = 'Pending' AND deletion_timestamp_ms = 0");
        if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); continue; }
        let _ = kboot_orm::sqlite_bind_text(stmt, 1, pod.node_name[..]);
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
            continue;
        }
        let _ = kboot_ddd::uow_mark_dirty(uow);
        if !kboot_ddd::is_err(apiserver_service::commit_uow(db, uow, events, hub, "pods")) {
            scheduled_count += 1;
        }
    }
    return scheduled_count;
}

fn schedule_pending_pods(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         now_ms: i64) -> i64 {
    return schedule_pending_pods_local(db, hub, "", now_ms);
}
