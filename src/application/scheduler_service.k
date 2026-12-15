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

fn prepare_binding(db: const kboot_orm::Db&) -> u64 {
    return kboot_orm::db_prepare_fast(db, """
        UPDATE k3s_pods SET phase = 'Scheduled', node_name = ?1, node_uid = ?8, message = ?2,
            rv = ?3, version = ?4, updated_at_ms = ?5
        WHERE id = ?6 AND version = ?7 AND phase = 'Pending'
          AND deletion_timestamp_ms = 0 AND node_name = ''
          AND EXISTS (
              SELECT 1 FROM k3s_nodes AS n
              WHERE n.name = ?1 AND n.id = ?8 AND n.ready = 1
                AND n.schedulable = 1 AND n.lease_expires_at_ms >= ?9
                AND n.capacity_pods > (
                    SELECT COUNT(*) FROM k3s_pods WHERE node_name = ?1
                      AND deletion_timestamp_ms = 0 AND phase != 'Succeeded' AND phase != 'Failed'
                )
          )
    """);
}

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
    // Snapshot loads once per cycle. Only advance a load on durable binding.
    // The SQL guard below independently checks current capacity under the
    // writer transaction in case another scheduler changed this snapshot.
    var loads: i64[>..] = [];
    var stmt: u64 = 0;
    defer { if stmt != 0 { kboot_orm::sqlite_finalize(stmt); } }

    for pi in pods.len {
        var pod = pods[pi];
        if pod.phase[..] != "Pending" {
            continue;
        }
        if loads.len == 0 {
            // Prepare lazily once per non-empty cycle. The statement is
            // longer than the ORM statement cache's SQL length limit.
            stmt = prepare_binding(db);
            if stmt == 0 { return 0; }
            for ni in nodes.len {
                let count, count_err = apiserver_service::qry_count_node_pods(db,nodes[ni].name[..]);
                if kboot_ddd::is_err(count_err) { return 0; }
                loads.push(count);
            }
        }
        // Pick least-loaded Ready & schedulable Node (pinning local-path PVC pods to local_node)
        var best_idx: i64 = -1;
        var best_load: i64 = 999999;
        for ni in nodes.len {
            if pod.pvc_name.len > 0 && local_node.len > 0 && nodes[ni].name[..] != local_node { continue; }
            let load = loads[ni];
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

        if kboot_ddd::is_err(kboot_orm::db_begin(db)) { continue; }

        let rv, rerr = schema::next_rv(db);
        if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); continue; }

        let _ = kboot_orm::sqlite_bind_text(stmt, 1, pod.node_name[..]);
        let _ = kboot_orm::sqlite_bind_text(stmt, 2, pod.message[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 3, rv);
        let _ = kboot_orm::sqlite_bind_int(stmt, 4, pod.meta.version);
        let _ = kboot_orm::sqlite_bind_int(stmt, 5, pod.meta.updated_at_ms);
        let _ = kboot_orm::sqlite_bind_text(stmt, 6, pod.meta.id[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 7, pod.meta.loaded_version);
        let _ = kboot_orm::sqlite_bind_text(stmt, 8, nodes[best_idx].meta.id[..]);
        let _ = kboot_orm::sqlite_bind_int(stmt, 9, now_ms);
        let rc = kboot_orm::sqlite_step(stmt);
        let _ = kboot_orm::sqlite_reset(stmt);
        if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
            let _ = kboot_orm::db_rollback(db);
            continue;
        }
        if !kboot_ddd::is_err(apiserver_service::commit_uow(db, events, hub, "pods")) {
            loads[best_idx] += 1;
            scheduled_count += 1;
        }
    }
    return scheduled_count;
}

fn schedule_pending_pods(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         now_ms: i64) -> i64 {
    return schedule_pending_pods_local(db, hub, "", now_ms);
}
