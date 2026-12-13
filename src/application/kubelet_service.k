// Application Layer: K3s Agent / Kubelet driving the Kiri Container Runtime
// Reconciles Scheduled -> Running, Running -> Succeeded/Failed, Terminating -> Finalizer Release -> Purge,
// and safe k3s_*-only Orphan Garbage Collection.

namespace kubelet_service;

import std;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;
import src.domain.config_ctx;
import src.domain.runtime_ctx;
import src.domain.enterprise_ctx;
import src.infrastructure.schema;
import src.infrastructure.kiri_runtime;
import src.application.apiserver_service;
import src.application.enterprise_service;

fn register_local_node(db: const kboot_orm::Db&, rt: const kiri_runtime::KiriClient&,
                       hub: kboot_realtime::WakeHub&, node_name: const u8[:],
                       now_ms: i64) -> kboot_ddd::DomainError {
    var rver: u8[>..] = [];
    if rt.socket_path.len > 0 {
        let _ = kiri_runtime::kiri_version(rt, rver);
    }
    if rver.len == 0 { rver.append("kiri://offline"); }
    let corr = kboot_ddd::correlation_new("kubelet", node_name, "cluster");
    var node = cluster_ctx::NodeAggregate { .. };
    return apiserver_service::cmd_register_or_renew_node(
        db, hub, node_name, "127.0.0.1", rver[..], "arm64", 60000, now_ms, corr, node,
    );
}

fn start_scheduled_pod(db: const kboot_orm::Db&, rt: const kiri_runtime::KiriClient&,
                       hub: kboot_realtime::WakeHub&, pod: workload_ctx::PodAggregate&,
                       master_key: const u8[:], corr: const kboot_ddd::CorrelationContext&) -> bool {
    // Re-check invariants before invoking Kiri
    if pod.deletion_timestamp_ms > 0 || pod.phase[..] != "Scheduled" { return false; }

    var cm_env: u8[>..] = [];
    if pod.configmap_ref.len > 0 {
        var cm = config_ctx::ConfigMapAggregate { .. };
        let ok, err = apiserver_service::qry_get_configmap(db, pod.ns[..], pod.configmap_ref[..], cm);
        if !kboot_ddd::is_err(err) && ok { cm_env.append(cm.data_json[..]); }
    }
    var sec_env: u8[>..] = [];
    if pod.secret_ref.len > 0 {
        var sec = config_ctx::SecretAggregate { .. };
        let ok, err = apiserver_service::qry_get_secret_decrypted(db, master_key, pod.ns[..], pod.secret_ref[..], sec, sec_env);
        if kboot_ddd::is_err(err) || !ok { sec_env.clear(); }
    }

    var bind_host_path: u8[>..] = [];
    if pod.pvc_name.len > 0 {
        var pvc = enterprise_ctx::PvcAggregate { .. };
        let ok_pvc, perr_pvc = enterprise_service::qry_get_pvc(db, pod.ns[..], pod.pvc_name[..], pvc);
        if kboot_ddd::is_err(perr_pvc) || !ok_pvc || pvc.phase[..] != "Bound" || pvc.host_path.len == 0 {
            // Wait until local-path provisioner binds the PVC!
            return false;
        }
        bind_host_path.append(pvc.host_path[..]);
    }

    var cname: u8[>..] = [];
    if !runtime_ctx::kiri_container_name(pod, cname) { return false; }
    var create_body: u8[>..] = [];
    if kboot_ddd::is_err(runtime_ctx::build_kiri_create_body_with_bind(pod, cm_env[..], sec_env[..], bind_host_path[..], create_body)) {
        return false;
    }

    var cid: u8[>..] = [];
    let cerr = kiri_runtime::kiri_create_container(rt, cname[..], create_body[..], cid);
    if kboot_ddd::is_err(cerr) {
        return false;
    }
    let serr = kiri_runtime::kiri_start_container(rt, cid[..]);
    if kboot_ddd::is_err(serr) {
        // Compensate: clean up created container if start fails
        let _ = kiri_runtime::kiri_stop_and_remove(rt, cid[..]);
        return false;
    }

    var state = runtime_ctx::KiriContainerState { .. };
    let _, _ = kiri_runtime::kiri_inspect_container(rt, cid[..], state);
    let pip = if state.ip_address.len > 0 { state.ip_address[..] } else { "127.0.0.1" };

    var events = kboot_ddd::EventCollector { .. };
    if kboot_ddd::is_err(workload_ctx::pod_mark_running(pod, cid[..], pip, events, corr)) {
        let _ = kiri_runtime::kiri_stop_and_remove(rt, cid[..]);
        return false;
    }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    if kboot_ddd::is_err(kboot_orm::db_begin(db)) {
        let _ = kiri_runtime::kiri_stop_and_remove(rt, cid[..]);
        return false;
    }
    let rv, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) {
        let _ = kboot_orm::db_rollback(db);
        let _ = kiri_runtime::kiri_stop_and_remove(rt, cid[..]);
        return false;
    }

    // Strict CAS guard: refuses transition if Pod was deleted concurrently while Kiri started!
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET phase = 'Running', kiri_container_id = ?, pod_ip = ?, message = ?, rv = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ? AND phase = 'Scheduled' AND deletion_timestamp_ms = 0");
    if kboot_ddd::is_err(perr) {
        let _ = kboot_orm::db_rollback(db);
        let _ = kiri_runtime::kiri_stop_and_remove(rt, cid[..]);
        return false;
    }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, pod.kiri_container_id[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 2, pod.pod_ip[..]);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, pod.message[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, rv);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, pod.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 6, pod.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 7, pod.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 8, pod.meta.loaded_version);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        // Rollback compensation: prevent zombie container leak!
        let _ = kiri_runtime::kiri_stop_and_remove(rt, cid[..]);
        return false;
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    if kboot_ddd::is_err(apiserver_service::commit_uow(db, uow, events, hub, "pods")) {
        let _ = kiri_runtime::kiri_stop_and_remove(rt, cid[..]);
        return false;
    }
    enterprise_service::emit_k8s_event(db, pod.ns[..], "Pod", pod.name[..], "Started", str("Started container ", cname[..], " in Kiri")[..], "Normal");
    return true;
}

fn inspect_running_pod(db: const kboot_orm::Db&, rt: const kiri_runtime::KiriClient&,
                       pod: workload_ctx::PodAggregate&) -> bool {
    if pod.kiri_container_id.len == 0 || pod.deletion_timestamp_ms > 0 { return false; }
    var st = runtime_ctx::KiriContainerState { .. };
    let exists, err = kiri_runtime::kiri_inspect_container(rt, pod.kiri_container_id[..], st);
    if kboot_ddd::is_err(err) { return false; }

    var new_phase: const u8[:] = "Running";
    var ecode: i64 = 0;
    var msg: const u8[:] = "running in kiri";
    if !exists {
        new_phase = "Failed";
        ecode = 137;
        msg = "container vanished in kiri";
    } else {
        new_phase = runtime_ctx::map_kiri_phase(st);
        ecode = st.exit_code;
        if new_phase == "Succeeded" { msg = "completed (exit 0)"; }
        else if new_phase == "Failed" { msg = "exited non-zero"; }
    }
    if new_phase == pod.phase[..] {
        // Update IP if newly populated
        if st.ip_address.len > 0 && st.ip_address[..] != pod.pod_ip[..] {
            let s2, p2 = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET pod_ip = ? WHERE id = ? AND version = ?");
            if !kboot_ddd::is_err(p2) {
                let _ = kboot_orm::sqlite_bind_text(s2, 1, st.ip_address[..]);
                let _ = kboot_orm::sqlite_bind_text(s2, 2, pod.meta.id[..]);
                let _ = kboot_orm::sqlite_bind_int(s2, 3, pod.meta.loaded_version);
                let _ = kboot_orm::sqlite_step(s2);
                kboot_orm::sqlite_finalize(s2);
            }
        }
        return false;
    }

    let _ = workload_ctx::pod_mark_exited(pod, ecode, msg);
    let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET phase = ?, exit_code = ?, message = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ? AND deletion_timestamp_ms = 0");
    if kboot_ddd::is_err(perr) { return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, pod.phase[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, pod.exit_code);
    let _ = kboot_orm::sqlite_bind_text(stmt, 3, pod.message[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 4, pod.meta.version);
    let _ = kboot_orm::sqlite_bind_int(stmt, 5, pod.meta.updated_at_ms);
    let _ = kboot_orm::sqlite_bind_text(stmt, 6, pod.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 7, pod.meta.loaded_version);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    return rc == kboot_orm::SQLITE_DONE && kboot_orm::sqlite_changes(db.handle) > 0;
}

// Finalizer-enforced cleanup: NEVER removes finalizer or purges Pod row until Kiri confirms removal!
fn cleanup_terminating_pod(db: const kboot_orm::Db&, rt: const kiri_runtime::KiriClient&,
                           hub: kboot_realtime::WakeHub&, pod: workload_ctx::PodAggregate&,
                           corr: const kboot_ddd::CorrelationContext&) -> bool {
    if pod.deletion_timestamp_ms <= 0 { return false; }
    if pod.kiri_container_id.len > 0 {
        let rerr = kiri_runtime::kiri_stop_and_remove(rt, pod.kiri_container_id[..]);
        if kboot_ddd::is_err(rerr) {
            // Keep finalizer intact so next tick retries cleanly!
            return false;
        }
    }
    var events = kboot_ddd::EventCollector { .. };
    let cleaned, cerr = workload_ctx::pod_complete_cleanup(pod, true, events, corr);
    if kboot_ddd::is_err(cerr) || !cleaned || !workload_ctx::pod_can_purge(pod) {
        return false;
    }

    var uow = kboot_ddd::UnitOfWork { .. };
    let _ = kboot_ddd::uow_begin(uow);
    if kboot_ddd::is_err(kboot_orm::db_begin(db)) { return false; }
    let _, rerr = schema::next_rv(db);
    if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); return false; }

    let stmt, perr = kboot_orm::db_prepare(db, "DELETE FROM k3s_pods WHERE id = ? AND version = ? AND deletion_timestamp_ms > 0");
    if kboot_ddd::is_err(perr) { let _ = kboot_orm::db_rollback(db); return false; }
    let _ = kboot_orm::sqlite_bind_text(stmt, 1, pod.meta.id[..]);
    let _ = kboot_orm::sqlite_bind_int(stmt, 2, pod.meta.loaded_version);
    let rc = kboot_orm::sqlite_step(stmt);
    kboot_orm::sqlite_finalize(stmt);
    if rc != kboot_orm::SQLITE_DONE || kboot_orm::sqlite_changes(db.handle) == 0 {
        let _ = kboot_orm::db_rollback(db);
        return false;
    }
    let _ = kboot_ddd::uow_mark_dirty(uow);
    return !kboot_ddd::is_err(apiserver_service::commit_uow(db, uow, events, hub, "pods"));
}

// Garbage-collect ONLY orphaned `k3s_*` containers belonging to `node_name` that have no matching Pod row.
fn gc_orphan_kiri_containers(db: const kboot_orm::Db&, rt: const kiri_runtime::KiriClient&, node_name: const u8[:]) -> i64 {
    var ids: u8[..127][>..] = [];
    var names: u8[..127][>..] = [];
    if kboot_ddd::is_err(kiri_runtime::kiri_list_managed_for_node(rt, node_name, ids, names)) { return 0; }
    if ids.len == 0 { return 0; }
    var pods: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "", pods)) { return 0; }

    var removed: i64 = 0;
    for ci in ids.len {
        var found = false;
        for pi in pods.len {
            if pods[pi].kiri_container_id[..] == ids[ci][..] {
                found = true;
                break;
            }
            var expected_name: u8[>..] = [];
            if runtime_ctx::kiri_container_name(pods[pi], expected_name) {
                var clean_nm = names[ci][..];
                if clean_nm.len > 0 && clean_nm[0] == '/' { clean_nm = clean_nm[1..]; }
                if clean_nm == expected_name[..] { found = true; break; }
            }
        }
        if !found {
            if !kboot_ddd::is_err(kiri_runtime::kiri_stop_and_remove(rt, ids[ci][..])) {
                removed += 1;
            }
        }
    }
    return removed;
}

// Run one complete Kubelet reconciliation cycle against Kiri.
fn kubelet_sync_once(db: const kboot_orm::Db&, rt: const kiri_runtime::KiriClient&,
                     hub: kboot_realtime::WakeHub&, node_name: const u8[:],
                     master_key: const u8[:], now_ms: i64) -> i64 {
    let _ = register_local_node(db, rt, hub, node_name, now_ms);
    var pods: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "", pods)) { return 0; }
    let corr = kboot_ddd::correlation_new("kubelet", node_name, "cluster");
    var ops: i64 = 0;

    for i in pods.len {
        var pod = pods[i];
        if pod.deletion_timestamp_ms > 0 {
            if pod.node_name.len == 0 || pod.node_name[..] == node_name {
                if cleanup_terminating_pod(db, rt, hub, pod, corr) { ops += 1; }
            }
        } else if pod.phase[..] == "Scheduled" && pod.node_name[..] == node_name {
            if rt.socket_path.len > 0 && start_scheduled_pod(db, rt, hub, pod, master_key, corr) { ops += 1; }
        } else if pod.phase[..] == "Running" && pod.node_name[..] == node_name {
            if rt.socket_path.len > 0 && inspect_running_pod(db, rt, pod) { ops += 1; }
        }
    }
    if rt.socket_path.len > 0 {
        ops += gc_orphan_kiri_containers(db, rt, node_name);
    }
    return ops;
}
