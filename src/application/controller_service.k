// Application Layer: Kube-Controller-Manager (Lease-Fenced Deployment, Node Lease & Endpoints Controllers)

namespace controller_service;

import std;
import os;
import json;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;
import src.domain.runtime_ctx;
import src.domain.config_ctx;
import src.domain.enterprise_ctx;
import src.infrastructure.schema;
import src.infrastructure.tls_pki;
import src.application.apiserver_service;
import src.application.endpoint_view;
import src.application.enterprise_service;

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
        if kboot_ddd::is_err(kboot_orm::db_begin(db)) { continue; }
        let rv, rerr = schema::next_rv(db);
        if kboot_ddd::is_err(rerr) { let _ = kboot_orm::db_rollback(db); continue; }
        let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_nodes SET ready = 0, rv = ?, version = ?, updated_at_ms = ? WHERE id = ? AND version = ?");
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
        if !kboot_ddd::is_err(apiserver_service::commit_uow(db, events, hub, "nodes")) {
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
        var stale_indices: i64[>..] = [];
        var ready_cnt: i64 = 0;
        for pi in owned.len {
            let p = owned[pi];
            if p.deletion_timestamp_ms > 0 || p.phase[..] == "Terminating" {
                continue;
            }
            if p.phase[..] == "Failed" {
                stale_indices.push(pi);
                continue;
            }
            if dep.template_hash.len > 0 && p.template_hash.len > 0 && p.template_hash[..] != dep.template_hash[..] {
                stale_indices.push(pi);
            } else {
                active_indices.push(pi);
                if p.phase[..] == "Running" { ready_cnt += 1; }
            }
        }
        // Rolling update: terminate stale-template pods once new replicas are available (or immediately if 0 active)
        for si in stale_indices.len {
            if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
            let victim = owned[stale_indices[si]];
            var dummy = workload_ctx::PodAggregate { .. };
            if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, victim.ns[..], victim.name[..], now_ms, corr, dummy, victim.meta.id[..], str(victim.meta.version)[..])) {
                enterprise_service::emit_k8s_event(db, dep.ns[..], "Deployment", dep.name[..], "RollingUpdate", str("Replaced stale pod ", victim.name[..])[..], "Normal");
                actions += 1;
            }
        }

        let delta = workload_ctx::deployment_reconcile_delta(dep.replicas, active_indices.len);
        if delta > 0 {
            var lbl: u8[>..] = [];
            lbl.push('{');
            json::format_string(lbl, dep.selector_key[..]);
            lbl.push(':');
            json::format_string(lbl, dep.selector_val[..]);
            lbl.push('}');
            for _ in delta {
                if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
                let qerr = enterprise_service::check_namespace_quota(db, dep.ns[..], "pods");
                if kboot_ddd::is_err(qerr) {
                    enterprise_service::emit_k8s_event(db, dep.ns[..], "Deployment", dep.name[..], "FailedCreate", qerr.message[..], "Warning");
                    break;
                }
                let tid = kboot_ddd::fast_trace_id_trc();
                var suf = tid[..];
                if suf.len > 6 { suf = suf[suf.len - 6..]; }
                var pfx = dep.name[..];
                if pfx.len > 55 { pfx = pfx[..55]; }
                while pfx.len > 0 && pfx[pfx.len - 1] == '-' { pfx = pfx[..pfx.len - 1]; }
                var pname: u8[>..] = [];
                format(pname, pfx, "-", suf);
                var created = workload_ctx::PodAggregate { .. };
                let cerr = apiserver_service::cmd_create_pod_ext(
                    db, hub, dep.ns[..], pname[..], dep.image[..],
                    dep.command[..], dep.args[..], dep.env_json[..], lbl[..],
                    dep.configmap_ref[..], dep.secret_ref[..],
                    dep.container_port, 0, "Always", dep.meta.id[..],
                    "", "", dep.template_hash[..], "", "", dep.security, corr, created, "{}", "", dep.meta.version,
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
                if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, victim.ns[..], victim.name[..], now_ms, corr, dummy, victim.meta.id[..], str(victim.meta.version)[..])) {
                    actions += 1;
                }
                rem -= 1;
                idx -= 1;
            }
        }

        // Update Deployment observed_generation and ready_replicas if changed
        if dep.ready_replicas != ready_cnt || dep.observed_generation != dep.generation {
            let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_deployments SET ready_replicas = ?, observed_generation = ?, updated_at_ms = ? WHERE id = ?");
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
    if kboot_ddd::is_err(apiserver_service::qry_endpoint_pods(db,now_ms,pods)) { return 0; }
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
                if p.ns[..] != svc.ns[..] {
                    continue;
                }
                if label_matches(p.labels_json[..], svc.selector_key[..], svc.selector_val[..]) {
                    var ent: u8[>..] = [];
                    if ac > 0 { ent.push(','); }
                    ent.append("{\"ip\":");
                    json::format_string(ent, p.pod_ip[..]);
                    ent.append(",\"pod\":");
                    json::format_string(ent, p.name[..]);
                    ent.append(",\"uid\":");
                    json::format_string(ent, p.meta.id[..]);
                    ent.push('}');
                    addrs.append(ent[..]);
                    ac += 1;
                }
            }
        }
        addrs.push(']');

        let ep_id = str("ep_", svc.ns[..], "_", svc.name[..]);
        let stmt, perr = kboot_orm::db_prepare(db, "INSERT INTO k3s_endpoints (id, namespace, name, addresses_json, port, rv, version, updated_at_ms) SELECT ?, ?, ?, ?, ?, 1, 1, ? WHERE EXISTS (SELECT 1 FROM k3s_services WHERE id=? AND version=?) ON CONFLICT(namespace, name) DO UPDATE SET addresses_json = excluded.addresses_json, port = excluded.port, version = version + 1, updated_at_ms = excluded.updated_at_ms WHERE addresses_json != excluded.addresses_json OR port != excluded.port");
        if !kboot_ddd::is_err(perr) {
            let _ = kboot_orm::sqlite_bind_text(stmt, 1, ep_id[..]);
            let _ = kboot_orm::sqlite_bind_text(stmt, 2, svc.ns[..]);
            let _ = kboot_orm::sqlite_bind_text(stmt, 3, svc.name[..]);
            let _ = kboot_orm::sqlite_bind_text(stmt, 4, addrs[..]);
            let _ = kboot_orm::sqlite_bind_int(stmt, 5, svc.target_port);
            let _ = kboot_orm::sqlite_bind_int(stmt, 6, now_ms);
            let _ = kboot_orm::sqlite_bind_text(stmt,7,svc.meta.id[..]);
            let _ = kboot_orm::sqlite_bind_int(stmt,8,svc.meta.version);
            if kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE && kboot_orm::sqlite_changes(db.handle) > 0 { updated += 1; }
            kboot_orm::sqlite_finalize(stmt);
        }
    }
    return updated;
}

// Reconcile DaemonSets: ensure exactly 1 Pod pinned per Ready schedulable Node!
fn reconcile_daemonsets(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        lock: const kboot_orm::DistributedLock&, now_ms: i64,
                        corr: const kboot_ddd::CorrelationContext&) -> i64 {
    var dsets: enterprise_ctx::DaemonSetAggregate[>..] = [];
    if kboot_ddd::is_err(enterprise_service::qry_list_daemonsets(db, "", dsets)) || dsets.len == 0 { return 0; }
    var nodes: cluster_ctx::NodeAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_nodes(db, nodes)) { return 0; }
    var actions: i64 = 0;

    for di in dsets.len {
        if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
        let ds = dsets[di];
        var owned: workload_ctx::PodAggregate[>..] = [];
        if kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db, ds.meta.id[..], owned)) { continue; }
        var desired: i64 = 0;
        var ready: i64 = 0;
        for ni in nodes.len {
            let nd = nodes[ni];
            if !cluster_ctx::spec_node_schedulable(nd, 0, now_ms).satisfied { continue; }
            desired += 1;
            var has_pod = false;
            for pi in owned.len {
                if owned[pi].deletion_timestamp_ms == 0 && owned[pi].node_name[..] == nd.name[..] {
                    has_pod = true;
                    if owned[pi].phase[..] == "Running" { ready += 1; }
                    break;
                }
            }
            if !has_pod {
                let qerr = enterprise_service::check_namespace_quota(db, ds.ns[..], "pods");
                if kboot_ddd::is_err(qerr) {
                    enterprise_service::emit_k8s_event(db, ds.ns[..], "DaemonSet", ds.name[..], "FailedCreate", qerr.message[..], "Warning");
                    continue;
                }
                var pname: u8[>..] = [];
                format(pname, ds.name[..], "-", nd.name[..]);
                if pname.len > 60 { pname.resize(60, 0); }
                while pname.len > 1 && pname[pname.len - 1] == '-' { pname.pop(); }
                var lbl: u8[>..] = [];
                lbl.push('{'); json::format_string(lbl, ds.selector_key[..]); lbl.push(':'); json::format_string(lbl, ds.selector_val[..]); lbl.push('}');
                var created = workload_ctx::PodAggregate { .. };
                if !kboot_ddd::is_err(apiserver_service::cmd_create_pod_ext(
                    db, hub, ds.ns[..], pname[..], ds.image[..], ds.command[..], ds.args[..],
                    ds.env_json[..], lbl[..], "", "", ds.container_port, 0, "Always",
                    ds.meta.id[..], "", "", "", "", nd.name[..], ds.security, corr, created, "{}", nd.meta.id[..],
                )) {
                    enterprise_service::emit_k8s_event(db, ds.ns[..], "DaemonSet", ds.name[..], "SuccessfulCreate", str("Created pod ", pname[..], " on node ", nd.name[..])[..], "Normal");
                    actions += 1;
                }
            }
        }
        let st, perr = kboot_orm::db_prepare(db, "UPDATE k3s_daemonsets SET desired_scheduled = ?, ready_count = ?, updated_at_ms = ? WHERE id = ?");
        if !kboot_ddd::is_err(perr) {
            let _ = kboot_orm::sqlite_bind_int(st, 1, desired);
            let _ = kboot_orm::sqlite_bind_int(st, 2, ready);
            let _ = kboot_orm::sqlite_bind_int(st, 3, now_ms);
            let _ = kboot_orm::sqlite_bind_text(st, 4, ds.meta.id[..]);
            let _ = kboot_orm::sqlite_step(st);
            kboot_orm::sqlite_finalize(st);
        }
    }
    return actions;
}

// Reconcile Batch Jobs: spawn Pods up to parallelism, mark Complete/Failed respecting backoffLimit.
fn reconcile_jobs(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                  lock: const kboot_orm::DistributedLock&, now_ms: i64,
                  corr: const kboot_ddd::CorrelationContext&) -> i64 {
    var jobs: enterprise_ctx::JobAggregate[>..] = [];
    if kboot_ddd::is_err(enterprise_service::qry_list_jobs(db, "", jobs)) || jobs.len == 0 { return 0; }
    var actions: i64 = 0;

    for ji in jobs.len {
        if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
        var job = jobs[ji];
        var owned: workload_ctx::PodAggregate[>..] = [];
        if kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db, job.meta.id[..], owned)) { continue; }
        var act: i64 = 0; var suc: i64 = 0; var fl: i64 = 0;
        for pi in owned.len {
            let p = owned[pi];
            if p.deletion_timestamp_ms > 0 { continue; }
            if p.phase[..] == "Succeeded" { suc += 1; }
            else if p.phase[..] == "Failed" { fl += 1; }
            else { act += 1; }
        }
        let to_spawn = enterprise_ctx::job_reconcile_evaluate(job, act, suc, fl);
        for _ in to_spawn {
            let qerr = enterprise_service::check_namespace_quota(db, job.ns[..], "pods");
            if kboot_ddd::is_err(qerr) {
                enterprise_service::emit_k8s_event(db, job.ns[..], "Job", job.name[..], "FailedCreate", qerr.message[..], "Warning");
                break;
            }
            let tid = kboot_ddd::fast_trace_id_trc();
            var suf = tid[..];
            if suf.len > 6 { suf = suf[suf.len - 6..]; }
            var jpfx = job.name[..];
            if jpfx.len > 55 { jpfx = jpfx[..55]; }
            while jpfx.len > 0 && jpfx[jpfx.len - 1] == '-' { jpfx = jpfx[..jpfx.len - 1]; }
            var pname: u8[>..] = [];
            format(pname, jpfx, "-", suf);
            var created = workload_ctx::PodAggregate { .. };
            if !kboot_ddd::is_err(apiserver_service::cmd_create_pod(
                db, hub, job.ns[..], pname[..], job.image[..], job.command[..], job.args[..],
                job.env_json[..], "{}", "", "", 0, 0, "Never", job.meta.id[..], job.security, corr, created,
            )) {
                actions += 1;
            }
        }
        let st, perr = kboot_orm::db_prepare(db, "UPDATE k3s_jobs SET active = ?, succeeded = ?, failed = ?, status = ?, updated_at_ms = ? WHERE id = ?");
        if !kboot_ddd::is_err(perr) {
            let _ = kboot_orm::sqlite_bind_int(st, 1, job.active);
            let _ = kboot_orm::sqlite_bind_int(st, 2, job.succeeded);
            let _ = kboot_orm::sqlite_bind_int(st, 3, job.failed);
            let _ = kboot_orm::sqlite_bind_text(st, 4, job.status[..]);
            let _ = kboot_orm::sqlite_bind_int(st, 5, now_ms);
            let _ = kboot_orm::sqlite_bind_text(st, 6, job.meta.id[..]);
            let _ = kboot_orm::sqlite_step(st);
            kboot_orm::sqlite_finalize(st);
        }
    }
    return actions;
}

// Reconcile CronJobs: evaluate 5-field cron schedule against current epoch minute.
fn reconcile_cronjobs(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                      lock: const kboot_orm::DistributedLock&, now_ms: i64,
                      corr: const kboot_ddd::CorrelationContext&) -> i64 {
    var cjs: enterprise_ctx::CronJobAggregate[>..] = [];
    if kboot_ddd::is_err(enterprise_service::qry_list_cronjobs(db, "", cjs)) || cjs.len == 0 { return 0; }
    let cur_min = now_ms / 60000;
    var actions: i64 = 0;
    for ci in cjs.len {
        if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
        let cj = cjs[ci];
        if cj.suspend || cj.last_schedule_minute >= cur_min { continue; }
        if !enterprise_ctx::cron_matches_epoch_minute(cj.schedule[..], cur_min) { continue; }
        var cpfx = cj.name[..];
        if cpfx.len > 56 { cpfx = cpfx[..56]; }
        while cpfx.len > 0 && cpfx[cpfx.len - 1] == '-' { cpfx = cpfx[..cpfx.len - 1]; }
        var jname: u8[>..] = [];
        format(jname, cpfx, "-", cur_min % 100000);
        var j_out = enterprise_ctx::JobAggregate { .. };
        if !kboot_ddd::is_err(enterprise_service::cmd_create_job(
            db, hub, cj.ns[..], jname[..], cj.image[..], cj.command[..], cj.args[..], "{}", 1, 1, 1, cj.security, corr, j_out,
        )) {
            let st, perr = kboot_orm::db_prepare(db, "UPDATE k3s_cronjobs SET last_schedule_minute = ?, updated_at_ms = ? WHERE id = ?");
            if !kboot_ddd::is_err(perr) {
                let _ = kboot_orm::sqlite_bind_int(st, 1, cur_min);
                let _ = kboot_orm::sqlite_bind_int(st, 2, now_ms);
                let _ = kboot_orm::sqlite_bind_text(st, 3, cj.meta.id[..]);
                let _ = kboot_orm::sqlite_step(st);
                kboot_orm::sqlite_finalize(st);
            }
            actions += 1;
        }
    }
    return actions;
}

// Walk only descendants of a verified, retired local-path directory.
// Never follow symlinks. Retain the work item on a partial or failed walk.
fn remove_volume_tree(path: const u8[:]) -> bool {
    // Store offsets into a flat buffer so deep trees need no recursive calls.
    var paths: u8[>..] = []; var offsets: i64[>..] = [];
    var current: u8[>..] = []; var entries: u8[>..] = [];
    offsets.push(0); paths.append(path);
    var i: i64 = 0;
    while i < offsets.len {
        let limit = if i+1 < offsets.len { offsets[i+1] } else { paths.len };
        current.clear(); current.append(paths[offsets[i]..limit]);
        entries.clear();
        if stat_kind(current[..],false) != 2 || !list_dir(current[..],entries) { return false; }
        var pos: i64 = 0;
        while pos < entries.len {
            var end = pos;
            while end < entries.len && entries[end] != '\n' { end += 1; }
            let name = entries[pos..end];
            if name.len == 0 || name == "." || name == ".." || contains(name,47) { return false; }
            let child = str(current[..],"/",name);
            if stat_kind(child[..],false) == 2 {
                offsets.push(paths.len);
                paths.append(child[..]);
            } else if !delete_file(child[..]) { return false; }
            pos = end+1;
        }
        i += 1;
    }
    var limit = paths.len;
    while i > 0 {
        i -= 1;
        if !delete_dir(paths[offsets[i]..limit]) { return false; }
        limit = offsets[i];
    }
    return true;
}

// The trigger runs for explicit and namespace deletes in their transaction.
// Acknowledge only after cleanup. A crash between removal and acknowledgement
// leaves an absent directory, which is safe to acknowledge on the next pass.
fn reclaim_pvcs(db: const kboot_orm::Db&, base: const u8[:]) -> i64 {
    let rows, err = kboot_orm::db_prepare(db,
        "SELECT r.id,r.namespace,r.name,r.host_path FROM k3s_pvc_reclaims r WHERE NOT EXISTS (SELECT 1 FROM k3s_pods p WHERE p.namespace=r.namespace AND p.pvc_name=r.name) AND NOT EXISTS (SELECT 1 FROM k3s_pvcs v WHERE v.id=r.id OR v.host_path=r.host_path)");
    if kboot_ddd::is_err(err) { return 0; }
    var done: u8[..63][>..] = [];
    var uid: u8[>..] = []; var ns: u8[>..] = []; var name: u8[>..] = []; var path: u8[>..] = [];
    while kboot_orm::sqlite_step(rows) == kboot_orm::SQLITE_ROW {
        uid.clear(); ns.clear(); name.clear(); path.clear();
        if kboot_orm::sqlite_col_text(rows,0,uid) != 1 || kboot_orm::sqlite_col_text(rows,1,ns) != 1 ||
           kboot_orm::sqlite_col_text(rows,2,name) != 1 || kboot_orm::sqlite_col_text(rows,3,path) != 1 ||
           uid.len != 40 || !starts_with(uid[..],"pvc_") || ns.len == 0 || name.len == 0 { continue; }
        let leaf = str(ns[..],"_",name[..],"_",uid[..]);
        if contains(leaf[..],47) || contains(leaf[..],0) || stat_kind(base,false) != 2 ||
           path[..] != str(base,"/",leaf[..])[..] { continue; }
        if stat_kind(path[..],false) == 0 || remove_volume_tree(path[..]) { done.push(uid[..]); }
    }
    kboot_orm::sqlite_finalize(rows);
    var removed: i64 = 0;
    for i in done.len {
        let ack, failure = kboot_orm::db_prepare(db,"DELETE FROM k3s_pvc_reclaims WHERE id=?");
        if kboot_ddd::is_err(failure) { break; }
        if kboot_orm::sqlite_bind_text(ack,1,done[i][..]) == 0 &&
           kboot_orm::sqlite_step(ack) == kboot_orm::SQLITE_DONE { removed += 1; }
        kboot_orm::sqlite_finalize(ack);
    }
    return removed;
}

// An opt-in local claim receives one atomic namespaced snapshot, never a
// kubeconfig. A deleted Service disappears with the next complete replacement.
fn project_endpoints(db:const kboot_orm::Db&, pvc:const enterprise_ctx::PvcAggregate&,
                     base:const u8[:], expected:const u8[:], now_ms:i64,
                     live:const runtime_ctx::RuntimeIdentity[:]) {
    if pvc.host_path[..]!=expected || stat_kind(base,false)!=2 || stat_kind(expected,false)!=2 {return;}
    var rows:apiserver_service::EndpointRecord[>..]=[];
    var addresses:u8[>..]=[];
    if kboot_ddd::is_err(apiserver_service::qry_list_endpoints(db,pvc.ns[..],rows,addresses)) {return;}
    var data:u8[>..]=[];
    // Round the lease down so an unchanged projection is refreshed at most
    // once every five seconds. Readers reject a stale control plane.
    let evidence=pvc.storage_class[..]=="k3s-runtime-endpoints";
    let expires=if evidence {(now_ms/1000)*1000+5000} else {(now_ms/5000)*5000+15000};
    format(data,"{\"expiresMs\":",expires,",\"endpoints\":");
    endpoint_view::format_endpoints_list(rows[..],addresses[..],schema::current_rv(db),data);
    if evidence {
        data.append(",\"runtime\":[");
        var first=true;
        for r in live {
            if r.ns[..]!=pvc.ns[..] {continue;}
            if !first {data.push(',');}
            first=false;
            data.append("{\"uid\":");json::format_string(data,r.uid[..]);
            data.append(",\"nodeUID\":");json::format_string(data,r.node[..]);
            data.append(",\"ip\":");json::format_string(data,r.ip[..]);
            data.append(",\"containerID\":");json::format_string(data,r.container[..]);
            data.append(",\"imageID\":");json::format_string(data,r.digest[..]);
            data.push('}');
        }
        data.push(']');
    }
    data.push('}');
    let path=str(expected,"/endpoints.json");
    let kind=stat_kind(path[..],false);
    if kind!=0 && kind!=1 {return;}
    var previous:u8[>..]=[];
    if kind==1 && stat_size(path[..],false)<=1048576 && read_file(path[..],previous) && previous[..]==data[..] {return;}
    if data.len>1048576 || !write_file_atomic(path[..],data[..]) {
        write_stderr("k3s: failed to publish Service endpoints\n");
    }
}

// Publish only after this pass has inspected running Pods and reconciled
// endpoints. An empty pass replaces previous runtime evidence with an empty list.
fn project_runtime(db:const kboot_orm::Db&,storage_dir:const u8[:],now_ms:i64,
                   live:const runtime_ctx::RuntimeIdentity[:]) {
    var claims:enterprise_ctx::PvcAggregate[>..]=[];
    if kboot_ddd::is_err(enterprise_service::qry_list_pvcs(db,"",claims)) {return;}
    let base:const u8[:]=if storage_dir.len>0 {storage_dir} else {"/tmp/k3s-storage"};
    for pvc in claims {
        if pvc.phase[..]!="Bound" || pvc.storage_class[..]!="k3s-runtime-endpoints" {continue;}
        let path=str(base,"/",pvc.ns[..],"_",pvc.name[..],"_",pvc.meta.id[..]);
        project_endpoints(db,pvc,base,path,now_ms,live);
    }
}

// Local-Path Storage Provisioner: binds Pending PVCs 1-to-1 to isolated host directories!
fn reconcile_pvcs(db: const kboot_orm::Db&, storage_dir: const u8[:], now_ms: i64,
                  corr: const kboot_ddd::CorrelationContext&) -> i64 {
    var pvcs: enterprise_ctx::PvcAggregate[>..] = [];
    let base: const u8[:] = if storage_dir.len > 0 { storage_dir } else { "/tmp/k3s-storage" };
    var bound = reclaim_pvcs(db,base);
    if kboot_ddd::is_err(enterprise_service::qry_list_pvcs(db, "", pvcs)) { return bound; }
    for i in pvcs.len {
        var pvc = pvcs[i];
        var vol_name: u8[>..] = [];
        format(vol_name, "pvc-", pvc.meta.id[..]);
        var hpath: u8[>..] = [];
        format(hpath, base, "/", pvc.ns[..], "_", pvc.name[..], "_", pvc.meta.id[..]);
        if pvc.phase[..]=="Bound" && pvc.storage_class[..]=="k3s-endpoints" {
            var empty:runtime_ctx::RuntimeIdentity[>..]=[];
            project_endpoints(db,pvc,base,hpath[..],now_ms,empty[..]);
            continue;
        }
        var evs = kboot_ddd::EventCollector { .. };
        if kboot_ddd::is_err(enterprise_ctx::pvc_bind(pvc, vol_name[..], hpath[..], evs, corr)) { continue; }
        if !tls_pki::mkdir_p(hpath[..]) { continue; }
        let _ = chmod(hpath[..], 511); // 0777 so non-root pod users can write into mounted /data
        let st, perr = kboot_orm::db_prepare(db, "UPDATE k3s_pvcs SET phase = 'Bound', volume_name = ?, host_path = ?, version = version + 1, updated_at_ms = ? WHERE id = ? AND phase = 'Pending'");
        if !kboot_ddd::is_err(perr) {
            let _ = kboot_orm::sqlite_bind_text(st, 1, pvc.volume_name[..]);
            let _ = kboot_orm::sqlite_bind_text(st, 2, pvc.host_path[..]);
            let _ = kboot_orm::sqlite_bind_int(st, 3, now_ms);
            let _ = kboot_orm::sqlite_bind_text(st, 4, pvc.meta.id[..]);
            if kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_DONE && kboot_orm::sqlite_changes(db.handle) > 0 {
                enterprise_service::emit_k8s_event(db, pvc.ns[..], "PersistentVolumeClaim", pvc.name[..], "ProvisioningSucceeded", str("Bound local-path volume ", pvc.volume_name[..])[..], "Normal");
                bound += 1;
            }
            kboot_orm::sqlite_finalize(st);
        }
    }
    return bound;
}

// Run one lease-fenced controller-manager reconciliation cycle (with storage_dir for local-path PVCs).
fn reconcile_controllers_ext(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                             storage_dir: const u8[:], now_ms: i64) -> i64 {
    var lock = kboot_orm::DistributedLock { .. };
    let acquired, lerr = kboot_orm::lock_acquire(db, "k3s-controller-leader", 15000, now_ms, lock);
    if kboot_ddd::is_err(lerr) || !acquired {
        return 0;
    }
    let corr = kboot_ddd::correlation_new("controller", "k3s-controller-manager", "cluster");
    let n1 = reconcile_node_leases(db, hub, now_ms, corr);
    let n3 = reconcile_deployments(db, hub, lock, now_ms, corr);
    let n4 = reconcile_daemonsets(db, hub, lock, now_ms, corr);
    let n5 = reconcile_cronjobs(db, hub, lock, now_ms, corr);
    let n6 = reconcile_jobs(db, hub, lock, now_ms, corr);
    let n7 = reconcile_endpoints(db, now_ms);
    let n2 = reconcile_pvcs(db, storage_dir, now_ms, corr);
    let _, _ = kboot_orm::lock_release(db, lock);
    return n1 + n2 + n3 + n4 + n5 + n6 + n7;
}

fn reconcile_controllers_once(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                              now_ms: i64) -> i64 {
    return reconcile_controllers_ext(db, hub, "/tmp/k3s-storage", now_ms);
}
