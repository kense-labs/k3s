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
import src.infrastructure.pod_wire;
import src.infrastructure.tls_pki;
import src.infrastructure.yaml_parser;
import src.application.apiserver_service;
import src.application.endpoint_view;
import src.application.enterprise_service;
import src.application.scheduler_service;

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
        var term_stale: i64 = 0;
        var ready_cnt: i64 = 0;
        for pi in owned.len {
            let p = owned[pi];
            if p.deletion_timestamp_ms > 0 || p.phase[..] == "Terminating" {
                if dep.template_hash.len > 0 && p.template_hash.len > 0 && p.template_hash[..] != dep.template_hash[..] {
                    term_stale += 1;
                }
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
        let is_recreate = find(dep.extra[..], "\"type\":\"Recreate\"") >= 0;
        // Rolling update / Recreate: terminate stale-template pods
        for si in stale_indices.len {
            if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
            let victim = owned[stale_indices[si]];
            var dummy = workload_ctx::PodAggregate { .. };
            if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, victim.ns[..], victim.name[..], now_ms, corr, dummy, victim.meta.id[..], str(victim.meta.version)[..])) {
                enterprise_service::emit_k8s_event(db, dep.ns[..], "Deployment", dep.name[..], "RollingUpdate", str("Replaced stale pod ", victim.name[..])[..], "Normal");
                actions += 1;
                term_stale += 1;
            }
        }
        // Recreate strategy: wait until all stale/terminating pods are gone before creating new replicas
        if is_recreate && (stale_indices.len > 0 || term_stale > 0) { continue; }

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
                    "", "", dep.template_hash[..], "", "", dep.security, corr, created, dep.extra[..], "{}", "", dep.meta.version,
                    pod_wire::container_name(dep.extra[..])[..],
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
                    if victim.phase[..] == "Running" { ready_cnt -= 1; }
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
    // Capture before either inventory read. A concurrent Pod replacement
    // can reuse the address without changing the Service version.
    let inventory_rv = schema::current_rv(db);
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
                    ent.append(",\"targetRef\":{\"kind\":\"Pod\",\"namespace\":");
                    json::format_string(ent, p.ns[..]);
                    ent.append(",\"name\":");
                    json::format_string(ent, p.name[..]);
                    ent.append(",\"uid\":");
                    json::format_string(ent, p.meta.id[..]);
                    ent.append("}}");
                    addrs.append(ent[..]);
                    ac += 1;
                }
            }
        }
        addrs.push(']');

        if publish_endpoints(db,svc,addrs[..],now_ms,inventory_rv) { updated += 1; }
    }
    return updated;
}

// Check both fences inside the write, never across a separate SELECT/UPDATE.
// Stale inventories are rebuilt on the next pass, not replayed.
fn publish_endpoints(db: const kboot_orm::Db&, svc: const config_ctx::ServiceAggregate&,
                     addresses: const u8[:], now_ms: i64, inventory_rv: i64) -> bool {
    let stmt, err = kboot_orm::db_prepare(db, """
        INSERT INTO k3s_endpoints (id, namespace, name, addresses_json, port, rv, version, updated_at_ms)
        SELECT ?, namespace, name, ?, target_port, 1, 1, ? FROM k3s_services
        WHERE id=? AND version=? AND (SELECT rv FROM k3s_seq WHERE id=1)=?
        ON CONFLICT(namespace, name) DO UPDATE SET addresses_json=excluded.addresses_json,
            port=excluded.port, version=version+1, updated_at_ms=excluded.updated_at_ms
        WHERE addresses_json!=excluded.addresses_json OR port!=excluded.port
    """);
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    let id = str("ep_",svc.ns[..],"_",svc.name[..]);
    return kboot_orm::sqlite_bind_text(stmt,1,id[..]) == 0 &&
           kboot_orm::sqlite_bind_text(stmt,2,addresses) == 0 &&
           kboot_orm::sqlite_bind_int(stmt,3,now_ms) == 0 &&
           kboot_orm::sqlite_bind_text(stmt,4,svc.meta.id[..]) == 0 &&
           kboot_orm::sqlite_bind_int(stmt,5,svc.meta.version) == 0 &&
           kboot_orm::sqlite_bind_int(stmt,6,inventory_rv) == 0 &&
           kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_DONE && kboot_orm::sqlite_changes(db.handle) == 1;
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
            if !scheduler_service::node_matches_pod_constraints(nd, "") { continue; }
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
                    ds.meta.id[..], "", "", "", "", nd.name[..], ds.security, corr, created, "", "{}", nd.meta.id[..],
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
        if cj.concurrency_policy[..] == "Forbid" || cj.concurrency_policy[..] == "Replace" {
            var existing_jobs: enterprise_ctx::JobAggregate[>..] = [];
            let _ = enterprise_service::qry_list_jobs(db, cj.ns[..], existing_jobs);
            let pfx_dash = str(cpfx, "-");
            var has_active = false;
            for ji in existing_jobs.len {
                if starts_with(existing_jobs[ji].name[..], pfx_dash[..]) && existing_jobs[ji].status[..] == "Active" {
                    if cj.concurrency_policy[..] == "Forbid" { has_active = true; break; }
                    let _ = enterprise_service::cmd_delete_job(db, hub, cj.ns[..], existing_jobs[ji].name[..], now_ms, corr);
                }
            }
            if has_active { continue; }
        }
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

fn reconcile_statefulsets(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                          lock: const kboot_orm::DistributedLock&, now_ms: i64,
                          corr: const kboot_ddd::CorrelationContext&) -> i64 {
    var sets: enterprise_ctx::StatefulSetAggregate[>..] = [];
    if kboot_ddd::is_err(enterprise_service::qry_list_statefulsets(db, "", sets)) { return 0; }
    var ops: i64 = 0;
    for s in sets.len {
        let sts = sets[s];
        var pods: workload_ctx::PodAggregate[>..] = [];
        if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, sts.ns[..], pods)) { continue; }
        var ready_cnt: i64 = 0;
        var cur_cnt: i64 = 0;
        // Scale up / maintain ordered ordinals 0..replicas-1
        for ord in sts.replicas {
            let pname = str(sts.name[..], "-", ord);
            var exists = false;
            for j in pods.len {
                if pods[j].name[..] == pname[..] && pods[j].deletion_timestamp_ms == 0 {
                    // RollingUpdate partition: recreate ordinals >= partition when image changed
                    if ord >= sts.update_partition && pods[j].image[..] != sts.image[..] {
                        var del_out = workload_ctx::PodAggregate { .. };
                        if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, sts.ns[..], pods[j].name[..], now_ms, corr, del_out, "", "")) {
                            ops += 1;
                        }
                        exists = true;
                        break;
                    }
                    exists = true;
                    cur_cnt += 1;
                    if pods[j].phase[..] == "Running" { ready_cnt += 1; }
                    break;
                }
            }
            if !exists {
                var pvc_nm: u8[..63] = "";
                var mnt_p: u8[..127] = "";
                if sts.vct_name.len > 0 {
                    let auto_pvc = str(sts.vct_name[..], "-", pname[..]);
                    var pvco = enterprise_ctx::PvcAggregate { .. };
                    let _ = enterprise_service::cmd_create_pvc(db, sts.ns[..], auto_pvc[..], "local-path", sts.vct_storage_mb, pvco);
                    pvc_nm = kboot_ddd::clip(auto_pvc[..], 63);
                    mnt_p = if sts.vct_mount_path.len > 0 { sts.vct_mount_path } else { "/data" };
                }
                var lbls: u8[>..] = [];
                lbls.push('{');
                json::format_string(lbls, sts.selector_key[..]); lbls.push(':');
                json::format_string(lbls, sts.selector_val[..]);
                lbls.append(",\"statefulset.kubernetes.io/pod-name\":");
                json::format_string(lbls, pname[..]);
                lbls.push('}');
                var created = workload_ctx::PodAggregate { .. };
                let err = apiserver_service::cmd_create_pod_ext(
                    db, hub, sts.ns[..], pname[..], sts.image[..], sts.command[..], sts.args[..],
                    sts.env_json[..], lbls[..], "", "", sts.container_port, 0, "Always",
                    sts.meta.id[..], pvc_nm[..], mnt_p[..], "", "", "", sts.security, corr, created,
                );
                if !kboot_ddd::is_err(err) { cur_cnt += 1; ops += 1; }
            }
        }
        // Scale down excess ordinals (>= replicas) in reverse order
        for j in pods.len {
            let p = pods[j];
            if p.owner_uid[..] != sts.meta.id[..] || p.deletion_timestamp_ms > 0 { continue; }
            let pfx = str(sts.name[..], "-");
            if starts_with(p.name[..], pfx[..]) {
                let ord_v, ok_o = parse_int(p.name[pfx.len..]);
                if ok_o && ord_v >= sts.replicas {
                    var del_out = workload_ctx::PodAggregate { .. };
                    if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, sts.ns[..], p.name[..], now_ms, corr, del_out, "", "")) {
                        ops += 1;
                    }
                }
            }
        }
        if ready_cnt != sts.ready_replicas || cur_cnt != sts.current_replicas {
            let st, perr = kboot_orm::db_prepare(db, "UPDATE k3s_statefulsets SET ready_replicas=?,current_replicas=?,updated_at_ms=? WHERE id=?");
            if !kboot_ddd::is_err(perr) {
                let _ = kboot_orm::sqlite_bind_int(st, 1, ready_cnt);
                let _ = kboot_orm::sqlite_bind_int(st, 2, cur_cnt);
                let _ = kboot_orm::sqlite_bind_int(st, 3, now_ms);
                let _ = kboot_orm::sqlite_bind_text(st, 4, sts.meta.id[..]);
                let _ = kboot_orm::sqlite_step(st);
                kboot_orm::sqlite_finalize(st);
            }
        }
    }
    return ops;
}

fn reconcile_hpas(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                  lock: const kboot_orm::DistributedLock&, now_ms: i64,
                  corr: const kboot_ddd::CorrelationContext&) -> i64 {
    var hpas: enterprise_service::HpaRecord[>..] = [];
    if kboot_ddd::is_err(enterprise_service::qry_list_hpas(db, "", hpas)) { return 0; }
    var ops: i64 = 0;
    for i in hpas.len {
        let h = hpas[i];
        var cur: i64 = 0;
        var found = false;
        if h.target_kind[..] == "StatefulSet" {
            var sts = enterprise_ctx::StatefulSetAggregate { .. };
            let ok, _ = enterprise_service::qry_get_statefulset(db, h.ns[..], h.target_name[..], sts);
            if ok { found = true; cur = sts.replicas; }
        } else {
            var dep = workload_ctx::DeploymentAggregate { .. };
            let ok, _ = apiserver_service::qry_get_deployment(db, h.ns[..], h.target_name[..], dep);
            if ok { found = true; cur = dep.replicas; }
        }
        if !found { continue; }
        var desired = cur;
        if h.target_cpu_pct > 0 && cur > 0 {
            var pods: workload_ctx::PodAggregate[>..] = [];
            if !kboot_ddd::is_err(apiserver_service::qry_list_pods(db, h.ns[..], pods)) {
                var sum_m: i64 = 0; var cnt_m: i64 = 0;
                for pi in pods.len {
                    let p = pods[pi];
                    if p.deletion_timestamp_ms > 0 || p.phase[..] != "Running" || find(p.annotations_json[..], "k3s.io/cpu-millicores") < 0 { continue; }
                    var an: json::Node[>..] = []; var ab: u8[>..] = [];
                    let aroot, aerr = json::parse(p.annotations_json[..], an, ab);
                    let cm_s = if aerr.len == 0 && aroot { pod_wire::field(aroot, "k3s.io/cpu-millicores") } else { "" };
                    let cm_v, cok = parse_int(cm_s);
                    if cok && cm_v > 0 { sum_m += cm_v; cnt_m += 1; }
                }
                if cnt_m > 0 {
                    // Compare average observed millicores against 100m baseline (100% = 100m)
                    let avg_pct = sum_m / cnt_m;
                    desired = (cur * avg_pct + h.target_cpu_pct - 1) / h.target_cpu_pct;
                }
            }
        }
        if desired < h.min_replicas { desired = h.min_replicas; }
        if desired > h.max_replicas { desired = h.max_replicas; }
        if desired != cur {
            if h.target_kind[..] == "StatefulSet" {
                var sts_out = enterprise_ctx::StatefulSetAggregate { .. };
                if !kboot_ddd::is_err(enterprise_service::cmd_scale_statefulset(db, h.ns[..], h.target_name[..], desired, sts_out)) {
                    ops += 1;
                }
            } else {
                var dep_mut = workload_ctx::DeploymentAggregate { .. };
                let fd2, _ = apiserver_service::qry_get_deployment(db, h.ns[..], h.target_name[..], dep_mut);
                if fd2 && !kboot_ddd::is_err(apiserver_service::cmd_change_deployment(db, hub, dep_mut, desired, dep_mut.image[..], dep_mut.args[..], corr)) {
                    ops += 1;
                }
            }
        }
        if cur != h.current_replicas || desired != h.desired_replicas {
            let st, perr = kboot_orm::db_prepare(db, "UPDATE k3s_hpas SET current_replicas=?,desired_replicas=?,updated_at_ms=? WHERE id=?");
            if !kboot_ddd::is_err(perr) {
                let _ = kboot_orm::sqlite_bind_int(st, 1, desired);
                let _ = kboot_orm::sqlite_bind_int(st, 2, desired);
                let _ = kboot_orm::sqlite_bind_int(st, 3, now_ms);
                let _ = kboot_orm::sqlite_bind_text(st, 4, h.id[..]);
                let _ = kboot_orm::sqlite_step(st);
                kboot_orm::sqlite_finalize(st);
            }
        }
    }
    return ops;
}

// Reconcile K3s `helm.cattle.io/v1` HelmChart custom resources with inline YAML `spec.chartContent`.
fn reconcile_helmcharts(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                        now_ms: i64, corr: const kboot_ddd::CorrelationContext&) -> i64 {
    let st, pe = kboot_orm::db_prepare(db, "SELECT namespace,name,spec_json,status_json FROM k3s_custom_objects WHERE group_name='helm.cattle.io' AND plural='helmcharts'");
    if kboot_ddd::is_err(pe) { return 0; }
    var ns_list: u8[..63][>..] = []; var nm_list: u8[..63][>..] = []; var body_list: u8[..4095][>..] = [];
    var ns_b: u8[>..] = []; var nm_b: u8[>..] = []; var bj_b: u8[>..] = []; var sj_b: u8[>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        ns_b.clear(); nm_b.clear(); bj_b.clear(); sj_b.clear();
        let _ = kboot_orm::sqlite_col_text(st, 0, ns_b);
        let _ = kboot_orm::sqlite_col_text(st, 1, nm_b);
        let _ = kboot_orm::sqlite_col_text(st, 2, bj_b);
        let _ = kboot_orm::sqlite_col_text(st, 3, sj_b);
        if find(sj_b[..], "\"Deployed\"") >= 0 { continue; }
        ns_list.push(kboot_ddd::clip(ns_b[..], 63));
        nm_list.push(kboot_ddd::clip(nm_b[..], 63));
        body_list.push(kboot_ddd::clip(bj_b[..], 4095));
    }
    kboot_orm::sqlite_finalize(st);
    var ops: i64 = 0;
    for i in nm_list.len {
        var bn: json::Node[>..] = []; var bb: u8[>..] = [];
        let broot, berr = json::parse(body_list[i][..], bn, bb);
        let spec = if berr.len == 0 { broot } else { null };
        let chart_yaml = if spec { pod_wire::field(spec, "chartContent") } else { "" };
        let target_ns = if spec && pod_wire::field(spec, "targetNamespace").len > 0 { pod_wire::field(spec, "targetNamespace") } else { ns_list[i][..] };
        if chart_yaml.len > 0 {
            var doc_j: u8[>..] = [];
            if yaml_parser::yaml_doc_to_json(chart_yaml, doc_j) {
                var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
                let droot, derr = json::parse(doc_j[..], dn, dbuf);
                if derr.len == 0 && droot && pod_wire::field(droot, "kind") == "ConfigMap" {
                    let cm_nm = pod_wire::field(json::member(droot, "metadata"), "name");
                    let d_n = json::member(droot, "data");
                    var data_j: u8[>..] = [];
                    if d_n { pod_wire::append_raw_json(d_n, data_j, 0); } else { data_j.append("{}"); }
                    if cm_nm.len > 0 {
                        var cm_out = config_ctx::ConfigMapAggregate { .. };
                        let _ = apiserver_service::cmd_write_configmap(db, hub, target_ns, cm_nm, data_j[..], false, corr, cm_out, false);
                    }
                }
            }
        }
        var st_j: u8[>..] = [];
        format(st_j, "{\"phase\":\"Deployed\",\"jobName\":\"helm-install-", nm_list[i][..], "\",\"deployedAtMs\":", now_ms, "}");
        var ust, upe = kboot_orm::db_prepare(db, "UPDATE k3s_custom_objects SET status_json=?,updated_at_ms=? WHERE group_name='helm.cattle.io' AND plural='helmcharts' AND namespace=? AND name=?");
        if !kboot_ddd::is_err(upe) {
            let _ = kboot_orm::sqlite_bind_text(ust, 1, st_j[..]);
            let _ = kboot_orm::sqlite_bind_int(ust, 2, now_ms);
            let _ = kboot_orm::sqlite_bind_text(ust, 3, ns_list[i][..]);
            let _ = kboot_orm::sqlite_bind_text(ust, 4, nm_list[i][..]);
            let _ = kboot_orm::sqlite_step(ust);
            kboot_orm::sqlite_finalize(ust);
            ops += 1;
        }
    }
    return ops;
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
    let n4b = reconcile_statefulsets(db, hub, lock, now_ms, corr);
    let n4c = reconcile_hpas(db, hub, lock, now_ms, corr);
    let n5 = reconcile_cronjobs(db, hub, lock, now_ms, corr);
    let n6 = reconcile_jobs(db, hub, lock, now_ms, corr);
    let n7 = reconcile_endpoints(db, now_ms);
    let n8 = reconcile_helmcharts(db, hub, now_ms, corr);
    let n2 = reconcile_pvcs(db, storage_dir, now_ms, corr);
    let _, _ = kboot_orm::lock_release(db, lock);
    return n1 + n2 + n3 + n4 + n4b + n4c + n5 + n6 + n7 + n8;
}

fn reconcile_controllers_once(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                              now_ms: i64) -> i64 {
    return reconcile_controllers_ext(db, hub, "/tmp/k3s-storage", now_ms);
}
