// Application Layer: Kube-Controller-Manager (Lease-Fenced Deployment, Node Lease & Endpoints Controllers)

namespace controller_service;

import std;
import os;
import channel;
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
import src.application.generic_store;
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

fn selector_map_matches(labels_json: const u8[:], sel_node: json::Node?) -> bool {
    if !sel_node || !sel_node.first || labels_json.len < 2 || labels_json[0] != '{' { return false; }
    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, err = json::parse(labels_json, nodes, buf);
    if err.len > 0 || !root { return false; }
    var sf .= sel_node.first;
    while sf {
        let want, wok = json::as_string(sf);
        if !wok { return false; }
        let got, gok = json::as_string(json::member(root, sf.key));
        if !gok || got != want { return false; }
        sf .= sf.next;
    }
    return true;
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
            // Evict non-DaemonSet pods stranded on the expired NotReady node so controllers recreate them on healthy nodes.
            var pods: workload_ctx::PodAggregate[>..] = [];
            if !kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "", pods)) {
                for pi in pods.len {
                    let p = pods[pi];
                    if p.deletion_timestamp_ms > 0 || p.node_name[..] != node.name[..] ||
                       (p.phase[..] != "Running" && p.phase[..] != "Scheduled") { continue; }
                    if p.ns[..] == "kube-system" { continue; }
                    // Preserve DaemonSet-owned pods on NotReady nodes.
                    var is_ds = false;
                    if p.owner_uid.len > 0 {
                        let dst, derr = kboot_orm::db_prepare(db, "SELECT 1 FROM k3s_daemonsets WHERE id=? LIMIT 1");
                        if !kboot_ddd::is_err(derr) {
                            let _ = kboot_orm::sqlite_bind_text(dst, 1, p.owner_uid[..]);
                            if kboot_orm::sqlite_step(dst) == kboot_orm::SQLITE_ROW { is_ds = true; }
                            kboot_orm::sqlite_finalize(dst);
                        }
                    }
                    if is_ds { continue; }
                    // Respect explicit toleration for node.kubernetes.io/unreachable (NoExecute)
                    var tolerates_unreach = false;
                    if p.extra.len > 2 && find(p.extra[..], "\"tolerations\"") >= 0 {
                        var en: json::Node[>..] = []; var eb: u8[>..] = [];
                        let er, ee = json::parse(p.extra[..], en, eb);
                        let tols = if ee.len == 0 && er { json::member(er, "tolerations") } else { null };
                        var tol_secs: i64 = -1;
                        if scheduler_service::tolerates_taint(tols, "node.kubernetes.io/unreachable", "", "NoExecute", tol_secs) {
                            if tol_secs < 0 || (now_ms - node.lease_expires_at_ms) < tol_secs * 1000 {
                                tolerates_unreach = true;
                            }
                        }
                    }
                    if tolerates_unreach { continue; }
                    var del_p = workload_ctx::PodAggregate { .. };
                    let _ = apiserver_service::cmd_delete_pod(db, hub, p.ns[..], p.name[..], now_ms, corr, del_p, p.meta.id[..], str(p.meta.version)[..]);
                }
            }
        }
    }
    return changed;
}

fn parse_int_or_pct(n: json::Node?, total: i64, def_pct: i64, round_up: bool) -> i64 {
    if !n {
        let v = if round_up { (total * def_pct + 99) / 100 } else { (total * def_pct) / 100 };
        return if v > 0 { v } else if total > 0 && def_pct > 0 { 1 } else { 0 };
    }
    let iv, iok = json::as_i64(n);
    if iok && iv >= 0 { return iv; }
    let sv, sok = json::as_string(n);
    if sok && sv.len > 0 {
        if sv[sv.len - 1] == '%' {
            let pv, pok = parse_int(sv[..sv.len - 1]);
            if pok && pv >= 0 {
                return if round_up { (total * pv + 99) / 100 } else { (total * pv) / 100 };
            }
        } else {
            let iv2, ok2 = parse_int(sv);
            if ok2 && iv2 >= 0 { return iv2; }
        }
    }
    let v = if round_up { (total * def_pct + 99) / 100 } else { (total * def_pct) / 100 };
    return if v > 0 { v } else { 1 };
}

fn record_deployment_watch_update(db: const kboot_orm::Db&, dep: const workload_ctx::DeploymentAggregate&,
                                  ready_cnt: i64, obs_gen: i64, drv: i64) {
    apiserver_service::record_deployment_watch_event(db, dep, ready_cnt, obs_gen, dep.meta.version + 1, drv);
}

fn update_rs_spec_replicas(db: const kboot_orm::Db&, ns: const u8[:], rs_name: const u8[:], new_reps: i64) {
    if rs_name.len == 0 || new_reps < 0 { return; }
    var doc: u8[>..] = [];
    let found, _ = generic_store::qry_get(db, "apps/v1/replicasets", ns, rs_name, doc);
    if !found || doc.len < 4 { return; }
    var patch: u8[>..] = [];
    format(patch, "{\"spec\":{\"replicas\":", new_reps, "}}");
    var out: u8[>..] = [];
    let _ = generic_store::cmd_update(db, "apps/v1/replicasets", "apps/v1", "ReplicaSet", ns, rs_name, patch[..], true, out);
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
        var min_ready_s: i64 = 0;
        var prog_dl_s: i64 = 600;
        if dep.extra.len > 2 && (find(dep.extra[..], "\"minReadySeconds\"") >= 0 || find(dep.extra[..], "\"progressDeadlineSeconds\"") >= 0) {
            var mpn: json::Node[>..] = []; var mpb: u8[>..] = [];
            let mpr, mpe = json::parse(dep.extra[..], mpn, mpb);
            if mpe.len == 0 && mpr {
                let mrv, mrok = json::as_i64(json::member(mpr, "minReadySeconds"));
                if mrok && mrv > 0 { min_ready_s = mrv; }
                let pdv, pdok = json::as_i64(json::member(mpr, "progressDeadlineSeconds"));
                if pdok && pdv > 0 { prog_dl_s = pdv; }
            }
        }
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
                let min_rdy_ok = min_ready_s <= 0 || (now_ms - p.meta.updated_at_ms >= min_ready_s * 1000);
                if p.phase[..] == "Running" && p.ready != 0 && min_rdy_ok { ready_cnt += 1; }
            }
        }
        if dep.replicas > 0 && ready_cnt < dep.replicas && prog_dl_s > 0 && (now_ms - dep.meta.updated_at_ms) >= prog_dl_s * 1000 {
            enterprise_service::emit_k8s_event_once(db, dep.ns[..], "Deployment", dep.name[..], "ProgressDeadlineExceeded", "ReplicaSet has timed out progressing", "Warning", dep.meta.id[..]);
        }
        let is_paused = find(dep.extra[..], "\"paused\":true") >= 0;
        if is_paused {
            if dep.ready_replicas != ready_cnt || dep.observed_generation != dep.generation {
                let drv, _ = schema::next_rv(db);
                let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_deployments SET ready_replicas = ?, observed_generation = ?, rv = ?, updated_at_ms = ? WHERE id = ?");
                if !kboot_ddd::is_err(perr) {
                    let _ = kboot_orm::sqlite_bind_int(stmt, 1, ready_cnt);
                    let _ = kboot_orm::sqlite_bind_int(stmt, 2, dep.generation);
                    let _ = kboot_orm::sqlite_bind_int(stmt, 3, drv);
                    let _ = kboot_orm::sqlite_bind_int(stmt, 4, now_ms);
                    let _ = kboot_orm::sqlite_bind_text(stmt, 5, dep.meta.id[..]);
                    let _ = kboot_orm::sqlite_step(stmt);
                    kboot_orm::sqlite_finalize(stmt);
                    record_deployment_watch_update(db, dep, ready_cnt, dep.generation, drv);
                    let _ = kboot_realtime::hub_publish(hub, "deployments", "MODIFIED", "{}");
                }
            }
            continue;
        }
        let is_recreate = find(dep.extra[..], "\"type\":\"Recreate\"") >= 0;
        // Rolling update / Recreate: terminate stale-template pods (unified maxUnavailable/maxSurge budget for all replicas >= 1).
        var ready_stale: i64 = 0;
        for si in stale_indices.len {
            if owned[stale_indices[si]].phase[..] == "Running" && owned[stale_indices[si]].ready != 0 { ready_stale += 1; }
        }
        var max_unavail: i64 = if dep.replicas / 4 > 0 { dep.replicas / 4 } else { 1 };
        var max_surge: i64 = if (dep.replicas + 3) / 4 > 0 { (dep.replicas + 3) / 4 } else { 1 };
        if dep.extra.len > 2 && find(dep.extra[..], "\"rollingUpdate\"") >= 0 {
            var rn_s: json::Node[>..] = []; var rb_s: u8[>..] = [];
            let rr_s, re_s = json::parse(dep.extra[..], rn_s, rb_s);
            let run = if re_s.len == 0 && rr_s { json::member(json::member(rr_s, "strategy"), "rollingUpdate") } else { null };
            if run {
                max_unavail = parse_int_or_pct(json::member(run, "maxUnavailable"), dep.replicas, 25, false);
                max_surge = parse_int_or_pct(json::member(run, "maxSurge"), dep.replicas, 25, true);
            }
        }
        let stale_budget = workload_ctx::clamped_deployment_rollout_budget(dep.replicas, ready_cnt, ready_stale, max_unavail, is_recreate, stale_indices.len);
        var dropped_stale: i64 = 0;
        var dropped_ready: i64 = 0;
        var stale_dropped_flags: i64[>..] = [];
        for _ in stale_indices.len { stale_dropped_flags.push(0); }
        // Pass 1: Delete unready/Failed stale pods first (never reduces available ready count; prevents rollout deadlocks).
        for si in stale_indices.len {
            let victim = owned[stale_indices[si]];
            if victim.phase[..] == "Running" && victim.ready != 0 { continue; }
            if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
            var dummy = workload_ctx::PodAggregate { .. };
            if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, victim.ns[..], victim.name[..], now_ms, corr, dummy, victim.meta.id[..], str(victim.meta.version)[..])) {
                enterprise_service::emit_k8s_event(db, dep.ns[..], "Deployment", dep.name[..], "RollingUpdate", str("Replaced unready stale pod ", victim.name[..])[..], "Normal");
                actions += 1;
                term_stale += 1;
                dropped_stale += 1;
                stale_dropped_flags[si] = 1;
            }
        }
        // Pass 2: Delete ready stale pods strictly within stale_budget.
        for si in stale_indices.len {
            if stale_dropped_flags[si] != 0 { continue; }
            if dropped_ready >= stale_budget { break; }
            if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
            let victim = owned[stale_indices[si]];
            var dummy = workload_ctx::PodAggregate { .. };
            if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, victim.ns[..], victim.name[..], now_ms, corr, dummy, victim.meta.id[..], str(victim.meta.version)[..])) {
                enterprise_service::emit_k8s_event(db, dep.ns[..], "Deployment", dep.name[..], "RollingUpdate", str("Replaced stale pod ", victim.name[..])[..], "Normal");
                actions += 1;
                term_stale += 1;
                dropped_stale += 1;
                dropped_ready += 1;
                stale_dropped_flags[si] = 1;
            }
        }
        // Recreate strategy: wait until all stale/terminating pods are gone before creating new replicas
        if is_recreate && (stale_indices.len > 0 || term_stale > 0) {
            if dep.ready_replicas != ready_cnt || dep.observed_generation != dep.generation {
                let drv, _ = schema::next_rv(db);
                let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_deployments SET ready_replicas = ?, observed_generation = ?, rv = ?, updated_at_ms = ? WHERE id = ?");
                if !kboot_ddd::is_err(perr) {
                    let _ = kboot_orm::sqlite_bind_int(stmt, 1, ready_cnt);
                    let _ = kboot_orm::sqlite_bind_int(stmt, 2, dep.generation);
                    let _ = kboot_orm::sqlite_bind_int(stmt, 3, drv);
                    let _ = kboot_orm::sqlite_bind_int(stmt, 4, now_ms);
                    let _ = kboot_orm::sqlite_bind_text(stmt, 5, dep.meta.id[..]);
                    let _ = kboot_orm::sqlite_step(stmt);
                    kboot_orm::sqlite_finalize(stmt);
                    record_deployment_watch_update(db, dep, ready_cnt, dep.generation, drv);
                    let _ = kboot_realtime::hub_publish(hub, "deployments", "MODIFIED", "{}");
                }
            }
            continue;
        }

        let stale_rem: i64 = if stale_indices.len > dropped_stale { stale_indices.len - dropped_stale } else { 0 };
        var desired_new: i64 = dep.replicas;
        if !is_recreate && stale_rem > 0 {
            let max_total = dep.replicas + max_surge;
            let cur_total = stale_rem + active_indices.len;
            // Only proportionally scale when dep.replicas itself increased above cur_total mid-rollout;
            // during normal rolling update (cur_total >= dep.replicas), surge capacity goes exclusively to new Pods.
            var first_live_stale: i64 = -1;
            for si in stale_indices.len {
                if stale_dropped_flags[si] == 0 { first_live_stale = stale_indices[si]; break; }
            }
            if active_indices.len > 0 && cur_total < dep.replicas && first_live_stale >= 0 {
                // Proportional scaling during active rollout: distribute scale delta across old & new RS
                let add_total = dep.replicas - cur_total;
                let add_stale = (add_total * stale_rem + cur_total / 2) / cur_total;
                let add_new = add_total - add_stale;
                let sample_old = owned[first_live_stale];
                if sample_old.template_hash.len > 0 {
                    update_rs_spec_replicas(db, dep.ns[..], str(dep.name[..], "-", sample_old.template_hash[..])[..], stale_rem + add_stale);
                }
                if dep.template_hash.len > 0 {
                    update_rs_spec_replicas(db, dep.ns[..], str(dep.name[..], "-", dep.template_hash[..])[..], active_indices.len + add_new);
                }
                var sp_added: i64 = 0;
                for _ in add_stale {
                    if sp_added >= 20 { break; }
                    if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
                    var pname: u8[>..] = [];
                    var pfx = dep.name[..];
                    if pfx.len > 55 { pfx = pfx[..55]; }
                    while pfx.len > 0 && pfx[pfx.len - 1] == '-' { pfx = pfx[..pfx.len - 1]; }
                    pname.append(pfx); pname.push('-');
                    generic_store::gen_suffix(pname);
                    var created_old = workload_ctx::PodAggregate { .. };
                    if !kboot_ddd::is_err(apiserver_service::cmd_create_pod_ext(
                        db, hub, dep.ns[..], pname[..], sample_old.image[..], sample_old.command[..], sample_old.args[..],
                        sample_old.env_json[..], sample_old.labels_json[..], sample_old.configmap_ref[..], sample_old.secret_ref[..],
                        sample_old.container_port, sample_old.host_port, "Always", dep.meta.id[..],
                        sample_old.pvc_name[..], sample_old.mount_path[..], sample_old.template_hash[..], "", "",
                        sample_old.security, corr, created_old, sample_old.extra[..], "{}", "", -dep.meta.version, sample_old.container_name[..],
                    )) {
                        actions += 1;
                        sp_added += 1;
                    }
                }
                desired_new = active_indices.len + add_new;
            } else {
                let room = if max_total > stale_rem { max_total - stale_rem } else { 0 };
                if room < desired_new { desired_new = room; }
            }
        }
        let delta = workload_ctx::deployment_reconcile_delta(desired_new, active_indices.len);
        if delta > 0 {
            var lbl: u8[>..] = [];
            if dep.extra.len > 2 && find(dep.extra[..], "\"templateLabels\":") >= 0 {
                var enodes: json::Node[>..] = [];
                var ebuf: u8[>..] = [];
                let eroot, eerr = json::parse(dep.extra[..], enodes, ebuf);
                if eerr.len == 0 {
                    let tl = json::member(eroot, "templateLabels");
                    if tl && tl.first {
                        lbl.push('{');
                        var lcnt: i64 = 0;
                        var has_sk = false;
                        var lf .= tl.first;
                        while lf {
                            let lv, lok = json::as_string(lf);
                            if lok && lf.key.len > 0 {
                                if lcnt > 0 { lbl.push(','); }
                                json::format_string(lbl, lf.key);
                                lbl.push(':');
                                json::format_string(lbl, lv);
                                if lf.key == dep.selector_key[..] { has_sk = true; }
                                lcnt += 1;
                            }
                            lf .= lf.next;
                        }
                        if !has_sk {
                            if lcnt > 0 { lbl.push(','); }
                            json::format_string(lbl, dep.selector_key[..]);
                            lbl.push(':');
                            json::format_string(lbl, dep.selector_val[..]);
                            lcnt += 1;
                        }
                        if dep.template_hash.len > 0 && find(lbl[..], "\"pod-template-hash\":") < 0 {
                            if lcnt > 0 { lbl.push(','); }
                            lbl.append("\"pod-template-hash\":");
                            json::format_string(lbl, dep.template_hash[..]);
                        }
                        lbl.push('}');
                    }
                }
            }
            if lbl.len == 0 {
                lbl.push('{');
                json::format_string(lbl, dep.selector_key[..]);
                lbl.push(':');
                json::format_string(lbl, dep.selector_val[..]);
                if dep.template_hash.len > 0 {
                    lbl.append(",\"pod-template-hash\":");
                    json::format_string(lbl, dep.template_hash[..]);
                }
                lbl.push('}');
            }
            let spawn_n = if delta > 16 { 16 } else { delta };
            for _ in spawn_n {
                if !kboot_orm::lock_fence_check(db, lock, now_ms) { break; }
                var pod_ex = dep.extra;
                let lr_err = enterprise_service::apply_limit_range_defaults(db, dep.ns[..], pod_ex);
                if kboot_ddd::is_err(lr_err) {
                    enterprise_service::emit_k8s_event(db, dep.ns[..], "Deployment", dep.name[..], "FailedCreate", lr_err.message[..], "Warning");
                    break;
                }
                let qerr = enterprise_service::check_namespace_quota(db, dep.ns[..], "pods", pod_ex[..]);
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
                    "", "", dep.template_hash[..], "", "", dep.security, corr, created, pod_ex[..], "{}", "", dep.meta.version,
                    pod_wire::container_name(pod_ex[..])[..],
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

        // Before reporting rollout complete, scale down any old/adopted owned ReplicaSets to 0.
        if ready_cnt >= dep.replicas && stale_rem == 0 && term_stale == 0 {
            let rst_o, rse_o = kboot_orm::db_prepare(db, "SELECT name, body_json FROM k3s_generic_docs WHERE gvk_key='apps/v1/replicasets' AND namespace=?");
            if !kboot_ddd::is_err(rse_o) {
                let _ = kboot_orm::sqlite_bind_text(rst_o, 1, dep.ns[..]);
                var old_rs_nms: u8[..253][>..] = [];
                var old_rs_uids: u8[..127][>..] = [];
                var rn_o: u8[>..] = []; var rd_o: u8[>..] = [];
                while kboot_orm::sqlite_step(rst_o) == kboot_orm::SQLITE_ROW {
                    rn_o.clear(); rd_o.clear();
                    let _ = kboot_orm::sqlite_col_text(rst_o, 0, rn_o);
                    let _ = kboot_orm::sqlite_col_text(rst_o, 1, rd_o);
                    if find(rd_o[..], dep.meta.id[..]) < 0 { continue; }
                    var jn_o: json::Node[>..] = []; var jb_o: u8[>..] = [];
                    let jr_o, je_o = json::parse(rd_o[..], jn_o, jb_o);
                    if je_o.len > 0 || !jr_o { continue; }
                    let rm_o = json::member(jr_o, "metadata");
                    let rh_o = pod_wire::field(json::member(rm_o, "labels"), "pod-template-hash");
                    if rh_o.len > 0 && rh_o == dep.template_hash[..] { continue; }
                    let sr_o, srok = json::as_i64(json::member(json::member(jr_o, "spec"), "replicas"));
                    let str_o, strok = json::as_i64(json::member(json::member(jr_o, "status"), "replicas"));
                    if (srok && sr_o > 0) || (strok && str_o > 0) {
                        old_rs_nms.push(kboot_ddd::clip(rn_o[..], 253));
                        old_rs_uids.push(kboot_ddd::clip(pod_wire::field(rm_o, "uid"), 127));
                    }
                }
                kboot_orm::sqlite_finalize(rst_o);
                for oi in old_rs_nms.len {
                    if old_rs_uids[oi].len > 0 {
                        var rs_pods: workload_ctx::PodAggregate[>..] = [];
                        if !kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db, old_rs_uids[oi][..], rs_pods)) {
                            for rpi in rs_pods.len {
                                if rs_pods[rpi].deletion_timestamp_ms == 0 {
                                    var dp = workload_ctx::PodAggregate { .. };
                                    let _ = apiserver_service::cmd_delete_pod(db, hub, dep.ns[..], rs_pods[rpi].name[..], now_ms, corr, dp, "", "");
                                    actions += 1;
                                }
                            }
                        }
                    }
                    var zout: u8[>..] = [];
                    let _ = generic_store::cmd_update(db, "apps/v1/replicasets", "apps/v1", "ReplicaSet", dep.ns[..], old_rs_nms[oi][..],
                        "{\"spec\":{\"replicas\":0},\"status\":{\"replicas\":0,\"fullyLabeledReplicas\":0,\"readyReplicas\":0,\"availableReplicas\":0}}", true, zout);
                    actions += 1;
                }
            }
        }

        // Update Deployment observed_generation and ready_replicas if changed
        if dep.ready_replicas != ready_cnt || dep.observed_generation != dep.generation {
            let drv, _ = schema::next_rv(db);
            let stmt, perr = kboot_orm::db_prepare(db, "UPDATE k3s_deployments SET ready_replicas = ?, observed_generation = ?, rv = ?, updated_at_ms = ? WHERE id = ?");
            if !kboot_ddd::is_err(perr) {
                let _ = kboot_orm::sqlite_bind_int(stmt, 1, ready_cnt);
                let _ = kboot_orm::sqlite_bind_int(stmt, 2, dep.generation);
                let _ = kboot_orm::sqlite_bind_int(stmt, 3, drv);
                let _ = kboot_orm::sqlite_bind_int(stmt, 4, now_ms);
                let _ = kboot_orm::sqlite_bind_text(stmt, 5, dep.meta.id[..]);
                let _ = kboot_orm::sqlite_step(stmt);
                kboot_orm::sqlite_finalize(stmt);
                record_deployment_watch_update(db, dep, ready_cnt, dep.generation, drv);
                let _ = kboot_realtime::hub_publish(hub, "deployments", "MODIFIED", "{}");
            }
        }
    }
    return actions;
}

fn pod_lookup_named_port(pod_extra: const u8[:], pname: const u8[:]) -> i64 {
    if pod_extra.len < 2 || pname.len == 0 { return 0; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let er, ee = json::parse(pod_extra, en, eb);
    if ee.len != 0 || !er { return 0; }
    let ports = json::member(er, "ports");
    if ports {
        var cur .= ports.first;
        while cur {
            let nm, nok = json::as_string(json::member(cur, "name"));
            if nok && nm == pname {
                let cp, cok = json::as_i64(json::member(cur, "containerPort"));
                if cok && cp >= 1 && cp <= 65535 { return cp; }
            }
            cur .= cur.next;
        }
    }
    let cs = json::member(er, "containers");
    if cs {
        var ci .= cs.first;
        while ci {
            let cports = json::member(ci, "ports");
            if cports {
                var pi .= cports.first;
                while pi {
                    let nm, nok = json::as_string(json::member(pi, "name"));
                    if nok && nm == pname {
                        let cp, cok = json::as_i64(json::member(pi, "containerPort"));
                        if cok && cp >= 1 && cp <= 65535 { return cp; }
                    }
                    pi .= pi.next;
                }
            }
            ci .= ci.next;
        }
    }
    return 0;
}

fn append_pod_resolved_ports(svc: const config_ctx::ServiceAggregate&, pod_extra: const u8[:], out: u8[>..]&) {
    if svc.ports_json.len < 3 || svc.ports_json[0] != '[' { return; }
    var pn: json::Node[>..] = []; var pb: u8[>..] = [];
    let pr, pe = json::parse(svc.ports_json[..], pn, pb);
    if pe.len != 0 || !pr || !pr.first { return; }
    var has_named = false;
    {
        var chk .= pr.first;
        while chk {
            let tp_s, tp_sok = json::as_string(json::member(chk, "targetPort"));
            if tp_sok && tp_s.len > 0 { has_named = true; break; }
            chk .= chk.next;
        }
    }
    if !has_named { return; }
    var buf: u8[>..] = [];
    buf.append(",\"ports\":[");
    var pi .= pr.first;
    var cnt: i64 = 0;
    while pi {
        let pnm, _ = json::as_string(json::member(pi, "name"));
        let pproto_r, pproto_ok = json::as_string(json::member(pi, "protocol"));
        let pproto: const u8[:] = if pproto_ok && pproto_r.len > 0 { pproto_r } else { "TCP" };
        let tp_i, tp_iok = json::as_i64(json::member(pi, "targetPort"));
        let tp_s, tp_sok = json::as_string(json::member(pi, "targetPort"));
        let sp_i, sp_iok = json::as_i64(json::member(pi, "port"));
        var eff_p: i64 = 0;
        if tp_iok && tp_i > 0 { eff_p = tp_i; }
        else if tp_sok && tp_s.len > 0 { eff_p = pod_lookup_named_port(pod_extra, tp_s); }
        else if sp_iok && sp_i > 0 { eff_p = sp_i; }
        if eff_p > 0 {
            if cnt > 0 { buf.push(','); }
            buf.append("{\"name\":"); json::format_string(buf, pnm);
            buf.append(",\"protocol\":"); json::format_string(buf, pproto);
            format(buf, ",\"port\":", eff_p, "}");
            cnt += 1;
        }
        pi .= pi.next;
    }
    buf.push(']');
    if cnt > 0 { out.append(buf[..]); }
}

fn reconcile_endpoints(db: const kboot_orm::Db&, now_ms: i64) -> i64 {
    // Capture before either inventory read. A concurrent Pod replacement
    // can reuse the address without changing the Service version.
    var inventory_rv = schema::current_rv(db);
    var svcs: config_ctx::ServiceAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_services(db, "", svcs)) { return 0; }
    var pods: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_endpoint_pods(db,now_ms,pods)) { return 0; }
    var all_pods: workload_ctx::PodAggregate[>..] = [];
    let _ = apiserver_service::qry_list_pods(db, "", all_pods);
    var updated: i64 = 0;
    // Two-pass publication: Pass 1 calls publish_endpoints for every Service against the frozen
    // inventory_rv without mutating k3s_seq.rv; Pass 2 persists _internal/ep-notready, EndpointSlice,
    // and watch events so one Service's generic_store RV bump never fences subsequent Services.
    var pend_si: i64[>..] = [];
    var pend_a_s: i64[>..] = []; var pend_a_e: i64[>..] = [];
    var pend_nr_s: i64[>..] = []; var pend_nr_e: i64[>..] = [];
    var pend_nr_cnt: i64[>..] = [];
    var pend_had_nr: i64[>..] = [];
    var pend_buf: u8[>..] = [];

    for si in svcs.len {
        let svc = svcs[si];
        var smeta: u8[>..] = [];
        let has_smeta, _ = generic_store::qry_get(db, "_internal/svc-meta", svc.ns[..], svc.name[..], smeta);
        var sm_nodes: json::Node[>..] = []; var sm_buf: u8[>..] = [];
        var full_sel: json::Node? = null;
        var no_selector = false;
        var publish_not_ready = false;
        if has_smeta && smeta.len > 2 {
            let smr, sme = json::parse(smeta[..], sm_nodes, sm_buf);
            if sme.len == 0 && smr {
                let nsv, nsok = json::as_bool(json::member(smr, "noSelector"));
                if nsok && nsv { no_selector = true; }
                let sp_m = json::member(smr, "spec");
                let sn = json::member(sp_m, "selector");
                if sn && sn.first { full_sel .= sn; }
                let pnr, pnrok = json::as_bool(json::member(sp_m, "publishNotReadyAddresses"));
                if pnrok && pnr { publish_not_ready = true; }
            }
        }
        if no_selector && !(svc.ns[..] == "default" && svc.name[..] == "kubernetes") {
            continue;
        }
        var addrs: u8[>..] = [];
        addrs.push('[');
        var ac: i64 = 0;
        if svc.ns[..] == "default" && svc.name[..] == "kubernetes" {
            addrs.append("{\"ip\":\"127.0.0.1\"}");
            ac = 1;
        } else {
            let src_pods = if publish_not_ready { all_pods[..] } else { pods[..] };
            for pi in src_pods.len {
                let p = src_pods[pi];
                if p.ns[..] != svc.ns[..] || p.pod_ip.len == 0 {
                    continue;
                }
                if publish_not_ready && (p.deletion_timestamp_ms > 0 || p.phase[..] == "Succeeded" || p.phase[..] == "Failed") {
                    continue;
                }
                let matched = if full_sel { selector_map_matches(p.labels_json[..], full_sel) }
                              else { label_matches(p.labels_json[..], svc.selector_key[..], svc.selector_val[..]) };
                if matched {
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
                    ent.push('}');
                    append_pod_resolved_ports(svc, p.extra[..], ent);
                    ent.push('}');
                    addrs.append(ent[..]);
                    ac += 1;
                }
            }
        }
        addrs.push(']');

        // Collect notReadyAddresses (matching Pods that have pod_ip but are not Ready or are Terminating).
        var nr_addrs: u8[>..] = [];
        nr_addrs.push('[');
        var nr_cnt: i64 = 0;
        if !(svc.ns[..] == "default" && svc.name[..] == "kubernetes") {
            for api in all_pods.len {
                let ap = all_pods[api];
                if ap.ns[..] != svc.ns[..] || ap.pod_ip.len == 0 ||
                   ap.phase[..] == "Succeeded" || ap.phase[..] == "Failed" { continue; }
                if ap.phase[..] == "Running" && ap.ready != 0 && ap.deletion_timestamp_ms == 0 { continue; }
                if publish_not_ready && ap.deletion_timestamp_ms == 0 { continue; }
                let m_nr = if full_sel { selector_map_matches(ap.labels_json[..], full_sel) }
                           else { label_matches(ap.labels_json[..], svc.selector_key[..], svc.selector_val[..]) };
                if !m_nr { continue; }
                if nr_cnt > 0 { nr_addrs.push(','); }
                nr_addrs.append("{\"ip\":"); json::format_string(nr_addrs, ap.pod_ip[..]);
                nr_addrs.append(",\"targetRef\":{\"kind\":\"Pod\",\"namespace\":");
                json::format_string(nr_addrs, ap.ns[..]);
                nr_addrs.append(",\"name\":"); json::format_string(nr_addrs, ap.name[..]);
                nr_addrs.append(",\"uid\":"); json::format_string(nr_addrs, ap.meta.id[..]);
                nr_addrs.append("}}");
                nr_cnt += 1;
            }
        }
        nr_addrs.push(']');
        var prev_nr_doc: u8[>..] = [];
        let has_prev_nr, _ = generic_store::qry_get(db, "_internal/ep-notready", svc.ns[..], svc.name[..], prev_nr_doc);
        var nr_changed = false;
        if nr_cnt > 0 {
            if !has_prev_nr || find(prev_nr_doc[..], nr_addrs[..]) < 0 { nr_changed = true; }
        } else if has_prev_nr {
            nr_changed = true;
        }
        let ep_pub = publish_endpoints(db,svc,addrs[..],now_ms,inventory_rv);
        if ep_pub || nr_changed {
            pend_si.push(si);
            pend_a_s.push(pend_buf.len); pend_buf.append(addrs[..]); pend_a_e.push(pend_buf.len);
            pend_nr_s.push(pend_buf.len); pend_buf.append(nr_addrs[..]); pend_nr_e.push(pend_buf.len);
            pend_nr_cnt.push(nr_cnt);
            pend_had_nr.push(if has_prev_nr { 1 } else { 0 });
        }
    }

    for pi_u in pend_si.len {
        let svc = svcs[pend_si[pi_u]];
        let addrs_s = pend_buf[pend_a_s[pi_u]..pend_a_e[pi_u]];
        let nr_s = pend_buf[pend_nr_s[pi_u]..pend_nr_e[pi_u]];
        let nr_cnt = pend_nr_cnt[pi_u];
        let has_prev_nr = pend_had_nr[pi_u] != 0;
        if nr_cnt > 0 {
            var nr_doc: u8[>..] = [];
            nr_doc.append("{\"apiVersion\":\"v1\",\"kind\":\"EpNotReady\",\"metadata\":{\"name\":");
            json::format_string(nr_doc, svc.name[..]);
            nr_doc.append(",\"namespace\":"); json::format_string(nr_doc, svc.ns[..]);
            nr_doc.append("},\"notReadyAddresses\":"); nr_doc.append(nr_s);
            nr_doc.push('}');
            var nr_out: u8[>..] = [];
            let nr_uerr = generic_store::cmd_update(db, "_internal/ep-notready", "v1", "EpNotReady", svc.ns[..], svc.name[..], nr_doc[..], false, nr_out);
            if kboot_ddd::is_err(nr_uerr) {
                let _ = generic_store::cmd_create(db, "_internal/ep-notready", "v1", "EpNotReady", svc.ns[..], nr_doc[..], nr_out);
            }
        } else if has_prev_nr {
            var nr_del: u8[>..] = [];
            let _ = generic_store::cmd_delete(db, "_internal/ep-notready", "EpNotReady", svc.ns[..], svc.name[..], nr_del);
        }
        updated += 1;
        let ep_rv, _ = schema::next_rv(db);
        // Build multi-port ports JSON for Endpoints and EndpointSlice.
        var ports_j: u8[>..] = [];
        ports_j.push('[');
        if svc.ports_json.len > 2 {
            var pn_e: json::Node[>..] = []; var pb_e: u8[>..] = [];
            let pr_e, pe_e = json::parse(svc.ports_json[..], pn_e, pb_e);
            var pf_e = true;
            if pe_e.len == 0 && pr_e {
                var pi_e .= pr_e.first;
                while pi_e {
                    let pnm_e = pod_wire::field(pi_e, "name");
                    let ppr_raw = pod_wire::field(pi_e, "protocol");
                    let ppr_e: const u8[:] = if ppr_raw.len > 0 { ppr_raw } else { "TCP" };
                    let tp_v, tp_ok = json::as_i64(json::member(pi_e, "targetPort"));
                    let sp_v, sp_ok = json::as_i64(json::member(pi_e, "port"));
                    let eff_p: i64 = if tp_ok && tp_v > 0 { tp_v } else if sp_ok && sp_v > 0 { sp_v } else { svc.target_port };
                    if !pf_e { ports_j.push(','); }
                    pf_e = false;
                    ports_j.append("{\"name\":"); json::format_string(ports_j, pnm_e);
                    format(ports_j, ",\"port\":", eff_p, ",\"protocol\":");
                    json::format_string(ports_j, ppr_e);
                    ports_j.push('}');
                    pi_e .= pi_e.next;
                }
            }
        } else {
            ports_j.append("{\"name\":"); json::format_string(ports_j, svc.port_name[..]);
            format(ports_j, ",\"port\":", svc.target_port, ",\"protocol\":\"TCP\"}");
        }
        ports_j.push(']');
        var ep_doc: u8[>..] = [];
        ep_doc.append("{\"apiVersion\":\"v1\",\"kind\":\"Endpoints\",\"metadata\":{\"name\":");
        json::format_string(ep_doc, svc.name[..]);
        ep_doc.append(",\"namespace\":"); json::format_string(ep_doc, svc.ns[..]);
        format(ep_doc, ",\"resourceVersion\":\"", ep_rv, "\"},\"subsets\":");
        if addrs_s.len > 2 || nr_cnt > 0 {
            ep_doc.append("[{");
            var has_sub_f = false;
            if addrs_s.len > 2 { ep_doc.append("\"addresses\":"); ep_doc.append(addrs_s); has_sub_f = true; }
            if nr_cnt > 0 { if has_sub_f { ep_doc.push(','); } ep_doc.append("\"notReadyAddresses\":"); ep_doc.append(nr_s); has_sub_f = true; }
            if has_sub_f { ep_doc.push(','); }
            ep_doc.append("\"ports\":"); ep_doc.append(ports_j[..]);
            ep_doc.append("}]}");
        } else {
            ep_doc.append("[]}");
        }
        generic_store::record_watch_event(db, ep_rv, "core/v1/endpoints", svc.ns[..], svc.name[..], "MODIFIED", ep_doc[..]);
        // Group ready endpoints by resolved ports JSON so pods with different named targetPort numbers
        // get separate EndpointSlices (Kubernetes EndpointSlice spec: one ports list per slice).
        var grp_buf: u8[>..] = [];
        var grp_p_s: i64[>..] = [];
        var grp_p_e: i64[>..] = [];
        var grp_ep_buf: u8[>..] = [];
        var grp_ep_s: i64[>..] = [];
        var grp_ep_e: i64[>..] = [];
        var grp_ep_n: i64[>..] = [];
        if addrs_s.len > 2 {
            var an: json::Node[>..] = []; var ab: u8[>..] = [];
            let ar, ae = json::parse(addrs_s, an, ab);
            if ae.len == 0 && ar {
                var ai .= ar.first;
                while ai {
                    let aip = pod_wire::field(ai, "ip");
                    if aip.len > 0 {
                        var rp_one: u8[>..] = [];
                        let rpn = json::member(ai, "ports");
                        if rpn && rpn.first { pod_wire::append_raw_json(rpn, rp_one, 0); }
                        let pkey: const u8[:] = if rp_one.len > 2 { rp_one[..] } else { ports_j[..] };
                        var gidx: i64 = -1;
                        for gi in grp_p_s.len {
                            if grp_buf[grp_p_s[gi]..grp_p_e[gi]] == pkey { gidx = gi; break; }
                        }
                        if gidx < 0 {
                            gidx = grp_p_s.len;
                            grp_p_s.push(grp_buf.len); grp_buf.append(pkey); grp_p_e.push(grp_buf.len);
                            grp_ep_s.push(grp_ep_buf.len); grp_ep_e.push(grp_ep_buf.len); grp_ep_n.push(0);
                        }
                        var ep_one: u8[>..] = [];
                        ep_one.append("{\"addresses\":["); json::format_string(ep_one, aip);
                        ep_one.append("],\"conditions\":{\"ready\":true,\"serving\":true,\"terminating\":false}");
                        let tref = json::member(ai, "targetRef");
                        if tref { ep_one.append(",\"targetRef\":"); pod_wire::append_raw_json(tref, ep_one, 0); }
                        ep_one.push('}');
                        if gidx == grp_ep_s.len - 1 && grp_ep_e[gidx] == grp_ep_buf.len {
                            if grp_ep_n[gidx] > 0 { grp_ep_buf.push(','); }
                            grp_ep_buf.append(ep_one[..]);
                            grp_ep_e[gidx] = grp_ep_buf.len;
                        } else {
                            let old_s = grp_ep_s[gidx]; let old_e = grp_ep_e[gidx];
                            var merged: u8[>..] = [];
                            if old_e > old_s { merged.append(grp_ep_buf[old_s..old_e]); merged.push(','); }
                            merged.append(ep_one[..]);
                            grp_ep_s[gidx] = grp_ep_buf.len;
                            grp_ep_buf.append(merged[..]);
                            grp_ep_e[gidx] = grp_ep_buf.len;
                        }
                        grp_ep_n[gidx] += 1;
                    }
                    ai .= ai.next;
                }
            }
        }
        if grp_p_s.len == 0 {
            grp_p_s.push(grp_buf.len); grp_buf.append(ports_j[..]); grp_p_e.push(grp_buf.len);
            grp_ep_s.push(grp_ep_buf.len); grp_ep_e.push(grp_ep_buf.len); grp_ep_n.push(0);
        }
        if nr_cnt > 0 {
            var nan: json::Node[>..] = []; var nab: u8[>..] = [];
            let nar, nae = json::parse(nr_s, nan, nab);
            if nae.len == 0 && nar {
                var nr_eps: u8[>..] = [];
                if grp_ep_e[0] > grp_ep_s[0] { nr_eps.append(grp_ep_buf[grp_ep_s[0]..grp_ep_e[0]]); }
                var nai .= nar.first;
                while nai {
                    let nip = pod_wire::field(nai, "ip");
                    if nip.len > 0 {
                        if nr_eps.len > 0 { nr_eps.push(','); }
                        nr_eps.append("{\"addresses\":["); json::format_string(nr_eps, nip);
                        nr_eps.append("],\"conditions\":{\"ready\":false,\"serving\":false,\"terminating\":false}");
                        let ntref = json::member(nai, "targetRef");
                        if ntref { nr_eps.append(",\"targetRef\":"); pod_wire::append_raw_json(ntref, nr_eps, 0); }
                        nr_eps.push('}');
                        grp_ep_n[0] += 1;
                    }
                    nai .= nai.next;
                }
                grp_ep_s[0] = grp_ep_buf.len;
                grp_ep_buf.append(nr_eps[..]);
                grp_ep_e[0] = grp_ep_buf.len;
            }
        }
        for gi in grp_p_s.len {
            let es_nm = if gi == 0 { str(svc.name[..], "-v4") } else { str(svc.name[..], "-v4-", gi) };
            var es_doc: u8[>..] = [];
            es_doc.append("{\"apiVersion\":\"discovery.k8s.io/v1\",\"kind\":\"EndpointSlice\",\"addressType\":\"IPv4\",\"metadata\":{\"name\":");
            json::format_string(es_doc, es_nm[..]);
            es_doc.append(",\"namespace\":"); json::format_string(es_doc, svc.ns[..]);
            es_doc.append(",\"labels\":{\"kubernetes.io/service-name\":");
            json::format_string(es_doc, svc.name[..]);
            es_doc.append(",\"endpointslice.kubernetes.io/managed-by\":\"endpointslice-controller.k8s.io\"}},\"endpoints\":[");
            es_doc.append(grp_ep_buf[grp_ep_s[gi]..grp_ep_e[gi]]);
            es_doc.append("],\"ports\":");
            es_doc.append(grp_buf[grp_p_s[gi]..grp_p_e[gi]]);
            es_doc.push('}');
            var es_out: u8[>..] = [];
            let es_uerr = generic_store::cmd_update(db, "discovery.k8s.io/v1/endpointslices", "discovery.k8s.io/v1", "EndpointSlice", svc.ns[..], es_nm[..], es_doc[..], false, es_out);
            // The generic store commits the slice and its ADDED/MODIFIED event
            // together. ep_rv belongs only to Endpoints, never to the slice.
            if config_ctx::should_create_slice(es_uerr.kind == kboot_ddd::ErrorKind.NotFound,
                                               es_uerr.code[..] == "EndpointSlice") {
                es_out.clear();
                let _ = generic_store::cmd_create(db, "discovery.k8s.io/v1/endpointslices", "discovery.k8s.io/v1", "EndpointSlice", svc.ns[..], es_doc[..], es_out);
            }
        }
        // Clean up any stale extra port-group slices when port groups shrink.
        var stale_gi = grp_p_s.len;
        while stale_gi < 8 {
            let stale_nm = str(svc.name[..], "-v4-", stale_gi);
            var stale_del: u8[>..] = [];
            let derr = generic_store::cmd_delete(db, "discovery.k8s.io/v1/endpointslices", "EndpointSlice", svc.ns[..], stale_nm[..], stale_del);
            if kboot_ddd::is_err(derr) { break; }
            stale_gi += 1;
        }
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
        var ds = dsets[di];
        var ds_extra: u8[>..] = [];
        var ds_tlbls: u8[>..] = [];
        var ds_slbls: u8[>..] = [];
        var ds_hash: u8[..63] = "v1";
        var ds_rev: i64 = 1;
        var ds_on_del = false;
        var ds_max_unavail: i64 = 1;
        var ds_ex_raw: u8[>..] = [];
        // Read DaemonSet template fields and _internal/ds-extra in one atomic WAL snapshot so
        // concurrent RollingUpdate/rollback writes never pair a new image with a stale templateHash.
        var has_dex = false;
        var ds_exists = true;
        let snap_st, snap_err = kboot_orm::db_prepare(db,
            "SELECT d.image, d.command, d.args, d.env_json, COALESCE(g.body_json, '') FROM k3s_daemonsets d LEFT JOIN k3s_generic_docs g ON g.gvk_key='_internal/ds-extra' AND g.namespace=d.namespace AND g.name=d.name WHERE d.id=?");
        if !kboot_ddd::is_err(snap_err) {
            let _ = kboot_orm::sqlite_bind_text(snap_st, 1, ds.meta.id[..]);
            let src = kboot_orm::sqlite_step(snap_st);
            if src == kboot_orm::SQLITE_ROW {
                var s_img: u8[>..] = []; var s_cmd: u8[>..] = []; var s_arg: u8[>..] = []; var s_env: u8[>..] = [];
                let _ = kboot_orm::sqlite_col_text(snap_st, 0, s_img);
                let _ = kboot_orm::sqlite_col_text(snap_st, 1, s_cmd);
                let _ = kboot_orm::sqlite_col_text(snap_st, 2, s_arg);
                let _ = kboot_orm::sqlite_col_text(snap_st, 3, s_env);
                let _ = kboot_orm::sqlite_col_text(snap_st, 4, ds_ex_raw);
                ds.image = kboot_ddd::clip(s_img[..], 255);
                ds.command = kboot_ddd::clip(s_cmd[..], 255);
                ds.args = kboot_ddd::clip(s_arg[..], 511);
                ds.env_json = kboot_ddd::clip(s_env[..], 1023);
                has_dex = ds_ex_raw.len > 2;
            } else {
                ds_exists = false;
            }
            kboot_orm::sqlite_finalize(snap_st);
        } else {
            let hd, _ = generic_store::qry_get(db, "_internal/ds-extra", ds.ns[..], ds.name[..], ds_ex_raw);
            has_dex = hd;
        }
        if !ds_exists { continue; }
        var ds_mu_raw: u8[>..] = [];
        if has_dex && ds_ex_raw.len > 2 {
            var dxn: json::Node[>..] = []; var dxb: u8[>..] = [];
            let dxr, dxe = json::parse(ds_ex_raw[..], dxn, dxb);
            if dxe.len == 0 && dxr {
                let ef = json::member(dxr, "extra");
                if ef { generic_store::write_json(ef, ds_extra, 0); }
                let tf = json::member(dxr, "templateLabels");
                if tf && tf.first { generic_store::write_json(tf, ds_tlbls, 0); }
                let sf = json::member(dxr, "selectorLabels");
                if sf && sf.first { generic_store::write_json(sf, ds_slbls, 0); }
                let hs, hok = json::as_string(json::member(dxr, "templateHash"));
                if hok && hs.len > 0 { ds_hash = kboot_ddd::clip(hs, 63); }
                let rv_d, rok_d = json::as_i64(json::member(dxr, "revision"));
                if rok_d && rv_d > 0 { ds_rev = rv_d; }
                let ust = json::member(dxr, "updateStrategy");
                let us, uok = json::as_string(json::member(ust, "type"));
                if uok && us == "OnDelete" { ds_on_del = true; }
                let mu_n = json::member(json::member(ust, "rollingUpdate"), "maxUnavailable");
                if mu_n { generic_store::write_json(mu_n, ds_mu_raw, 0); }
            }
        }
        // Inject Kubernetes default DaemonSet tolerations (not-ready, unreachable, disk/memory/pid-pressure, unschedulable).
        {
            let def_tols = "{\"key\":\"node.kubernetes.io/not-ready\",\"operator\":\"Exists\",\"effect\":\"NoExecute\"},{\"key\":\"node.kubernetes.io/unreachable\",\"operator\":\"Exists\",\"effect\":\"NoExecute\"},{\"key\":\"node.kubernetes.io/disk-pressure\",\"operator\":\"Exists\",\"effect\":\"NoSchedule\"},{\"key\":\"node.kubernetes.io/memory-pressure\",\"operator\":\"Exists\",\"effect\":\"NoSchedule\"},{\"key\":\"node.kubernetes.io/pid-pressure\",\"operator\":\"Exists\",\"effect\":\"NoSchedule\"},{\"key\":\"node.kubernetes.io/unschedulable\",\"operator\":\"Exists\",\"effect\":\"NoSchedule\"}";
            if ds_extra.len <= 2 {
                ds_extra.clear();
                ds_extra.append("{\"tolerations\":["); ds_extra.append(def_tols); ds_extra.append("]}");
            } else if find(ds_extra[..], "\"node.kubernetes.io/unschedulable\"") < 0 {
                var enx: json::Node[>..] = []; var ebx: u8[>..] = [];
                let erx, eex = json::parse(ds_extra[..], enx, ebx);
                if eex.len == 0 && erx {
                    var nex: u8[>..] = []; nex.push('{'); var first_k = true; var saw_t = false;
                    var f .= erx.first;
                    while f {
                        if !first_k { nex.push(','); } first_k = false;
                        json::format_string(nex, f.key); nex.push(':');
                        if f.key == "tolerations" {
                            saw_t = true; nex.push('[');
                            var ti .= f.first;
                            while ti { generic_store::write_json(ti, nex, 0); nex.push(','); ti .= ti.next; }
                            nex.append(def_tols); nex.push(']');
                        } else {
                            generic_store::write_json(f, nex, 0);
                        }
                        f .= f.next;
                    }
                    if !saw_t {
                        if !first_k { nex.push(','); }
                        nex.append("\"tolerations\":["); nex.append(def_tols); nex.push(']');
                    }
                    nex.push('}');
                    ds_extra.clear(); ds_extra.append(nex[..]);
                }
            }
        }
        var owned: workload_ctx::PodAggregate[>..] = [];
        if kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db, ds.meta.id[..], owned)) { continue; }
        var desired: i64 = 0;
        var ready: i64 = 0;
        var updated_cnt: i64 = 0;
        // Count eligible and currently unavailable nodes so RollingUpdate respects integer OR percentage maxUnavailable.
        var elig_nodes: i64 = 0;
        var unavail_cnt: i64 = 0;
        for ni0 in nodes.len {
            let nd0 = nodes[ni0];
            if !cluster_ctx::daemonset_node_eligible(nd0.ready, now_ms <= nd0.lease_expires_at_ms, nd0.schedulable) ||
               !scheduler_service::node_matches_pod_constraints(nd0, ds_extra[..]) { continue; }
            elig_nodes += 1;
            var node_rdy = false;
            for pi0 in owned.len {
                if owned[pi0].deletion_timestamp_ms == 0 && owned[pi0].node_name[..] == nd0.name[..] &&
                   owned[pi0].phase[..] == "Running" && owned[pi0].ready != 0 {
                    node_rdy = true; break;
                }
            }
            if !node_rdy { unavail_cnt += 1; }
        }
        if ds_mu_raw.len > 0 {
            var mun: json::Node[>..] = []; var mub: u8[>..] = [];
            let mur, mue = json::parse(ds_mu_raw[..], mun, mub);
            if mue.len == 0 && mur {
                let parsed_mu = parse_int_or_pct(mur, if elig_nodes > 0 { elig_nodes } else { 1 }, 1, false);
                ds_max_unavail = if parsed_mu >= 1 { parsed_mu } else { 1 };
            }
        }
        for ni in nodes.len {
            let nd = nodes[ni];
            // DaemonSet pods tolerate node.kubernetes.io/unschedulable AND node.kubernetes.io/not-ready:
            // never delete existing DaemonSet pods on transiently NotReady nodes; only evict if constraints no longer match.
            let constraints_ok = scheduler_service::node_matches_pod_constraints(nd, ds_extra[..]);
            if !constraints_ok {
                for pi in owned.len {
                    if owned[pi].deletion_timestamp_ms == 0 && owned[pi].node_name[..] == nd.name[..] {
                        var del_o = workload_ctx::PodAggregate { .. };
                        if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, ds.ns[..], owned[pi].name[..], now_ms, corr, del_o, owned[pi].meta.id[..], str(owned[pi].meta.version)[..])) {
                            actions += 1;
                        }
                    }
                }
                continue;
            }
            if !cluster_ctx::daemonset_node_eligible(nd.ready, now_ms <= nd.lease_expires_at_ms, nd.schedulable) {
                continue;
            }
            desired += 1;
            var has_pod = false;
            for pi in owned.len {
                if owned[pi].deletion_timestamp_ms == 0 && owned[pi].node_name[..] == nd.name[..] {
                    if owned[pi].phase[..] == "Failed" || owned[pi].phase[..] == "Succeeded" {
                        var del_f = workload_ctx::PodAggregate { .. };
                        if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, ds.ns[..], owned[pi].name[..], now_ms, corr, del_f, owned[pi].meta.id[..], str(owned[pi].meta.version)[..])) {
                            actions += 1;
                        }
                        has_pod = true;
                        break;
                    }
                    let is_stale = !ds_on_del && (owned[pi].image[..] != ds.image[..] ||
                                   (owned[pi].template_hash.len > 0 && owned[pi].template_hash[..] != ds_hash[..]));
                    if is_stale {
                        let pod_rdy = owned[pi].phase[..] == "Running" && owned[pi].ready != 0;
                        if !pod_rdy || unavail_cnt < ds_max_unavail {
                            var del_s = workload_ctx::PodAggregate { .. };
                            if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, ds.ns[..], owned[pi].name[..], now_ms, corr, del_s, owned[pi].meta.id[..], str(owned[pi].meta.version)[..])) {
                                actions += 1;
                                if pod_rdy { unavail_cnt += 1; }
                            }
                            has_pod = true;
                            break;
                        }
                    }
                    has_pod = true;
                    if owned[pi].template_hash[..] == ds_hash[..] || (owned[pi].template_hash.len == 0 && owned[pi].image[..] == ds.image[..]) {
                        updated_cnt += 1;
                    }
                    if owned[pi].phase[..] == "Running" && owned[pi].ready != 0 { ready += 1; }
                    break;
                }
            }
            if !has_pod {
                let qerr = enterprise_service::check_namespace_quota(db, ds.ns[..], "pods");
                if kboot_ddd::is_err(qerr) {
                    enterprise_service::emit_k8s_event(db, ds.ns[..], "DaemonSet", ds.name[..], "FailedCreate", qerr.message[..], "Warning");
                    continue;
                }
                let tid_ds = kboot_ddd::fast_trace_id_trc();
                let ds_suf: const u8[:] = if tid_ds.len > 5 { tid_ds[tid_ds.len - 5..] } else { tid_ds[..] };
                var dpfx = ds.name[..];
                if dpfx.len > 54 { dpfx = dpfx[..54]; }
                while dpfx.len > 0 && dpfx[dpfx.len - 1] == '-' { dpfx = dpfx[..dpfx.len - 1]; }
                var pname: u8[>..] = [];
                format(pname, dpfx, "-", ds_suf);
                var lbl: u8[>..] = [];
                lbl.push('{');
                json::format_string(lbl, ds.selector_key[..]); lbl.push(':'); json::format_string(lbl, ds.selector_val[..]);
                lbl.append(",\"controller-revision-hash\":"); json::format_string(lbl, ds_hash[..]);
                format(lbl, ",\"pod-template-generation\":\"", ds_rev, "\"");
                if ds_slbls.len > 2 && ds_slbls[0] == '{' {
                    var sln: json::Node[>..] = []; var slb: u8[>..] = [];
                    let slr, sle = json::parse(ds_slbls[..], sln, slb);
                    if sle.len == 0 && slr {
                        var slf .= slr.first;
                        while slf {
                            if slf.key != ds.selector_key[..] && slf.key != "controller-revision-hash" && slf.key != "pod-template-generation" {
                                lbl.push(',');
                                json::format_string(lbl, slf.key); lbl.push(':');
                                generic_store::write_json(slf, lbl, 0);
                            }
                            slf .= slf.next;
                        }
                    }
                }
                if ds_tlbls.len > 2 && ds_tlbls[0] == '{' {
                    var tln: json::Node[>..] = []; var tlb: u8[>..] = [];
                    let tlr, tle = json::parse(ds_tlbls[..], tln, tlb);
                    if tle.len == 0 && tlr {
                        var tlf .= tlr.first;
                        while tlf {
                            if tlf.key != ds.selector_key[..] && tlf.key != "controller-revision-hash" && tlf.key != "pod-template-generation" &&
                               find(lbl[..], str("\"", tlf.key, "\":")[..]) < 0 {
                                lbl.push(',');
                                json::format_string(lbl, tlf.key); lbl.push(':');
                                generic_store::write_json(tlf, lbl, 0);
                            }
                            tlf .= tlf.next;
                        }
                    }
                }
                lbl.push('}');
                var created = workload_ctx::PodAggregate { .. };
                if !kboot_ddd::is_err(apiserver_service::cmd_create_pod_ext(
                    db, hub, ds.ns[..], pname[..], ds.image[..], ds.command[..], ds.args[..],
                    ds.env_json[..], lbl[..], "", "", ds.container_port, 0, "Always",
                    ds.meta.id[..], "", "", ds_hash[..], "", nd.name[..], ds.security, corr, created, ds_extra[..], "{}", nd.meta.id[..],
                    0, pod_wire::container_name(ds_extra[..])[..], ds.meta.version,
                )) {
                    enterprise_service::emit_k8s_event(db, ds.ns[..], "DaemonSet", ds.name[..], "SuccessfulCreate", str("Created pod ", pname[..], " on node ", nd.name[..])[..], "Normal");
                    actions += 1;
                }
            }
        }
        if desired != ds.desired_scheduled || ready != ds.ready_count {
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
        var dss_cur: u8[>..] = [];
        let has_dss, _ = generic_store::qry_get(db, "_internal/ds-status", ds.ns[..], ds.name[..], dss_cur);
        var need_dss = !has_dss;
        if has_dss && dss_cur.len > 2 {
            var dsn: json::Node[>..] = []; var dsb: u8[>..] = [];
            let dsr, dse = json::parse(dss_cur[..], dsn, dsb);
            let st_d = if dse.len == 0 && dsr { json::member(dsr, "status") } else { null };
            if st_d {
                let u_v, u_ok = json::as_i64(json::member(st_d, "updatedNumberScheduled"));
                let r_v, r_ok = json::as_i64(json::member(st_d, "numberReady"));
                let d_v, d_ok = json::as_i64(json::member(st_d, "desiredNumberScheduled"));
                if !u_ok || u_v != updated_cnt || !r_ok || r_v != ready || !d_ok || d_v != desired { need_dss = true; }
            } else { need_dss = true; }
        }
        if need_dss {
            var dss_doc: u8[>..] = [];
            dss_doc.append("{\"metadata\":{\"name\":"); json::format_string(dss_doc, ds.name[..]);
            dss_doc.append(",\"namespace\":"); json::format_string(dss_doc, ds.ns[..]);
            format(dss_doc, "},\"status\":{\"observedGeneration\":", ds.meta.version,
                   ",\"desiredNumberScheduled\":", desired,
                   ",\"currentNumberScheduled\":", desired,
                   ",\"updatedNumberScheduled\":", updated_cnt,
                   ",\"numberReady\":", ready,
                   ",\"numberAvailable\":", ready,
                   ",\"numberMisscheduled\":0}}");
            var dss_out: u8[>..] = [];
            if has_dss { let _ = generic_store::cmd_update(db, "_internal/ds-status", "apps/v1", "DaemonSet", ds.ns[..], ds.name[..], dss_doc[..], true, dss_out); }
            else { let _ = generic_store::cmd_create(db, "_internal/ds-status", "apps/v1", "DaemonSet", ds.ns[..], dss_doc[..], dss_out); }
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
        let prev_act = job.active;
        let prev_suc = job.succeeded;
        let prev_fl = job.failed;
        let prev_st = job.status;
        var prev_rdy: i64 = -1;
        var prev_term: i64 = -1;
        var jmeta: u8[>..] = [];
        let has_jm, _ = generic_store::qry_get(db, "_internal/job-meta", job.ns[..], job.name[..], jmeta);
        var j_suspend = false;
        var j_tlbls: u8[>..] = [];
        var j_rp: u8[..15] = "Never";
        var j_indexed = false;
        var j_blpi: i64 = -1;
        var j_mfi: i64 = -1;
        var j_ads: i64 = -1;
        var j_ttl: i64 = -1;
        var j_fpol_json: u8[>..] = [];
        var j_spol_json: u8[>..] = [];
        var j_extra: u8[>..] = [];
        if has_jm && jmeta.len > 2 {
            var jn: json::Node[>..] = []; var jb: u8[>..] = [];
            let jr, je = json::parse(jmeta[..], jn, jb);
            if je.len == 0 && jr {
                let rv_p, rok_p = json::as_i64(json::member(jr, "readyCount"));
                if rok_p { prev_rdy = rv_p; }
                let tv_p, tok_p = json::as_i64(json::member(jr, "terminatingCount"));
                if tok_p { prev_term = tv_p; }
                let sv, sok = json::as_bool(json::member(jr, "suspend"));
                if sok && sv { j_suspend = true; }
                let rp_s, rp_ok = json::as_string(json::member(jr, "restartPolicy"));
                if rp_ok && rp_s.len > 0 { j_rp = kboot_ddd::clip(rp_s, 15); }
                let cm_s, cm_ok = json::as_string(json::member(jr, "completionMode"));
                if cm_ok && cm_s == "Indexed" { j_indexed = true; }
                let bl_v, bl_ok = json::as_i64(json::member(jr, "backoffLimitPerIndex"));
                if bl_ok && bl_v >= 0 { j_blpi = bl_v; j_indexed = true; }
                let mf_v, mf_ok = json::as_i64(json::member(jr, "maxFailedIndexes"));
                if mf_ok && mf_v >= 0 { j_mfi = mf_v; }
                let ad_v, ad_ok = json::as_i64(json::member(jr, "activeDeadlineSeconds"));
                if ad_ok && ad_v >= 0 { j_ads = ad_v; }
                let tt_v, tt_ok = json::as_i64(json::member(jr, "ttlSecondsAfterFinished"));
                if tt_ok && tt_v >= 0 { j_ttl = tt_v; }
                let fp_n = json::member(jr, "podFailurePolicy");
                if fp_n { generic_store::write_json(fp_n, j_fpol_json, 0); }
                let sp_n = json::member(jr, "successPolicy");
                if sp_n { generic_store::write_json(sp_n, j_spol_json, 0); }
                let ex_n = json::member(jr, "extra");
                if ex_n { generic_store::write_json(ex_n, j_extra, 0); }
                let tl = json::member(jr, "templateLabels");
                if tl && tl.first { generic_store::write_json(tl, j_tlbls, 0); }
            }
        }
        // TTL controller: purge finished Jobs once ttlSecondsAfterFinished has elapsed.
        if (job.status[..] == "Complete" || job.status[..] == "Failed") && j_ttl >= 0 &&
           now_ms - job.meta.updated_at_ms >= j_ttl * 1000 {
            if !kboot_ddd::is_err(enterprise_service::cmd_delete_job(db, hub, job.ns[..], job.name[..], now_ms, corr, job.meta.id[..])) {
                var jmd: u8[>..] = [];
                let _ = generic_store::cmd_delete(db, "_internal/job-meta", "JobMeta", job.ns[..], job.name[..], jmd);
                actions += 1;
            }
            continue;
        }
        var owned: workload_ctx::PodAggregate[>..] = [];
        if kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db, job.meta.id[..], owned)) { continue; }
        // Namespace deletion marks even active Pods Terminating. Release only our
        // own tracker and never create replacement Pods during namespace teardown.
        var job_ns = cluster_ctx::NamespaceAggregate { .. };
        let ns_found, ns_err = apiserver_service::qry_get_namespace(db, job.ns[..], job_ns);
        if kboot_ddd::is_err(ns_err) { continue; }
        if ns_found && job_ns.phase[..] == "Terminating" {
            for pi in owned.len {
                let p = owned[pi];
                if enterprise_ctx::job_cancelled_pod(p.deletion_timestamp_ms, p.phase[..] == "Terminating",
                    p.ns[..] == job.ns[..] && p.owner_uid[..] == job.meta.id[..]) {
                    let _ = enterprise_service::release_job_tracker(db,p);
                }
            }
            continue;
        }
        // Job activeDeadlineSeconds: terminate active Pods and mark Job Failed (DeadlineExceeded).
        if job.status[..] != "Complete" && job.status[..] != "Failed" && j_ads >= 0 &&
           now_ms - job.meta.created_at_ms >= j_ads * 1000 {
            for pi in owned.len {
                let p = owned[pi];
                if p.deletion_timestamp_ms == 0 && p.phase[..] != "Succeeded" && p.phase[..] != "Failed" {
                    var dp = workload_ctx::PodAggregate { .. };
                    let _ = apiserver_service::cmd_delete_pod(db, hub, p.ns[..], p.name[..], now_ms, corr, dp, p.meta.id[..], str(p.meta.version)[..]);
                    actions += 1;
                }
            }
            let jrv_dl, _ = schema::next_rv(db);
            let st_dl, perr_dl = kboot_orm::db_prepare(db, "UPDATE k3s_jobs SET active = 0, status = 'Failed', rv = ?, version = version + 1, updated_at_ms = ? WHERE id = ?");
            if !kboot_ddd::is_err(perr_dl) {
                let _ = kboot_orm::sqlite_bind_int(st_dl, 1, jrv_dl);
                let _ = kboot_orm::sqlite_bind_int(st_dl, 2, now_ms);
                let _ = kboot_orm::sqlite_bind_text(st_dl, 3, job.meta.id[..]);
                let _ = kboot_orm::sqlite_step(st_dl);
                kboot_orm::sqlite_finalize(st_dl);
                let _ = kboot_realtime::hub_publish(hub, "jobs", "MODIFIED", "{}");
                enterprise_service::emit_k8s_event(db, job.ns[..], "Job", job.name[..], "DeadlineExceeded", "Job was active longer than specified deadline", "Warning");
                actions += 1;
            }
            continue;
        }
        var act: i64 = 0; var suc: i64 = 0; var fl: i64 = 0; var rdy_cnt: i64 = 0; var term_cnt: i64 = 0;
        let idx_cap: i64 = if j_indexed && job.completions > 0 { if job.completions > 4096 { 4096 } else { job.completions } } else { 0 };
        var idx_suc: i64[>..] = [];
        var idx_fail: i64[>..] = [];
        var idx_fail_imm: i64[>..] = [];
        var idx_act: i64[>..] = [];
        for _ in idx_cap { idx_suc.push(0); idx_fail.push(0); idx_fail_imm.push(0); idx_act.push(0); }
        var fpol_fail_job = false;
        for pi in owned.len {
            let p = owned[pi];
            if p.deletion_timestamp_ms > 0 { term_cnt += 1; continue; }
            // Release owned pod if its Job selector labels were stripped
            if p.labels_json.len <= 2 || (find(p.labels_json[..], "\"controller-uid\"") < 0 && find(p.labels_json[..], "\"job-name\"") < 0) {
                let rrv, _ = schema::next_rv(db);
                var cleaned_ex: u8[>..] = [];
                strip_owner_refs_from_extra(p.extra[..], cleaned_ex);
                let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET owner_uid='', template_extra=?, rv=?, version=version+1 WHERE id=?");
                if !kboot_ddd::is_err(uerr) {
                    let _ = kboot_orm::sqlite_bind_text(up, 1, cleaned_ex[..]);
                    let _ = kboot_orm::sqlite_bind_int(up, 2, rrv);
                    let _ = kboot_orm::sqlite_bind_text(up, 3, p.meta.id[..]);
                    let _ = kboot_orm::sqlite_step(up);
                    kboot_orm::sqlite_finalize(up);
                    let _ = kboot_realtime::hub_publish(hub, "pods", "MODIFIED", "{}");
                    actions += 1;
                }
                continue;
            }
            var pidx: i64 = -1;
            if j_indexed && p.labels_json.len > 2 {
                var ln: json::Node[>..] = []; var lb: u8[>..] = [];
                let lr, le = json::parse(p.labels_json[..], ln, lb);
                if le.len == 0 && lr {
                    let is_, iok = json::as_string(json::member(lr, "batch.kubernetes.io/job-completion-index"));
                    if iok {
                        let iv, ivok = parse_int(is_);
                        if ivok && iv >= 0 && iv < idx_cap { pidx = iv; }
                    }
                }
            }
            if p.phase[..] == "Succeeded" || p.phase[..] == "Failed" {
                let _ = enterprise_service::release_job_tracker(db,p);
            }
            if p.phase[..] == "Succeeded" {
                suc += 1;
                if pidx >= 0 { idx_suc[pidx] += 1; }
            } else if p.phase[..] == "Failed" {
                var fpol_act: u8[..15] = "";
                if j_fpol_json.len > 2 {
                    var fn_: json::Node[>..] = []; var fb_: u8[>..] = [];
                    let fr_, fe_ = json::parse(j_fpol_json[..], fn_, fb_);
                    let rules_n = if fe_.len == 0 && fr_ { json::member(fr_, "rules") } else { null };
                    if rules_n {
                        var rn .= rules_n.first;
                        while rn {
                            let act_s, aok = json::as_string(json::member(rn, "action"));
                            let oec = json::member(rn, "onExitCodes");
                            let opc = json::member(rn, "onPodConditions");
                            if aok && oec {
                                let want_cn, want_cn_ok = json::as_string(json::member(oec, "containerName"));
                                let cn_ok = !want_cn_ok || want_cn.len == 0 || want_cn == p.container_name[..];
                                let op_s, ook = json::as_string(json::member(oec, "operator"));
                                let vals_n = json::member(oec, "values");
                                var in_v = false;
                                if vals_n {
                                    var vi .= vals_n.first;
                                    while vi {
                                        let ev, eok = json::as_i64(vi);
                                        if eok && ev == p.exit_code { in_v = true; break; }
                                        vi .= vi.next;
                                    }
                                }
                                let matched = cn_ok && ((op_s == "In" && in_v) || (op_s == "NotIn" && !in_v));
                                if ook && matched { fpol_act = kboot_ddd::clip(act_s, 15); break; }
                            } else if aok && opc && opc.first {
                                var ps_ov: u8[>..] = [];
                                let has_ps, _ = generic_store::qry_get(db, "_internal/pod-status", p.ns[..], p.name[..], ps_ov);
                                if has_ps && ps_ov.len > 2 {
                                    var psn: json::Node[>..] = []; var psb: u8[>..] = [];
                                    let psr, pse = json::parse(ps_ov[..], psn, psb);
                                    let pconds = if pse.len == 0 && psr { json::member(json::member(psr, "status"), "conditions") } else { null };
                                    if pconds && pconds.first {
                                        var all_c_match = true;
                                        var ci .= opc.first;
                                        while ci {
                                            let rtype = pod_wire::field(ci, "type");
                                            let rstat_raw = pod_wire::field(ci, "status");
                                            let rstat: const u8[:] = if rstat_raw.len > 0 { rstat_raw } else { "True" };
                                            var c_hit = false;
                                            var pci .= pconds.first;
                                            while pci {
                                                if pod_wire::field(pci, "type") == rtype && pod_wire::field(pci, "status") == rstat {
                                                    c_hit = true; break;
                                                }
                                                pci .= pci.next;
                                            }
                                            if !c_hit { all_c_match = false; break; }
                                            ci .= ci.next;
                                        }
                                        if all_c_match { fpol_act = kboot_ddd::clip(act_s, 15); break; }
                                    }
                                }
                            }
                            rn .= rn.next;
                        }
                    }
                }
                if fpol_act[..] == "Ignore" { continue; }
                fl += 1;
                if pidx >= 0 {
                    idx_fail[pidx] += 1;
                    if fpol_act[..] == "FailIndex" { idx_fail_imm[pidx] = 1; }
                }
                if fpol_act[..] == "FailJob" { fpol_fail_job = true; }
            } else {
                if j_suspend {
                    var del_p = workload_ctx::PodAggregate { .. };
                    let _ = apiserver_service::cmd_delete_pod(db, hub, p.ns[..], p.name[..], now_ms, corr, del_p, p.meta.id[..], str(p.meta.version)[..]);
                    actions += 1;
                } else {
                    act += 1;
                    if p.phase[..] == "Running" && (p.ready != 0 || find(p.extra[..], "\"readinessProbe\"") < 0) { rdy_cnt += 1; }
                    if pidx >= 0 { idx_act[pidx] += 1; }
                }
            }
        }
        var spawn_idxs: i64[>..] = [];
        var to_spawn: i64 = 0;
        if j_indexed && idx_cap > 0 {
            job.active = act; job.succeeded = suc; job.failed = fl;
            var comp_idxs_s: u8[>..] = [];
            var fail_idxs_s: u8[>..] = [];
            var comp_cnt: i64 = 0; var fail_idx_cnt: i64 = 0;
            var is_comp_arr: i64[>..] = [];
            var is_fail_arr: i64[>..] = [];
            for _ in idx_cap { is_comp_arr.push(0); is_fail_arr.push(0); }
            for ii in idx_cap {
                if idx_suc[ii] > 0 {
                    comp_cnt += 1;
                    is_comp_arr[ii] = 1;
                } else if idx_act[ii] == 0 && (idx_fail_imm[ii] > 0 || (j_blpi >= 0 && idx_fail[ii] > j_blpi)) {
                    fail_idx_cnt += 1;
                    is_fail_arr[ii] = 1;
                }
            }
            var r_i: i64 = 0;
            while r_i < idx_cap {
                if is_comp_arr[r_i] == 0 { r_i += 1; continue; }
                let st_i = r_i;
                while r_i + 1 < idx_cap && is_comp_arr[r_i + 1] > 0 { r_i += 1; }
                if comp_idxs_s.len > 0 { comp_idxs_s.push(','); }
                if st_i == r_i { format(comp_idxs_s, st_i); } else { format(comp_idxs_s, st_i, "-", r_i); }
                r_i += 1;
            }
            r_i = 0;
            while r_i < idx_cap {
                if is_fail_arr[r_i] == 0 { r_i += 1; continue; }
                let st_i = r_i;
                while r_i + 1 < idx_cap && is_fail_arr[r_i + 1] > 0 { r_i += 1; }
                if fail_idxs_s.len > 0 { fail_idxs_s.push(','); }
                if st_i == r_i { format(fail_idxs_s, st_i); } else { format(fail_idxs_s, st_i, "-", r_i); }
                r_i += 1;
            }
            if has_jm && (comp_idxs_s.len > 0 || fail_idxs_s.len > 0) {
                var ipatch: u8[>..] = [];
                ipatch.append("{\"completedIndexes\":"); json::format_string(ipatch, comp_idxs_s[..]);
                ipatch.append(",\"failedIndexes\":"); json::format_string(ipatch, fail_idxs_s[..]);
                ipatch.push('}');
                var idum: u8[>..] = [];
                let _ = generic_store::cmd_update(db, "_internal/job-meta", "v1", "JobMeta", job.ns[..], job.name[..], ipatch[..], true, idum);
            }
            if job.status[..] != "Complete" && job.status[..] != "Failed" {
                var spol_met = false;
                if j_spol_json.len > 2 {
                    var sn_: json::Node[>..] = []; var sb_: u8[>..] = [];
                    let sr_, se_ = json::parse(j_spol_json[..], sn_, sb_);
                    let srules = if se_.len == 0 && sr_ { json::member(sr_, "rules") } else { null };
                    if srules {
                        var rn .= srules.first;
                        while rn {
                            let sidxs, siok = json::as_string(json::member(rn, "succeededIndexes"));
                            let scnt_v, scok = json::as_i64(json::member(rn, "succeededCount"));
                            var matched_in_set: i64 = 0;
                            var total_in_set: i64 = 0;
                            if siok && sidxs.len > 0 {
                                var sp: i64 = 0;
                                while sp < sidxs.len {
                                    var se = sp;
                                    while se < sidxs.len && sidxs[se] != ',' { se += 1; }
                                    let tok = sidxs[sp..se];
                                    let dash = find(tok, "-");
                                    if dash > 0 {
                                        let a, aok = parse_int(tok[..dash]);
                                        let b, bok = parse_int(tok[dash + 1..]);
                                        if aok && bok && a >= 0 && b >= a {
                                            var k = a;
                                            while k <= b && k < idx_cap {
                                                total_in_set += 1;
                                                if is_comp_arr[k] > 0 { matched_in_set += 1; }
                                                k += 1;
                                            }
                                        }
                                    } else {
                                        let a, aok = parse_int(tok);
                                        if aok && a >= 0 && a < idx_cap {
                                            total_in_set += 1;
                                            if is_comp_arr[a] > 0 { matched_in_set += 1; }
                                        }
                                    }
                                    sp = se + 1;
                                }
                                if scok && scnt_v > 0 {
                                    if matched_in_set >= scnt_v { spol_met = true; break; }
                                } else if total_in_set > 0 && matched_in_set >= total_in_set {
                                    spol_met = true; break;
                                }
                            } else if scok && scnt_v > 0 && comp_cnt >= scnt_v {
                                spol_met = true; break;
                            }
                            rn .= rn.next;
                        }
                    }
                }
                if comp_cnt >= job.completions || spol_met {
                    if spol_met && act > 0 {
                        for pi in owned.len {
                            let p = owned[pi];
                            if p.deletion_timestamp_ms == 0 && p.phase[..] != "Succeeded" && p.phase[..] != "Failed" {
                                var dp = workload_ctx::PodAggregate { .. };
                                let _ = apiserver_service::cmd_delete_pod(db, hub, p.ns[..], p.name[..], now_ms, corr, dp, p.meta.id[..], str(p.meta.version)[..]);
                                actions += 1;
                                term_cnt += 1;
                            }
                        }
                        job.active = 0;
                    }
                    if spol_met && term_cnt > 0 {
                        job.status = "SuccessMet";
                    } else {
                        job.status = "Complete";
                    }
                    kboot_ddd::aggregate_touch(job.meta);
                } else if fpol_fail_job || (j_mfi >= 0 && fail_idx_cnt > j_mfi) || (comp_cnt + fail_idx_cnt >= job.completions && fail_idx_cnt > 0) || (j_blpi < 0 && fl > job.backoff_limit) {
                    job.status = "Failed";
                    kboot_ddd::aggregate_touch(job.meta);
                } else if !j_suspend {
                    let par_room = job.parallelism - act;
                    for ii in idx_cap {
                        if to_spawn >= par_room || to_spawn >= 64 { break; }
                        if idx_suc[ii] == 0 && idx_act[ii] == 0 && idx_fail_imm[ii] == 0 && (j_blpi < 0 || idx_fail[ii] <= j_blpi) {
                            spawn_idxs.push(ii);
                            to_spawn += 1;
                        }
                    }
                }
            }
        } else {
            if fpol_fail_job && job.status[..] != "Complete" && job.status[..] != "Failed" {
                job.active = act; job.succeeded = suc; job.failed = fl;
                job.status = "Failed";
                kboot_ddd::aggregate_touch(job.meta);
                to_spawn = 0;
            } else {
                to_spawn = if j_suspend { 0 } else { enterprise_ctx::job_reconcile_evaluate(job, act, suc, fl) };
                if j_suspend { job.active = 0; job.succeeded = suc; job.failed = fl; }
            }
        }
        var jlbl_base: u8[>..] = [];
        jlbl_base.append("{\"job-name\":"); json::format_string(jlbl_base, job.name[..]);
        jlbl_base.append(",\"batch.kubernetes.io/job-name\":"); json::format_string(jlbl_base, job.name[..]);
        jlbl_base.append(",\"controller-uid\":"); json::format_string(jlbl_base, job.meta.id[..]);
        jlbl_base.append(",\"batch.kubernetes.io/controller-uid\":"); json::format_string(jlbl_base, job.meta.id[..]);
        if j_tlbls.len > 2 && j_tlbls[0] == '{' && j_tlbls[j_tlbls.len - 1] == '}' {
            jlbl_base.push(','); jlbl_base.append(j_tlbls[1..j_tlbls.len - 1]);
        }
        for si in to_spawn {
            var jex_lim: u8[..65535] = kboot_ddd::clip(j_extra[..], 65535);
            let lr_je = enterprise_service::apply_limit_range_defaults(db, job.ns[..], jex_lim);
            if kboot_ddd::is_err(lr_je) {
                enterprise_service::emit_k8s_event(db, job.ns[..], "Job", job.name[..], "FailedCreate", lr_je.message[..], "Warning");
                break;
            }
            let qerr = enterprise_service::check_namespace_quota(db, job.ns[..], "pods", jex_lim[..]);
            if kboot_ddd::is_err(qerr) {
                enterprise_service::emit_k8s_event(db, job.ns[..], "Job", job.name[..], "FailedCreate", qerr.message[..], "Warning");
                break;
            }
            var jlbl: u8[>..] = [];
            jlbl.append(jlbl_base[..]);
            var jenv: u8[>..] = [];
            var jann: u8[>..] = [];
            var jex_pod: u8[>..] = [];
            if j_indexed && si < spawn_idxs.len && spawn_idxs[si] >= 0 {
                let cidx = spawn_idxs[si];
                format(jlbl, ",\"batch.kubernetes.io/job-completion-index\":\"", cidx, "\"");
                format(jann, "{\"batch.kubernetes.io/job-completion-index\":\"", cidx, "\"}");
                if job.env_json.len > 2 && job.env_json[0] == '{' && job.env_json[job.env_json.len - 1] == '}' {
                    jenv.append(job.env_json[..job.env_json.len - 1]);
                    format(jenv, ",\"JOB_COMPLETION_INDEX\":\"", cidx, "\"}");
                } else {
                    format(jenv, "{\"JOB_COMPLETION_INDEX\":\"", cidx, "\"}");
                }
                if jex_lim.len > 2 && jex_lim[0] == '{' && jex_lim[jex_lim.len - 1] == '}' && find(jex_lim[..], "\"hostname\":") < 0 {
                    jex_pod.append(jex_lim[..jex_lim.len - 1]);
                    jex_pod.append(",\"hostname\":");
                    json::format_string(jex_pod, str(job.name[..], "-", cidx)[..]);
                    jex_pod.push('}');
                } else if jex_lim.len <= 2 {
                    jex_pod.append("{\"hostname\":");
                    json::format_string(jex_pod, str(job.name[..], "-", cidx)[..]);
                    jex_pod.push('}');
                } else {
                    jex_pod.append(jex_lim[..]);
                }
            } else {
                jenv.append(job.env_json[..]);
                jann.append("{}");
                jex_pod.append(jex_lim[..]);
            }
            // Attach Kubernetes standard batch.kubernetes.io/job-tracking finalizer so terminal Pods are counted before deletion.
            if find(jex_pod[..], "\"batch.kubernetes.io/job-tracking\"") < 0 {
                var tracked_ex: u8[>..] = [];
                if jex_pod.len > 2 && jex_pod[jex_pod.len - 1] == '}' && find(jex_pod[..], "\"_userFinalizers\"") < 0 {
                    tracked_ex.append(jex_pod[..jex_pod.len - 1]);
                    tracked_ex.append(",\"_userFinalizers\":[\"batch.kubernetes.io/job-tracking\"]}");
                    jex_pod.clear(); jex_pod.append(tracked_ex[..]);
                } else if jex_pod.len <= 2 {
                    jex_pod.clear();
                    jex_pod.append("{\"_userFinalizers\":[\"batch.kubernetes.io/job-tracking\"]}");
                }
            }
            jlbl.push('}');
            let tid = kboot_ddd::fast_trace_id_trc();
            var suf = tid[..];
            if suf.len > 6 { suf = suf[suf.len - 6..]; }
            var jpfx = job.name[..];
            if jpfx.len > 55 { jpfx = jpfx[..55]; }
            while jpfx.len > 0 && jpfx[jpfx.len - 1] == '-' { jpfx = jpfx[..jpfx.len - 1]; }
            var pname: u8[>..] = [];
            format(pname, jpfx, "-", suf);
            var created = workload_ctx::PodAggregate { .. };
            if !kboot_ddd::is_err(apiserver_service::cmd_create_pod_ext(
                db, hub, job.ns[..], pname[..], job.image[..], job.command[..], job.args[..],
                jenv[..], jlbl[..], "", "", 0, 0, j_rp[..], job.meta.id[..], "", "", "", "", "",
                job.security, corr, created, jex_pod[..], jann[..], "", 0, pod_wire::container_name(j_extra[..])[..], 0, true,
            )) {
                actions += 1;
            }
        }
        if job.status[..] == "Complete" || job.status[..] == "Failed" { rdy_cnt = 0; }
        let rt_changed = (prev_rdy != rdy_cnt) || (prev_term != term_cnt);
        if rt_changed {
            var rtpatch: u8[>..] = [];
            format(rtpatch, "{\"readyCount\":", rdy_cnt, ",\"terminatingCount\":", term_cnt, "}");
            var rtdum: u8[>..] = [];
            if has_jm {
                let _ = generic_store::cmd_update(db, "_internal/job-meta", "v1", "JobMeta", job.ns[..], job.name[..], rtpatch[..], true, rtdum);
            } else {
                var rtfull: u8[>..] = [];
                rtfull.append("{\"metadata\":{\"name\":"); json::format_string(rtfull, job.name[..]);
                format(rtfull, "},\"readyCount\":", rdy_cnt, ",\"terminatingCount\":", term_cnt, "}");
                let _ = generic_store::cmd_create(db, "_internal/job-meta", "v1", "JobMeta", job.ns[..], rtfull[..], rtdum);
            }
        }
        let job_changed = (prev_act != job.active) || (prev_suc != job.succeeded) || (prev_fl != job.failed) || (prev_st[..] != job.status[..]) || rt_changed;
        if job_changed {
            let jrv, _ = schema::next_rv(db);
            let st, perr = kboot_orm::db_prepare(db, "UPDATE k3s_jobs SET active = ?, succeeded = ?, failed = ?, status = ?, rv = ?, version = version + 1, updated_at_ms = ? WHERE id = ?");
            if !kboot_ddd::is_err(perr) {
                let _ = kboot_orm::sqlite_bind_int(st, 1, job.active);
                let _ = kboot_orm::sqlite_bind_int(st, 2, job.succeeded);
                let _ = kboot_orm::sqlite_bind_int(st, 3, job.failed);
                let _ = kboot_orm::sqlite_bind_text(st, 4, job.status[..]);
                let _ = kboot_orm::sqlite_bind_int(st, 5, jrv);
                let _ = kboot_orm::sqlite_bind_int(st, 6, now_ms);
                let _ = kboot_orm::sqlite_bind_text(st, 7, job.meta.id[..]);
                let _ = kboot_orm::sqlite_step(st);
                kboot_orm::sqlite_finalize(st);
                let _ = kboot_realtime::hub_publish(hub, "jobs", "MODIFIED", "{}");
            }
        }
    }
    return actions;
}

fn cronjob_owns_job(db: const kboot_orm::Db&, cj_uid: const u8[:], ns: const u8[:], job_name: const u8[:]) -> bool {
    var jm: u8[>..] = [];
    let has_jm, _ = generic_store::qry_get(db, "_internal/job-meta", ns, job_name, jm);
    if !has_jm || jm.len <= 2 { return false; }
    let needle = str("\"ownerUid\":\"", cj_uid, "\"");
    return find(jm[..], needle[..]) >= 0;
}

// Reconcile CronJobs: evaluate 5-field cron schedule against current epoch minute, enforce history limits & atomic schedule CAS.
fn cron_tz_offset_min(tz: const u8[:]) -> i64 {
    if tz.len == 0 || tz == "UTC" || tz == "Etc/UTC" || tz == "Europe/London" { return 0; }
    if tz == "Asia/Shanghai" || tz == "Asia/Singapore" || tz == "Asia/Hong_Kong" { return 480; }
    if tz == "Asia/Tokyo" || tz == "Asia/Seoul" { return 540; }
    if tz == "Asia/Kolkata" { return 330; }
    if tz == "Europe/Berlin" || tz == "Europe/Paris" { return 60; }
    if tz == "America/New_York" { return -300; }
    if tz == "America/Chicago" { return -360; }
    if tz == "America/Denver" { return -420; }
    if tz == "America/Los_Angeles" { return -480; }
    if starts_with(tz, "UTC+") || starts_with(tz, "UTC-") {
        let sign: i64 = if tz[3] == '-' { -1 } else { 1 };
        let hr, ok = parse_int(tz[4..]);
        if ok && hr >= 0 && hr <= 14 { return sign * hr * 60; }
    }
    return 0;
}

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
        var cj_shl: i64 = 3; var cj_fhl: i64 = 1;
        var jt_comp: i64 = 1; var jt_para: i64 = 1; var jt_bl: i64 = 1;
        var jt_ads: i64 = -1; var jt_ttl: i64 = -1;
        var cj_sds: i64 = -1;
        var cj_tz: u8[..63] = "";
        var jt_rp: u8[..15] = "Never";
        var jt_env: u8[>..] = [];
        var jt_extra: u8[>..] = [];
        var jt_tlbls: u8[>..] = [];
        var cj_ov: u8[>..] = [];
        let has_ov, _ = generic_store::qry_get(db, "_internal/cronjob-ov", cj.ns[..], cj.name[..], cj_ov);
        if has_ov && cj_ov.len > 2 {
            var ovn: json::Node[>..] = []; var ovb: u8[>..] = [];
            let ovr, ove = json::parse(cj_ov[..], ovn, ovb);
            let cs = if ove.len == 0 && ovr { json::member(ovr, "_cjSpec") } else { null };
            if cs {
                let v0, ok0 = json::as_i64(json::member(cs, "successfulJobsHistoryLimit")); if ok0 && v0 >= 0 { cj_shl = v0; }
                let v1, ok1 = json::as_i64(json::member(cs, "failedJobsHistoryLimit")); if ok1 && v1 >= 0 { cj_fhl = v1; }
                let v2, ok2 = json::as_i64(json::member(cs, "completions")); if ok2 && v2 > 0 { jt_comp = v2; }
                let v3, ok3 = json::as_i64(json::member(cs, "parallelism")); if ok3 && v3 > 0 { jt_para = v3; }
                let v4, ok4 = json::as_i64(json::member(cs, "backoffLimit")); if ok4 && v4 >= 0 { jt_bl = v4; }
                let v5, ok5 = json::as_i64(json::member(cs, "activeDeadlineSeconds")); if ok5 && v5 >= 0 { jt_ads = v5; }
                let v6, ok6 = json::as_i64(json::member(cs, "ttlSecondsAfterFinished")); if ok6 && v6 >= 0 { jt_ttl = v6; }
                let v7, ok7 = json::as_i64(json::member(cs, "startingDeadlineSeconds")); if ok7 && v7 >= 0 { cj_sds = v7; }
                let tzs, tzok = json::as_string(json::member(cs, "timeZone")); if tzok && tzs.len > 0 { cj_tz = kboot_ddd::clip(tzs, 63); }
                let rps, rpok = json::as_string(json::member(cs, "restartPolicy")); if rpok && rps.len > 0 { jt_rp = kboot_ddd::clip(rps, 15); }
                let evs, evok = json::as_string(json::member(cs, "envJson")); if evok && evs.len > 2 { jt_env.append(evs); }
                let ex_n = json::member(cs, "extra"); if ex_n { generic_store::write_json(ex_n, jt_extra, 0); }
                let tl_n = json::member(cs, "templateLabels"); if tl_n && tl_n.first { generic_store::write_json(tl_n, jt_tlbls, 0); }
            }
        }
        // History limit pruning across owned Complete/Failed Jobs (by ownerUid — never prefix matching).
        var existing_jobs: enterprise_ctx::JobAggregate[>..] = [];
        let _ = enterprise_service::qry_list_jobs(db, cj.ns[..], existing_jobs);
        var suc_idxs: i64[>..] = [];
        var fail_idxs: i64[>..] = [];
        var active_idxs: i64[>..] = [];
        for ji in existing_jobs.len {
            if !cronjob_owns_job(db, cj.meta.id[..], cj.ns[..], existing_jobs[ji].name[..]) { continue; }
            if existing_jobs[ji].status[..] == "Complete" { suc_idxs.push(ji); }
            else if existing_jobs[ji].status[..] == "Failed" { fail_idxs.push(ji); }
            else { active_idxs.push(ji); }
        }
        if suc_idxs.len > cj_shl {
            var to_prune = suc_idxs.len - cj_shl;
            for pi in suc_idxs.len {
                if to_prune <= 0 { break; }
                let jdel = existing_jobs[suc_idxs[pi]];
                if !kboot_ddd::is_err(enterprise_service::cmd_delete_job(db, hub, cj.ns[..], jdel.name[..], now_ms, corr, jdel.meta.id[..])) {
                    var jmd: u8[>..] = [];
                    let _ = generic_store::cmd_delete(db, "_internal/job-meta", "JobMeta", cj.ns[..], jdel.name[..], jmd);
                    actions += 1;
                }
                to_prune -= 1;
            }
        }
        if fail_idxs.len > cj_fhl {
            var to_prune = fail_idxs.len - cj_fhl;
            for pi in fail_idxs.len {
                if to_prune <= 0 { break; }
                let jdel = existing_jobs[fail_idxs[pi]];
                if !kboot_ddd::is_err(enterprise_service::cmd_delete_job(db, hub, cj.ns[..], jdel.name[..], now_ms, corr, jdel.meta.id[..])) {
                    var jmd: u8[>..] = [];
                    let _ = generic_store::cmd_delete(db, "_internal/job-meta", "JobMeta", cj.ns[..], jdel.name[..], jmd);
                    actions += 1;
                }
                to_prune -= 1;
            }
        }
        if cj.suspend || cj.last_schedule_minute >= cur_min { continue; }
        let tz_off = cron_tz_offset_min(cj_tz[..]);
        // Missed-schedule catch-up honoring timeZone and startingDeadlineSeconds (fail-safe >100 missed cap).
        let earliest_base: i64 = if cj.last_schedule_minute > 0 { cj.last_schedule_minute + 1 }
                                 else { cj.meta.created_at_ms / 60000 };
        let sds_floor: i64 = if cj_sds >= 0 { (now_ms - cj_sds * 1000 + 59999) / 60000 } else { cur_min - 1440 };
        var scan_start = if earliest_base > sds_floor { earliest_base } else { sds_floor };
        if scan_start < cur_min - 1440 { scan_start = cur_min - 1440; }
        if scan_start > cur_min { scan_start = cur_min; }
        var missed_cnt: i64 = 0;
        var fire_min: i64 = -1;
        var m_scan = scan_start;
        while m_scan <= cur_min {
            if enterprise_ctx::cron_matches_epoch_minute(cj.schedule[..], m_scan + tz_off) {
                missed_cnt += 1;
                fire_min = m_scan;
                if missed_cnt > 100 { break; }
            }
            m_scan += 1;
        }
        if missed_cnt > 100 {
            enterprise_service::emit_k8s_event_once(db, cj.ns[..], "CronJob", cj.name[..], "TooManyMissedSchedules", "Cannot determine if job needs to be started: too many missed start time (>100)", "Warning", cj.meta.id[..]);
            continue;
        }
        if fire_min < 0 { continue; }
        if cj_sds >= 0 && (now_ms - fire_min * 60000) > cj_sds * 1000 { continue; }
        if cj.concurrency_policy[..] == "Forbid" && active_idxs.len > 0 { continue; }
        if cj.concurrency_policy[..] == "Replace" && active_idxs.len > 0 {
            var retired = true;
            for ai in active_idxs.len {
                let prior = existing_jobs[active_idxs[ai]];
                let err = enterprise_service::cmd_delete_job(db, hub, cj.ns[..], prior.name[..], now_ms, corr, prior.meta.id[..]);
                if kboot_ddd::is_err(err) { retired = false; break; }
            }
            if !retired { continue; }
        }
        // Atomic CAS on last_schedule_minute BEFORE Job creation prevents duplicate triggers on concurrent ticks.
        let rv_cj, _ = schema::next_rv(db);
        let cas_st, cas_err = kboot_orm::db_prepare(db, "UPDATE k3s_cronjobs SET last_schedule_minute = ?, rv = ?, version = version + 1, updated_at_ms = ? WHERE id = ? AND last_schedule_minute < ?");
        if kboot_ddd::is_err(cas_err) { continue; }
        let _ = kboot_orm::sqlite_bind_int(cas_st, 1, cur_min);
        let _ = kboot_orm::sqlite_bind_int(cas_st, 2, rv_cj);
        let _ = kboot_orm::sqlite_bind_int(cas_st, 3, now_ms);
        let _ = kboot_orm::sqlite_bind_text(cas_st, 4, cj.meta.id[..]);
        let _ = kboot_orm::sqlite_bind_int(cas_st, 5, cur_min);
        let cas_rc = kboot_orm::sqlite_step(cas_st);
        let cas_chg = kboot_orm::sqlite_changes(db.handle);
        kboot_orm::sqlite_finalize(cas_st);
        if cas_rc != kboot_orm::SQLITE_DONE || cas_chg != 1 { continue; }

        var cpfx = cj.name[..];
        if cpfx.len > 52 { cpfx = cpfx[..52]; }
        while cpfx.len > 0 && cpfx[cpfx.len - 1] == '-' { cpfx = cpfx[..cpfx.len - 1]; }
        var jname: u8[>..] = [];
        format(jname, cpfx, "-", cur_min % 10000000);
        var j_out = enterprise_ctx::JobAggregate { .. };
        let eff_env: const u8[:] = if jt_env.len > 2 { jt_env[..] } else { "{}" };
        if !kboot_ddd::is_err(enterprise_service::cmd_create_job(
            db, hub, cj.ns[..], jname[..], cj.image[..], cj.command[..], cj.args[..], eff_env, jt_comp, jt_para, jt_bl, cj.security, corr, j_out,
        )) {
            var jm_doc: u8[>..] = [];
            jm_doc.append("{\"metadata\":{\"name\":"); json::format_string(jm_doc, jname[..]);
            jm_doc.append(",\"namespace\":"); json::format_string(jm_doc, cj.ns[..]);
            jm_doc.append("},\"ownerUid\":"); json::format_string(jm_doc, cj.meta.id[..]);
            jm_doc.append(",\"restartPolicy\":"); json::format_string(jm_doc, jt_rp[..]);
            if jt_ads >= 0 { format(jm_doc, ",\"activeDeadlineSeconds\":", jt_ads); }
            if jt_ttl >= 0 { format(jm_doc, ",\"ttlSecondsAfterFinished\":", jt_ttl); }
            if jt_extra.len > 2 { jm_doc.append(",\"extra\":"); jm_doc.append(jt_extra[..]); }
            if jt_tlbls.len > 2 { jm_doc.append(",\"templateLabels\":"); jm_doc.append(jt_tlbls[..]); }
            jm_doc.push('}');
            var mdum: u8[>..] = [];
            let _ = generic_store::cmd_create(db, "_internal/job-meta", "v1", "JobMeta", cj.ns[..], jm_doc[..], mdum);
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

// A job contains one complete, already validated path ending in the
// 40-byte claim UID. Workers never access the controller's SQLite handle.
thread_fn remove_retired_volumes(jobs: channel::ByteChannel, removed: channel::ByteChannel) {
    drain_retired_volumes(jobs,removed);
}

fn drain_retired_volumes(jobs: channel::ByteChannel, removed: channel::ByteChannel) {
    var path: u8[>..] = [];
    while channel::try_recv(jobs,path) == 1 {
        if path.len >= 40 && remove_volume_tree(path[..]) {
            let _ = channel::try_send(removed,path[path.len-40..]);
        }
        path.clear();
    }
}

fn remove_retired_batch(paths: const u8[..1023][:], done: u8[..63][>..]&) {
    if paths.len == 0 { return; }
    if paths.len >= 4 {
        let jobs = channel::open_bytes(paths.len,1023);
        let removed = channel::open_bytes(paths.len,40);
        defer {
            if jobs.id != 0 { channel::close(jobs); channel::release(jobs); }
            if removed.id != 0 { channel::close(removed); channel::release(removed); }
        }
        if jobs.id != 0 && removed.id != 0 {
            var queued: i64 = 0;
            for i in paths.len {
                if channel::try_send(jobs,paths[i][..]) != 1 { break; }
                queued += 1;
            }
            if queued == paths.len {
                var tids: i64[4] = [-1; 4];
                for i in 4 { tids[i] = thread_spawn(remove_retired_volumes,jobs,removed); }
                for i in 4 { if tids[i] >= 0 { let _ = thread_wait(tids[i]); } }
                // Drain unclaimed work if spawning failed. Missing responses
                // leave their rows pending for the next reconciliation.
                drain_retired_volumes(jobs,removed);
                var uid: u8[>..] = [];
                while channel::try_recv(removed,uid) == 1 {
                    if uid.len == 40 { done.push(uid[..]); }
                    uid.clear();
                }
                return;
            }
        }
    }
    for i in paths.len {
        let p = paths[i][..];
        if p.len >= 40 && remove_volume_tree(p) { done.push(p[p.len-40..]); }
    }
}

// The trigger runs for explicit and namespace deletes in their transaction.
// Acknowledge only after cleanup. A crash between removal and acknowledgement
// leaves an absent directory, which is safe to acknowledge on the next pass.
fn reclaim_pvcs(db: const kboot_orm::Db&, base: const u8[:]) -> i64 {
    let rows, err = kboot_orm::db_prepare(db,
        "SELECT r.id,r.namespace,r.name,r.host_path FROM k3s_pvc_reclaims r WHERE NOT EXISTS (SELECT 1 FROM k3s_pods p WHERE p.namespace=r.namespace AND p.pvc_name=r.name) AND NOT EXISTS (SELECT 1 FROM k3s_pvcs v WHERE v.id=r.id OR v.host_path=r.host_path)");
    if kboot_ddd::is_err(err) { return 0; }
    var done: u8[..63][>..] = [];
    var batch: u8[..1023][>..] = [];
    var uid: u8[>..] = []; var ns: u8[>..] = []; var name: u8[>..] = []; var path: u8[>..] = [];
    while kboot_orm::sqlite_step(rows) == kboot_orm::SQLITE_ROW {
        uid.clear(); ns.clear(); name.clear(); path.clear();
        if kboot_orm::sqlite_col_text(rows,0,uid) != 1 || kboot_orm::sqlite_col_text(rows,1,ns) != 1 ||
           kboot_orm::sqlite_col_text(rows,2,name) != 1 || kboot_orm::sqlite_col_text(rows,3,path) != 1 ||
           uid.len != 40 || !starts_with(uid[..],"pvc_") || ns.len == 0 || name.len == 0 { continue; }
        let leaf = str(ns[..],"_",name[..],"_",uid[..]);
        if contains(leaf[..],47) || contains(leaf[..],0) || stat_kind(base,false) != 2 ||
           path[..] != str(base,"/",leaf[..])[..] { continue; }
        if stat_kind(path[..],false) == 0 {
            done.push(uid[..]);
        } else if path.len > 1023 {
            if remove_volume_tree(path[..]) { done.push(uid[..]); }
        } else {
            batch.push(path[..]);
            if batch.len == 64 {
                remove_retired_batch(batch[..],done);
                batch.clear();
            }
        }
    }
    kboot_orm::sqlite_finalize(rows);
    remove_retired_batch(batch[..],done);
    if done.len == 0 { return 0; }
    // Only batch acknowledgements, never hold the writer lock during tree
    // removal. After a failed commit the absent paths are safe to retry.
    let own_tx, begin_err = schema::tx_begin(db);
    if kboot_ddd::is_err(begin_err) { return 0; }
    var committed = false;
    defer { if !committed { schema::tx_rollback(db,own_tx); } }
    let ack, failure = kboot_orm::db_prepare(db,"DELETE FROM k3s_pvc_reclaims WHERE id=?");
    if kboot_ddd::is_err(failure) { return 0; }
    defer kboot_orm::sqlite_finalize(ack);
    var removed: i64 = 0;
    for i in done.len {
        if kboot_orm::sqlite_bind_text(ack,1,done[i][..]) != 0 ||
           kboot_orm::sqlite_step(ack) != kboot_orm::SQLITE_DONE { return 0; }
        if kboot_orm::sqlite_changes(db.handle) == 1 { removed += 1; }
        if kboot_orm::sqlite_reset(ack) != 0 { return 0; }
    }
    if kboot_ddd::is_err(schema::tx_commit(db,own_tx)) { return 0; }
    committed = true;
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
        // Respect StorageClass volumeBindingMode: WaitForFirstConsumer (defer binding until scheduler picks a node).
        if pvc.phase[..] == "Pending" && pvc.storage_class.len > 0 {
            var sc_doc: u8[>..] = [];
            let has_sc, _ = generic_store::qry_get(db, "storage.k8s.io/v1/storageclasses", "", pvc.storage_class[..], sc_doc);
            if has_sc && find(sc_doc[..], "\"WaitForFirstConsumer\"") >= 0 { continue; }
        }
        var evs = kboot_ddd::EventCollector { .. };
        if kboot_ddd::is_err(enterprise_ctx::pvc_bind(pvc, vol_name[..], hpath[..], evs, corr)) { continue; }
        if !tls_pki::mkdir_p(hpath[..]) { continue; }
        let _ = chmod(hpath[..], 488); // 0750: owner rwx, group rx, no world-writable exposure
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
        var sts_extra: u8[>..] = [];
        var sts_tpl_lbls: u8[>..] = [];
        var sts_host_port: i64 = 0;
        var sts_node_name: u8[..63] = "";
        var sts_node_uid: u8[..63] = "";
        var sts_on_del = false;
        var sts_parallel = false;
        var sts_del_pvc_on_scale = false;
        var sts_vcts_json: u8[>..] = [];
        var sts_vct_mnts_json: u8[>..] = [];
        var sts_ex_raw: u8[>..] = [];
        let has_sex, _ = generic_store::qry_get(db, "_internal/sts-extra", sts.ns[..], sts.name[..], sts_ex_raw);
        if has_sex && sts_ex_raw.len > 2 {
            var sxn: json::Node[>..] = []; var sxb: u8[>..] = [];
            let sxr, sxe = json::parse(sts_ex_raw[..], sxn, sxb);
            let ex_f = if sxe.len == 0 && sxr { json::member(sxr, "extra") } else { null };
            if ex_f { generic_store::write_json(ex_f, sts_extra, 0); }
            let tl_f = if sxe.len == 0 && sxr { json::member(sxr, "templateLabels") } else { null };
            if tl_f { generic_store::write_json(tl_f, sts_tpl_lbls, 0); }
            let us_v, us_ok = json::as_string(if sxe.len == 0 && sxr { json::member(sxr, "updateStrategy") } else { null });
            if us_ok && us_v == "OnDelete" { sts_on_del = true; }
            let pmp_v, pmp_ok = json::as_string(if sxe.len == 0 && sxr { json::member(sxr, "podManagementPolicy") } else { null });
            if pmp_ok && pmp_v == "Parallel" { sts_parallel = true; }
            let ret_n = if sxe.len == 0 && sxr { json::member(sxr, "pvcRetention") } else { null };
            let ws_v, ws_ok = json::as_string(if ret_n { json::member(ret_n, "whenScaled") } else { null });
            if ws_ok && ws_v == "Delete" { sts_del_pvc_on_scale = true; }
            let vcts_n = if sxe.len == 0 && sxr { json::member(sxr, "vcts") } else { null };
            if vcts_n && vcts_n.first { generic_store::write_json(vcts_n, sts_vcts_json, 0); }
            let vmnts_n = if sxe.len == 0 && sxr { json::member(sxr, "vctMounts") } else { null };
            if vmnts_n && vmnts_n.first { generic_store::write_json(vmnts_n, sts_vct_mnts_json, 0); }
            let hp_v, hp_ok = json::as_i64(if sxe.len == 0 && sxr { json::member(sxr, "hostPort") } else { null });
            if hp_ok && hp_v > 0 && hp_v <= 65535 { sts_host_port = hp_v; }
            let nn_v, nn_ok = json::as_string(if sxe.len == 0 && sxr { json::member(sxr, "nodeName") } else { null });
            if nn_ok && nn_v.len > 0 {
                sts_node_name = kboot_ddd::clip(nn_v, 63);
                var tnd = cluster_ctx::NodeAggregate { .. };
                let fnd, _ = apiserver_service::qry_get_node(db, sts_node_name[..], tnd);
                if fnd { sts_node_uid = tnd.meta.id; }
            }
        }
        var pods: workload_ctx::PodAggregate[>..] = [];
        if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, sts.ns[..], pods)) { continue; }
        var want_sts_rev: u8[>..] = [];
        enterprise_ctx::statefulset_revision_hash(sts, want_sts_rev, sts_extra[..]);
        var prev_rev_doc: u8[>..] = [];
        let has_prev_rev, _ = generic_store::qry_get(db, "_internal/sts-rev", sts.ns[..], sts.name[..], prev_rev_doc);
        var prev_cur_rev: u8[..127] = "";
        var prev_cur_img: u8[..255] = "";
        var prev_cur_cmd: u8[>..] = [];
        var prev_cur_args: u8[>..] = [];
        var prev_cur_env: u8[>..] = [];
        var prev_cur_extra: u8[>..] = [];
        if has_prev_rev && prev_rev_doc.len > 2 {
            var prn: json::Node[>..] = []; var prb: u8[>..] = [];
            let prr, pre = json::parse(prev_rev_doc[..], prn, prb);
            if pre.len == 0 && prr {
                let pcr, pcrok = json::as_string(json::member(prr, "currentRevision"));
                if pcrok && pcr.len > 0 { prev_cur_rev = kboot_ddd::clip(pcr, 127); }
                let pci, pciok = json::as_string(json::member(prr, "curImage"));
                if pciok && pci.len > 0 { prev_cur_img = kboot_ddd::clip(pci, 255); }
                let pcc, pccok = json::as_string(json::member(prr, "curCommand"));
                if pccok && pcc.len > 0 { prev_cur_cmd.append(pcc); }
                let pca, pcaok = json::as_string(json::member(prr, "curArgs"));
                if pcaok && pca.len > 0 { prev_cur_args.append(pca); }
                let pce, pceok = json::as_string(json::member(prr, "curEnv"));
                if pceok && pce.len > 0 { prev_cur_env.append(pce); }
                let pcx, pcxok = json::as_string(json::member(prr, "curExtra"));
                if pcxok && pcx.len > 0 { prev_cur_extra.append(pcx); }
            }
        }
        var ready_cnt: i64 = 0;
        var cur_cnt: i64 = 0;
        var prev_unready = false;
        var all_exist = true;
        var any_term_sts = false;
        for j in pods.len {
            if pods[j].owner_uid[..] == sts.meta.id[..] && pods[j].deletion_timestamp_ms > 0 { any_term_sts = true; break; }
        }
        // Scale up / maintain ordered ordinals 0..replicas-1
        for ord in sts.replicas {
            let pname = str(sts.name[..], "-", ord);
            var exists = false;
            for j in pods.len {
                if pods[j].name[..] == pname[..] {
                    if pods[j].deletion_timestamp_ms > 0 {
                        // Never start ordinal N+1 while ordinal N is still Terminating.
                        exists = true;
                        prev_unready = true;
                        all_exist = false;
                        break;
                    }
                    // Delete terminal (Failed/Succeeded) StatefulSet pods so they are recreated
                    if pods[j].phase[..] == "Failed" || pods[j].phase[..] == "Succeeded" {
                        var del_out = workload_ctx::PodAggregate { .. };
                        if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, sts.ns[..], pods[j].name[..], now_ms, corr, del_out, "", "")) {
                            ops += 1;
                        }
                        exists = true;
                        prev_unready = true;
                        all_exist = false;
                        break;
                    }
                    exists = true;
                    cur_cnt += 1;
                    if pods[j].phase[..] == "Running" && pods[j].ready != 0 { ready_cnt += 1; }
                    else { prev_unready = true; }
                    break;
                }
            }
            if !exists {
                all_exist = false;
                if prev_unready && !sts_parallel { break; }
                var pvc_nm: u8[..63] = "";
                var mnt_p: u8[..127] = "";
                var multi_vct_vols: u8[>..] = [];
                if sts_vcts_json.len > 2 {
                    var vn: json::Node[>..] = []; var vb: u8[>..] = [];
                    let vr, ve = json::parse(sts_vcts_json[..], vn, vb);
                    if ve.len == 0 && vr {
                        var vcnt: i64 = 0;
                        var vi .= vr.first;
                        while vi {
                            let vnm = pod_wire::field(vi, "name");
                            let vsc = pod_wire::field(vi, "storageClass");
                            let vmb_v, vmb_ok = json::as_i64(json::member(vi, "storageMb"));
                            let vmb: i64 = if vmb_ok && vmb_v > 0 { vmb_v } else { sts.vct_storage_mb };
                            if vnm.len > 0 {
                                let auto_pvc = str(vnm, "-", pname[..]);
                                var pvco = enterprise_ctx::PvcAggregate { .. };
                                let _ = enterprise_service::cmd_create_pvc(db, sts.ns[..], auto_pvc[..], if vsc.len > 0 { vsc } else { "local-path" }, vmb, pvco);
                                if vcnt == 0 {
                                    pvc_nm = kboot_ddd::clip(auto_pvc[..], 63);
                                    mnt_p = if sts.vct_mount_path.len > 0 { sts.vct_mount_path } else { "/data" };
                                }
                                if multi_vct_vols.len > 0 { multi_vct_vols.push(','); }
                                multi_vct_vols.append("{\"name\":"); json::format_string(multi_vct_vols, vnm);
                                multi_vct_vols.append(",\"persistentVolumeClaim\":{\"claimName\":");
                                json::format_string(multi_vct_vols, auto_pvc[..]); multi_vct_vols.append("}}");
                                vcnt += 1;
                            }
                            vi .= vi.next;
                        }
                        if vcnt <= 1 { multi_vct_vols.clear(); }
                    }
                } else if sts.vct_name.len > 0 {
                    let auto_pvc = str(sts.vct_name[..], "-", pname[..]);
                    var pvco = enterprise_ctx::PvcAggregate { .. };
                    let _ = enterprise_service::cmd_create_pvc(db, sts.ns[..], auto_pvc[..], "local-path", sts.vct_storage_mb, pvco);
                    pvc_nm = kboot_ddd::clip(auto_pvc[..], 63);
                    mnt_p = if sts.vct_mount_path.len > 0 { sts.vct_mount_path } else { "/data" };
                }
                var lbls: u8[>..] = [];
                lbls.push('{');
                var has_sk = false;
                var lcnt: i64 = 0;
                if sts_tpl_lbls.len > 2 {
                    var tln: json::Node[>..] = []; var tlb: u8[>..] = [];
                    let tlr, tle = json::parse(sts_tpl_lbls[..], tln, tlb);
                    if tle.len == 0 && tlr {
                        var lf .= tlr.first;
                        while lf {
                            let lv, lok = json::as_string(lf);
                            if lok && lf.key.len > 0 {
                                if lcnt > 0 { lbls.push(','); }
                                json::format_string(lbls, lf.key); lbls.push(':'); json::format_string(lbls, lv);
                                if lf.key == sts.selector_key[..] { has_sk = true; }
                                lcnt += 1;
                            }
                            lf .= lf.next;
                        }
                    }
                }
                if !has_sk {
                    if lcnt > 0 { lbls.push(','); }
                    json::format_string(lbls, sts.selector_key[..]); lbls.push(':');
                    json::format_string(lbls, sts.selector_val[..]);
                }
                lbls.append(",\"statefulset.kubernetes.io/pod-name\":");
                json::format_string(lbls, pname[..]);
                let use_old_tpl = ord < sts.update_partition && prev_cur_rev.len > 0 &&
                                  prev_cur_rev[..] != want_sts_rev[..] && prev_cur_img.len > 0;
                lbls.append(",\"controller-revision-hash\":");
                json::format_string(lbls, if use_old_tpl { prev_cur_rev[..] } else { want_sts_rev[..] });
                lbls.push('}');
                let p_img: const u8[:] = if use_old_tpl { prev_cur_img[..] } else { sts.image[..] };
                let p_cmd: const u8[:] = if use_old_tpl { prev_cur_cmd[..] } else { sts.command[..] };
                let p_args: const u8[:] = if use_old_tpl { prev_cur_args[..] } else { sts.args[..] };
                let p_env: const u8[:] = if use_old_tpl { prev_cur_env[..] } else { sts.env_json[..] };
                let p_extra: const u8[:] = if use_old_tpl && prev_cur_extra.len > 0 { prev_cur_extra[..] } else { sts_extra[..] };
                // Inject StatefulSet pod DNS identity (`hostname: <sts>-<ord>`, `subdomain: <serviceName>`) and multi-VCT volumes.
                var p_ex_build: u8[>..] = [];
                p_ex_build.push('{');
                var pxf = true;
                if p_extra.len > 2 && p_extra[0] == '{' {
                    var pxn: json::Node[>..] = []; var pxb: u8[>..] = [];
                    let pxr, pxe = json::parse(p_extra, pxn, pxb);
                    if pxe.len == 0 && pxr {
                        var pf .= pxr.first;
                        while pf {
                            if pf.key != "hostname" && pf.key != "subdomain" &&
                               (multi_vct_vols.len == 0 || (pf.key != "volumes" && pf.key != "volumeMounts")) {
                                if !pxf { p_ex_build.push(','); } pxf = false;
                                json::format_string(p_ex_build, pf.key); p_ex_build.push(':');
                                generic_store::write_json(pf, p_ex_build, 0);
                            }
                            pf .= pf.next;
                        }
                    }
                }
                if !pxf { p_ex_build.push(','); } pxf = false;
                p_ex_build.append("\"hostname\":"); json::format_string(p_ex_build, pname[..]);
                if sts.service_name.len > 0 {
                    p_ex_build.append(",\"subdomain\":"); json::format_string(p_ex_build, sts.service_name[..]);
                }
                if multi_vct_vols.len > 0 {
                    p_ex_build.append(",\"volumes\":["); p_ex_build.append(multi_vct_vols[..]); p_ex_build.push(']');
                    if sts_vct_mnts_json.len > 2 {
                        p_ex_build.append(",\"volumeMounts\":"); p_ex_build.append(sts_vct_mnts_json[..]);
                    }
                    mnt_p = "";
                }
                p_ex_build.push('}');
                var p_ex_lim: u8[..65535] = kboot_ddd::clip(p_ex_build[..], 65535);
                let lr_se = enterprise_service::apply_limit_range_defaults(db, sts.ns[..], p_ex_lim);
                let q_se = if kboot_ddd::is_err(lr_se) { lr_se } else { enterprise_service::check_namespace_quota(db, sts.ns[..], "pods", p_ex_lim[..]) };
                if kboot_ddd::is_err(q_se) {
                    enterprise_service::emit_k8s_event(db, sts.ns[..], "StatefulSet", sts.name[..], "FailedCreate", q_se.message[..], "Warning");
                    prev_unready = true;
                    break;
                }
                var created = workload_ctx::PodAggregate { .. };
                let err = apiserver_service::cmd_create_pod_ext(
                    db, hub, sts.ns[..], pname[..], p_img, p_cmd, p_args,
                    p_env, lbls[..], "", "", sts.container_port, sts_host_port, "Always",
                    sts.meta.id[..], pvc_nm[..], mnt_p[..], "", "", sts_node_name[..], sts.security, corr, created,
                    p_ex_lim[..], "{}", sts_node_uid[..], 0, pod_wire::container_name(p_ex_lim[..])[..],
                );
                if !kboot_ddd::is_err(err) { cur_cnt += 1; ops += 1; if !sts_parallel { prev_unready = true; } }
                else { prev_unready = true; if !sts_parallel { break; } }
            }
        }
        // RollingUpdate: strictly one pod at a time in reverse ordinal order (replicas-1 down to update_partition),
        // skipped when updateStrategy.type == OnDelete.
        let want_rev_needle = str("\"controller-revision-hash\":\"", want_sts_rev[..], "\"");
        if !sts_on_del && all_exist && !any_term_sts && sts.replicas > 0 {
            var rord = sts.replicas - 1;
            while rord >= sts.update_partition && rord >= 0 {
                let rpname = str(sts.name[..], "-", rord);
                var found_idx: i64 = -1;
                for j in pods.len {
                    if pods[j].name[..] == rpname[..] && pods[j].deletion_timestamp_ms == 0 { found_idx = j; break; }
                }
                if found_idx < 0 { break; }
                let rp = pods[found_idx];
                if find(rp.labels_json[..], want_rev_needle[..]) < 0 || rp.image[..] != sts.image[..] ||
                   rp.command[..] != sts.command[..] || rp.args[..] != sts.args[..] || rp.env_json[..] != sts.env_json[..] {
                    var del_out = workload_ctx::PodAggregate { .. };
                    if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, sts.ns[..], rp.name[..], now_ms, corr, del_out, "", "")) {
                        ops += 1;
                    }
                    break;
                }
                if rp.phase[..] != "Running" || rp.ready == 0 { break; }
                rord -= 1;
            }
        }
        // Scale down excess ordinals (>= replicas) strictly one at a time in reverse order.
        // Any lower-ordinal (< victim) unhealthy pod or active termination halts scale-down;
        // only the victim itself (p_ord == max_excess_ord) may be unready so Pending pods never deadlock.
        var max_excess_ord: i64 = -1;
        var max_excess_idx: i64 = -1;
        let pfx = str(sts.name[..], "-");
        for j in pods.len {
            let p = pods[j];
            if p.owner_uid[..] != sts.meta.id[..] { continue; }
            var p_ord: i64 = -1;
            if starts_with(p.name[..], pfx[..]) {
                let ord_v, ok_o = parse_int(p.name[pfx.len..]);
                if ok_o { p_ord = ord_v; }
            }
            if p.deletion_timestamp_ms == 0 && p_ord >= sts.replicas && p_ord > max_excess_ord {
                max_excess_ord = p_ord;
                max_excess_idx = j;
            }
        }
        var any_unhealthy = false;
        if max_excess_idx >= 0 {
            for j in pods.len {
                let p = pods[j];
                if p.owner_uid[..] != sts.meta.id[..] { continue; }
                var p_ord: i64 = -1;
                if starts_with(p.name[..], pfx[..]) {
                    let ord_v, ok_o = parse_int(p.name[pfx.len..]);
                    if ok_o { p_ord = ord_v; }
                }
                if !workload_ctx::statefulset_scaledown_unready_excess(p_ord, max_excess_ord, p.phase[..] == "Running", p.ready != 0, p.deletion_timestamp_ms > 0) {
                    any_unhealthy = true;
                    break;
                }
            }
        }
        if (!any_unhealthy || sts_parallel) && max_excess_idx >= 0 {
            let vp = pods[max_excess_idx];
            var del_out = workload_ctx::PodAggregate { .. };
            if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, sts.ns[..], vp.name[..], now_ms, corr, del_out, "", "")) {
                ops += 1;
            }
        }
        if sts_del_pvc_on_scale {
            var vct_names: u8[..63][>..] = [];
            if sts_vcts_json.len > 2 {
                var vn_d: json::Node[>..] = []; var vb_d: u8[>..] = [];
                let vr_d, ve_d = json::parse(sts_vcts_json[..], vn_d, vb_d);
                if ve_d.len == 0 && vr_d {
                    var vi_d .= vr_d.first;
                    while vi_d {
                        let vnm_d = pod_wire::field(vi_d, "name");
                        if vnm_d.len > 0 { vct_names.push(kboot_ddd::clip(vnm_d, 63)); }
                        vi_d .= vi_d.next;
                    }
                }
            } else if sts.vct_name.len > 0 {
                vct_names.push(sts.vct_name);
            }
            if vct_names.len > 0 {
                var ns_pvcs: enterprise_ctx::PvcAggregate[>..] = [];
                if !kboot_ddd::is_err(enterprise_service::qry_list_pvcs(db, sts.ns[..], ns_pvcs, "")) {
                    for pi_s in ns_pvcs.len {
                        let pnm_s = ns_pvcs[pi_s].name[..];
                        for vi_s in vct_names.len {
                            let vpfx = str(vct_names[vi_s][..], "-", sts.name[..], "-");
                            if starts_with(pnm_s, vpfx[..]) {
                                let ord_s, ok_os = parse_int(pnm_s[vpfx.len..]);
                                if ok_os && ord_s >= sts.replicas {
                                    let exp_pod = str(sts.name[..], "-", ord_s);
                                    var pod_alive = false;
                                    for pj_s in pods.len {
                                        if pods[pj_s].name[..] == exp_pod[..] { pod_alive = true; break; }
                                    }
                                    if !pod_alive {
                                        if !kboot_ddd::is_err(enterprise_service::cmd_delete_pvc(db, sts.ns[..], pnm_s, "", "")) {
                                            ops += 1;
                                        }
                                    }
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }
        // Track real updatedReplicas and currentRevision across owned pods for accurate RollingUpdate status.
        var upd_cnt: i64 = 0;
        var old_rev_s: u8[..127] = "";
        for j in pods.len {
            let p = pods[j];
            if p.owner_uid[..] != sts.meta.id[..] || p.deletion_timestamp_ms > 0 { continue; }
            if find(p.labels_json[..], want_rev_needle[..]) >= 0 {
                upd_cnt += 1;
            } else if old_rev_s.len == 0 {
                var pln: json::Node[>..] = []; var plb: u8[>..] = [];
                let plr, ple = json::parse(p.labels_json[..], pln, plb);
                let crh, crhok = json::as_string(if ple.len == 0 && plr { json::member(plr, "controller-revision-hash") } else { null });
                if crhok && crh.len > 0 { old_rev_s = kboot_ddd::clip(crh, 127); }
            }
        }
        let eff_cur_rev: const u8[:] = if old_rev_s.len > 0 { old_rev_s[..] } else { want_sts_rev[..] };
        let eff_cur_cnt: i64 = if old_rev_s.len > 0 { if cur_cnt > upd_cnt { cur_cnt - upd_cnt } else { 0 } } else { cur_cnt };
        let save_cur_img: const u8[:] = if eff_cur_rev == want_sts_rev[..] || prev_cur_img.len == 0 { sts.image[..] } else { prev_cur_img[..] };
        let save_cur_cmd: const u8[:] = if eff_cur_rev == want_sts_rev[..] || prev_cur_img.len == 0 { sts.command[..] } else { prev_cur_cmd[..] };
        let save_cur_args: const u8[:] = if eff_cur_rev == want_sts_rev[..] || prev_cur_img.len == 0 { sts.args[..] } else { prev_cur_args[..] };
        let save_cur_env: const u8[:] = if eff_cur_rev == want_sts_rev[..] || prev_cur_img.len == 0 { sts.env_json[..] } else { prev_cur_env[..] };
        let save_cur_extra: const u8[:] = if eff_cur_rev == want_sts_rev[..] || prev_cur_img.len == 0 { sts_extra[..] } else { prev_cur_extra[..] };
        var rev_st: u8[>..] = [];
        format(rev_st, "{\"metadata\":{\"name\":"); json::format_string(rev_st, sts.name[..]);
        rev_st.append(",\"namespace\":"); json::format_string(rev_st, sts.ns[..]);
        rev_st.append("},\"currentRevision\":"); json::format_string(rev_st, eff_cur_rev);
        rev_st.append(",\"updateRevision\":"); json::format_string(rev_st, want_sts_rev[..]);
        format(rev_st, ",\"currentReplicas\":", eff_cur_cnt, ",\"updatedReplicas\":", upd_cnt);
        rev_st.append(",\"curImage\":"); json::format_string(rev_st, save_cur_img);
        rev_st.append(",\"curCommand\":"); json::format_string(rev_st, save_cur_cmd);
        rev_st.append(",\"curArgs\":"); json::format_string(rev_st, save_cur_args);
        rev_st.append(",\"curEnv\":"); json::format_string(rev_st, save_cur_env);
        rev_st.append(",\"curExtra\":"); json::format_string(rev_st, save_cur_extra);
        rev_st.push('}');
        let rev_sig = str("\"currentRevision\":\"", eff_cur_rev, "\",\"updateRevision\":\"", want_sts_rev[..], "\",\"currentReplicas\":", eff_cur_cnt, ",\"updatedReplicas\":", upd_cnt, ",\"curImage\":");
        if !has_prev_rev || find(prev_rev_doc[..], rev_sig[..]) < 0 {
            var r_out: u8[>..] = [];
            let ru_err = generic_store::cmd_update(db, "_internal/sts-rev", "apps/v1", "StsRev", sts.ns[..], sts.name[..], rev_st[..], false, r_out);
            if kboot_ddd::is_err(ru_err) {
                let _ = generic_store::cmd_create(db, "_internal/sts-rev", "apps/v1", "StsRev", sts.ns[..], rev_st[..], r_out);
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
        var target_uid: u8[..63] = "";
        if h.target_kind[..] == "StatefulSet" {
            var sts = enterprise_ctx::StatefulSetAggregate { .. };
            let ok, _ = enterprise_service::qry_get_statefulset(db, h.ns[..], h.target_name[..], sts);
            if ok { found = true; cur = sts.replicas; target_uid = sts.meta.id; }
        } else {
            var dep = workload_ctx::DeploymentAggregate { .. };
            let ok, _ = apiserver_service::qry_get_deployment(db, h.ns[..], h.target_name[..], dep);
            if ok { found = true; cur = dep.replicas; target_uid = dep.meta.id; }
        }
        if !found || target_uid.len == 0 { continue; }
        var desired = cur;
        if h.target_cpu_pct > 0 && cur > 0 {
            var pods: workload_ctx::PodAggregate[>..] = [];
            if !kboot_ddd::is_err(apiserver_service::qry_list_pods_by_owner(db, target_uid[..], pods)) {
                var sum_m: i64 = 0; var cnt_m: i64 = 0;
                for pi in pods.len {
                    let p = pods[pi];
                    if p.deletion_timestamp_ms > 0 || p.phase[..] != "Running" || find(p.annotations_json[..], "k3s.io/cpu-millicores") < 0 { continue; }
                    var an: json::Node[>..] = []; var ab: u8[>..] = [];
                    let aroot, aerr = json::parse(p.annotations_json[..], an, ab);
                    let cm_s = if aerr.len == 0 && aroot { pod_wire::field(aroot, "k3s.io/cpu-millicores") } else { "" };
                    let cm_v, cok = parse_int(cm_s);
                    if cok && cm_v >= 0 {
                        if cm_v > 9223372036854775807 - sum_m { sum_m = 9223372036854775807; }
                        else { sum_m += cm_v; }
                        cnt_m += 1;
                    }
                }
                if cnt_m > 0 {
                    // Kubernetes HPA 10% tolerance band: skip scaling when |current/target - 1.0| <= 0.1.
                    let target_total = cur * h.target_cpu_pct;
                    let diff = if sum_m > target_total { sum_m - target_total } else { target_total - sum_m };
                    if target_total > 0 && diff * 10 <= target_total {
                        desired = cur;
                    } else {
                        let requested = if sum_m == 0 { 0 } else { 1 + (sum_m - 1) / h.target_cpu_pct };
                        desired = workload_ctx::hpa_sample_target(cur, cnt_m, requested);
                    }
                }
            }
        }
        // Apply scaleDown stabilization window when scaling down (if configured in _internal/hpa-ov).
        if desired < cur {
            var hov: u8[>..] = [];
            let has_hov, _ = generic_store::qry_get(db, "_internal/hpa-ov", h.ns[..], h.name[..], hov);
            if has_hov && hov.len > 2 {
                var hn: json::Node[>..] = []; var hb: u8[>..] = [];
                let hr, he = json::parse(hov[..], hn, hb);
                let sw_n = if he.len == 0 && hr { json::member(json::member(json::member(json::member(hr, "spec"), "behavior"), "scaleDown"), "stabilizationWindowSeconds") } else { null };
                let sw_v, sw_ok = json::as_i64(sw_n);
                var hpa_upd_ms = h.created_at_ms;
                let ust_h, uerr_h = kboot_orm::db_prepare(db, "SELECT updated_at_ms FROM k3s_hpas WHERE id=?");
                if !kboot_ddd::is_err(uerr_h) {
                    let _ = kboot_orm::sqlite_bind_text(ust_h, 1, h.id[..]);
                    if kboot_orm::sqlite_step(ust_h) == kboot_orm::SQLITE_ROW {
                        hpa_upd_ms = kboot_orm::sqlite_col_int(ust_h, 0);
                    }
                    kboot_orm::sqlite_finalize(ust_h);
                }
                if sw_ok && sw_v > 0 && hpa_upd_ms > 0 && (now_ms - hpa_upd_ms) < sw_v * 1000 {
                    desired = cur;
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

fn reconcile_traefik_chart(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                           target_ns: const u8[:], chart_name: const u8[:], values_content: const u8[:],
                           corr: const kboot_ddd::CorrelationContext&) {
    if chart_name == "traefik-crd" {
        var crd_out = enterprise_ctx::CrdAggregate { .. };
        let _ = enterprise_service::cmd_create_crd(db, "traefik.io", "v1alpha1", "ingressroutes", "IngressRoute", "Namespaced", crd_out);
        let _ = enterprise_service::cmd_create_crd(db, "traefik.io", "v1alpha1", "ingressroutetcps", "IngressRouteTCP", "Namespaced", crd_out);
        let _ = enterprise_service::cmd_create_crd(db, "traefik.io", "v1alpha1", "ingressrouteudps", "IngressRouteUDP", "Namespaced", crd_out);
        let _ = enterprise_service::cmd_create_crd(db, "traefik.io", "v1alpha1", "middlewares", "Middleware", "Namespaced", crd_out);
        let _ = enterprise_service::cmd_create_crd(db, "traefik.io", "v1alpha1", "tlsoptions", "TLSOption", "Namespaced", crd_out);
        let _ = enterprise_service::cmd_create_crd(db, "traefik.io", "v1alpha1", "traefikservices", "TraefikService", "Namespaced", crd_out);
        let _ = enterprise_service::cmd_create_crd(db, "traefik.io", "v1alpha1", "serverstransports", "ServersTransport", "Namespaced", crd_out);
        return;
    }
    // Pin built-in Traefik image and deny arbitrary user image overrides or secrets ClusterRole synthesis.
    let img: const u8[:] = "rancher/mirrored-library-traefik:3.7.19";

    var sa_out = enterprise_ctx::ServiceAccountAggregate { .. };
    let _ = enterprise_service::cmd_create_service_account(db, target_ns, "traefik", sa_out);
    var role_out = enterprise_ctx::RbacRoleAggregate { .. };
    let _ = enterprise_service::cmd_create_role(
        db, true, "", "traefik-kube-system", "get,list,watch,update",
        "services,endpoints,endpointslices,nodes,ingresses,ingressclasses,ingresses/status,ingressroutes,ingressroutetcps,ingressrouteudps,middlewares,tlsoptions,traefikservices,serverstransports",
        role_out,
    );
    var rb_out = enterprise_ctx::RbacBindingAggregate { .. };
    let _ = enterprise_service::cmd_create_role_binding(
        db, true, "", "traefik-kube-system", "traefik-kube-system",
        str("system:serviceaccount:", target_ns, ":traefik"), rb_out,
    );
    var sec = workload_ctx::PodSecurityPosture { uid: 65532, gid: 65532, run_as_non_root: true, deny_escalation: true, read_only_root_fs: true };
    let args_j = "[\"--global.checknewversion=false\",\"--global.sendanonymoususage=false\",\"--entrypoints.web.address=:8000/tcp\",\"--entrypoints.websecure.address=:8443/tcp\",\"--entrypoints.traefik.address=:9000/tcp\",\"--api.dashboard=true\",\"--ping=true\",\"--providers.kubernetesingress\",\"--providers.kubernetesingress.ingressclass=traefik\"]";
    let extra_j = "{\"ports\":[{\"name\":\"web\",\"containerPort\":8000,\"protocol\":\"TCP\"},{\"name\":\"websecure\",\"containerPort\":8443,\"protocol\":\"TCP\"},{\"name\":\"traefik\",\"containerPort\":9000,\"protocol\":\"TCP\"}],\"serviceAccountName\":\"traefik\",\"name\":\"traefik\",\"tolerations\":[{\"key\":\"CriticalAddonsOnly\",\"operator\":\"Exists\"},{\"key\":\"node-role.kubernetes.io/control-plane\",\"operator\":\"Exists\",\"effect\":\"NoSchedule\"}],\"readinessProbe\":{\"httpGet\":{\"path\":\"/ping\",\"port\":9000,\"scheme\":\"HTTP\"},\"initialDelaySeconds\":1,\"periodSeconds\":2,\"timeoutSeconds\":1,\"failureThreshold\":3},\"livenessProbe\":{\"httpGet\":{\"path\":\"/ping\",\"port\":9000,\"scheme\":\"HTTP\"},\"initialDelaySeconds\":10,\"periodSeconds\":10,\"timeoutSeconds\":2,\"failureThreshold\":3}}";
    var dep_out = workload_ctx::DeploymentAggregate { .. };
    let _ = apiserver_service::cmd_create_deployment(
        db, hub, target_ns, "traefik", 1, img[..], "", args_j, "{}", "", "", 8000,
        "app.kubernetes.io/name", "traefik", sec, corr, dep_out, extra_j,
    );
    var svc_out = config_ctx::ServiceAggregate { .. };
    let svc_ports = "[{\"name\":\"web\",\"port\":80,\"targetPort\":8000,\"protocol\":\"TCP\"},{\"name\":\"websecure\",\"port\":443,\"targetPort\":8443,\"protocol\":\"TCP\"}]";
    let _ = apiserver_service::cmd_create_service_ext(
        db, hub, target_ns, "traefik", "ClusterIP", 80, 8000, 0, "web",
        "app.kubernetes.io/name", "traefik", corr, svc_out, "{}", "{}", 0, svc_ports,
    );
}

// Reconcile K3s `helm.cattle.io/v1` HelmChart custom resources with inline YAML `spec.chartContent` or built-in Traefik chart.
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
        let spec_m = if berr.len == 0 && broot { json::member(broot, "spec") } else { null };
        let spec = if spec_m { spec_m } else if berr.len == 0 { broot } else { null };
        let chart_yaml = if spec { pod_wire::field(spec, "chartContent") } else { "" };
        let chart_ref = if spec { pod_wire::field(spec, "chart") } else { "" };
        let values_yaml = if spec { pod_wire::field(spec, "valuesContent") } else { "" };
        let target_ns = if spec && pod_wire::field(spec, "targetNamespace").len > 0 { pod_wire::field(spec, "targetNamespace") } else { ns_list[i][..] };
        // Contain built-in HelmChart reconciliation strictly to kube-system and forbid cross-namespace targetNamespace escape.
        if ns_list[i][..] != "kube-system" || target_ns != "kube-system" {
            var rej_j: u8[>..] = [];
            format(rej_j, "{\"phase\":\"Rejected\",\"message\":\"HelmChart controller only reconciles charts within kube-system\",\"deployedAtMs\":", now_ms, "}");
            let rust, rupe = kboot_orm::db_prepare(db, "UPDATE k3s_custom_objects SET status_json=?,updated_at_ms=? WHERE group_name='helm.cattle.io' AND plural='helmcharts' AND namespace=? AND name=?");
            if !kboot_ddd::is_err(rupe) {
                let _ = kboot_orm::sqlite_bind_text(rust, 1, rej_j[..]);
                let _ = kboot_orm::sqlite_bind_int(rust, 2, now_ms);
                let _ = kboot_orm::sqlite_bind_text(rust, 3, ns_list[i][..]);
                let _ = kboot_orm::sqlite_bind_text(rust, 4, nm_list[i][..]);
                let _ = kboot_orm::sqlite_step(rust);
                kboot_orm::sqlite_finalize(rust);
            }
            continue;
        }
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
        } else if nm_list[i][..] == "traefik" || nm_list[i][..] == "traefik-crd" || find(chart_ref, "traefik") >= 0 {
            reconcile_traefik_chart(db, hub, target_ns, nm_list[i][..], values_yaml, corr);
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
    // Reconcile Traefik HelmChartConfig: when kubernetesGateway is enabled, publish GatewayClass/traefik & Gateway/traefik-gateway.
    let hst, hpe = kboot_orm::db_prepare(db, "SELECT namespace,spec_json,status_json FROM k3s_custom_objects WHERE group_name='helm.cattle.io' AND plural='helmchartconfigs' AND namespace='kube-system' AND name='traefik'");
    if !kboot_ddd::is_err(hpe) {
        var hns: u8[>..] = []; var hsp: u8[>..] = []; var hstj: u8[>..] = [];
        var want_gw = false;
        if kboot_orm::sqlite_step(hst) == kboot_orm::SQLITE_ROW {
            let _ = kboot_orm::sqlite_col_text(hst, 0, hns);
            let _ = kboot_orm::sqlite_col_text(hst, 1, hsp);
            let _ = kboot_orm::sqlite_col_text(hst, 2, hstj);
            if find(hstj[..], "\"GatewayEnabled\"") < 0 && find(hsp[..], "kubernetesGateway") >= 0 && find(hsp[..], "true") >= 0 {
                want_gw = true;
            }
        }
        kboot_orm::sqlite_finalize(hst);
        if want_gw {
            let gns: const u8[:] = if hns.len > 0 { hns[..] } else { "kube-system" };
            let gc_crd = enterprise_ctx::CrdAggregate {
                group_name: "gateway.networking.k8s.io", api_version: "v1",
                plural: "gatewayclasses", kind: "GatewayClass", scope: "Cluster", ..
            };
            var gc_out = enterprise_ctx::CustomObjectAggregate { .. };
            let _ = enterprise_service::cmd_create_custom_object(db, gc_crd, "", "traefik", "{\"controllerName\":\"traefik.io/gateway-controller\"}", gc_out);
            let gw_crd = enterprise_ctx::CrdAggregate {
                group_name: "gateway.networking.k8s.io", api_version: "v1",
                plural: "gateways", kind: "Gateway", scope: "Namespaced", ..
            };
            var gw_out = enterprise_ctx::CustomObjectAggregate { .. };
            let _ = enterprise_service::cmd_create_custom_object(db, gw_crd, gns, "traefik-gateway", "{\"gatewayClassName\":\"traefik\",\"listeners\":[{\"name\":\"web\",\"port\":80,\"protocol\":\"HTTP\"}]}", gw_out);
            let ust2, upe2 = kboot_orm::db_prepare(db, "UPDATE k3s_custom_objects SET status_json='{\"phase\":\"GatewayEnabled\"}',updated_at_ms=? WHERE group_name='helm.cattle.io' AND plural='helmchartconfigs' AND name='traefik'");
            if !kboot_ddd::is_err(upe2) {
                let _ = kboot_orm::sqlite_bind_int(ust2, 1, now_ms);
                let _ = kboot_orm::sqlite_step(ust2);
                kboot_orm::sqlite_finalize(ust2);
                ops += 1;
            }
        }
    }
    return ops;
}

fn strip_owner_refs_from_extra(extra: const u8[:], out: u8[>..]&) {
    out.clear();
    if extra.len <= 2 || find(extra, "\"_ownerRefs\"") < 0 { out.append(extra); return; }
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let er, ee = json::parse(extra, en, eb);
    if ee.len != 0 || !er { out.append(extra); return; }
    out.push('{');
    var first = true;
    var f .= er.first;
    while f {
        if f.key != "_ownerRefs" {
            if !first { out.push(','); }
            first = false;
            json::format_string(out, f.key); out.push(':');
            generic_store::write_json(f, out, 0);
        }
        f .= f.next;
    }
    out.push('}');
}

fn reconcile_replication_controllers(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                                     now_ms: i64, corr: const kboot_ddd::CorrelationContext&) -> i64 {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT namespace, name, body_json, version FROM k3s_generic_docs WHERE gvk_key='v1/replicationcontrollers'");
    if kboot_ddd::is_err(err) { return 0; }
    var ns_list: u8[..63][>..] = [];
    var nm_list: u8[..63][>..] = [];
    var bodies: u8[>..] = [];
    var starts: i64[>..] = [];
    var ends: i64[>..] = [];
    var vers: i64[>..] = [];
    var rns: u8[>..] = []; var rnm: u8[>..] = []; var rdoc: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        rns.clear(); rnm.clear(); rdoc.clear();
        let _ = kboot_orm::sqlite_col_text(stmt, 0, rns);
        let _ = kboot_orm::sqlite_col_text(stmt, 1, rnm);
        let _ = kboot_orm::sqlite_col_text(stmt, 2, rdoc);
        let rv = kboot_orm::sqlite_col_int(stmt, 3);
        ns_list.push(kboot_ddd::clip(rns[..], 63));
        nm_list.push(kboot_ddd::clip(rnm[..], 63));
        starts.push(bodies.len);
        bodies.append(rdoc[..]);
        ends.push(bodies.len);
        vers.push(rv);
    }
    kboot_orm::sqlite_finalize(stmt);
    var ops: i64 = 0;
    for i in ns_list.len {
        let rc_ns = ns_list[i][..];
        let rc_nm = nm_list[i][..];
        let doc = bodies[starts[i]..ends[i]];
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(doc, nodes, buf);
        if perr.len > 0 || !root { continue; }
        let meta = json::member(root, "metadata");
        let rc_uid = pod_wire::field(meta, "uid");
        let del_ts = pod_wire::field(meta, "deletionTimestamp");
        if del_ts.len > 0 && rc_uid.len > 0 {
            var dp_pods: workload_ctx::PodAggregate[>..] = [];
            let _ = apiserver_service::qry_list_pods(db, rc_ns, dp_pods);
            var rem_owned: i64 = 0;
            for j in dp_pods.len {
                if dp_pods[j].owner_uid[..] == rc_uid {
                    rem_owned += 1;
                    if dp_pods[j].deletion_timestamp_ms == 0 {
                        var dout = workload_ctx::PodAggregate { .. };
                        let _ = apiserver_service::cmd_delete_pod(db, hub, rc_ns, dp_pods[j].name[..], now_ms, corr, dout, "", "");
                        ops += 1;
                    }
                }
            }
            if rem_owned == 0 {
                var rc_del_out: u8[>..] = [];
                if !kboot_ddd::is_err(generic_store::cmd_delete(db, "v1/replicationcontrollers", "ReplicationController", rc_ns, rc_nm, rc_del_out)) {
                    ops += 1;
                }
            }
            continue;
        }
        let spec = json::member(root, "spec");
        let tmpl = json::member(spec, "template");
        let tspec = json::member(tmpl, "spec");
        let tmeta = json::member(tmpl, "metadata");
        if !tspec { continue; }
        let rep_n = json::member(spec, "replicas");
        var desired: i64 = 1;
        if rep_n {
            let rv, ok = json::as_i64(rep_n);
            if ok && rv >= 0 { desired = rv; }
        }
        let sel = json::member(spec, "selector");
        var sk: u8[..63] = ""; var sv: u8[..63] = "";
        if sel {
            var sf .= sel.first;
            if sf {
                let v, ok = json::as_string(sf);
                if ok && sf.key.len > 0 { sk = kboot_ddd::clip(sf.key, 63); sv = kboot_ddd::clip(v, 63); }
            }
        }
        var tlabels: u8[>..] = [];
        let tlbl_n = json::member(tmeta, "labels");
        if tlbl_n { generic_store::write_json(tlbl_n, tlabels, 0); } else { tlabels.append("{}"); }
        if sk.len == 0 && tlbl_n {
            var tf .= tlbl_n.first;
            if tf {
                let v, ok = json::as_string(tf);
                if ok { sk = kboot_ddd::clip(tf.key, 63); sv = kboot_ddd::clip(v, 63); }
            }
        }
        var pods: workload_ctx::PodAggregate[>..] = [];
        if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, rc_ns, pods)) { continue; }
        var cur: i64 = 0; var rdy: i64 = 0;
        var owned_idxs: i64[>..] = [];
        for j in pods.len {
            if pods[j].deletion_timestamp_ms > 0 { continue; }
            let lbl_ok = if sel && sel.first { selector_map_matches(pods[j].labels_json[..], sel) }
                         else { sk.len > 0 && label_matches(pods[j].labels_json[..], sk[..], sv[..]) };
            var is_ctrl_owner = pods[j].owner_uid[..] == rc_uid;
            if is_ctrl_owner && pods[j].extra.len > 2 && find(pods[j].extra[..], "\"_ownerRefs\"") >= 0 {
                is_ctrl_owner = false;
                var on_c: json::Node[>..] = []; var ob_c: u8[>..] = [];
                let or_c, oe_c = json::parse(pods[j].extra[..], on_c, ob_c);
                let orefs_c = if oe_c.len == 0 && or_c { json::member(or_c, "_ownerRefs") } else { null };
                if orefs_c && orefs_c.first {
                    var ri_c .= orefs_c.first;
                    while ri_c {
                        let c_v, c_ok = json::as_bool(json::member(ri_c, "controller"));
                        if pod_wire::field(ri_c, "uid") == rc_uid && c_ok && c_v { is_ctrl_owner = true; break; }
                        ri_c .= ri_c.next;
                    }
                }
            }
            if is_ctrl_owner && !lbl_ok && sk.len > 0 {
                let rrv, _ = schema::next_rv(db);
                var cleaned_ex: u8[>..] = [];
                strip_owner_refs_from_extra(pods[j].extra[..], cleaned_ex);
                let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET owner_uid='', template_extra=?, rv=?, version=version+1 WHERE id=?");
                if !kboot_ddd::is_err(uerr) {
                    let _ = kboot_orm::sqlite_bind_text(up, 1, cleaned_ex[..]);
                    let _ = kboot_orm::sqlite_bind_int(up, 2, rrv);
                    let _ = kboot_orm::sqlite_bind_text(up, 3, pods[j].meta.id[..]);
                    let _ = kboot_orm::sqlite_step(up);
                    kboot_orm::sqlite_finalize(up);
                    let _ = kboot_realtime::hub_publish(hub, "pods", "MODIFIED", "{}");
                    ops += 1;
                }
                continue;
            }
            if pods[j].owner_uid.len > 0 && !is_ctrl_owner { continue; }
            if pods[j].owner_uid.len == 0 && lbl_ok && rc_uid.len > 0 {
                let arv, _ = schema::next_rv(db);
                let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET owner_uid=?, rv=?, version=version+1 WHERE id=? AND owner_uid=''");
                if !kboot_ddd::is_err(uerr) {
                    let _ = kboot_orm::sqlite_bind_text(up, 1, rc_uid);
                    let _ = kboot_orm::sqlite_bind_int(up, 2, arv);
                    let _ = kboot_orm::sqlite_bind_text(up, 3, pods[j].meta.id[..]);
                    let _ = kboot_orm::sqlite_step(up);
                    kboot_orm::sqlite_finalize(up);
                    let _ = kboot_realtime::hub_publish(hub, "pods", "MODIFIED", "{}");
                    ops += 1;
                }
            }
            let matched = (rc_uid.len > 0 && is_ctrl_owner) || (pods[j].owner_uid.len == 0 && lbl_ok);
            if matched {
                cur += 1;
                owned_idxs.push(j);
                if pods[j].phase[..] == "Running" { rdy += 1; }
            }
        }
        var rc_fail_msg: u8[>..] = [];
        if cur < desired {
            var c = pod_wire::Container { .. };
            if pod_wire::container(tspec, c, false) {
                var to_add = desired - cur;
                if to_add > 20 { to_add = 20; }
                for _ in to_add {
                    var rc_ex = c.extra;
                    let lr_rc = enterprise_service::apply_limit_range_defaults(db, rc_ns, rc_ex);
                    let qerr = if kboot_ddd::is_err(lr_rc) { lr_rc } else { enterprise_service::check_namespace_quota(db, rc_ns, "pods", rc_ex[..]) };
                    if kboot_ddd::is_err(qerr) {
                        rc_fail_msg.append(qerr.message[..]);
                        enterprise_service::emit_k8s_event(db, rc_ns, "ReplicationController", rc_nm, "FailedCreate", qerr.message[..], "Warning");
                        break;
                    }
                    c.extra = rc_ex;
                    var pname: u8[>..] = [];
                    var pfx = rc_nm;
                    if pfx.len > 55 { pfx = pfx[..55]; }
                    pname.append(pfx); pname.push('-');
                    generic_store::gen_suffix(pname);
                    var created = workload_ctx::PodAggregate { .. };
                    let tctrs = json::member(tspec, "containers");
                    let cname_raw = if tctrs && tctrs.first { pod_wire::field(tctrs.first, "name") } else { "" };
                    let cname: const u8[:] = if cname_raw.len > 0 && cluster_ctx::dns_label_valid(cname_raw) { cname_raw } else { "main" };
                    let perr2 = apiserver_service::cmd_create_pod_ext(
                        db, hub, rc_ns, pname[..], c.image[..], c.command[..], c.args[..],
                        c.env[..], tlabels[..], c.cm[..], c.secret[..], c.port, c.host, "Always",
                        rc_uid, "", "", "", "", "", c.security, corr, created,
                        c.extra[..], "{}", "", 0, cname,
                    );
                    if !kboot_ddd::is_err(perr2) { cur += 1; ops += 1; }
                    else { rc_fail_msg.append(perr2.message[..]); break; }
                }
            } else {
                rc_fail_msg.append("invalid pod template");
            }
        } else if cur > desired {
            var to_del = cur - desired;
            for k in owned_idxs.len {
                if to_del <= 0 { break; }
                let p = pods[owned_idxs[k]];
                var dout = workload_ctx::PodAggregate { .. };
                if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, rc_ns, p.name[..], now_ms, corr, dout, "", "")) {
                    cur -= 1; to_del -= 1; ops += 1;
                }
            }
        }
        let st_n = json::member(root, "status");
        let prev_rep, _ = json::as_i64(json::member(st_n, "replicas"));
        let prev_rdy, _ = json::as_i64(json::member(st_n, "readyReplicas"));
        let prev_gen, _ = json::as_i64(json::member(st_n, "observedGeneration"));
        let had_fail_cond = find(doc, "\"ReplicaFailure\"") >= 0;
        let cond_changed = (rc_fail_msg.len > 0 && !had_fail_cond) || (rc_fail_msg.len == 0 && had_fail_cond);
        if !st_n || prev_rep != cur || prev_rdy != rdy || prev_gen != vers[i] || cond_changed {
            var spatch: u8[>..] = [];
            format(spatch, "{\"status\":{\"replicas\":", cur, ",\"fullyLabeledReplicas\":", cur,
                   ",\"readyReplicas\":", rdy, ",\"availableReplicas\":", rdy, ",\"observedGeneration\":", vers[i]);
            if rc_fail_msg.len > 0 {
                spatch.append(",\"conditions\":[{\"type\":\"ReplicaFailure\",\"status\":\"True\",\"reason\":\"FailedCreate\",\"message\":");
                json::format_string(spatch, rc_fail_msg[..]);
                spatch.append("}]");
            } else if had_fail_cond {
                spatch.append(",\"conditions\":[]");
            }
            spatch.append("}}");
            var uout: u8[>..] = [];
            let _ = generic_store::cmd_update(db, "v1/replicationcontrollers", "v1", "ReplicationController", rc_ns, rc_nm, spatch[..], true, uout);
        }
    }
    return ops;
}

fn reconcile_replicasets(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                         now_ms: i64, corr: const kboot_ddd::CorrelationContext&) -> i64 {
    let stmt, err = kboot_orm::db_prepare(db, "SELECT namespace, name, body_json, version FROM k3s_generic_docs WHERE gvk_key='apps/v1/replicasets'");
    if kboot_ddd::is_err(err) { return 0; }
    var ns_list: u8[..63][>..] = [];
    var nm_list: u8[..253][>..] = [];
    var bodies: u8[>..] = [];
    var starts: i64[>..] = [];
    var ends: i64[>..] = [];
    var vers: i64[>..] = [];
    var rns: u8[>..] = []; var rnm: u8[>..] = []; var rdoc: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        rns.clear(); rnm.clear(); rdoc.clear();
        let _ = kboot_orm::sqlite_col_text(stmt, 0, rns);
        let _ = kboot_orm::sqlite_col_text(stmt, 1, rnm);
        let _ = kboot_orm::sqlite_col_text(stmt, 2, rdoc);
        let rv = kboot_orm::sqlite_col_int(stmt, 3);
        ns_list.push(kboot_ddd::clip(rns[..], 63));
        nm_list.push(kboot_ddd::clip(rnm[..], 253));
        starts.push(bodies.len);
        bodies.append(rdoc[..]);
        ends.push(bodies.len);
        vers.push(rv);
    }
    kboot_orm::sqlite_finalize(stmt);
    var ops: i64 = 0;
    for i in ns_list.len {
        let rs_ns = ns_list[i][..];
        let rs_nm = nm_list[i][..];
        let doc = bodies[starts[i]..ends[i]];
        // Deployment-owned ReplicaSets have pods managed by reconcile_deployments,
        // but we still keep their .status.{replicas,readyReplicas,availableReplicas} live.
        let dep_owned = find(doc, "\"kind\":\"Deployment\"") >= 0;
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(doc, nodes, buf);
        if perr.len > 0 || !root { continue; }
        let meta = json::member(root, "metadata");
        let rs_uid = pod_wire::field(meta, "uid");
        let rs_del_ts = pod_wire::field(meta, "deletionTimestamp");
        let rs_hash_top = pod_wire::field(json::member(meta, "labels"), "pod-template-hash");
        if rs_del_ts.len > 0 {
            // Terminating ReplicaSet (e.g. Foreground deletion): never adopt/recreate pods; delete remaining dependents and clear foregroundDeletion finalizer.
            var pods_d: workload_ctx::PodAggregate[>..] = [];
            if !kboot_ddd::is_err(apiserver_service::qry_list_pods(db, rs_ns, pods_d)) {
                var rem_owned: i64 = 0;
                for j in pods_d.len {
                    if rs_uid.len > 0 && pods_d[j].owner_uid[..] == rs_uid {
                        rem_owned += 1;
                        if pods_d[j].deletion_timestamp_ms == 0 {
                            var dout = workload_ctx::PodAggregate { .. };
                            let _ = apiserver_service::cmd_delete_pod(db, hub, rs_ns, pods_d[j].name[..], now_ms, corr, dout, "", "");
                            ops += 1;
                        }
                    }
                }
                if rem_owned == 0 {
                    let fins = json::member(meta, "finalizers");
                    if fins && fins.first {
                        var keep_f: u8[>..] = [];
                        keep_f.append("{\"metadata\":{\"finalizers\":[");
                        var kf_cnt: i64 = 0;
                        var saw_fg = false;
                        var fi .= fins.first;
                        while fi {
                            let fs, fok = json::as_string(fi);
                            if fok {
                                if fs == "foregroundDeletion" { saw_fg = true; }
                                else {
                                    if kf_cnt > 0 { keep_f.push(','); }
                                    json::format_string(keep_f, fs);
                                    kf_cnt += 1;
                                }
                            }
                            fi .= fi.next;
                        }
                        keep_f.append("]}}");
                        if saw_fg {
                            var fout: u8[>..] = [];
                            let _ = generic_store::cmd_update(db, "apps/v1/replicasets", "apps/v1", "ReplicaSet", rs_ns, rs_nm, keep_f[..], true, fout);
                            ops += 1;
                        }
                    }
                }
            }
            continue;
        }
        let spec = json::member(root, "spec");
        let tmpl = json::member(spec, "template");
        let tspec = json::member(tmpl, "spec");
        let tmeta = json::member(tmpl, "metadata");
        if !tspec { continue; }
        let rep_n = json::member(spec, "replicas");
        var desired: i64 = 1;
        if rep_n {
            let rv, ok = json::as_i64(rep_n);
            if ok && rv >= 0 { desired = rv; }
        }
        let ml = json::member(json::member(spec, "selector"), "matchLabels");
        var sk: u8[..63] = ""; var sv: u8[..63] = "";
        if ml {
            var sf .= ml.first;
            if sf {
                let v, ok = json::as_string(sf);
                if ok && sf.key.len > 0 { sk = kboot_ddd::clip(sf.key, 63); sv = kboot_ddd::clip(v, 63); }
            }
        }
        var tlabels: u8[>..] = [];
        let tlbl_n = json::member(tmeta, "labels");
        if tlbl_n { generic_store::write_json(tlbl_n, tlabels, 0); } else { tlabels.append("{}"); }
        var pods: workload_ctx::PodAggregate[>..] = [];
        if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, rs_ns, pods)) { continue; }
        var cur: i64 = 0; var rdy: i64 = 0;
        var owned_idxs: i64[>..] = [];
        for j in pods.len {
            if pods[j].deletion_timestamp_ms > 0 { continue; }
            let lbl_ok = if ml && ml.first { selector_map_matches(pods[j].labels_json[..], ml) }
                         else { sk.len > 0 && label_matches(pods[j].labels_json[..], sk[..], sv[..]) };
            if !dep_owned && pods[j].owner_uid[..] == rs_uid && !lbl_ok && sk.len > 0 {
                // Release pod whose labels no longer match selector
                let rrv, _ = schema::next_rv(db);
                var cleaned_ex: u8[>..] = [];
                strip_owner_refs_from_extra(pods[j].extra[..], cleaned_ex);
                let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET owner_uid='', template_extra=?, rv=?, version=version+1 WHERE id=?");
                if !kboot_ddd::is_err(uerr) {
                    let _ = kboot_orm::sqlite_bind_text(up, 1, cleaned_ex[..]);
                    let _ = kboot_orm::sqlite_bind_int(up, 2, rrv);
                    let _ = kboot_orm::sqlite_bind_text(up, 3, pods[j].meta.id[..]);
                    let _ = kboot_orm::sqlite_step(up);
                    kboot_orm::sqlite_finalize(up);
                    let _ = kboot_realtime::hub_publish(hub, "pods", "MODIFIED", "{}");
                    ops += 1;
                }
                continue;
            }
            if !dep_owned && pods[j].owner_uid.len > 0 && pods[j].owner_uid[..] != rs_uid { continue; }
            if !dep_owned && pods[j].owner_uid.len == 0 && lbl_ok && rs_uid.len > 0 {
                // Adopt orphan pod whose labels match selector
                let arv, _ = schema::next_rv(db);
                let up, uerr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET owner_uid=?, rv=?, version=version+1 WHERE id=? AND owner_uid=''");
                if !kboot_ddd::is_err(uerr) {
                    let _ = kboot_orm::sqlite_bind_text(up, 1, rs_uid);
                    let _ = kboot_orm::sqlite_bind_int(up, 2, arv);
                    let _ = kboot_orm::sqlite_bind_text(up, 3, pods[j].meta.id[..]);
                    let _ = kboot_orm::sqlite_step(up);
                    kboot_orm::sqlite_finalize(up);
                    let _ = kboot_realtime::hub_publish(hub, "pods", "MODIFIED", "{}");
                    ops += 1;
                }
            }
            let matched = if dep_owned {
                (rs_uid.len > 0 && pods[j].owner_uid[..] == rs_uid) ||
                (rs_hash_top.len > 0 && pods[j].template_hash[..] == rs_hash_top && lbl_ok)
            } else {
                (rs_uid.len > 0 && pods[j].owner_uid[..] == rs_uid) || (pods[j].owner_uid.len == 0 && lbl_ok)
            };
            if matched {
                cur += 1;
                owned_idxs.push(j);
                if pods[j].phase[..] == "Running" && pods[j].ready != 0 { rdy += 1; }
            }
        }
        if !dep_owned && cur < desired {
            var c = pod_wire::Container { .. };
            if pod_wire::container(tspec, c, false) {
                var to_add = desired - cur;
                if to_add > 20 { to_add = 20; }
                for _ in to_add {
                    var rs_ex = c.extra;
                    let lr_rs = enterprise_service::apply_limit_range_defaults(db, rs_ns, rs_ex);
                    let q_rs = if kboot_ddd::is_err(lr_rs) { lr_rs } else { enterprise_service::check_namespace_quota(db, rs_ns, "pods", rs_ex[..]) };
                    if kboot_ddd::is_err(q_rs) {
                        enterprise_service::emit_k8s_event(db, rs_ns, "ReplicaSet", rs_nm, "FailedCreate", q_rs.message[..], "Warning");
                        break;
                    }
                    var pname: u8[>..] = [];
                    var pfx = rs_nm;
                    if pfx.len > 55 { pfx = pfx[..55]; }
                    pname.append(pfx); pname.push('-');
                    generic_store::gen_suffix(pname);
                    var created = workload_ctx::PodAggregate { .. };
                    let tctrs = json::member(tspec, "containers");
                    let cname_raw = if tctrs && tctrs.first { pod_wire::field(tctrs.first, "name") } else { "" };
                    let cname: const u8[:] = if cname_raw.len > 0 && cluster_ctx::dns_label_valid(cname_raw) { cname_raw } else { "main" };
                    let perr2 = apiserver_service::cmd_create_pod_ext(
                        db, hub, rs_ns, pname[..], c.image[..], c.command[..], c.args[..],
                        c.env[..], tlabels[..], c.cm[..], c.secret[..], c.port, c.host, "Always",
                        rs_uid, "", "", "", "", "", c.security, corr, created,
                        rs_ex[..], "{}", "", 0, cname,
                    );
                    if !kboot_ddd::is_err(perr2) { cur += 1; ops += 1; }
                }
            }
        } else if !dep_owned && cur > desired {
            var to_del = cur - desired;
            for k in owned_idxs.len {
                if to_del <= 0 { break; }
                let p = pods[owned_idxs[k]];
                var dout = workload_ctx::PodAggregate { .. };
                if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, rs_ns, p.name[..], now_ms, corr, dout, "", "")) {
                    cur -= 1; to_del -= 1; ops += 1;
                }
            }
        }
        var sync_old_spec = false;
        if dep_owned {
            let owns = json::member(meta, "ownerReferences");
            let o0 = if owns { owns.first } else { null };
            let dep_nm = if o0 { pod_wire::field(o0, "name") } else { "" };
            let rs_hash = pod_wire::field(json::member(meta, "labels"), "pod-template-hash");
            if dep_nm.len > 0 {
                var odep = workload_ctx::DeploymentAggregate { .. };
                let dfound, _ = apiserver_service::qry_get_deployment(db, rs_ns, dep_nm, odep);
                let is_old_rs = dfound && (rs_hash.len == 0 || rs_hash != odep.template_hash[..]);
                if is_old_rs && odep.ready_replicas >= odep.replicas && (cur > 0 || desired > 0) {
                    // Scale down adopted/old ReplicaSet once Deployment's active revision is ready
                    for k in owned_idxs.len {
                        let vp = pods[owned_idxs[k]];
                        if vp.owner_uid[..] == rs_uid || (vp.owner_uid[..] == odep.meta.id[..] && vp.template_hash[..] != odep.template_hash[..]) {
                            var dout = workload_ctx::PodAggregate { .. };
                            if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, rs_ns, vp.name[..], now_ms, corr, dout, "", "")) {
                                if cur > 0 { cur -= 1; }
                                if rdy > 0 { rdy -= 1; }
                                ops += 1;
                            }
                        }
                    }
                    cur = 0; rdy = 0;
                    sync_old_spec = true;
                } else if dfound && cur != desired && (is_old_rs || (cur > 0 && odep.ready_replicas < odep.replicas)) {
                    sync_old_spec = true;
                }
            }
        }
        let st_n = json::member(root, "status");
        let prev_rep, _ = json::as_i64(json::member(st_n, "replicas"));
        let prev_rdy, _ = json::as_i64(json::member(st_n, "readyReplicas"));
        let prev_gen, _ = json::as_i64(json::member(st_n, "observedGeneration"));
        if !st_n || prev_rep != cur || prev_rdy != rdy || prev_gen != vers[i] || sync_old_spec {
            var spatch: u8[>..] = [];
            spatch.push('{');
            if sync_old_spec {
                format(spatch, "\"spec\":{\"replicas\":", cur, "},");
            }
            format(spatch, "\"status\":{\"replicas\":", cur, ",\"fullyLabeledReplicas\":", cur,
                   ",\"readyReplicas\":", rdy, ",\"availableReplicas\":", rdy, ",\"observedGeneration\":", vers[i], "}}");
            var uout: u8[>..] = [];
            let _ = generic_store::cmd_update(db, "apps/v1/replicasets", "apps/v1", "ReplicaSet", rs_ns, rs_nm, spatch[..], true, uout);
        }
    }
    // Enforce Deployment spec.revisionHistoryLimit: prune oldest 0-replica old ReplicaSets beyond limit
    {
        var deps_h: workload_ctx::DeploymentAggregate[>..] = [];
        if !kboot_ddd::is_err(apiserver_service::qry_list_deployments(db, "", deps_h)) {
            for di in deps_h.len {
                let d = deps_h[di];
                if find(d.extra[..], "\"revisionHistoryLimit\":") < 0 { continue; }
                var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
                let dr, de = json::parse(d.extra[..], dn, dbuf);
                if de.len > 0 || !dr { continue; }
                let rhl, rok = json::as_i64(json::member(dr, "revisionHistoryLimit"));
                if !rok || rhl < 0 { continue; }
                var old_names: u8[..253][>..] = [];
                var old_revs: i64[>..] = [];
                for ri in ns_list.len {
                    if ns_list[ri][..] != d.ns[..] { continue; }
                    let rdoc = bodies[starts[ri]..ends[ri]];
                    if find(rdoc, d.meta.id[..]) < 0 { continue; }
                    var rn: json::Node[>..] = []; var rb: u8[>..] = [];
                    let rr, re = json::parse(rdoc, rn, rb);
                    if re.len > 0 || !rr { continue; }
                    let rmeta = json::member(rr, "metadata");
                    let rhash = pod_wire::field(json::member(rmeta, "labels"), "pod-template-hash");
                    if rhash.len > 0 && rhash == d.template_hash[..] { continue; }
                    let rrep, rrok = json::as_i64(json::member(json::member(rr, "spec"), "replicas"));
                    let srep, srok = json::as_i64(json::member(json::member(rr, "status"), "replicas"));
                    if (rrok && rrep > 0) || (srok && srep > 0) { continue; }
                    let rev_s = pod_wire::field(json::member(rmeta, "annotations"), "deployment.kubernetes.io/revision");
                    let rv_n, _ = parse_int(rev_s);
                    old_names.push(nm_list[ri]);
                    old_revs.push(rv_n);
                }
                if old_names.len > rhl {
                    var to_prune = old_names.len - rhl;
                    var deleted_mask: bool[>..] = [];
                    deleted_mask.resize(old_names.len, false);
                    for _ in to_prune {
                        var min_idx: i64 = -1;
                        var min_rev: i64 = 9223372036854775807;
                        for oi in old_names.len {
                            if !deleted_mask[oi] && old_revs[oi] < min_rev {
                                min_rev = old_revs[oi];
                                min_idx = oi;
                            }
                        }
                        if min_idx < 0 { break; }
                        deleted_mask[min_idx] = true;
                        var dout: u8[>..] = [];
                        let _ = generic_store::cmd_delete(db, "apps/v1/replicasets", "ReplicaSet", d.ns[..], old_names[min_idx][..], dout);
                        ops += 1;
                    }
                }
            }
        }
    }
    return ops;
}

fn reconcile_kube_root_ca(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                          corr: const kboot_ddd::CorrelationContext&) -> i64 {
    var def_cm = config_ctx::ConfigMapAggregate { .. };
    var has_def, _ = apiserver_service::qry_get_configmap(db, "kube-system", "kube-root-ca.crt", def_cm);
    if !has_def || def_cm.data_json.len < 2 {
        has_def, _ = apiserver_service::qry_get_configmap(db, "default", "kube-root-ca.crt", def_cm);
    }
    if !has_def || def_cm.data_json.len < 2 { return 0; }
    var nss: cluster_ctx::NamespaceAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_namespaces(db, nss)) { return 0; }
    var ops: i64 = 0;
    for i in nss.len {
        if nss[i].phase[..] != "Active" { continue; }
        var cur = config_ctx::ConfigMapAggregate { .. };
        let found, _ = apiserver_service::qry_get_configmap(db, nss[i].name[..], "kube-root-ca.crt", cur);
        if !found {
            var created = config_ctx::ConfigMapAggregate { .. };
            if !kboot_ddd::is_err(apiserver_service::cmd_write_configmap(db, hub, nss[i].name[..], "kube-root-ca.crt", def_cm.data_json[..], false, corr, created, false)) {
                ops += 1;
            }
        } else if cur.data_json[..] != def_cm.data_json[..] {
            if !kboot_ddd::is_err(apiserver_service::cmd_write_configmap(db, hub, nss[i].name[..], "kube-root-ca.crt", def_cm.data_json[..], true, corr, cur, true)) {
                ops += 1;
            }
        }
    }
    return ops;
}

fn reconcile_active_deadlines(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&, now_ms: i64) -> i64 {
    var pods: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "", pods)) { return 0; }
    var ops: i64 = 0;
    for i in pods.len {
        if pods[i].phase[..] != "Running" || pods[i].deletion_timestamp_ms > 0 { continue; }
        if pods[i].extra.len <= 2 || find(pods[i].extra[..], "\"activeDeadlineSeconds\"") < 0 { continue; }
        var en: json::Node[>..] = []; var eb: u8[>..] = [];
        let er, epe = json::parse(pods[i].extra[..], en, eb);
        if epe.len > 0 || !er { continue; }
        let ads_n = json::member(er, "activeDeadlineSeconds");
        if !ads_n { continue; }
        let ads, aok = json::as_i64(ads_n);
        if !aok || ads < 0 { continue; }
        if now_ms - pods[i].meta.created_at_ms >= ads * 1000 {
            let rv, _ = schema::next_rv(db);
            let st, serr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET phase='Failed', ready=0, message='Pod was active on the node longer than the specified deadline', rv=?, version=version+1, updated_at_ms=? WHERE id=?");
            if !kboot_ddd::is_err(serr) {
                let _ = kboot_orm::sqlite_bind_int(st, 1, rv);
                let _ = kboot_orm::sqlite_bind_int(st, 2, now_ms);
                let _ = kboot_orm::sqlite_bind_text(st, 3, pods[i].meta.id[..]);
                let _ = kboot_orm::sqlite_step(st);
                kboot_orm::sqlite_finalize(st);
                let _ = kboot_realtime::hub_publish(hub, "pods", "pod.deadline", "{}");
                ops += 1;
            }
        }
    }
    return ops;
}

fn reconcile_terminating_namespaces(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                                    now_ms: i64, corr: const kboot_ddd::CorrelationContext&) -> i64 {
    var nss: cluster_ctx::NamespaceAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_namespaces(db, nss)) { return 0; }
    var ops: i64 = 0;
    for i in nss.len {
        if nss[i].phase[..] != "Terminating" { continue; }
        let nm = nss[i].name[..];
        var pods: workload_ctx::PodAggregate[>..] = [];
        let _ = apiserver_service::qry_list_pods(db, nm, pods);
        if pods.len > 0 {
            for pi in pods.len {
                if pods[pi].deletion_timestamp_ms == 0 {
                    var dummy = workload_ctx::PodAggregate { .. };
                    let _ = apiserver_service::cmd_delete_pod(db, hub, nm, pods[pi].name[..], now_ms, corr, dummy, "", "");
                    ops += 1;
                }
            }
            continue;
        }
        // Pods are all gone -> attempt finalize and delete the namespace (blocked if finalized children remain).
        if !kboot_ddd::is_err(apiserver_service::cmd_delete_namespace(db, hub, nm, corr, "", "")) {
            var nov_del: u8[>..] = [];
            let _ = generic_store::cmd_delete(db, "core/v1/namespaces_ov", "Namespace", "", nm, nov_del);
            ops += 1;
        }
    }
    return ops;
}

fn reconcile_pdbs(db: const kboot_orm::Db&, now_ms: i64) -> i64 {
    let stmt, perr = kboot_orm::db_prepare(db, "SELECT namespace, name, body_json, updated_at_ms FROM k3s_generic_docs WHERE gvk_key='_internal/pdb-ov'");
    if kboot_ddd::is_err(perr) { return 0; }
    var ns_list: u8[..63][>..] = [];
    var nm_list: u8[..127][>..] = [];
    var doc_list: u8[..4095][>..] = [];
    var body_b: u8[>..] = [];
    var ns_b: u8[>..] = [];
    var nm_b: u8[>..] = [];
    while kboot_orm::sqlite_step(stmt) == kboot_orm::SQLITE_ROW {
        let upd = kboot_orm::sqlite_col_int(stmt, 3);
        body_b.clear();
        kboot_orm::sqlite_col_text(stmt, 2, body_b);
        if now_ms - upd >= 1500 && find(body_b[..], "\"status\"") >= 0 {
            ns_b.clear(); kboot_orm::sqlite_col_text(stmt, 0, ns_b);
            nm_b.clear(); kboot_orm::sqlite_col_text(stmt, 1, nm_b);
            ns_list.push(kboot_ddd::clip(ns_b[..], 63));
            nm_list.push(kboot_ddd::clip(nm_b[..], 127));
            doc_list.push(kboot_ddd::clip(body_b[..], 4095));
        }
    }
    kboot_orm::sqlite_finalize(stmt);
    var ops: i64 = 0;
    for i in ns_list.len {
        var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
        var sn: json::Node[>..] = []; var sbuf: u8[>..] = [];
        let dr, de = json::parse(doc_list[i][..], dn, dbuf);
        let sr, se = json::parse("{\"status\":null}", sn, sbuf);
        if de.len == 0 && se.len == 0 && dr && sr {
            var cleaned: u8[>..] = [];
            generic_store::merge_json_nodes(dr, sr, cleaned, 0);
            var out_ov: u8[>..] = [];
            if !kboot_ddd::is_err(generic_store::cmd_update(db, "_internal/pdb-ov", "policy/v1", "PodDisruptionBudget", ns_list[i][..], nm_list[i][..], cleaned[..], false, out_ov)) {
                ops += 1;
            }
        }
    }
    return ops;
}

fn gc_owner_uid_exists(db: const kboot_orm::Db&, uid: const u8[:]) -> bool {
    let tables: const u8[:][12] = [
        "SELECT 1 FROM k3s_generic_docs WHERE id=? LIMIT 1",
        "SELECT 1 FROM k3s_deployments WHERE id=? LIMIT 1",
        "SELECT 1 FROM k3s_pods WHERE id=? LIMIT 1",
        "SELECT 1 FROM k3s_daemonsets WHERE id=? LIMIT 1",
        "SELECT 1 FROM k3s_statefulsets WHERE id=? LIMIT 1",
        "SELECT 1 FROM k3s_jobs WHERE id=? LIMIT 1",
        "SELECT 1 FROM k3s_cronjobs WHERE id=? LIMIT 1",
        "SELECT 1 FROM k3s_configmaps WHERE id=? LIMIT 1",
        "SELECT 1 FROM k3s_secrets WHERE id=? LIMIT 1",
        "SELECT 1 FROM k3s_services WHERE id=? LIMIT 1",
        "SELECT 1 FROM k3s_custom_objects WHERE id=? LIMIT 1",
        "SELECT 1 FROM k3s_pvcs WHERE id=? LIMIT 1",
    ];
    for ti in 12 {
        let st, err = kboot_orm::db_prepare(db, tables[ti]);
        if kboot_ddd::is_err(err) { continue; }
        let _ = kboot_orm::sqlite_bind_text(st, 1, uid);
        let found = kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW;
        kboot_orm::sqlite_finalize(st);
        if found { return true; }
    }
    return false;
}

// Cross-GVK Garbage Collector: cascades deletion of orphaned k3s_generic_docs whose ownerReferences no longer exist.
fn reconcile_generic_gc(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&, now_ms: i64) -> i64 {
    let st, err = kboot_orm::db_prepare(db,
        "SELECT gvk_key, namespace, name, body_json FROM k3s_generic_docs WHERE gvk_key NOT LIKE '_internal/%' AND body_json LIKE '%ownerReferences%' LIMIT 256");
    if kboot_ddd::is_err(err) { return 0; }
    var gvks: u8[..127][>..] = [];
    var nss: u8[..63][>..] = [];
    var names: u8[..127][>..] = [];
    var bodies: u8[..4095][>..] = [];
    while kboot_orm::sqlite_step(st) == kboot_orm::SQLITE_ROW {
        var g: u8[>..] = []; var ns: u8[>..] = []; var nm: u8[>..] = []; var b: u8[>..] = [];
        kboot_orm::sqlite_col_text(st, 0, g);
        kboot_orm::sqlite_col_text(st, 1, ns);
        kboot_orm::sqlite_col_text(st, 2, nm);
        kboot_orm::sqlite_col_text(st, 3, b);
        if b.len > 2 && b.len <= 4095 {
            gvks.push(kboot_ddd::clip(g[..], 127));
            nss.push(kboot_ddd::clip(ns[..], 63));
            names.push(kboot_ddd::clip(nm[..], 127));
            bodies.push(kboot_ddd::clip(b[..], 4095));
        }
    }
    kboot_orm::sqlite_finalize(st);
    var ops: i64 = 0;
    for i in gvks.len {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, pe = json::parse(bodies[i][..], nodes, buf);
        if pe.len > 0 || !root { continue; }
        let meta = json::member(root, "metadata");
        let orefs = if meta { json::member(meta, "ownerReferences") } else { null };
        if !orefs || !orefs.first { continue; }
        // Skip objects already marked for deletion with finalizers still pending.
        if json::member(meta, "deletionTimestamp") != null && json::member(meta, "finalizers") != null { continue; }
        var any_owner_alive = false;
        var has_uid = false;
        var ore .= orefs.first;
        while ore {
            let uid_s, uok = json::as_string(json::member(ore, "uid"));
            if uok && uid_s.len > 0 {
                has_uid = true;
                if gc_owner_uid_exists(db, uid_s) {
                    any_owner_alive = true;
                    break;
                }
            }
            ore .= ore.next;
        }
        if has_uid && !any_owner_alive {
            // Self-cycle check: skip if object's own UID is in its ownerReferences.
            let self_uid, self_ok = json::as_string(json::member(meta, "uid"));
            var self_cycle = false;
            if self_ok && self_uid.len > 0 {
                var chk_o .= orefs.first;
                while chk_o {
                    let ou, ook = json::as_string(json::member(chk_o, "uid"));
                    if ook && ou == self_uid { self_cycle = true; break; }
                    chk_o .= chk_o.next;
                }
            }
            if !self_cycle {
                var del_out: u8[>..] = [];
                if !kboot_ddd::is_err(generic_store::cmd_delete(db, gvks[i][..], "Object", nss[i][..], names[i][..], del_out)) {
                    ops += 1;
                }
            }
        }
    }
    // Also sweep typed Pods whose `_ownerRefs` point to deleted owners (unified typed+generic GC with cycle guard).
    {
        let st_p, perr_p = kboot_orm::db_prepare(db,
            "SELECT id, namespace, name, owner_uid, template_extra FROM k3s_pods WHERE deletion_timestamp_ms=0 AND (owner_uid != '' OR template_extra LIKE '%\"_ownerRefs\"%') LIMIT 256");
        if !kboot_ddd::is_err(perr_p) {
            var del_ns: u8[..63][>..] = []; var del_nm: u8[..253][>..] = [];
            var pid_b: u8[>..] = []; var pns_b: u8[>..] = []; var pnm_b: u8[>..] = []; var pou_b: u8[>..] = []; var pex_b: u8[>..] = [];
            while kboot_orm::sqlite_step(st_p) == kboot_orm::SQLITE_ROW {
                pid_b.clear(); pns_b.clear(); pnm_b.clear(); pou_b.clear(); pex_b.clear();
                let _ = kboot_orm::sqlite_col_text(st_p, 0, pid_b);
                let _ = kboot_orm::sqlite_col_text(st_p, 1, pns_b);
                let _ = kboot_orm::sqlite_col_text(st_p, 2, pnm_b);
                let _ = kboot_orm::sqlite_col_text(st_p, 3, pou_b);
                let _ = kboot_orm::sqlite_col_text(st_p, 4, pex_b);
                var orphan = false;
                if pou_b.len > 0 && pou_b[..] != pid_b[..] && !gc_owner_uid_exists(db, pou_b[..]) {
                    orphan = true;
                }
                if orphan && find(pex_b[..], "\"_ownerRefs\":[") >= 0 {
                    var en: json::Node[>..] = []; var eb: u8[>..] = [];
                    let er, ee = json::parse(pex_b[..], en, eb);
                    let ors = if ee.len == 0 && er { json::member(er, "_ownerRefs") } else { null };
                    if ors && ors.first {
                        var oi .= ors.first;
                        while oi {
                            let ouid = pod_wire::field(oi, "uid");
                            if ouid.len > 0 && ouid != pid_b[..] && gc_owner_uid_exists(db, ouid) {
                                orphan = false; break;
                            }
                            oi .= oi.next;
                        }
                    }
                }
                if orphan {
                    del_ns.push(kboot_ddd::clip(pns_b[..], 63));
                    del_nm.push(kboot_ddd::clip(pnm_b[..], 253));
                }
            }
            kboot_orm::sqlite_finalize(st_p);
            let gc_corr = kboot_ddd::correlation_new("controller", "k3s-gc", "cluster");
            for di in del_ns.len {
                var dp = workload_ctx::PodAggregate { .. };
                if !kboot_ddd::is_err(apiserver_service::cmd_delete_pod(db, hub, del_ns[di][..], del_nm[di][..], now_ms, gc_corr, dp, "", "")) {
                    ops += 1;
                }
            }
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
    let n0 = reconcile_terminating_namespaces(db, hub, now_ms, corr);
    let n1 = reconcile_node_leases(db, hub, now_ms, corr);
    let n1d = reconcile_active_deadlines(db, hub, now_ms);
    let n3 = reconcile_deployments(db, hub, lock, now_ms, corr);
    let n4 = reconcile_daemonsets(db, hub, lock, now_ms, corr);
    let n4b = reconcile_statefulsets(db, hub, lock, now_ms, corr);
    let n4rc = reconcile_replication_controllers(db, hub, now_ms, corr);
    let n4rs = reconcile_replicasets(db, hub, now_ms, corr);
    let n4ca = reconcile_kube_root_ca(db, hub, corr);
    let n4c = reconcile_hpas(db, hub, lock, now_ms, corr);
    let n5 = reconcile_cronjobs(db, hub, lock, now_ms, corr);
    let n6 = reconcile_jobs(db, hub, lock, now_ms, corr);
    let n7 = reconcile_endpoints(db, now_ms);
    let n8 = reconcile_helmcharts(db, hub, now_ms, corr);
    let n9 = reconcile_pdbs(db, now_ms);
    let n2 = reconcile_pvcs(db, storage_dir, now_ms, corr);
    let n_gc = reconcile_generic_gc(db, hub, now_ms);
    let _, _ = kboot_orm::lock_release(db, lock);
    return n0 + n1 + n1d + n2 + n3 + n4 + n4b + n4rc + n4rs + n4ca + n4c + n5 + n6 + n7 + n8 + n9 + n_gc;
}

fn reconcile_controllers_once(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                              now_ms: i64) -> i64 {
    return reconcile_controllers_ext(db, hub, "/tmp/k3s-storage", now_ms);
}
