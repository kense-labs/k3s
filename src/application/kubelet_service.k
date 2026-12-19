// Application Layer: K3s Agent / Kubelet driving the krun Container Runtime
// Reconciles Scheduled -> Running or terminal, Running -> terminal, Terminating -> Finalizer Release -> Purge,
// and safe k3s_*-only Orphan Garbage Collection.

namespace kubelet_service;

import std;
import net;
import json;
import kboot_ddd;
import kboot_orm;
import kboot_realtime;
import src.domain.cluster_ctx;
import src.domain.config_ctx;
import src.domain.workload_ctx;
import src.domain.runtime_ctx;
import src.domain.enterprise_ctx;
import src.infrastructure.schema;
import src.infrastructure.cri_runtime;
import src.infrastructure.pod_wire;
import src.infrastructure.runtime_host;
import src.application.apiserver_service;
import src.application.enterprise_service;
import src.application.configmap_projection;

fn register_local_node(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                       hub: kboot_realtime::WakeHub&, node_name: const u8[:],
                       now_ms: i64) -> kboot_ddd::DomainError {
    var node = cluster_ctx::NodeAggregate { .. };
    return register_node_at(db,rt,hub,node_name,"127.0.0.1",now_ms,node);
}

fn register_node_at(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                    hub: kboot_realtime::WakeHub&, node_name: const u8[:],
                    ip: const u8[:], now_ms: i64, node: cluster_ctx::NodeAggregate&,
                    kubelet_port: i64 = 0, ip6: const u8[:] = "", req_pod_cidr: const u8[:] = "") -> kboot_ddd::DomainError {
    var rver: u8[>..] = [];
    if rt.socket_path.len > 0 {
        let _ = cri_runtime::version(rt, rver);
    }
    if rver.len == 0 { rver.append("krun://offline"); }
    let corr = kboot_ddd::correlation_new("kubelet", node_name, "cluster");
    return apiserver_service::cmd_register_or_renew_node(
        db, hub, node_name, ip, rver[..], runtime_host::architecture()[..], 60000, now_ms, corr, node, cri_runtime::ready(rt), "", kubelet_port, ip6, req_pod_cidr,
    );
}

fn prepare_pod_start(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&, pod: workload_ctx::PodAggregate&,
                     cm_env: u8[>..]&, sec_env: u8[>..]&, bind_host_path: u8[>..]&,
                     node: cluster_ctx::NodeAggregate&) -> bool {
    if pod.deletion_timestamp_ms > 0 || pod.phase[..] != "Scheduled" { return false; }
    if (pod.configmap_ref.len > 0 || pod.secret_ref.len > 0) &&
       !apiserver_service::qry_pod_environment(db,pod.ns[..],pod.name[..],pod.meta.id[..],
            pod.node_name[..],pod.meta.loaded_version,cm_env,sec_env,pod.node_uid[..]) { return false; }
    if pod.pvc_name.len > 0 {
        var pvc = enterprise_ctx::PvcAggregate { .. };
        let ok_pvc, perr_pvc = enterprise_service::qry_get_pvc(db, pod.ns[..], pod.pvc_name[..], pvc);
        if kboot_ddd::is_err(perr_pvc) || !ok_pvc || pvc.phase[..] != "Bound" || pvc.host_path.len == 0 {
            return false;
        }
        bind_host_path.append(pvc.host_path[..]);
    }
    let assigned, nerr = apiserver_service::qry_get_node(db,pod.node_name[..],node);
    if !assigned || kboot_ddd::is_err(nerr) || node.meta.id[..] != pod.node_uid[..] { return false; }
    return pod.extra.len == 0 || configmap_projection::project(db,rt.receipt_dir[..],pod,bind_host_path);
}

fn commit_pod_start(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                    hub: kboot_realtime::WakeHub&, pod: workload_ctx::PodAggregate&,
                    cid: const u8[:], state: const runtime_ctx::ContainerState&,
                    corr: const kboot_ddd::CorrelationContext&, recovered: bool = false) -> bool {
    var saved = workload_ctx::PodAggregate { .. };
    let phase,code,msg = runtime_ctx::observation(true,state,"",true);
    if phase.len == 0 { return false; }
    let err = apiserver_service::cmd_update_pod_status(db,hub,pod.ns[..],pod.name[..],phase,
        cid,if phase == "Running" { state.ip_address[..] } else { "" },code,msg,
        pod.meta.loaded_version,pod.meta.id[..],pod.node_name[..],saved,pod.node_uid[..],corr);
    if kboot_ddd::is_err(err) {
        // A recovered instance may already belong to a successful earlier write.
        if !recovered { let _ = cri_runtime::remove_sandbox(rt,state.sandbox_id[..]); }
        return false;
    }
    pod = saved;
    if phase == "Running" {
        enterprise_service::emit_k8s_event(db, pod.ns[..], "Pod", pod.name[..], "Started", str("Started container ", cid, " in krun")[..], "Normal");
    }
    return true;
}

fn resolve_pull_auth(db: const kboot_orm::Db&, pod: const workload_ctx::PodAggregate&, auth_pb: u8[>..]&) {
    if pod.extra.len < 20 || find(pod.extra[..], "\"imagePullSecrets\"") < 0 { return; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(pod.extra[..], nodes, buf);
    let arr = json::member(root, "imagePullSecrets");
    if perr.len > 0 || !arr { return; }
    var cur .= arr.first;
    while cur {
        let sname = pod_wire::field(cur, "name");
        if sname.len > 0 {
            var sec = config_ctx::SecretAggregate { .. };
            var plain: u8[>..] = [];
            let found, serr = apiserver_service::qry_get_secret_decrypted(db, pod.ns[..], sname, sec, plain);
            if !kboot_ddd::is_err(serr) && found && plain.len > 2 {
                var sn: json::Node[>..] = []; var sb: u8[>..] = [];
                let sroot, sperr = json::parse(plain[..], sn, sb);
                if sperr.len == 0 && sroot {
                    let dcfg = pod_wire::field(sroot, ".dockerconfigjson");
                    if dcfg.len > 2 && cri_runtime::encode_dockerconfig_auth(dcfg, pod.image[..], auth_pb) { return; }
                }
            }
        }
        cur .= cur.next;
    }
}

fn start_scheduled_pod(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                       hub: kboot_realtime::WakeHub&, pod: workload_ctx::PodAggregate&,
                       corr: const kboot_ddd::CorrelationContext&) -> bool {
    var cm_env: u8[>..] = []; var sec_env: u8[>..] = []; var bind_host_path: u8[>..] = [];
    var node = cluster_ctx::NodeAggregate { .. };
    if !prepare_pod_start(db,rt,pod,cm_env,sec_env,bind_host_path,node) { return false; }
    var sa_dir: u8[>..] = [];
    if rt.ca_cert_path.len > 0 && rt.jwt_secret.len > 0 && rt.receipt_dir.len > 0 {
        let _ = configmap_projection::project_sa(rt.receipt_dir[..], rt.ca_cert_path[..], rt.jwt_secret[..], pod, sa_dir);
    }
    var pull_auth: u8[>..] = [];
    resolve_pull_auth(db, pod, pull_auth);
    var cid: u8[>..] = []; var state = runtime_ctx::ContainerState { .. };
    if !cri_runtime::start_pod(rt,pod,cm_env[..],sec_env[..],bind_host_path[..],node.internal_ip[..],cid,state,sa_dir[..],pull_auth[..]) {
        return false;
    }
    return commit_pod_start(db,rt,hub,pod,cid[..],state,corr);
}

// Library entrypoint for pinned digest-only workloads with a read-only mount (e.g. KStack managed).
fn start_scheduled_pod_checked(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                       hub: kboot_realtime::WakeHub&, pod: workload_ctx::PodAggregate&,
                       corr: const kboot_ddd::CorrelationContext&,
                       verified_readonly_dir: const u8[:], rejected: bool&) -> bool {
    rejected = false;
    var cm_env: u8[>..] = []; var sec_env: u8[>..] = []; var bind_host_path: u8[>..] = [];
    var node = cluster_ctx::NodeAggregate { .. };
    if verified_readonly_dir.len > 0 {
        if pod.pvc_name.len > 0 || pod.mount_path.len == 0 || verified_readonly_dir[0] != 47 { return false; }
        bind_host_path.append(verified_readonly_dir);
    }
    if !prepare_pod_start(db,rt,pod,cm_env,sec_env,bind_host_path,node) { return false; }
    var cid: u8[>..] = []; var state = runtime_ctx::ContainerState { .. };
    let started = if verified_readonly_dir.len > 0 {
        cri_runtime::start_pinned_pod(rt,pod,cm_env[..],sec_env[..],bind_host_path[..],node.internal_ip[..],cid,state)
    } else {
        cri_runtime::start_pod(rt,pod,cm_env[..],sec_env[..],bind_host_path[..],node.internal_ip[..],cid,state)
    };
    if !started {
        rejected = state.image_rejected;
        return false;
    }
    return commit_pod_start(db,rt,hub,pod,cid[..],state,corr);
}

fn eval_probe(rt: const cri_runtime::RuntimeClient&, pod: const workload_ctx::PodAggregate&, probe: json::Node?) -> bool {
    guard probe else { return true; }
    let ts = json::member(probe, "tcpSocket");
    if ts {
        let p, ok = json::as_i64(json::member(ts, "port"));
        if !ok || p < 1 || p > 65535 { return false; }
        let fd = cri_runtime::dial_pod_tcp(rt, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..], pod.pod_ip[..], p as! i32, pod.node_uid[..]);
        if fd <= 0 { return false; }
        net::close(fd);
        return true;
    }
    let hg = json::member(probe, "httpGet");
    if hg {
        let p, ok = json::as_i64(json::member(hg, "port"));
        if !ok || p < 1 || p > 65535 { return false; }
        let raw_path = pod_wire::field(hg, "path");
        let path: const u8[:] = if raw_path.len > 0 { raw_path } else { "/" };
        let fd = cri_runtime::dial_pod_tcp(rt, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..], pod.pod_ip[..], p as! i32, pod.node_uid[..]);
        if fd <= 0 { return false; }
        defer net::close(fd);
        let _ = net::set_timeout(fd, 1500, 1500);
        var req: u8[>..] = [];
        format(req, "GET ", path, " HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        if !net::write_all(fd, req[..]) { return false; }
        var resp: u8[>..] = [];
        let n = net::read(fd, resp, 512);
        if n < 12 || !starts_with(resp[..], "HTTP/") { return false; }
        let sp = find(resp[..], " ");
        if sp < 0 || sp + 4 > resp.len { return false; }
        let code, cok = parse_int(resp[sp + 1..sp + 4]);
        return cok && code >= 200 && code < 400;
    }
    return true;
}

fn inspect_running_pod(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                       hub: kboot_realtime::WakeHub&, pod: const workload_ctx::PodAggregate&,
                       corr: const kboot_ddd::CorrelationContext&,
                       observations:runtime_ctx::RuntimeIdentity[>..]&) -> bool {
    var st = runtime_ctx::ContainerState { .. };
    let exists, err = cri_runtime::inspect_container(rt,pod.runtime_container_id[..],pod.meta.id[..],
        pod.node_name[..],st,pod.node_uid[..]);
    if kboot_ddd::is_err(err) { return false; }
    var record=runtime_ctx::RuntimeIdentity { .. };
    if exists && runtime_ctx::live_identity(pod,st,record) {observations.push(record);}
    let phase,code,msg = runtime_ctx::observation(exists,st,pod.pod_ip[..]);
    if phase.len == 0 {
        // Live hot-reload projected ConfigMap/Secret volumes inside running containers without restart.
        if pod.extra.len > 2 && find(pod.extra[..], "\"volumes\"") >= 0 {
            let _ = configmap_projection::refresh(db, rt.receipt_dir[..], pod);
        }
        // Container is healthy in krun; evaluate configured readinessProbe & livenessProbe.
        if pod.extra.len > 2 && pod.pod_ip.len > 0 &&
           (find(pod.extra[..], "\"readinessProbe\"") >= 0 || find(pod.extra[..], "\"livenessProbe\"") >= 0) {
            var pnodes: json::Node[>..] = []; var pbuf: u8[>..] = [];
            let ex, perr = json::parse(pod.extra[..], pnodes, pbuf);
            if perr.len == 0 && ex {
                let now = kboot_ddd::now_ms();
                let rp = json::member(ex, "readinessProbe");
                if rp {
                    let ok = eval_probe(rt, pod, rp);
                    let want_rdy: i64 = if ok { 1 } else { 0 };
                    if want_rdy != pod.ready {
                        let _ = apiserver_service::cmd_set_pod_ready(db, pod.meta.id[..], want_rdy, now);
                        return true;
                    }
                }
                let lp = json::member(ex, "livenessProbe");
                if lp {
                    let delay_s, dok = json::as_i64(json::member(lp, "initialDelaySeconds"));
                    let delay_ms = if dok && delay_s > 0 { delay_s * 1000 } else { 0 };
                    if now - pod.meta.updated_at_ms >= delay_ms && !eval_probe(rt, pod, lp) {
                        sleep_ms(150);
                        if !eval_probe(rt, pod, lp) {
                            let _ = cri_runtime::cleanup_pod(rt, pod.node_name[..], pod.node_uid[..], pod.meta.id[..]);
                            let _ = apiserver_service::cmd_restart_pod_liveness(db, pod.meta.id[..], now);
                            enterprise_service::emit_k8s_event(db, pod.ns[..], "Pod", pod.name[..], "Unhealthy", "Liveness probe failed; restarting container", "Warning");
                            return true;
                        }
                    }
                }
            }
        }
        return false;
    }
    var saved = workload_ctx::PodAggregate { .. };
    return !kboot_ddd::is_err(apiserver_service::cmd_update_pod_status(db,hub,pod.ns[..],pod.name[..],
        phase,pod.runtime_container_id[..],if phase == "Running" { st.ip_address[..] } else { "" },code,msg,
        pod.meta.loaded_version,pod.meta.id[..],pod.node_name[..],saved,pod.node_uid[..],corr));
}

// Finalizer-enforced cleanup: NEVER removes finalizer or purges Pod row until krun confirms removal!
fn cleanup_terminating_pod(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                           hub: kboot_realtime::WakeHub&, pod: workload_ctx::PodAggregate&,
                           corr: const kboot_ddd::CorrelationContext&) -> bool {
    if pod.deletion_timestamp_ms <= 0 { return false; }
    let cleaned = pod.node_name.len == 0 || cri_runtime::cleanup_pod(rt,pod.node_name[..],pod.node_uid[..],pod.meta.id[..]);
    if cleaned && pod.extra.len > 0 && pod.node_uid.len > 0 &&
       !configmap_projection::retire(rt.receipt_dir[..],pod) { return false; }
    if cleaned && pod.node_uid.len > 0 && rt.receipt_dir.len > 0 {
        let _ = configmap_projection::retire_sa(rt.receipt_dir[..], pod);
    }
    return !kboot_ddd::is_err(apiserver_service::cmd_finalize_pod(db,hub,pod.ns[..],pod.name[..],
        pod.meta.id[..],pod.node_name[..],pod.meta.loaded_version,corr,pod.node_uid[..],cleaned));
}

// Read a fresh, complete snapshot after CRI enumeration. Keep only the
// matching node's Pod IDs, including terminating and terminal Pods.
fn read_gc_ids(db: const kboot_orm::Db&, node: const u8[:], live: u8[..127][>..]&) -> bool {
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT id FROM k3s_pods WHERE node_name=? ORDER BY id COLLATE BINARY");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,node) != 0 { return false; }
    var uid: u8[>..] = [];
    var rc = kboot_orm::sqlite_step(stmt);
    while rc == kboot_orm::SQLITE_ROW {
        uid.clear();
        if kboot_orm::sqlite_col_text(stmt,0,uid) != 1 || uid.len == 0 || uid.len > 127 { return false; }
        live.push(uid[..]);
        rc = kboot_orm::sqlite_step(stmt);
    }
    return rc == kboot_orm::SQLITE_DONE;
}

fn gc_orphan_sandboxes(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&, node_name: const u8[:], node_uid: const u8[:]) -> i64 {
    var ids: u8[..127][>..] = []; var uids: u8[..127][>..] = [];
    if !cri_runtime::list_owned(rt,node_name,node_uid,ids,uids) || ids.len == 0 { return 0; }
    var live: u8[..127][>..] = [];
    if !read_gc_ids(db,node_name,live) { return 0; }
    var removed: i64 = 0;
    for i in ids.len {
        var lo: i64 = 0;
        var hi = live.len;
        while lo < hi {
            let mid = lo + (hi-lo)/2;
            if compare(live[mid][..],uids[i][..]) < 0 { lo = mid+1; }
            else { hi = mid; }
        }
        if (lo == live.len || live[lo][..] != uids[i][..]) && cri_runtime::remove_sandbox(rt,ids[i][..]) {
            removed += 1;
        }
    }
    return removed;
}

// Run one complete Kubelet reconciliation cycle against krun.
fn sync_node_at(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                hub: kboot_realtime::WakeHub&, node_name: const u8[:], ip: const u8[:],
                now_ms: i64, kubelet_port: i64 = 0) -> i64 {
    var observations: runtime_ctx::RuntimeIdentity[>..] = [];
    return sync_observed(db, rt, hub, node_name, ip, now_ms, observations, kubelet_port);
}

fn sync_observed(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                 hub: kboot_realtime::WakeHub&, node_name: const u8[:], ip: const u8[:],
                 now_ms: i64, observations: runtime_ctx::RuntimeIdentity[>..]&,
                 kubelet_port: i64 = 0) -> i64 {
    observations.clear();
    var current = cluster_ctx::NodeAggregate { .. };
    if kboot_ddd::is_err(register_node_at(db,rt,hub,node_name,ip,now_ms,current,kubelet_port)) { return 0; }
    var pods: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "", pods)) { return 0; }
    let corr = kboot_ddd::correlation_new("kubelet", node_name, "cluster");
    var ops: i64 = 0;
    var inventory: cri_runtime::WorkerContainer[>..] = [];
    var listed = false;
    var available = false;

    for i in pods.len {
        var pod = pods[i];
        if pod.node_name.len > 0 && (pod.node_uid[..] != current.meta.id[..] || pod.node_name[..] != node_name) { continue; }
        if pod.deletion_timestamp_ms > 0 {
            if cleanup_terminating_pod(db, rt, hub, pod, corr) { ops += 1; }
        } else if pod.node_uid.len > 0 && pod.phase[..] == "Scheduled" {
            if rt.socket_path.len == 0 { continue; }
            // Share one complete snapshot per pass. A failed list is not an empty list.
            if !listed {
                available = cri_runtime::worker_inventory(rt,node_name,current.meta.id[..],inventory);
                listed = true;
            }
            if !available { continue; }
            var state = runtime_ctx::ContainerState { .. };
            if !cri_runtime::recover_start(rt,inventory[..],pod,state) { continue; }
            if state.id.len > 0 {
                if commit_pod_start(db,rt,hub,pod,state.id[..],state,corr,true) { ops += 1; }
            } else if start_scheduled_pod(db,rt,hub,pod,corr) { ops += 1; }
        } else if pod.node_uid.len > 0 && pod.phase[..] == "Running" {
            if rt.socket_path.len > 0 && inspect_running_pod(db,rt,hub,pod,corr,observations) { ops += 1; }
        }
    }
    if rt.socket_path.len > 0 {
        ops += gc_orphan_sandboxes(db, rt, node_name, current.meta.id[..]);
    }
    return ops;
}
