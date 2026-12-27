// Application Layer: K3s Agent / Kubelet driving the krun Container Runtime
// Reconciles Scheduled -> Running or terminal, Running -> terminal, Terminating -> Finalizer Release -> Purge,
// and safe k3s_*-only Orphan Garbage Collection.

namespace kubelet_service;

import std;
import os;
import net;
import json;
import channel;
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
import src.infrastructure.tls_pki;
import src.infrastructure.net_services;
import src.infrastructure.node_relay;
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
                    kubelet_port: i64 = 0, ip6: const u8[:] = "", req_pod_cidr: const u8[:] = "",
                    node_role: const u8[:] = "", observation: bool = false) -> kboot_ddd::DomainError {
    var rver: u8[>..] = [];
    if rt.socket_path.len > 0 {
        let _ = cri_runtime::version(rt, rver);
    }
    if rver.len == 0 { rver.append("krun://offline"); }
    let ready = cri_runtime::ready(rt);
    if observation && ready && node_role.len == 0 && ip6.len == 0 && req_pod_cidr.len == 0 {
        let found, err = apiserver_service::qry_get_node(db, node_name, node);
        if kboot_ddd::is_err(err) { return err; }
        let same = found && node.ready && node.internal_ip[..] == ip &&
                   node.kubelet_port == kubelet_port && node.runtime_version[..] == rver[..] &&
                   node.arch[..] == runtime_host::architecture()[..] && node.pod_cidr.len > 0;
        if cluster_ctx::local_lease_covers_observation(now_ms, node.lease_expires_at_ms, same) {
            return kboot_ddd::ok_err();
        }
    }
    let corr = kboot_ddd::correlation_new("kubelet", node_name, "cluster");
    return apiserver_service::cmd_register_or_renew_node(
        db, hub, node_name, ip, rver[..], runtime_host::architecture()[..], 60000, now_ms, corr, node, ready, "", kubelet_port, ip6, req_pod_cidr, "10.88.", "", rt.standard_cri, node_role,
    );
}

fn prepare_pod_start(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&, pod: workload_ctx::PodAggregate&,
                     cm_env: u8[>..]&, sec_env: u8[>..]&, bind_host_path: u8[>..]&,
                     node: cluster_ctx::NodeAggregate&) -> bool {
    if pod.deletion_timestamp_ms > 0 || pod.phase[..] != "Scheduled" { return false; }
    if (pod.configmap_ref.len > 0 || pod.secret_ref.len > 0 ||
        find(pod.env_json[..], "KeyRef") >= 0 || find(pod.extra[..], "\"envFrom\"") >= 0) &&
       !apiserver_service::qry_pod_environment(db,pod.ns[..],pod.name[..],pod.meta.id[..],
            pod.node_name[..],pod.meta.loaded_version,cm_env,sec_env,pod.node_uid[..]) { return false; }
    let multi_pvc_in_extra = pod.extra.len > 2 && find(pod.extra[..], "\"persistentVolumeClaim\"") >= 0;
    if pod.pvc_name.len > 0 && !multi_pvc_in_extra {
        var pvc = enterprise_ctx::PvcAggregate { .. };
        let ok_pvc, perr_pvc = enterprise_service::qry_get_pvc(db, pod.ns[..], pod.pvc_name[..], pvc);
        if kboot_ddd::is_err(perr_pvc) || !ok_pvc || pvc.phase[..] != "Bound" || pvc.host_path.len == 0 {
            return false;
        }
        bind_host_path.append(pvc.host_path[..]);
    }
    let assigned, nerr = apiserver_service::qry_get_node(db,pod.node_name[..],node);
    if !assigned || kboot_ddd::is_err(nerr) || node.meta.id[..] != pod.node_uid[..] { return false; }
    if pod.extra.len > 2 && find(pod.extra[..], "\"image\":") >= 0 && find(pod.extra[..], "\"volumes\":") >= 0 {
        var inodes: json::Node[>..] = []; var ibuf: u8[>..] = [];
        let ispec, ierr = json::parse(pod.extra[..], inodes, ibuf);
        let ivols = if ierr.len == 0 && ispec { json::member(ispec, "volumes") } else { null };
        if ivols {
            var iv .= ivols.first;
            while iv {
                let imgn = json::member(iv, "image");
                if imgn {
                    let iref = pod_wire::field(imgn, "reference");
                    let ipp = pod_wire::field(imgn, "pullPolicy");
                    if iref.len == 0 || !cri_runtime::ensure_image_local(rt, iref, ipp) { return false; }
                }
                iv .= iv.next;
            }
        }
    }
    return pod.extra.len == 0 || configmap_projection::project(db,rt.receipt_dir[..],pod,bind_host_path,rt.jwt_secret[..]);
}

fn parse_http_redirect(raw: const u8[:], cur_tls: bool, cur_host: const u8[:], cur_port: i32,
                       next_tls: bool&, next_host: u8[>..]&, next_port: i32&, next_path: u8[>..]&) -> bool {
    next_host.clear(); next_path.clear();
    if raw.len < 12 || !starts_with(raw, "HTTP/") { return false; }
    let sp = find(raw, " ");
    if sp < 0 || sp + 4 > raw.len { return false; }
    let code, cok = parse_int(raw[sp + 1..sp + 4]);
    if !cok || (code != 301 && code != 302 && code != 303 && code != 307 && code != 308) { return false; }
    var pos: i64 = 0;
    var loc = raw[..0];
    while pos < raw.len {
        var eol = pos;
        while eol < raw.len && raw[eol] != '\r' && raw[eol] != '\n' { eol += 1; }
        let line = raw[pos..eol];
        if line.len == 0 { break; }
        if line.len > 9 && (starts_with(line, "Location:") || starts_with(line, "location:") || starts_with(line, "LOCATION:")) {
            loc = trim(line[9..]);
            break;
        }
        pos = eol + 1;
        if pos < raw.len && raw[pos - 1] == '\r' && raw[pos] == '\n' { pos += 1; }
    }
    if loc.len == 0 { return false; }
    if starts_with(loc, "http://") || starts_with(loc, "https://") {
        let is_https = starts_with(loc, "https://");
        next_tls = is_https;
        let rest = loc[if is_https { 8 } else { 7 }..];
        let sl = find(rest, "/");
        let auth = if sl >= 0 { rest[..sl] } else { rest };
        if sl >= 0 { next_path.append(rest[sl..]); } else { next_path.push('/'); }
        var hp_host = auth;
        var hp_port: i32 = if is_https { 443 } else { 80 };
        if auth.len > 0 && auth[0] == '[' {
            let rb = find(auth, "]");
            if rb > 1 {
                hp_host = auth[1..rb];
                if rb + 2 < auth.len && auth[rb + 1] == ':' {
                    let pv, pok = parse_int(auth[rb + 2..]);
                    if pok && pv > 0 && pv <= 65535 { hp_port = pv as! i32; }
                }
            }
        } else {
            let col = find(auth, ":");
            if col > 0 {
                hp_host = auth[..col];
                let pv, pok = parse_int(auth[col + 1..]);
                if pok && pv > 0 && pv <= 65535 { hp_port = pv as! i32; }
            }
        }
        next_host.append(hp_host);
        next_port = hp_port;
        return next_host.len > 0;
    }
    next_tls = cur_tls;
    next_host.append(cur_host);
    next_port = cur_port;
    if loc[0] != '/' { next_path.push('/'); }
    next_path.append(loc);
    return true;
}

fn run_local_lifecycle_hook(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                            pod: const workload_ctx::PodAggregate&, cid: const u8[:], pod_ip: const u8[:],
                            hook: json::Node?, local_node: const u8[:] = "", relay_secret: const u8[:] = "") {
    guard hook else { return; }
    let ex_n = json::member(hook, "exec");
    if ex_n && cid.len > 0 {
        let cmd_n = json::member(ex_n, "command");
        if cmd_n && cmd_n.first {
            var cjson: u8[>..] = [];
            generic_store::write_json(cmd_n, cjson, 0);
            for attempt in 6 {
                var ob: u8[>..] = []; var eb: u8[>..] = []; var ec: i64 = -1;
                let ex_err = cri_runtime::exec_container_argv(rt, cid, pod.meta.id[..], pod.node_name[..], cjson[..], ob, eb, ec, pod.node_uid[..]);
                if !kboot_ddd::is_err(ex_err) && ec == 0 { break; }
                if attempt + 1 < 6 { sleep_ms(500); }
            }
        }
        return;
    }
    let hg = json::member(hook, "httpGet");
    if hg {
        let h_raw, hok = json::as_string(json::member(hg, "host"));
        let pv, pok = json::as_i64(json::member(hg, "port"));
        let ps, ps_s = json::as_string(json::member(hg, "port"));
        let psv, psok = parse_int(if ps_s { ps } else { "" });
        var cur_port: i32 = if pok && pv > 0 && pv <= 65535 { pv as! i32 }
                            else if psok && psv > 0 && psv <= 65535 { psv as! i32 }
                            else { 80 };
        let p_raw, pr_ok = json::as_string(json::member(hg, "path"));
        let sch_raw, sch_ok = json::as_string(json::member(hg, "scheme"));
        var cur_tls = sch_ok && (sch_raw == "HTTPS" || sch_raw == "https");
        var cur_host: u8[>..] = [];
        cur_host.append(if hok && h_raw.len > 0 { h_raw } else if pod_ip.len > 0 { pod_ip } else { "127.0.0.1" });
        var cur_path: u8[>..] = [];
        if !pr_ok || p_raw.len == 0 { cur_path.push('/'); }
        else {
            if p_raw[0] != '/' { cur_path.push('/'); }
            cur_path.append(p_raw);
        }
        for _ in 6 {
            var fd: i64 = -1;
            let is_self_pod = (cur_host[..] == pod_ip || cur_host[..] == "127.0.0.1") && cid.len > 0 && pod_ip.len > 0;
            for attempt in 35 {
                if is_self_pod {
                    fd = cri_runtime::dial_pod_tcp(rt, cid, pod.meta.id[..], pod.node_name[..], pod_ip, cur_port, pod.node_uid[..]);
                } else {
                    var target_uid: u8[>..] = [];
                    if net_services::lookup_pod_uid_by_ip(db, cur_host[..], target_uid) && target_uid.len > 0 {
                        fd = net_services::dial_backend(db, rt, cur_host[..], target_uid[..], cur_port, if local_node.len > 0 { local_node } else { pod.node_name[..] }, relay_secret);
                    }
                    if fd <= 0 { fd = net::connect_tcp(cur_host[..], cur_port, 1500); }
                }
                if fd > 0 { break; }
                if attempt + 1 < 35 { sleep_ms(200); }
            }
            if fd <= 0 { break; }
            let _ = net::set_timeout(fd, 8000, 8000);
            var rbuf: u8[>..] = [];
            if cur_tls {
                var sc: i32 = 0; var hbody: u8[>..] = []; var empty_ca: u8[>..] = [];
                let _ = tls_pki::https_request_on_fd(fd, cur_host[..], cur_port, empty_ca[..], "GET", cur_path[..], "", sc, hbody, 3000);
                net::close(fd);
                break;
            }
            var req_h: u8[>..] = [];
            format(req_h, "GET ", cur_path[..], " HTTP/1.1\r\nHost: ", cur_host[..], ":", cur_port, "\r\nConnection: close\r\n\r\n");
            let _ = net::write_all(fd, req_h[..]);
            let _ = net::read_some(fd, rbuf, 2048);
            net::close(fd);
            if rbuf.len == 0 || find(rbuf[..], " 500 ") >= 0 || find(rbuf[..], " 502 ") >= 0 || find(rbuf[..], " 503 ") >= 0 {
                sleep_ms(200);
                continue;
            }
            var nt: bool = false; var nh: u8[>..] = []; var np: i32 = 80; var npath: u8[>..] = [];
            if !parse_http_redirect(rbuf[..], cur_tls, cur_host[..], cur_port, nt, nh, np, npath) { break; }
            cur_tls = nt; cur_host.clear(); cur_host.append(nh[..]); cur_port = np; cur_path.clear(); cur_path.append(npath[..]);
        }
    }
}

fn commit_pod_start(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                    hub: kboot_realtime::WakeHub&, pod: workload_ctx::PodAggregate&,
                    cid: const u8[:], state: const runtime_ctx::ContainerState&,
                    corr: const kboot_ddd::CorrelationContext&, recovered: bool = false,
                    cluster_cidr6: const u8[:] = "", local_node: const u8[:] = "", relay_secret: const u8[:] = "") -> bool {
    var saved = workload_ctx::PodAggregate { .. };
    let phase,code,obs_msg = runtime_ctx::observation(true,state,"",true);
    if phase.len == 0 { return false; }
    let is_init_fail = starts_with(state.id[..], "init-failed");
    var init_fail_msg: u8[>..] = [];
    if is_init_fail {
        format(init_fail_msg, "initContainer failed:", if state.id.len > 12 { state.id[12..] } else { "0" });
    }
    var tm_msg: u8[>..] = [];
    if (phase == "Succeeded" || phase == "Failed") && !is_init_fail {
        var tmpath_s: u8[>..] = [];
        if pod.extra.len > 2 && find(pod.extra[..], "\"terminationMessagePath\"") >= 0 {
            var tn: json::Node[>..] = []; var tb: u8[>..] = [];
            let tr, te = json::parse(pod.extra[..], tn, tb);
            if te.len == 0 && tr { tmpath_s.append(pod_wire::field(tr, "terminationMessagePath")); }
        }
        cri_runtime::read_termination_msg_file(state.log_path[..], tmpath_s[..], tm_msg);
        if tm_msg.len == 0 && phase == "Failed" && code != 0 && find(pod.extra[..], "\"FallbackToLogsOnError\"") >= 0 {
            var raw_l: u8[>..] = [];
            if !kboot_ddd::is_err(cri_runtime::read_container_log(state, raw_l)) && raw_l.len > 0 {
                let lstart = if raw_l.len > 250 { raw_l.len - 250 } else { 0 };
                tm_msg.append(raw_l[lstart..]);
            }
        }
    }
    let msg: const u8[:] = if is_init_fail { init_fail_msg[..] } else if tm_msg.len > 0 { tm_msg[..] } else { obs_msg };
    let eff_cid: const u8[:] = if is_init_fail { state.id[..] } else { cid };
    var ip6: u8[>..] = [];
    if phase == "Running" && state.ip_address.len > 0 && cluster_cidr6.len > 0 {
        var oct: u8[4] = [0; 4];
        if tls_pki::parse_ipv4(state.ip_address[..], oct[..]) {
            let hid: i64 = (((oct[2] as i64) << 8) | oct[3]);
            let _ = net_services::derive_ipv6_from_cidr(cluster_cidr6, if hid > 0 { hid } else { 1 }, ip6);
        }
    }
    if !recovered && phase == "Running" && pod.extra.len > 2 && find(pod.extra[..], "\"postStart\"") >= 0 {
        var ln: json::Node[>..] = []; var lb: u8[>..] = [];
        let lr, le = json::parse(pod.extra[..], ln, lb);
        if le.len == 0 && lr {
            let ps0 = json::member(json::member(lr, "lifecycle"), "postStart");
            if ps0 { run_local_lifecycle_hook(db, rt, pod, eff_cid, state.ip_address[..], ps0, local_node, relay_secret); }
            let scs = json::member(lr, "sidecars");
            if scs {
                var sci .= scs.first;
                while sci {
                    let pss = json::member(json::member(sci, "lifecycle"), "postStart");
                    if pss {
                        var sc_cid: u8[>..] = [];
                        let snm = pod_wire::field(sci, "name");
                        if snm.len > 0 && cri_runtime::find_pod_container_id(rt, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], snm, sc_cid) {
                            run_local_lifecycle_hook(db, rt, pod, sc_cid[..], state.ip_address[..], pss, local_node, relay_secret);
                        }
                    }
                    sci .= sci.next;
                }
            }
            let inits = json::member(lr, "initContainers");
            if inits {
                var ici .= inits.first;
                while ici {
                    let psi = json::member(json::member(ici, "lifecycle"), "postStart");
                    if psi {
                        var ic_cid: u8[>..] = [];
                        let inm = pod_wire::field(ici, "name");
                        if inm.len > 0 && cri_runtime::find_pod_container_id(rt, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], inm, ic_cid) {
                            run_local_lifecycle_hook(db, rt, pod, ic_cid[..], state.ip_address[..], psi, local_node, relay_secret);
                        }
                    }
                    ici .= ici.next;
                }
            }
        }
    }
    let err = apiserver_service::cmd_update_pod_status(db,hub,pod.ns[..],pod.name[..],phase,
        eff_cid,if phase == "Running" { state.ip_address[..] } else { "" },code,msg,
        pod.meta.loaded_version,pod.meta.id[..],pod.node_name[..],saved,pod.node_uid[..],corr,ip6[..]);
    if kboot_ddd::is_err(err) {
        // Another reconciliation can adopt this exact CID before the creator
        // publishes its status. A failed CAS alone never authorizes teardown.
        // Leave uncertain ownership to inventory recovery and orphan collection.
        if !recovered {
            var current = workload_ctx::PodAggregate { .. };
            let found, read_err = apiserver_service::qry_get_pod(db,pod.ns[..],pod.name[..],current);
            if found && !kboot_ddd::is_err(read_err) &&
               (current.meta.id[..] != pod.meta.id[..] ||
                (current.runtime_container_id.len > 0 && current.runtime_container_id[..] != eff_cid)) {
                let _ = cri_runtime::remove_sandbox(rt,state.sandbox_id[..]);
            } else {
                // Status CAS or outbox failed before COMMIT. Require rollback completion
                // and a fresh matching row under the private kubelet owner lease.
                let same = found && !kboot_ddd::is_err(read_err) &&
                    apiserver_service::matches_pod_assignment(current,pod.meta.id[..],pod.node_name[..],
                                                               pod.meta.loaded_version,pod.node_uid[..]);
                let unbound = current.phase[..] == "Scheduled" && current.deletion_timestamp_ms == 0 &&
                    current.runtime_container_id.len == 0;
                let aborted = (err.code[..] == "outbox_insert_failed" ||
                               err.code[..] == "optimistic_lock_conflict") && kboot_orm::orm_in_autocommit(db.handle);
                if workload_ctx::compensate_start(rt.private_kubelet,recovered,aborted,same,unbound) &&
                   state.sandbox_id.len > 0 && cid.len > 0 && state.id[..] == cid {
                    let _ = cri_runtime::remove_sandbox(rt,state.sandbox_id[..]);
                }
            }
        }
        return false;
    }
    pod = saved;
    if saved.phase[..] == "Scheduled" {
        // Container exited before initial inspect and policy requested restart; clean dead container so next tick recreates it.
        let _ = cri_runtime::cleanup_pod(rt, pod.node_name[..], pod.node_uid[..], pod.meta.id[..]);
    }
    if phase == "Running" {
        if rt.private_kubelet && pod.host_port > 0 && !cri_runtime::publish_host_ports(rt,pod,state) {
            write_stderr("k3s: host port publication pending reconciliation\n");
        }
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
                    let is_b64 = apiserver_service::secret_plain_is_b64(plain[..]);
                    let dcfg_raw = pod_wire::field(sroot, ".dockerconfigjson");
                    var dcfg: u8[>..] = [];
                    if dcfg_raw.len > 0 && apiserver_service::decode_secret_map_value(is_b64, dcfg_raw, dcfg) &&
                       dcfg.len > 2 && cri_runtime::encode_dockerconfig_auth(dcfg[..], pod.image[..], auth_pb) { return; }
                }
            }
        }
        cur .= cur.next;
    }
}

fn append_svc_env_entries(db: const kboot_orm::Db&, ns: const u8[:], cm_env: u8[>..]&) {
    var svcs: config_ctx::ServiceAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_services(db, ns, svcs)) || svcs.len == 0 { return; }
    var out: u8[>..] = [];
    out.push('{');
    var first = true;
    if cm_env.len > 2 && cm_env[0] == '{' && cm_env[cm_env.len - 1] == '}' {
        out.append(cm_env[1..cm_env.len - 1]);
        first = false;
    }
    for i in svcs.len {
        let s = svcs[i];
        if s.cluster_ip.len == 0 || s.cluster_ip[..] == "None" || s.port <= 0 { continue; }
        var pfx: u8[>..] = [];
        for ci in s.name.len {
            let ch = s.name[ci];
            if ch >= 'a' && ch <= 'z' { pfx.push(ch - 32); }
            else if ch == '-' { pfx.push('_'); }
            else { pfx.push(ch); }
        }
        if pfx.len == 0 { continue; }
        if !first { out.push(','); }
        first = false;
        json::format_string(out, str(pfx[..], "_SERVICE_HOST")[..]); out.push(':'); json::format_string(out, s.cluster_ip[..]);
        out.push(',');
        json::format_string(out, str(pfx[..], "_SERVICE_PORT")[..]); out.push(':'); json::format_string(out, str(s.port)[..]);
        out.push(',');
        json::format_string(out, str(pfx[..], "_PORT")[..]); out.push(':'); json::format_string(out, str("tcp://", s.cluster_ip[..], ":", s.port)[..]);
        out.push(',');
        json::format_string(out, str(pfx[..], "_PORT_", s.port, "_TCP")[..]); out.push(':'); json::format_string(out, str("tcp://", s.cluster_ip[..], ":", s.port)[..]);
        out.push(',');
        json::format_string(out, str(pfx[..], "_PORT_", s.port, "_TCP_PROTO")[..]); out.push(':'); json::format_string(out, "tcp");
        out.push(',');
        json::format_string(out, str(pfx[..], "_PORT_", s.port, "_TCP_PORT")[..]); out.push(':'); json::format_string(out, str(s.port)[..]);
        out.push(',');
        json::format_string(out, str(pfx[..], "_PORT_", s.port, "_TCP_ADDR")[..]); out.push(':'); json::format_string(out, s.cluster_ip[..]);
    }
    out.push('}');
    cm_env.clear();
    cm_env.append(out[..]);
}

fn hostport_entries_conflict(ex_a: const u8[:], hp_a: i64, ex_b: const u8[:], hp_b: i64) -> bool {
    if hp_a <= 0 || hp_b <= 0 { return false; }
    var an: json::Node[>..] = []; var ab: u8[>..] = [];
    var bn: json::Node[>..] = []; var bb: u8[>..] = [];
    var pa: json::Node? = null;
    if ex_a.len > 2 && find(ex_a, "\"ports\"") >= 0 {
        let ra, ea = json::parse(ex_a, an, ab);
        if ea.len == 0 && ra { pa .= json::member(ra, "ports"); }
    }
    var pb: json::Node? = null;
    if ex_b.len > 2 && find(ex_b, "\"ports\"") >= 0 {
        let rb, eb = json::parse(ex_b, bn, bb);
        if eb.len == 0 && rb { pb .= json::member(rb, "ports"); }
    }
    if (!pa || !pa.first) && (!pb || !pb.first) { return hp_a == hp_b; }
    var ia: json::Node? = if pa { pa.first } else { null };
    var done_a = false;
    while !done_a {
        var port_a: i64 = hp_a;
        if ia {
            let v, ok = json::as_i64(json::member(ia, "hostPort"));
            port_a = if ok { v } else { 0 };
        }
        let hip_a: const u8[:] = if ia { pod_wire::field(ia, "hostIP") } else { "" };
        let pr_a_raw: const u8[:] = if ia { pod_wire::field(ia, "protocol") } else { "" };
        let proto_a: const u8[:] = if pr_a_raw.len > 0 { pr_a_raw } else { "TCP" };
        if port_a > 0 {
            var ib: json::Node? = if pb { pb.first } else { null };
            var done_b = false;
            while !done_b {
                var port_b: i64 = hp_b;
                if ib {
                    let v, ok = json::as_i64(json::member(ib, "hostPort"));
                    port_b = if ok { v } else { 0 };
                }
                let hip_b: const u8[:] = if ib { pod_wire::field(ib, "hostIP") } else { "" };
                let pr_b_raw: const u8[:] = if ib { pod_wire::field(ib, "protocol") } else { "" };
                let proto_b: const u8[:] = if pr_b_raw.len > 0 { pr_b_raw } else { "TCP" };
                if workload_ctx::host_port_conflict(port_a,port_b,proto_a == proto_b,
                    hip_a.len == 0 || hip_a == "0.0.0.0",hip_b.len == 0 || hip_b == "0.0.0.0",
                    hip_a == hip_b) { return true; }
                if ib { ib .= ib.next; if !ib { done_b = true; } } else { done_b = true; }
            }
        }
        if ia { ia .= ia.next; if !ia { done_a = true; } } else { done_a = true; }
    }
    return false;
}

// A fresh query is needed after each launch. Read only the two fields used
// by the overlap predicate. A secondary hostPort can differ from host_port.
fn running_host_port_conflict(db: const kboot_orm::Db&, pod: const workload_ctx::PodAggregate&) -> bool, bool {
    let stmt, err = kboot_orm::db_prepare(db,
        "SELECT host_port,template_extra FROM k3s_pods WHERE node_name=? AND id<>? AND phase='Running' AND deletion_timestamp_ms=0 AND host_port>0");
    if kboot_ddd::is_err(err) { return false,false; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_text(stmt,1,pod.node_name[..]) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,2,pod.meta.id[..]) != 0 { return false,false; }
    var extra: u8[>..] = [];
    var rc = kboot_orm::sqlite_step(stmt);
    while rc == kboot_orm::SQLITE_ROW {
        extra.clear();
        let port = kboot_orm::sqlite_col_int(stmt,0);
        if port <= 0 || port > 65535 || kboot_orm::sqlite_col_text(stmt,1,extra) != 1 ||
           extra.len > 65535 { return false,false; }
        if hostport_entries_conflict(pod.extra[..],pod.host_port,extra[..],port) { return true,true; }
        rc = kboot_orm::sqlite_step(stmt);
    }
    return false,rc == kboot_orm::SQLITE_DONE;
}

// A stale scheduling snapshot may not fail a replacement or an adopted Pod.
// Recheck under the writer lock only when a conflict was observed.
fn fail_host_port_conflict(db: const kboot_orm::Db&, hub: kboot_realtime::WakeHub&,
                           pod: const workload_ctx::PodAggregate&, now_ms: i64) -> bool {
    if kboot_ddd::is_err(kboot_orm::db_begin(db)) { return false; }
    var committed = false;
    defer { if !committed { let _ = kboot_orm::db_rollback(db); } }
    let conflict, ok = running_host_port_conflict(db,pod);
    if !ok || !conflict { return false; }
    let rv, failure = schema::next_rv(db);
    if kboot_ddd::is_err(failure) { return false; }
    let stmt, err = kboot_orm::db_prepare(db,
        "UPDATE k3s_pods SET phase='Failed', ready=0, message='Pod failed due to conflicting hostPort', rv=?, version=version+1, updated_at_ms=? WHERE id=? AND version=? AND node_name=? AND node_uid=? AND phase='Scheduled' AND deletion_timestamp_ms=0");
    if kboot_ddd::is_err(err) { return false; }
    defer kboot_orm::sqlite_finalize(stmt);
    if kboot_orm::sqlite_bind_int(stmt,1,rv) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,2,now_ms) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,3,pod.meta.id[..]) != 0 ||
       kboot_orm::sqlite_bind_int(stmt,4,pod.meta.loaded_version) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,5,pod.node_name[..]) != 0 ||
       kboot_orm::sqlite_bind_text(stmt,6,pod.node_uid[..]) != 0 ||
       kboot_orm::sqlite_step(stmt) != kboot_orm::SQLITE_DONE ||
       kboot_orm::sqlite_changes(db.handle) != 1 { return false; }
    if kboot_ddd::is_err(kboot_orm::db_commit(db)) { return false; }
    committed = true;
    let _ = kboot_realtime::hub_publish(hub,"pods","MODIFIED","{}");
    return true;
}

fn pack_i64(buf: u8[>..]&, v: i64) {
    let u = v as! u64;
    for i in 8 { buf.push(((u >> (i * 8)) & 255) as! u8); }
}

fn unpack_i64(raw: const u8[:], pos: i64&, out: i64&) -> bool {
    if pos + 8 > raw.len { return false; }
    var u: u64 = 0;
    for i in 8 { u |= (raw[pos + i] as u64) << (i * 8); }
    pos += 8;
    out = u as! i64;
    return true;
}

fn pack_bytes(buf: u8[>..]&, s: const u8[:]) {
    pack_i64(buf, s.len);
    if s.len > 0 { buf.append(s); }
}

fn unpack_bytes(raw: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    var n: i64 = 0;
    if !unpack_i64(raw, pos, n) || n < 0 || pos + n > raw.len { return false; }
    if n > 0 { out.append(raw[pos..pos + n]); pos += n; }
    return true;
}

fn pack_pod_launch_job(idx: i64, pull_auth: const u8[:], verified_image: const u8[:], batch_locked: bool,
                       pod: const workload_ctx::PodAggregate&,
                       cm_env: const u8[:], sec_env: const u8[:], bind_host_path: const u8[:],
                       node_ip: const u8[:], sa_dir: const u8[:], out: u8[>..]&) {
    out.clear();
    pack_i64(out, idx);
    pack_bytes(out, pull_auth);
    pack_bytes(out, verified_image);
    pack_bytes(out, pod.meta.id[..]);
    pack_bytes(out, pod.container_name[..]);
    let flags: i64 = (if pod.security.privileged { 1 } else { 0 }) |
                     (if pod.security.run_as_non_root { 2 } else { 0 }) |
                     (if pod.security.deny_escalation { 4 } else { 0 }) |
                     (if pod.security.read_only_root_fs { 8 } else { 0 }) |
                     (if pod.security.host_network { 16 } else { 0 }) |
                     (if batch_locked { 32 } else { 0 });
    pack_i64(out, flags);
    pack_i64(out, pod.security.uid);
    pack_i64(out, pod.security.gid);
    pack_bytes(out, pod.annotations_json[..]);
    pack_bytes(out, pod.ns[..]);
    pack_bytes(out, pod.name[..]);
    pack_bytes(out, pod.image[..]);
    pack_bytes(out, pod.command[..]);
    pack_bytes(out, pod.args[..]);
    pack_bytes(out, pod.env_json[..]);
    pack_bytes(out, pod.labels_json[..]);
    pack_i64(out, pod.container_port);
    pack_i64(out, pod.host_port);
    pack_bytes(out, pod.restart_policy[..]);
    pack_bytes(out, pod.node_name[..]);
    pack_bytes(out, pod.node_uid[..]);
    pack_bytes(out, pod.pod_ip[..]);
    pack_bytes(out, pod.owner_uid[..]);
    pack_bytes(out, pod.pvc_name[..]);
    pack_bytes(out, pod.mount_path[..]);
    pack_bytes(out, pod.extra[..]);
    pack_bytes(out, cm_env);
    pack_bytes(out, sec_env);
    pack_bytes(out, bind_host_path);
    pack_bytes(out, node_ip);
    pack_bytes(out, sa_dir);
}

fn unpack_pod_launch_job(raw: const u8[:], idx: i64&, pull_auth: u8[>..]&, verified_image: u8[>..]&,
                         batch_locked: bool&, pod: workload_ctx::PodAggregate&,
                         cm_env: u8[>..]&, sec_env: u8[>..]&, bind_host_path: u8[>..]&,
                         node_ip: u8[>..]&, sa_dir: u8[>..]&) -> bool {
    var pos: i64 = 0;
    var tmp: u8[>..] = [];
    var flags: i64 = 0;
    if !unpack_i64(raw, pos, idx) || !unpack_bytes(raw, pos, pull_auth) || !unpack_bytes(raw, pos, verified_image) { return false; }
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.meta.id = kboot_ddd::clip(tmp[..], 63);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.container_name = kboot_ddd::clip(tmp[..], 63);
    if !unpack_i64(raw, pos, flags) || !unpack_i64(raw, pos, pod.security.uid) || !unpack_i64(raw, pos, pod.security.gid) { return false; }
    pod.security.privileged = (flags & 1) != 0;
    pod.security.run_as_non_root = (flags & 2) != 0;
    pod.security.deny_escalation = (flags & 4) != 0;
    pod.security.read_only_root_fs = (flags & 8) != 0;
    pod.security.host_network = (flags & 16) != 0;
    batch_locked = (flags & 32) != 0;
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.annotations_json = kboot_ddd::clip(tmp[..], 4095);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.ns = kboot_ddd::clip(tmp[..], 63);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.name = kboot_ddd::clip(tmp[..], 253);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.image = kboot_ddd::clip(tmp[..], 255);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.command = kboot_ddd::clip(tmp[..], 4095);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.args = kboot_ddd::clip(tmp[..], 8191);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.env_json = kboot_ddd::clip(tmp[..], 1023);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.labels_json = kboot_ddd::clip(tmp[..], 511);
    if !unpack_i64(raw, pos, pod.container_port) || !unpack_i64(raw, pos, pod.host_port) { return false; }
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.restart_policy = kboot_ddd::clip(tmp[..], 15);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.node_name = kboot_ddd::clip(tmp[..], 63);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.node_uid = kboot_ddd::clip(tmp[..], 63);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.pod_ip = kboot_ddd::clip(tmp[..], 63);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.owner_uid = kboot_ddd::clip(tmp[..], 63);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.pvc_name = kboot_ddd::clip(tmp[..], 63);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.mount_path = kboot_ddd::clip(tmp[..], 127);
    if !unpack_bytes(raw, pos, tmp) { return false; } pod.extra = kboot_ddd::clip(tmp[..], 65535);
    if !unpack_bytes(raw, pos, cm_env) || !unpack_bytes(raw, pos, sec_env) ||
       !unpack_bytes(raw, pos, bind_host_path) || !unpack_bytes(raw, pos, node_ip) ||
       !unpack_bytes(raw, pos, sa_dir) { return false; }
    return pos == raw.len;
}

fn pack_pod_start_done(idx: i64, started: bool, cid: const u8[:], st: const runtime_ctx::ContainerState&, out: u8[>..]&) {
    out.clear();
    pack_i64(out, idx);
    let flags: i64 = (if started { 1 } else { 0 }) |
                     (if st.image_rejected { 2 } else { 0 }) |
                     (if st.running { 4 } else { 0 });
    pack_i64(out, flags);
    pack_i64(out, st.exit_code);
    pack_bytes(out, cid);
    pack_bytes(out, st.image_ref[..]);
    pack_bytes(out, st.image_id[..]);
    pack_bytes(out, st.id[..]);
    pack_bytes(out, st.uid[..]);
    pack_bytes(out, st.sandbox_id[..]);
    pack_bytes(out, st.log_path[..]);
    pack_bytes(out, st.status[..]);
    pack_bytes(out, st.ip_address[..]);
}

fn unpack_pod_start_done(raw: const u8[:], idx: i64&, started: bool&, cid: u8[>..]&, st: runtime_ctx::ContainerState&) -> bool {
    var pos: i64 = 0;
    var flags: i64 = 0;
    var tmp: u8[>..] = [];
    if !unpack_i64(raw, pos, idx) || !unpack_i64(raw, pos, flags) || !unpack_i64(raw, pos, st.exit_code) { return false; }
    started = (flags & 1) != 0;
    st.image_rejected = (flags & 2) != 0;
    st.running = (flags & 4) != 0;
    if !unpack_bytes(raw, pos, cid) { return false; }
    if !unpack_bytes(raw, pos, tmp) { return false; } st.image_ref = kboot_ddd::clip(tmp[..], 255);
    if !unpack_bytes(raw, pos, tmp) { return false; } st.image_id = kboot_ddd::clip(tmp[..], 255);
    if !unpack_bytes(raw, pos, tmp) { return false; } st.id = kboot_ddd::clip(tmp[..], 127);
    if !unpack_bytes(raw, pos, tmp) { return false; } st.uid = kboot_ddd::clip(tmp[..], 127);
    if !unpack_bytes(raw, pos, tmp) { return false; } st.sandbox_id = kboot_ddd::clip(tmp[..], 127);
    if !unpack_bytes(raw, pos, tmp) { return false; } st.log_path = kboot_ddd::clip(tmp[..], 1023);
    if !unpack_bytes(raw, pos, tmp) { return false; } st.status = kboot_ddd::clip(tmp[..], 31);
    if !unpack_bytes(raw, pos, tmp) { return false; } st.ip_address = kboot_ddd::clip(tmp[..], 63);
    return pos == raw.len;
}

thread_fn pod_start_worker_thread(work_ch: channel::ByteChannel, done_ch: channel::ByteChannel,
                                  rt: cri_runtime::RuntimeClient) {
    var cm_env: u8[>..] = []; var sec_env: u8[>..] = []; var bind_host_path: u8[>..] = [];
    var node_ip: u8[>..] = []; var sa_dir: u8[>..] = [];
    var pull_auth: u8[>..] = []; var verified_image: u8[>..] = [];
    var sid: u8[>..] = []; var cid: u8[>..] = []; var resp: u8[>..] = [];
    loop {
        let raw, ok = channel::recv_async(work_ch).join();
        if !ok { break; }
        var idx: i64 = -1;
        var batch_locked = false;
        var pod = workload_ctx::PodAggregate { .. };
        var st = runtime_ctx::ContainerState { .. };
        sid.clear(); cid.clear();
        var started = false;
        if unpack_pod_launch_job(raw[..], idx, pull_auth, verified_image, batch_locked, pod, cm_env, sec_env, bind_host_path, node_ip, sa_dir) {
            let prc = cri_runtime::prepare_pod_container(
                rt, pod, cm_env[..], sec_env[..], bind_host_path[..],
                node_ip[..], sid, cid, st, sa_dir[..], pull_auth[..],
                batch_locked, verified_image[..],
            );
            if prc == 1 {
                started = true;
            } else if prc == 0 {
                started = cri_runtime::finish_pod_launch(
                    rt, pod, sid[..], cid[..], cm_env[..], sec_env[..], bind_host_path[..],
                    node_ip[..], st, sa_dir[..], pull_auth[..],
                );
            }
        }
        pack_pod_start_done(idx, started, cid[..], st, resp);
        let _ = channel::send_async(done_ch, resp[..]).join();
    }
}

fn set_pod_image_backoff(db: const kboot_orm::Db&, pod_id: const u8[:]) {
    let bst, berr = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET backoff_until_ms=?, message='ImagePullBackOff' WHERE id=?");
    if !kboot_ddd::is_err(berr) {
        let _ = kboot_orm::sqlite_bind_int(bst, 1, kboot_ddd::now_ms() + 30000);
        let _ = kboot_orm::sqlite_bind_text(bst, 2, pod_id);
        let _ = kboot_orm::sqlite_step(bst);
        kboot_orm::sqlite_finalize(bst);
    }
}

fn start_scheduled_pod(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                       hub: kboot_realtime::WakeHub&, pod: workload_ctx::PodAggregate&,
                       corr: const kboot_ddd::CorrelationContext&,
                       cluster_cidr6: const u8[:] = "", local_node: const u8[:] = "", relay_secret: const u8[:] = "") -> bool {
    if find(pod.extra[..], "\"subPathExpr\"") >= 0 && (find(pod.extra[..], "`") >= 0 || find(pod.env_json[..], "`") >= 0 || find(pod.env_json[..], ":\"..\"") >= 0 || find(pod.env_json[..], "../") >= 0 || find(pod.extra[..], "\"subPathExpr\":\"..") >= 0 || find(pod.extra[..], "../") >= 0) {
        return false;
    }
    var cm_env: u8[>..] = []; var sec_env: u8[>..] = []; var bind_host_path: u8[>..] = [];
    var node = cluster_ctx::NodeAggregate { .. };
    if !prepare_pod_start(db,rt,pod,cm_env,sec_env,bind_host_path,node) { return false; }
    if pod.host_port > 0 {
        let conflict, ok = running_host_port_conflict(db,pod);
        if !ok { return false; }
        if conflict { return fail_host_port_conflict(db,hub,pod,kboot_ddd::now_ms()); }
    }
    append_svc_env_entries(db, pod.ns[..], cm_env);
    var sa_dir: u8[>..] = [];
    if rt.ca_cert_path.len > 0 && rt.jwt_secret.len > 0 && rt.receipt_dir.len > 0 {
        let _ = configmap_projection::project_sa(db, rt.receipt_dir[..], rt.ca_cert_path[..], rt.jwt_secret[..], pod, sa_dir);
    }
    var pull_auth: u8[>..] = [];
    resolve_pull_auth(db, pod, pull_auth);
    var cid: u8[>..] = []; var state = runtime_ctx::ContainerState { .. };
    if !cri_runtime::start_pod(rt,pod,cm_env[..],sec_env[..],bind_host_path[..],node.internal_ip[..],cid,state,sa_dir[..],pull_auth[..]) {
        if state.image_rejected {
            // Exponential-style backoff so non-existent images (e.g. webserver:404) never starve the server loop.
            set_pod_image_backoff(db, pod.meta.id[..]);
        }
        return false;
    }
    return commit_pod_start(db,rt,hub,pod,cid[..],state,corr,false,cluster_cidr6,local_node,relay_secret);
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

fn resolve_probe_port(ex: json::Node?, pnode: json::Node?) -> i64 {
    guard pnode else { return 0; }
    let p, ok = json::as_i64(pnode);
    if ok && p >= 1 && p <= 65535 { return p; }
    let nm, sok = json::as_string(pnode);
    if !sok || nm.len == 0 || !ex { return 0; }
    let ports = json::member(ex, "ports");
    if !ports { return 0; }
    var cur .= ports.first;
    while cur {
        if pod_wire::field(cur, "name") == nm {
            let cp, cok = json::as_i64(json::member(cur, "containerPort"));
            if cok && cp >= 1 && cp <= 65535 { return cp; }
        }
        cur .= cur.next;
    }
    return 0;
}

fn eval_exec_probe(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                   pod: const workload_ctx::PodAggregate&, ex_probe: json::Node?,
                   local_node: const u8[:], relay_secret: const u8[:], is_remote: bool) -> bool {
    let cmd_n = json::member(ex_probe, "command");
    if !cmd_n || !cmd_n.first { return false; }
    var cmd_j: u8[>..] = [];
    pod_wire::append_raw_json(cmd_n, cmd_j, 0);
    if cmd_j.len < 2 || cmd_j[0] != '[' { return false; }
    var ob: u8[>..] = []; var eb: u8[>..] = []; var ec: i64 = 1;
    if is_remote && pod.node_name[..] != local_node {
        var nd = cluster_ctx::NodeAggregate { .. };
        let f_nd, nerr = apiserver_service::qry_get_node(db, pod.node_name[..], nd);
        if kboot_ddd::is_err(nerr) || !f_nd || nd.kubelet_port <= 0 || nd.internal_ip.len == 0 { return false; }
        var exec_sec: u8[>..] = [];
        if rt.jwt_secret.len > 0 {
            let ns_sec = node_relay::derive_node_admin_secret(rt.jwt_secret[..], pod.node_name[..]);
            exec_sec.append(ns_sec[..]);
        } else {
            exec_sec.append(relay_secret);
        }
        let rerr = node_relay::remote_exec_container(
            nd.internal_ip[..], nd.kubelet_port as! i32, exec_sec[..],
            pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..],
            pod.node_uid[..], cmd_j[..], ob, eb, ec, pod.container_name[..],
        );
        return !kboot_ddd::is_err(rerr) && ec == 0;
    }
    let lerr = cri_runtime::exec_container_argv(
        rt, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..],
        cmd_j[..], ob, eb, ec, pod.node_uid[..],
    );
    return !kboot_ddd::is_err(lerr) && ec == 0;
}

fn grpc_health_probe_fd(fd: i64, service: const u8[:]) -> bool {
    let _ = net::set_timeout(fd, 1500, 1500);
    var req: u8[>..] = [];
    req.append("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    req.push(0); req.push(0); req.push(0); req.push(4); req.push(0);
    req.push(0); req.push(0); req.push(0); req.push(0);
    var hpack: u8[>..] = [];
    hpack.push(0x83); // :method POST
    hpack.push(0x86); // :scheme http
    hpack.push(0x04); hpack.push(28); hpack.append("/grpc.health.v1.Health/Check");
    hpack.push(0x01); hpack.push(9); hpack.append("localhost");
    hpack.push(0x00); hpack.push(12); hpack.append("content-type"); hpack.push(16); hpack.append("application/grpc");
    hpack.push(0x00); hpack.push(2); hpack.append("te"); hpack.push(8); hpack.append("trailers");
    req.push(((hpack.len >> 16) & 0xff) as! u8);
    req.push(((hpack.len >> 8) & 0xff) as! u8);
    req.push((hpack.len & 0xff) as! u8);
    req.push(1); req.push(0x04);
    req.push(0); req.push(0); req.push(0); req.push(1);
    req.append(hpack[..]);
    var pb: u8[>..] = [];
    if service.len > 0 && service.len < 120 {
        pb.push(0x0a); pb.push(service.len as! u8); pb.append(service);
    }
    let dlen = 5 + pb.len;
    req.push(((dlen >> 16) & 0xff) as! u8);
    req.push(((dlen >> 8) & 0xff) as! u8);
    req.push((dlen & 0xff) as! u8);
    req.push(0); req.push(0x01);
    req.push(0); req.push(0); req.push(0); req.push(1);
    req.push(0);
    req.push(((pb.len >> 24) & 0xff) as! u8);
    req.push(((pb.len >> 16) & 0xff) as! u8);
    req.push(((pb.len >> 8) & 0xff) as! u8);
    req.push((pb.len & 0xff) as! u8);
    req.append(pb[..]);
    if !net::write_all(fd, req[..]) { return false; }
    var resp: u8[>..] = [];
    var chunk: u8[>..] = [];
    for _ in 6 {
        chunk.clear();
        let n = net::read(fd, chunk, 1024);
        if n <= 0 { break; }
        resp.append(chunk[..]);
        var p: i64 = 0;
        while p + 9 <= resp.len {
            let flen = ((resp[p] as i64) << 16) | ((resp[p + 1] as i64) << 8) | (resp[p + 2] as i64);
            let ftype = resp[p + 3];
            let fflags = resp[p + 4];
            if p + 9 + flen > resp.len { break; }
            let pl = resp[p + 9..p + 9 + flen];
            if ftype == 4 && (fflags & 1) == 0 {
                var sack: u8[9] = [0, 0, 0, 4, 1, 0, 0, 0, 0];
                let _ = net::write_all(fd, sack[..]);
            } else if ftype == 0 && pl.len >= 7 {
                var k: i64 = 5;
                while k + 1 < pl.len {
                    if pl[k] == 0x08 { return pl[k + 1] == 1; }
                    k += 1;
                }
                return false;
            } else if ftype == 1 && (fflags & 1) != 0 {
                return false;
            }
            p += 9 + flen;
        }
    }
    return false;
}

fn build_http_probe_req(hg: json::Node?, path: const u8[:], req_out: u8[>..]&) {
    req_out.clear();
    let h_raw = pod_wire::field(hg, "host");
    let host_v: const u8[:] = if h_raw.len > 0 && tls_pki::http_path_safe(h_raw) { h_raw } else { "localhost" };
    format(req_out, "GET ", path, " HTTP/1.1\r\nHost: ", host_v, "\r\n");
    let hdrs = json::member(hg, "httpHeaders");
    if hdrs {
        var hi .= hdrs.first;
        while hi {
            let hn = pod_wire::field(hi, "name");
            let hv = pod_wire::field(hi, "value");
            if hn.len > 0 && tls_pki::http_path_safe(hn) && find(hv, "\r") < 0 && find(hv, "\n") < 0 {
                format(req_out, hn, ": ", hv, "\r\n");
            }
            hi .= hi.next;
        }
    }
    req_out.append("Connection: close\r\n\r\n");
}

fn probe_timeout_ms(probe: json::Node?) -> i32 {
    let ts, ok = json::as_i64(json::member(probe, "timeoutSeconds"));
    if ok && ts >= 1 && ts <= 60 { return (ts * 1000) as! i32; }
    return 1500;
}

fn eval_probe_dial(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                   pod: const workload_ctx::PodAggregate&, ex: json::Node?, probe: json::Node?,
                   local_node: const u8[:], relay_secret: const u8[:], is_remote: bool) -> bool {
    guard probe else { return true; }
    let to_ms = probe_timeout_ms(probe);
    let ex_p = json::member(probe, "exec");
    if ex_p {
        return eval_exec_probe(db, rt, pod, ex_p, local_node, relay_secret, is_remote);
    }
    let ts = json::member(probe, "tcpSocket");
    if ts {
        let p = resolve_probe_port(ex, json::member(ts, "port"));
        if p < 1 || p > 65535 { return false; }
        let fd = if is_remote {
            net_services::dial_backend(db, rt, pod.pod_ip[..], pod.meta.id[..], p as! i32, local_node, relay_secret)
        } else {
            cri_runtime::dial_pod_tcp(rt, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..], pod.pod_ip[..], p as! i32, pod.node_uid[..])
        };
        if fd <= 0 { return false; }
        net::close(fd);
        return true;
    }
    let hg = json::member(probe, "httpGet");
    if hg {
        let p = resolve_probe_port(ex, json::member(hg, "port"));
        if p < 1 || p > 65535 { return false; }
        let raw_path = pod_wire::field(hg, "path");
        let path: const u8[:] = if raw_path.len > 0 { raw_path } else { "/" };
        if !tls_pki::http_path_safe(path) { return false; }
        let scheme = pod_wire::field(hg, "scheme");
        let fd = if is_remote {
            net_services::dial_backend(db, rt, pod.pod_ip[..], pod.meta.id[..], p as! i32, local_node, relay_secret)
        } else {
            cri_runtime::dial_pod_tcp(rt, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..], pod.pod_ip[..], p as! i32, pod.node_uid[..])
        };
        if fd <= 0 { return false; }
        defer net::close(fd);
        let _ = net::set_timeout(fd, to_ms, to_ms);
        if scheme == "HTTPS" || scheme == "https" {
            return tls_pki::https_probe_fd(fd, path);
        }
        var req: u8[>..] = [];
        build_http_probe_req(hg, path, req);
        if !net::write_all(fd, req[..]) { return false; }
        var resp: u8[>..] = [];
        let n = net::read(fd, resp, 512);
        if n < 12 || !starts_with(resp[..], "HTTP/") { return false; }
        let sp = find(resp[..], " ");
        if sp < 0 || sp + 4 > resp.len { return false; }
        let code, cok = parse_int(resp[sp + 1..sp + 4]);
        return cok && code >= 200 && code < 400;
    }
    let gp = json::member(probe, "grpc");
    if gp {
        let p = resolve_probe_port(ex, json::member(gp, "port"));
        if p < 1 || p > 65535 { return false; }
        let fd = if is_remote {
            net_services::dial_backend(db, rt, pod.pod_ip[..], pod.meta.id[..], p as! i32, local_node, relay_secret)
        } else {
            cri_runtime::dial_pod_tcp(rt, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..], pod.pod_ip[..], p as! i32, pod.node_uid[..])
        };
        if fd <= 0 { return false; }
        defer net::close(fd);
        return grpc_health_probe_fd(fd, pod_wire::field(gp, "service"));
    }
    return true;
}

fn eval_probe(rt: const cri_runtime::RuntimeClient&, pod: const workload_ctx::PodAggregate&, ex: json::Node?, probe: json::Node?) -> bool {
    guard probe else { return true; }
    let to_ms = probe_timeout_ms(probe);
    let ex_p = json::member(probe, "exec");
    if ex_p {
        let cmd_n = json::member(ex_p, "command");
        if !cmd_n || !cmd_n.first { return false; }
        var cmd_j: u8[>..] = [];
        pod_wire::append_raw_json(cmd_n, cmd_j, 0);
        if cmd_j.len < 2 || cmd_j[0] != '[' { return false; }
        var ob: u8[>..] = []; var eb: u8[>..] = []; var ec: i64 = 1;
        let lerr = cri_runtime::exec_container_argv(
            rt, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..],
            cmd_j[..], ob, eb, ec, pod.node_uid[..],
        );
        return !kboot_ddd::is_err(lerr) && ec == 0;
    }
    let ts = json::member(probe, "tcpSocket");
    if ts {
        let p = resolve_probe_port(ex, json::member(ts, "port"));
        if p < 1 || p > 65535 { return false; }
        let fd = cri_runtime::dial_pod_tcp(rt, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..], pod.pod_ip[..], p as! i32, pod.node_uid[..]);
        if fd <= 0 { return false; }
        net::close(fd);
        return true;
    }
    let hg = json::member(probe, "httpGet");
    if hg {
        let p = resolve_probe_port(ex, json::member(hg, "port"));
        if p < 1 || p > 65535 { return false; }
        let raw_path = pod_wire::field(hg, "path");
        let path: const u8[:] = if raw_path.len > 0 { raw_path } else { "/" };
        if !tls_pki::http_path_safe(path) { return false; }
        let scheme = pod_wire::field(hg, "scheme");
        let fd = cri_runtime::dial_pod_tcp(rt, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..], pod.pod_ip[..], p as! i32, pod.node_uid[..]);
        if fd <= 0 { return false; }
        defer net::close(fd);
        let _ = net::set_timeout(fd, to_ms, to_ms);
        if scheme == "HTTPS" || scheme == "https" {
            return tls_pki::https_probe_fd(fd, path);
        }
        var req: u8[>..] = [];
        build_http_probe_req(hg, path, req);
        if !net::write_all(fd, req[..]) { return false; }
        var resp: u8[>..] = [];
        let n = net::read(fd, resp, 512);
        if n < 12 || !starts_with(resp[..], "HTTP/") { return false; }
        let sp = find(resp[..], " ");
        if sp < 0 || sp + 4 > resp.len { return false; }
        let code, cok = parse_int(resp[sp + 1..sp + 4]);
        return cok && code >= 200 && code < 400;
    }
    let gp = json::member(probe, "grpc");
    if gp {
        let p = resolve_probe_port(ex, json::member(gp, "port"));
        if p < 1 || p > 65535 { return false; }
        let fd = cri_runtime::dial_pod_tcp(rt, pod.runtime_container_id[..], pod.meta.id[..], pod.node_name[..], pod.pod_ip[..], p as! i32, pod.node_uid[..]);
        if fd <= 0 { return false; }
        defer net::close(fd);
        return grpc_health_probe_fd(fd, pod_wire::field(gp, "service"));
    }
    return true;
}

// Dynamic per-container probe state table (pruned on Pod exit/deletion; no 256-Pod cap, non-blocking periodSeconds scheduling).
struct PodProbeState {
    pod_id: u8[..63] = "",
    cid: u8[..63] = "",
    started_at_ms: i64 = 0,
    last_seen_ms: i64 = 0,
    startup_passed: bool = false,
    startup_fails: i64 = 0,
    last_startup_ms: i64 = 0,
    ready_succs: i64 = 0,
    ready_fails: i64 = 0,
    last_ready_ms: i64 = 0,
    live_fails: i64 = 0,
    last_live_ms: i64 = 0,
}
var g_probe_states: PodProbeState[>..] = [];

fn probe_state_slot(pod_id: const u8[:], cid: const u8[:], now_ms: i64) -> i64 {
    let cid_key = kboot_ddd::clip(cid, 63);
    for i in g_probe_states.len {
        if g_probe_states[i].pod_id[..] == pod_id {
            g_probe_states[i].last_seen_ms = now_ms;
            if g_probe_states[i].cid[..] != cid_key {
                g_probe_states[i].cid = cid_key;
                g_probe_states[i].started_at_ms = now_ms;
                g_probe_states[i].startup_passed = false;
                g_probe_states[i].startup_fails = 0;
                g_probe_states[i].last_startup_ms = 0;
                g_probe_states[i].ready_succs = 0;
                g_probe_states[i].ready_fails = 0;
                g_probe_states[i].last_ready_ms = 0;
                g_probe_states[i].live_fails = 0;
                g_probe_states[i].last_live_ms = 0;
            }
            return i;
        }
    }
    // Reuse an expired slot (>=120s idle) in-place (no shrink -> §5.1 safe, O(live Pods) memory).
    for i in g_probe_states.len {
        if now_ms - g_probe_states[i].last_seen_ms >= 120000 {
            g_probe_states[i] = PodProbeState {
                pod_id: kboot_ddd::clip(pod_id, 63),
                cid: cid_key,
                started_at_ms: now_ms,
                last_seen_ms: now_ms,
                ..
            };
            return i;
        }
    }
    let idx = g_probe_states.len;
    g_probe_states.push(PodProbeState {
        pod_id: kboot_ddd::clip(pod_id, 63),
        cid: cid_key,
        started_at_ms: now_ms,
        last_seen_ms: now_ms,
        ..
    });
    return idx;
}

fn probe_period_ms(probe: json::Node?) -> i64 {
    let pv, pok = json::as_i64(json::member(probe, "periodSeconds"));
    if pok && pv >= 1 { return pv * 1000; }
    // Default fast responsiveness when periodSeconds omitted while avoiding tight-loop spin.
    return 1000;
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
    if exists && runtime_ctx::live_identity(pod,st,record) {
        // A crash may have interrupted publication after the transaction.
        if rt.private_kubelet && pod.host_port > 0 {
            let _ = cri_runtime::publish_host_ports(rt,pod,st);
        }
        observations.push(record);
    }
    let phase,code,msg = runtime_ctx::observation(exists,st,pod.pod_ip[..]);
    if phase.len == 0 {
        // Launch any newly-added ephemeralContainers inside this running Pod's sandbox.
        if pod.extra.len > 2 && find(pod.extra[..], "\"ephemeralContainers\"") >= 0 && pod.runtime_container_id.len > 0 {
            var en_ec: json::Node[>..] = []; var eb_ec: u8[>..] = [];
            let er_ec, ee_ec = json::parse(pod.extra[..], en_ec, eb_ec);
            let ephem_c = if ee_ec.len == 0 && er_ec { json::member(er_ec, "ephemeralContainers") } else { null };
            if ephem_c && ephem_c.first {
                var ec_i .= ephem_c.first;
                while ec_i {
                    let ecn = pod_wire::field(ec_i, "name");
                    if ecn.len > 0 {
                        var ec_cid: u8[>..] = [];
                        if !cri_runtime::find_pod_container_id(rt, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], ecn, ec_cid) {
                            let _ = cri_runtime::start_ephemeral_container(rt, pod, pod.runtime_container_id[..], ec_i, "");
                        }
                    }
                    ec_i .= ec_i.next;
                }
            }
        }
        // Live hot-reload projected ConfigMap/Secret/SA volumes and rotate default SA token at 80% TTL.
        if pod.extra.len > 2 && find(pod.extra[..], "\"volumes\"") >= 0 {
            let _ = configmap_projection::refresh(db, rt.receipt_dir[..], pod, rt.jwt_secret[..]);
        }
        if rt.jwt_secret.len > 0 && rt.receipt_dir.len > 0 {
            configmap_projection::refresh_sa(db, rt.receipt_dir[..], rt.jwt_secret[..], pod);
        }
        // Container is healthy in krun; evaluate non-blocking startupProbe, readinessProbe & livenessProbe honoring periodSeconds/successThreshold/failureThreshold.
        if pod.extra.len > 2 && pod.pod_ip.len > 0 &&
           (find(pod.extra[..], "\"startupProbe\"") >= 0 || find(pod.extra[..], "\"readinessProbe\"") >= 0 || find(pod.extra[..], "\"livenessProbe\"") >= 0) {
            var pnodes: json::Node[>..] = []; var pbuf: u8[>..] = [];
            let ex, perr = json::parse(pod.extra[..], pnodes, pbuf);
            if perr.len == 0 && ex {
                let now = kboot_ddd::now_ms();
                let pslot = probe_state_slot(pod.meta.id[..], pod.runtime_container_id[..], now);
                let started_ms = g_probe_states[pslot].started_at_ms;
                let sp = json::member(ex, "startupProbe");
                if sp && !g_probe_states[pslot].startup_passed {
                    let sdelay_s, sdok = json::as_i64(json::member(sp, "initialDelaySeconds"));
                    let sdelay_ms = if sdok && sdelay_s > 0 { sdelay_s * 1000 } else { 0 };
                    let sft_v, sft_ok = json::as_i64(json::member(sp, "failureThreshold"));
                    let sft: i64 = if sft_ok && sft_v >= 1 { sft_v } else { 30 };
                    let sper_ms = probe_period_ms(sp);
                    if pod.ready != 0 {
                        let _ = apiserver_service::cmd_set_pod_ready(db, pod.meta.id[..], 0, now);
                    }
                    if now - started_ms >= sdelay_ms && (g_probe_states[pslot].last_startup_ms == 0 || now - g_probe_states[pslot].last_startup_ms >= sper_ms) {
                        g_probe_states[pslot].last_startup_ms = now;
                        if eval_probe(rt, pod, ex, sp) {
                            g_probe_states[pslot].startup_passed = true;
                            g_probe_states[pslot].startup_fails = 0;
                        } else {
                            g_probe_states[pslot].startup_fails += 1;
                            if g_probe_states[pslot].startup_fails >= sft {
                                g_probe_states[pslot].startup_fails = 0;
                                let _ = cri_runtime::cleanup_pod(rt, pod.node_name[..], pod.node_uid[..], pod.meta.id[..]);
                                let _ = apiserver_service::cmd_restart_pod_liveness(db, pod.meta.id[..], now);
                                enterprise_service::emit_k8s_event(db, pod.ns[..], "Pod", pod.name[..], "Unhealthy", "Startup probe failed", "Warning");
                                return true;
                            }
                        }
                    }
                    return false;
                }
                let rp = json::member(ex, "readinessProbe");
                if rp {
                    let rdelay_s, rdok = json::as_i64(json::member(rp, "initialDelaySeconds"));
                    let rdelay_ms = if rdok && rdelay_s > 0 { rdelay_s * 1000 } else { 0 };
                    let rper_ms = probe_period_ms(rp);
                    let rst_v, rst_ok = json::as_i64(json::member(rp, "successThreshold"));
                    let rst: i64 = if rst_ok && rst_v >= 1 { rst_v } else { 1 };
                    let rft_v, rft_ok = json::as_i64(json::member(rp, "failureThreshold"));
                    let rft: i64 = if rft_ok && rft_v >= 1 { rft_v } else { 1 };
                    if now - started_ms < rdelay_ms {
                        if pod.ready != 0 {
                            let _ = apiserver_service::cmd_set_pod_ready(db, pod.meta.id[..], 0, now);
                            return true;
                        }
                    } else if g_probe_states[pslot].last_ready_ms == 0 || now - g_probe_states[pslot].last_ready_ms >= rper_ms {
                        g_probe_states[pslot].last_ready_ms = now;
                        if eval_probe(rt, pod, ex, rp) {
                            g_probe_states[pslot].ready_fails = 0;
                            g_probe_states[pslot].ready_succs += 1;
                            if g_probe_states[pslot].ready_succs >= rst && pod.ready == 0 {
                                let _ = apiserver_service::cmd_set_pod_ready(db, pod.meta.id[..], 1, now);
                                return true;
                            }
                        } else {
                            g_probe_states[pslot].ready_succs = 0;
                            g_probe_states[pslot].ready_fails += 1;
                            if g_probe_states[pslot].ready_fails >= rft && pod.ready != 0 {
                                let _ = apiserver_service::cmd_set_pod_ready(db, pod.meta.id[..], 0, now);
                                return true;
                            }
                        }
                    }
                }
                let lp = json::member(ex, "livenessProbe");
                if lp {
                    let delay_s, dok = json::as_i64(json::member(lp, "initialDelaySeconds"));
                    let delay_ms = if dok && delay_s > 0 { delay_s * 1000 } else { 0 };
                    let ft_v, ft_ok = json::as_i64(json::member(lp, "failureThreshold"));
                    let ft: i64 = if ft_ok && ft_v >= 1 { ft_v } else { 3 };
                    let lper_ms = probe_period_ms(lp);
                    if now - started_ms >= delay_ms && (g_probe_states[pslot].last_live_ms == 0 || now - g_probe_states[pslot].last_live_ms >= lper_ms) {
                        g_probe_states[pslot].last_live_ms = now;
                        if eval_probe(rt, pod, ex, lp) {
                            g_probe_states[pslot].live_fails = 0;
                        } else {
                            g_probe_states[pslot].live_fails += 1;
                            if g_probe_states[pslot].live_fails >= ft {
                                g_probe_states[pslot].live_fails = 0;
                                let _ = cri_runtime::cleanup_pod(rt, pod.node_name[..], pod.node_uid[..], pod.meta.id[..]);
                                let _ = apiserver_service::cmd_restart_pod_liveness(db, pod.meta.id[..], now);
                                enterprise_service::emit_k8s_event(db, pod.ns[..], "Pod", pod.name[..], "Unhealthy", "Liveness probe failed", "Warning");
                                return true;
                            }
                        }
                    }
                }
            }
        }
        return false;
    }
    var tm_msg: u8[>..] = [];
    if phase == "Succeeded" || phase == "Failed" {
        var tmpath_s: u8[>..] = [];
        if pod.extra.len > 2 && find(pod.extra[..], "\"terminationMessagePath\"") >= 0 {
            var tn: json::Node[>..] = []; var tb: u8[>..] = [];
            let tr, te = json::parse(pod.extra[..], tn, tb);
            if te.len == 0 && tr { tmpath_s.append(pod_wire::field(tr, "terminationMessagePath")); }
        }
        cri_runtime::read_termination_msg_file(st.log_path[..], tmpath_s[..], tm_msg);
        if tm_msg.len == 0 && phase == "Failed" && code != 0 && find(pod.extra[..], "\"FallbackToLogsOnError\"") >= 0 {
            var raw_l: u8[>..] = [];
            if !kboot_ddd::is_err(cri_runtime::read_container_log(st, raw_l)) && raw_l.len > 0 {
                let lstart = if raw_l.len > 250 { raw_l.len - 250 } else { 0 };
                tm_msg.append(raw_l[lstart..]);
            }
        }
    }
    let eff_msg: const u8[:] = if tm_msg.len > 0 { tm_msg[..] } else { msg };
    var saved = workload_ctx::PodAggregate { .. };
    let updated = !kboot_ddd::is_err(apiserver_service::cmd_update_pod_status(db,hub,pod.ns[..],pod.name[..],
        phase,pod.runtime_container_id[..],if phase == "Running" { st.ip_address[..] } else { "" },code,eff_msg,
        pod.meta.loaded_version,pod.meta.id[..],pod.node_name[..],saved,pod.node_uid[..],corr));
    if updated && saved.phase[..] == "Scheduled" {
        let _ = cri_runtime::cleanup_pod(rt, pod.node_name[..], pod.node_uid[..], pod.meta.id[..]);
    }
    return updated;
}

// Finalizer-enforced cleanup: NEVER removes finalizer or purges Pod row until krun confirms removal!
fn cleanup_terminating_pod(db: const kboot_orm::Db&, rt: const cri_runtime::RuntimeClient&,
                           hub: kboot_realtime::WakeHub&, pod: workload_ctx::PodAggregate&,
                           corr: const kboot_ddd::CorrelationContext&,
                           local_node: const u8[:] = "", relay_secret: const u8[:] = "") -> bool {
    if pod.deletion_timestamp_ms <= 0 { return false; }
    let hook_t0_ms = kboot_ddd::now_ms();
    if pod.extra.len > 2 && find(pod.extra[..], "\"preStop\"") >= 0 && pod.runtime_container_id.len > 0 {
        var ln: json::Node[>..] = []; var lb: u8[>..] = [];
        let lr, le = json::parse(pod.extra[..], ln, lb);
        if le.len == 0 && lr {
            let pre_s = json::member(json::member(lr, "lifecycle"), "preStop");
            if pre_s { run_local_lifecycle_hook(db, rt, pod, pod.runtime_container_id[..], pod.pod_ip[..], pre_s, local_node, relay_secret); }
            let scs = json::member(lr, "sidecars");
            if scs {
                var sci .= scs.first;
                while sci {
                    let pres = json::member(json::member(sci, "lifecycle"), "preStop");
                    if pres {
                        var sc_cid: u8[>..] = [];
                        let snm = pod_wire::field(sci, "name");
                        if snm.len > 0 && cri_runtime::find_pod_container_id(rt, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], snm, sc_cid) {
                            run_local_lifecycle_hook(db, rt, pod, sc_cid[..], pod.pod_ip[..], pres, local_node, relay_secret);
                        }
                    }
                    sci .= sci.next;
                }
            }
            let inits = json::member(lr, "initContainers");
            if inits {
                var ici .= inits.first;
                while ici {
                    let prei = json::member(json::member(ici, "lifecycle"), "preStop");
                    if prei {
                        var ic_cid: u8[>..] = [];
                        let inm = pod_wire::field(ici, "name");
                        if inm.len > 0 && cri_runtime::find_pod_container_id(rt, pod.meta.id[..], pod.node_name[..], pod.node_uid[..], inm, ic_cid) {
                            run_local_lifecycle_hook(db, rt, pod, ic_cid[..], pod.pod_ip[..], prei, local_node, relay_secret);
                        }
                    }
                    ici .= ici.next;
                }
            }
        }
    }
    let grace_raw = pod_wire::pod_grace_period_sec(pod.extra[..]);
    let hook_elapsed_s = (kboot_ddd::now_ms() - hook_t0_ms) / 1000;
    let grace_sec: i64 = if grace_raw <= 0 { 0 } else if hook_elapsed_s >= grace_raw { 1 } else { grace_raw - hook_elapsed_s };
    let cleaned = pod.node_name.len == 0 || cri_runtime::cleanup_pod(rt,pod.node_name[..],pod.node_uid[..],pod.meta.id[..],grace_sec);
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
                 kubelet_port: i64 = 0, cluster_cidr6: const u8[:] = "", relay_secret: const u8[:] = "") -> i64 {
    observations.clear();
    var current = cluster_ctx::NodeAggregate { .. };
    if kboot_ddd::is_err(register_node_at(db,rt,hub,node_name,ip,now_ms,current,kubelet_port,"","","",true)) { return 0; }
    var pods: workload_ctx::PodAggregate[>..] = [];
    if kboot_ddd::is_err(apiserver_service::qry_list_pods(db, "", pods)) { return 0; }
    let corr = kboot_ddd::correlation_new("kubelet", node_name, "cluster");
    var ops: i64 = 0;
    var inventory: cri_runtime::WorkerContainer[>..] = [];
    var listed = false;
    var available = false;
    var batch_idx: i64[>..] = [];
    var deferred_starts: i64[>..] = [];

    for i in pods.len {
        var pod = pods[i];
        if pod.node_name.len > 0 && (pod.node_uid[..] != current.meta.id[..] || pod.node_name[..] != node_name) {
            if pod.phase[..] == "Scheduled" && pod.deletion_timestamp_ms == 0 && pod.host_port > 0 {
                var hp_conflict = false;
                for oi in pods.len {
                    let op = pods[oi];
                    if op.meta.id[..] == pod.meta.id[..] || op.deletion_timestamp_ms > 0 { continue; }
                    if op.node_name[..] == pod.node_name[..] && op.phase[..] == "Running" &&
                       hostport_entries_conflict(pod.extra[..], pod.host_port, op.extra[..], op.host_port) {
                        hp_conflict = true; break;
                    }
                }
                if hp_conflict {
                    if fail_host_port_conflict(db,hub,pod,now_ms) { ops += 1; }
                    continue;
                }
            }
            if pod.phase[..] == "Running" && pod.deletion_timestamp_ms == 0 && pod.pod_ip.len > 0 &&
               pod.extra.len > 2 && (find(pod.extra[..], "\"startupProbe\"") >= 0 || find(pod.extra[..], "\"readinessProbe\"") >= 0 || find(pod.extra[..], "\"livenessProbe\"") >= 0) {
                var pnodes: json::Node[>..] = []; var pbuf: u8[>..] = [];
                let ex, perr = json::parse(pod.extra[..], pnodes, pbuf);
                if perr.len == 0 && ex {
                    let pslot_r = probe_state_slot(pod.meta.id[..], pod.runtime_container_id[..], now_ms);
                    let started_r = g_probe_states[pslot_r].started_at_ms;
                    let sp_r = json::member(ex, "startupProbe");
                    if sp_r && !g_probe_states[pslot_r].startup_passed {
                        let sdelay_s, sdok = json::as_i64(json::member(sp_r, "initialDelaySeconds"));
                        let sdelay_ms = if sdok && sdelay_s > 0 { sdelay_s * 1000 } else { 0 };
                        let sft_v, sft_ok = json::as_i64(json::member(sp_r, "failureThreshold"));
                        let sft: i64 = if sft_ok && sft_v >= 1 { sft_v } else { 30 };
                        let sper_ms = probe_period_ms(sp_r);
                        if pod.ready != 0 { let _ = apiserver_service::cmd_set_pod_ready(db, pod.meta.id[..], 0, now_ms); }
                        if now_ms - started_r >= sdelay_ms && (g_probe_states[pslot_r].last_startup_ms == 0 || now_ms - g_probe_states[pslot_r].last_startup_ms >= sper_ms) {
                            g_probe_states[pslot_r].last_startup_ms = now_ms;
                            if eval_probe_dial(db, rt, pod, ex, sp_r, node_name, relay_secret, true) {
                                g_probe_states[pslot_r].startup_passed = true;
                                g_probe_states[pslot_r].startup_fails = 0;
                            } else {
                                g_probe_states[pslot_r].startup_fails += 1;
                                if g_probe_states[pslot_r].startup_fails >= sft {
                                    g_probe_states[pslot_r].startup_fails = 0;
                                    var rnd = cluster_ctx::NodeAggregate { .. };
                                    let rf, _ = apiserver_service::qry_get_node(db, pod.node_name[..], rnd);
                                    if rf && rnd.kubelet_port > 0 && rnd.internal_ip.len > 0 && rt.jwt_secret.len > 0 {
                                        let asec = node_relay::derive_node_admin_secret(rt.jwt_secret[..], pod.node_name[..]);
                                        let _ = node_relay::remote_stop_container(rnd.internal_ip[..], rnd.kubelet_port as! i32, asec[..], pod.meta.id[..], pod.node_name[..], pod.node_uid[..], pod.runtime_container_id[..], 1);
                                    }
                                    let _ = apiserver_service::cmd_restart_pod_liveness(db, pod.meta.id[..], now_ms);
                                    enterprise_service::emit_k8s_event(db, pod.ns[..], "Pod", pod.name[..], "Unhealthy", "Startup probe failed", "Warning");
                                    ops += 1;
                                }
                            }
                        }
                        continue;
                    }
                    let rp = json::member(ex, "readinessProbe");
                    if rp {
                        let rdelay_s, rdok = json::as_i64(json::member(rp, "initialDelaySeconds"));
                        let rdelay_ms = if rdok && rdelay_s > 0 { rdelay_s * 1000 } else { 0 };
                        let rper_ms = probe_period_ms(rp);
                        let rst_v, rst_ok = json::as_i64(json::member(rp, "successThreshold"));
                        let rst: i64 = if rst_ok && rst_v >= 1 { rst_v } else { 1 };
                        let rft_v, rft_ok = json::as_i64(json::member(rp, "failureThreshold"));
                        let rft: i64 = if rft_ok && rft_v >= 1 { rft_v } else { 1 };
                        if now_ms - started_r < rdelay_ms {
                            if pod.ready != 0 {
                                let _ = apiserver_service::cmd_set_pod_ready(db, pod.meta.id[..], 0, now_ms);
                                ops += 1;
                            }
                        } else if g_probe_states[pslot_r].last_ready_ms == 0 || now_ms - g_probe_states[pslot_r].last_ready_ms >= rper_ms {
                            g_probe_states[pslot_r].last_ready_ms = now_ms;
                            if eval_probe_dial(db, rt, pod, ex, rp, node_name, relay_secret, true) {
                                g_probe_states[pslot_r].ready_fails = 0;
                                g_probe_states[pslot_r].ready_succs += 1;
                                if g_probe_states[pslot_r].ready_succs >= rst && pod.ready == 0 {
                                    let _ = apiserver_service::cmd_set_pod_ready(db, pod.meta.id[..], 1, now_ms);
                                    ops += 1;
                                }
                            } else {
                                g_probe_states[pslot_r].ready_succs = 0;
                                g_probe_states[pslot_r].ready_fails += 1;
                                if g_probe_states[pslot_r].ready_fails >= rft && pod.ready != 0 {
                                    let _ = apiserver_service::cmd_set_pod_ready(db, pod.meta.id[..], 0, now_ms);
                                    ops += 1;
                                }
                            }
                        }
                    }
                    let lp = json::member(ex, "livenessProbe");
                    if lp {
                        let ldelay_s, ldok = json::as_i64(json::member(lp, "initialDelaySeconds"));
                        let ldelay_ms = if ldok && ldelay_s > 0 { ldelay_s * 1000 } else { 0 };
                        let ft_v, ft_ok = json::as_i64(json::member(lp, "failureThreshold"));
                        let ft: i64 = if ft_ok && ft_v >= 1 { ft_v } else { 3 };
                        let lper_ms = probe_period_ms(lp);
                        if now_ms - started_r >= ldelay_ms && (g_probe_states[pslot_r].last_live_ms == 0 || now_ms - g_probe_states[pslot_r].last_live_ms >= lper_ms) {
                            g_probe_states[pslot_r].last_live_ms = now_ms;
                            if eval_probe_dial(db, rt, pod, ex, lp, node_name, relay_secret, true) {
                                g_probe_states[pslot_r].live_fails = 0;
                            } else {
                                g_probe_states[pslot_r].live_fails += 1;
                                if g_probe_states[pslot_r].live_fails >= ft {
                                    g_probe_states[pslot_r].live_fails = 0;
                                    var rnd = cluster_ctx::NodeAggregate { .. };
                                    let rf, _ = apiserver_service::qry_get_node(db, pod.node_name[..], rnd);
                                    if rf && rnd.kubelet_port > 0 && rnd.internal_ip.len > 0 && rt.jwt_secret.len > 0 {
                                        let asec = node_relay::derive_node_admin_secret(rt.jwt_secret[..], pod.node_name[..]);
                                        let _ = node_relay::remote_stop_container(rnd.internal_ip[..], rnd.kubelet_port as! i32, asec[..], pod.meta.id[..], pod.node_name[..], pod.node_uid[..], pod.runtime_container_id[..], 1);
                                    }
                                    let _ = apiserver_service::cmd_restart_pod_liveness(db, pod.meta.id[..], now_ms);
                                    enterprise_service::emit_k8s_event(db, pod.ns[..], "Pod", pod.name[..], "Unhealthy", "Liveness probe failed", "Warning");
                                    ops += 1;
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }
        if pod.deletion_timestamp_ms > 0 {
            if cleanup_terminating_pod(db, rt, hub, pod, corr, node_name, relay_secret) { ops += 1; }
        } else if pod.phase[..] == "Failed" && pod.runtime_container_id.len > 0 && find(pod.message[..], "deadline") >= 0 {
            // Stop containers for Pods marked Failed by activeDeadlineSeconds.
            if cri_runtime::cleanup_pod(rt, pod.node_name[..], pod.node_uid[..], pod.meta.id[..], 1) {
                let cst_d, cerr_d = kboot_orm::db_prepare(db, "UPDATE k3s_pods SET runtime_container_id='' WHERE id=?");
                if !kboot_ddd::is_err(cerr_d) {
                    let _ = kboot_orm::sqlite_bind_text(cst_d, 1, pod.meta.id[..]);
                    let _ = kboot_orm::sqlite_step(cst_d);
                    kboot_orm::sqlite_finalize(cst_d);
                }
                ops += 1;
            }
        } else if pod.node_uid.len > 0 && pod.phase[..] == "Scheduled" {
            if rt.socket_path.len == 0 || pod.backoff_until_ms > now_ms { continue; }
            // Share one complete snapshot per pass. A failed list is not an empty list.
            if !listed {
                available = cri_runtime::worker_inventory(rt,node_name,current.meta.id[..],inventory);
                listed = true;
            }
            if !available { continue; }
            var state = runtime_ctx::ContainerState { .. };
            if !cri_runtime::recover_start(rt,inventory[..],pod,state) { continue; }
            if state.id.len > 0 {
                if commit_pod_start(db,rt,hub,pod,state.id[..],state,corr,true,cluster_cidr6,node_name,relay_secret) { ops += 1; }
            } else {
                // Collect independent Scheduled Pods for bounded parallel CRI launch (preserving exclusive ownership and hostPort safety).
                if find(pod.extra[..], "\"subPathExpr\"") >= 0 && (find(pod.extra[..], "`") >= 0 || find(pod.env_json[..], "`") >= 0 || find(pod.env_json[..], ":\"..\"") >= 0 || find(pod.env_json[..], "../") >= 0 || find(pod.extra[..], "\"subPathExpr\":\"..") >= 0 || find(pod.extra[..], "../") >= 0) {
                    continue;
                }
                var batch_hp_conflict = false;
                if pod.host_port > 0 || find(pod.extra[..], "\"hostPort\"") >= 0 {
                    for bi in batch_idx.len {
                        let prev = pods[batch_idx[bi]];
                        if (prev.host_port > 0 || find(prev.extra[..], "\"hostPort\"") >= 0) &&
                           hostport_entries_conflict(pod.extra[..], pod.host_port, prev.extra[..], prev.host_port) {
                            batch_hp_conflict = true;
                            break;
                        }
                    }
                }
                if batch_hp_conflict {
                    deferred_starts.push(i);
                    continue;
                }
                batch_idx.push(i);
            }
        } else if pod.node_uid.len > 0 && pod.phase[..] == "Running" {
            if rt.socket_path.len > 0 && inspect_running_pod(db,rt,hub,pod,corr,observations) { ops += 1; }
        }
    }
    if batch_idx.len > 0 {
        let workers = workload_ctx::pod_start_worker_count(batch_idx.len, 8);
        var ran_parallel = false;
        if workers >= 2 {
            let work_ch = channel::open_bytes(batch_idx.len + 2, 16384);
            let done_ch = channel::open_bytes(batch_idx.len + 2, 2560);
            if work_ch.id != 0 && done_ch.id != 0 {
                var tids: i64[8] = [-1; 8];
                var spawned: i64 = 0;
                for w in workers {
                    let tid = thread_spawn(pod_start_worker_thread, work_ch, done_ch, rt);
                    if tid >= 0 { tids[spawned] = tid; spawned += 1; }
                }
                if spawned > 0 {
                    ran_parallel = true;
                    var in_flight: i64 = 0;
                    var cid: u8[>..] = [];
                    var cached_ca: u8[>..] = [];
                    if rt.ca_cert_path.len > 0 { let _ = read_file(rt.ca_cert_path[..], cached_ca); }
                    var cached_svc_ns: u8[..63] = "";
                    var cached_svc_env: u8[>..] = [];
                    var verified_image: u8[..255] = "";
                    var fallback_idx: i64[>..] = [];
                    // Filter out hostPort conflicts before acquiring cross-process start_lock (no state.db tx under start_lock).
                    var ready_batch: i64[>..] = [];
                    for bi in batch_idx.len {
                        let pi = batch_idx[bi];
                        let bpod = pods[pi];
                        if bpod.host_port > 0 {
                            let conflict, ok = running_host_port_conflict(db, bpod);
                            if !ok { continue; }
                            if conflict {
                                if fail_host_port_conflict(db, hub, bpod, now_ms) { ops += 1; }
                                continue;
                            }
                        }
                        ready_batch.push(pi);
                    }
                    // Pre-check first image once so homogeneous batches skip N-1 redundant ImageStatus RPCs.
                    if ready_batch.len > 0 && pods[ready_batch[0]].image.len > 0 &&
                       cri_runtime::ensure_image_local(rt, pods[ready_batch[0]].image[..], "Never") {
                        verified_image = pods[ready_batch[0]].image;
                    }
                    // Hold cross-process start_lock once across parallel worker execution and verify one post-lock CRI inventory.
                    var batch_lock = kboot_orm::Db { .. };
                    var batch_locked = false;
                    var locked_inv: cri_runtime::WorkerContainer[>..] = [];
                    var batch_ok = true;
                    if rt.receipt_dir.len > 0 && ready_batch.len > 0 {
                        if cri_runtime::lock_receipts(rt, batch_lock) {
                            if cri_runtime::worker_inventory(rt, node_name, current.meta.id[..], locked_inv) {
                                batch_locked = true;
                            } else {
                                kboot_orm::db_close(batch_lock);
                                batch_ok = false;
                            }
                        } else {
                            kboot_orm::db_close(batch_lock);
                            batch_ok = false;
                        }
                    }
                    defer { if batch_locked { kboot_orm::db_close(batch_lock); } }
                    // Dispatch full CRI creation + launch across workers (distinct Pod UIDs, receipt paths, and sandboxes).
                    for bi in ready_batch.len {
                        if !batch_ok { break; }
                        let pi = ready_batch[bi];
                        var bpod = pods[pi];
                        var already_present = false;
                        if batch_locked {
                            for li in locked_inv.len {
                                if locked_inv[li].uid[..] == bpod.meta.id[..] { already_present = true; break; }
                            }
                        }
                        if already_present { continue; }
                        var cm_env: u8[>..] = []; var sec_env: u8[>..] = []; var bind_host_path: u8[>..] = [];
                        var node = cluster_ctx::NodeAggregate { .. };
                        if prepare_pod_start(db, rt, bpod, cm_env, sec_env, bind_host_path, node) {
                            if cm_env.len == 0 && bpod.ns.len > 0 {
                                if cached_svc_ns[..] != bpod.ns[..] {
                                    cached_svc_env.clear();
                                    append_svc_env_entries(db, bpod.ns[..], cached_svc_env);
                                    cached_svc_ns = kboot_ddd::clip(bpod.ns[..], 63);
                                }
                                cm_env.append(cached_svc_env[..]);
                            } else {
                                append_svc_env_entries(db, bpod.ns[..], cm_env);
                            }
                            var sa_dir: u8[>..] = [];
                            if rt.ca_cert_path.len > 0 && rt.jwt_secret.len > 0 && rt.receipt_dir.len > 0 {
                                let _ = configmap_projection::project_sa(db, rt.receipt_dir[..], rt.ca_cert_path[..], rt.jwt_secret[..], bpod, sa_dir, cached_ca[..]);
                            }
                            var pull_auth: u8[>..] = [];
                            resolve_pull_auth(db, bpod, pull_auth);
                            var packed: u8[>..] = [];
                            pack_pod_launch_job(pi, pull_auth[..], verified_image[..], batch_locked, bpod, cm_env[..], sec_env[..], bind_host_path[..], node.internal_ip[..], sa_dir[..], packed);
                            if packed.len <= 16384 && channel::try_send(work_ch, packed[..]) == 1 {
                                in_flight += 1;
                            } else {
                                fallback_idx.push(pi);
                            }
                        }
                    }
                    channel::close(work_ch);
                    // Wait for all workers to finish CRI creation/launch before releasing start_lock and committing to state.db.
                    for w in spawned { let _ = thread_wait(tids[w]); }
                    if batch_locked {
                        kboot_orm::db_close(batch_lock);
                        batch_locked = false;
                    }
                    while in_flight > 0 {
                        let d_raw, ok = channel::recv_async(done_ch).join();
                        if !ok { break; }
                        in_flight -= 1;
                        var r_idx: i64 = -1;
                        var started = false;
                        var dst = runtime_ctx::ContainerState { .. };
                        cid.clear();
                        if unpack_pod_start_done(d_raw[..], r_idx, started, cid, dst) && r_idx >= 0 && r_idx < pods.len {
                            var cpod = pods[r_idx];
                            if !started {
                                if dst.image_rejected { set_pod_image_backoff(db, cpod.meta.id[..]); }
                            } else if commit_pod_start(db, rt, hub, cpod, cid[..], dst, corr, false, cluster_cidr6, node_name, relay_secret) {
                                ops += 1;
                            }
                        }
                    }
                    for fi in fallback_idx.len {
                        var fpod = pods[fallback_idx[fi]];
                        if start_scheduled_pod(db, rt, hub, fpod, corr, cluster_cidr6, node_name, relay_secret) { ops += 1; }
                    }
                }
            }
            if work_ch.id != 0 { channel::close(work_ch); channel::release(work_ch); }
            if done_ch.id != 0 { channel::close(done_ch); channel::release(done_ch); }
        }
        if !ran_parallel {
            for bi in batch_idx.len {
                var bpod = pods[batch_idx[bi]];
                if start_scheduled_pod(db, rt, hub, bpod, corr, cluster_cidr6, node_name, relay_secret) { ops += 1; }
            }
        }
    }
    for di in deferred_starts.len {
        var dpod = pods[deferred_starts[di]];
        if start_scheduled_pod(db, rt, hub, dpod, corr, cluster_cidr6, node_name, relay_secret) { ops += 1; }
    }
    if rt.socket_path.len > 0 {
        ops += gc_orphan_sandboxes(db, rt, node_name, current.meta.id[..]);
    }
    return ops;
}
