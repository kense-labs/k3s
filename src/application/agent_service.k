// Application Layer: Multi-Node `k3s agent` Worker Node Daemon
// Connects to `k3s server` over verified HTTPS (TLS 1.3), heartbeats NodeLease,
// runs Pods scheduled onto its node in local krun runtime, reports status with CAS rollback,
// and executes finalizer-gated container cleanup.

namespace agent_service;

import std;
import os;
import net;
import json;
import src.infrastructure.pod_wire;
import kboot_ddd;
import src.domain.workload_ctx;
import src.domain.runtime_ctx;
import src.infrastructure.cri_runtime;
import src.infrastructure.runtime_host;
import src.infrastructure.tls_pki;
import src.infrastructure.node_relay;

struct AgentConfig {
    server_host: u8[..127] = "127.0.0.1",
    node_ip: u8[..63] = "127.0.0.1",
    node_ip6: u8[..63] = "",
    server_port: i32 = 6443,
    ca_cert_path: u8[..255] = "",
    token: u8[..127] = "",
    node_name: u8[..63] = "k3s-agent-1",
    tick_ms: i32 = 500,
    kubelet_port: i32 = 0,
    pod_cidr: u8[..31] = "",
    routes_file: u8[..255] = "",
    relay_secret: u8[..63] = "",
}

fn parse_https_url(url: const u8[:], host_out: u8[>..]&, port_out: i32&) -> bool {
    if !starts_with(url,"https://") { return false; }
    let rest = url[8..];
    let colon = find(rest, ":");
    if colon == 0 { return false; }
    for c in rest {
        if !(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') &&
           c != '.' && c != '-' && c != ':' { return false; }
    }
    host_out.clear();
    if colon > 0 {
        host_out.append(rest[..colon]);
        let p, ok = parse_int(rest[colon + 1..]);
        if !ok || p <= 0 || p > 65535 { return false; }
        port_out = p as! i32;
        return true;
    }
    if rest.len == 0 { return false; }
    host_out.append(rest);
    port_out = 6443;
    return true;
}

fn jstr(node: json::Node?, key: const u8[:]) -> const u8[:] {
    let v, ok = json::as_string(json::member(node, key));
    return if ok { v } else { "" };
}

fn heartbeat_node_ext(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&,
                      node_uid: u8[>..]&, relay_secret_out: u8[>..]&, pod_cidr_out: u8[>..]&) -> i32 {
    var rt_ver: u8[>..] = [];
    if rt.socket_path.len == 0 || kboot_ddd::is_err(cri_runtime::version(rt, rt_ver)) {
        rt_ver.clear(); rt_ver.append("krun://agent-offline");
    }
    var body: u8[>..] = [];
    body.append("{\"metadata\":{\"name\":");
    json::format_string(body, cfg.node_name[..]);
    body.append("},\"ip\":");
    json::format_string(body, cfg.node_ip[..]);
    if cfg.node_ip6.len > 0 {
        body.append(",\"ip6\":");
        json::format_string(body, cfg.node_ip6[..]);
    }
    if cfg.pod_cidr.len > 0 {
        body.append(",\"podCIDR\":");
        json::format_string(body, cfg.pod_cidr[..]);
    }
    if cfg.kubelet_port > 0 {
        format(body, ",\"kubeletPort\":", cfg.kubelet_port);
    }
    body.append(",\"runtimeVersion\":");
    json::format_string(body, rt_ver[..]);
    body.append(",\"arch\":");
    json::format_string(body, runtime_host::architecture()[..]);
    body.append(",\"ready\":");
    json::format_bool(body, rt.socket_path.len > 0 && cri_runtime::ready(rt));
    body.append(",\"leaseMs\":15000}");

    var status: i32 = 0;
    var resp: u8[>..] = [];
    let err = tls_pki::https_request(
        cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..],
        "POST", "/api/v1/nodes", cfg.token[..], body[..], status, resp,
        "X-Agent-Relay: 1\r\n",
    );
    if kboot_ddd::is_err(err) { return 0; }
    if status == 200 || status == 201 {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, failure = json::parse(resp[..],nodes,buf);
        if failure.len > 0 { return 0; }
        let meta = json::member(root,"metadata");
        let uid = jstr(meta,"uid");
        if uid.len == 0 || uid.len > 63 || jstr(meta,"name") != cfg.node_name[..] { return 0; }
        if node_uid.len == 0 { node_uid.append(uid); }
        else if node_uid[..] != uid { return 403; }
        let rs = jstr(root, "relaySecret");
        let pc = jstr(json::member(root, "spec"), "podCIDR");
        let rs_c: u8[..63] = kboot_ddd::clip(rs, 63);
        let pc_c: u8[..31] = kboot_ddd::clip(pc, 31);
        if rs_c.len > 0 { relay_secret_out.clear(); relay_secret_out.append(rs_c[..]); }
        if pc_c.len > 0 { pod_cidr_out.clear(); pod_cidr_out.append(pc_c[..]); }
    }
    return status;
}

fn heartbeat_node(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&, node_uid: u8[>..]&) -> i32 {
    var rs: u8[>..] = [];
    var pc: u8[>..] = [];
    return heartbeat_node_ext(cfg, rt, node_uid, rs, pc);
}

fn fetch_environment(cfg: const AgentConfig&, ns: const u8[:], name: const u8[:],
                     assignment: const u8[:], cm: u8[>..]&, sec: u8[>..]&) -> bool {
    let path = str("/api/v1/namespaces/",ns,"/pods/",name,"/environment");
    let body = str(assignment,"}");
    var status: i32 = 0; var response: u8[>..] = [];
    let err = tls_pki::https_request(cfg.server_host[..],cfg.server_port,cfg.ca_cert_path[..],
        "POST",path[..],cfg.token[..],body[..],status,response);
    if kboot_ddd::is_err(err) || status != 200 { return false; }
    var r = json::reader(response[..]);
    json::each_member(r) { key =>
        if json::peek(r) != '{' { return false; }
        let start = r.pos;
        json::skip_value(r);
        if key == "configMap" && cm.len == 0 { cm.append(response[start..r.pos]); }
        else if key == "secret" && sec.len == 0 { sec.append(response[start..r.pos]); }
        else { return false; }
    }
    return json::finish(r) && cm.len > 0 && sec.len > 0;
}

fn sync_agent_once(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&, node_uid: const u8[:]) -> i64 {
    var status: i32 = 0;
    var resp: u8[>..] = [];
    let err = tls_pki::https_request(
        cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..],
        "GET", "/api/v1/pods", cfg.token[..], "", status, resp,
    );
    if kboot_ddd::is_err(err) || status != 200 { return 0; }

    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, perr = json::parse(resp[..], nodes, buf);
    if perr.len > 0 { return 0; }
    let items = json::member(root, "items");
    if !items { return 0; }

    var inventory: cri_runtime::WorkerContainer[>..] = [];
    var listed = false;
    var available = false;
    var ops: i64 = 0;
    var item = items.first;
    while item {
        let meta = json::member(item, "metadata");
        let spec = json::member(item, "spec");
        let st = json::member(item, "status");
        let node_name = jstr(spec, "nodeName");
        if node_name == cfg.node_name[..] {
            let p_ns = jstr(meta, "namespace");
            let p_name = jstr(meta, "name");
            let p_uid = jstr(meta, "uid");
            let p_rv = jstr(meta, "resourceVersion");
            let ver_n, _ = parse_int(p_rv);
            if p_uid.len == 0 || ver_n <= 0 { item .= item.next; continue; }
            var assignment: u8[>..] = [];
            assignment.append("{\"uid\":");
            json::format_string(assignment,p_uid);
            assignment.append(",\"nodeName\":");
            json::format_string(assignment,node_name);
            assignment.append(",\"nodeUID\":");
            json::format_string(assignment,node_uid);
            format(assignment,",\"expectedVersion\":",ver_n);
            let p_del = jstr(meta, "deletionTimestamp");
            let p_phase = jstr(st, "phase");

            var cid_raw: u8[..127] = "";
            let cstats = json::member(st, "containerStatuses");
            if cstats {
                var cs0 .= cstats.first;
                if cs0 {
                    var cid_uri = jstr(cs0, "containerID");
                    if starts_with(cid_uri, "krun://") { cid_uri = cid_uri[7..]; }
                    cid_raw = kboot_ddd::clip(cid_uri, 127);
                }
            }

            if p_del.len > 0 || p_phase == "Terminating" {
                let rm_ok = cri_runtime::cleanup_pod(rt,cfg.node_name[..],node_uid,p_uid);
                if rm_ok {
                    var fpath: u8[>..] = [];
                    format(fpath, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/finalize");
                    var fst: i32 = 0; var fresp: u8[>..] = [];
                    assignment.push('}');
                    let ferr = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "POST", fpath[..], cfg.token[..], assignment[..], fst, fresp);
                    if !kboot_ddd::is_err(ferr) && fst == 200 { ops += 1; }
                }
            } else if p_phase == "Scheduled" {
                if !listed {
                    available = cri_runtime::worker_inventory(rt,node_name,node_uid,inventory);
                    listed = true;
                }
                if !available { item .= item.next; continue; }
                var c = pod_wire::Container { .. };
                if pod_wire::container(spec,c) {
                    let needs_sources = c.cm.len > 0 || c.secret.len > 0;
                    var pod = workload_ctx::PodAggregate {
                        security: c.security,
                        meta: kboot_ddd::aggregate_reconstitute(p_uid, ver_n, 0, 0, 0),
                        ns: kboot_ddd::clip(p_ns, 63),
                        name: kboot_ddd::clip(p_name, 63),
                        image: c.image,
                        command: c.command,
                        args: c.args,
                        env_json: c.env,
                        container_port: c.port, host_port: c.host,
                        node_name: cfg.node_name,
                        node_uid: kboot_ddd::clip(node_uid,63),
                        extra: c.extra,
                    };
                    var cid: u8[>..] = [];
                    var kst = runtime_ctx::ContainerState { .. };
                    if !cri_runtime::recover_start(rt,inventory[..],pod,kst) { item .= item.next; continue; }
                    let recovered = kst.id.len > 0;
                    var cm: u8[>..] = []; var sec: u8[>..] = [];
                    if !recovered && needs_sources && !fetch_environment(cfg,p_ns,p_name,assignment[..],cm,sec) {
                        item .= item.next; continue;
                    }
                    if recovered || cri_runtime::start_pod(rt,pod,cm[..],sec[..],"",cfg.node_ip[..],cid,kst) {
                        let phase,code,msg = runtime_ctx::observation(true,kst,"",true);
                        if phase.len == 0 { item .= item.next; continue; }
                        var spath: u8[>..] = [];
                        format(spath, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/status");
                        var sbody: u8[>..] = [];
                        sbody.append(assignment[..]);
                        sbody.append(",\"phase\":");
                        json::format_string(sbody,phase);
                        sbody.append(",\"containerID\":");
                        json::format_string(sbody,kst.id[..]);
                        if phase == "Running" {
                            sbody.append(",\"podIP\":");
                            json::format_string(sbody,kst.ip_address[..]);
                        }
                        format(sbody,",\"exitCode\":",code,",\"message\":");
                        json::format_string(sbody,msg);
                        sbody.push('}');
                        var sst: i32 = 0; var sresp: u8[>..] = [];
                        let serr = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "PUT", spath[..], cfg.token[..], sbody[..], sst, sresp);
                        // A lost response can hide a committed write. On the next list a
                        // Scheduled Pod resumes this container, a Running Pod inspects it.
                        if !kboot_ddd::is_err(serr) {
                            if sst == 200 { ops += 1; }
                            else if !recovered && (sst == 404 || sst == 409 || sst == 422) {
                                let _ = cri_runtime::remove_sandbox(rt,kst.sandbox_id[..]);
                            }
                        }
                    }
                }
            } else if p_phase == "Running" && cid_raw.len > 0 {
                var kst = runtime_ctx::ContainerState { .. };
                let exists, ierr = cri_runtime::inspect_container(rt, cid_raw[..], p_uid, node_name, kst, node_uid);
                if !kboot_ddd::is_err(ierr) {
                    let new_ph,code,msg = runtime_ctx::observation(exists,kst,jstr(st,"podIP"));
                    if new_ph.len > 0 {
                        var spath: u8[>..] = [];
                        format(spath, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/status");
                        var sbody: u8[>..] = [];
                        sbody.append(assignment[..]);
                        sbody.append(",\"phase\":");
                        json::format_string(sbody, new_ph);
                        sbody.append(",\"containerID\":");
                        json::format_string(sbody,cid_raw[..]);
                        if new_ph == "Running" {
                            sbody.append(",\"podIP\":");
                            json::format_string(sbody,kst.ip_address[..]);
                        }
                        format(sbody,",\"exitCode\":",code,",\"message\":");
                        json::format_string(sbody,msg);
                        sbody.push('}');
                        var sst: i32 = 0; var sresp: u8[>..] = [];
                        let serr = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "PUT", spath[..], cfg.token[..], sbody[..], sst, sresp);
                        if !kboot_ddd::is_err(serr) && sst == 200 { ops += 1; }
                    }
                }
            }
        }
        item .= item.next;
    }
    return ops;
}

struct AgentOverlayTarget {
    vip: u8[..31] = "",
    vport: i32 = 0,
    target_port: i32 = 0,
    cid: u8[..127] = "",
    pod_uid: u8[..63] = "",
    pod_ip: u8[..31] = "",
    node_name: u8[..63] = "",
    node_uid: u8[..63] = "",
    node_ip: u8[..63] = "",
    kubelet_port: i32 = 0,
    listen_port: i32 = 0,
    fd: i64 = 0,
}

thread_fn agent_overlay_conn_thread(cfd: i64, rt: cri_runtime::RuntimeClient, local_node: u8[],
                                    secret: u8[], tgt: AgentOverlayTarget) {
    defer net::close(cfd);
    var ufd: i64 = -1;
    if tgt.node_name[..] == local_node[..] {
        ufd = cri_runtime::dial_pod_tcp(rt, tgt.cid[..], tgt.pod_uid[..], tgt.node_name[..], tgt.pod_ip[..], tgt.target_port, tgt.node_uid[..]);
    } else if tgt.kubelet_port > 0 && secret.len > 0 {
        ufd = node_relay::remote_dial_pod(tgt.node_ip[..], tgt.kubelet_port, secret[..], tgt.cid[..], tgt.pod_uid[..], tgt.node_name[..], tgt.pod_ip[..], tgt.target_port, tgt.node_uid[..]);
    }
    if ufd <= 0 { return; }
    defer net::close(ufd);
    node_relay::pump_pair(cfd, ufd);
}

fn push_agent_overlay(list: AgentOverlayTarget[>..]&, item: AgentOverlayTarget) {
    if list.len >= 60 || item.vip.len == 0 || item.vport <= 0 || item.target_port <= 0 { return; }
    for i in list.len {
        if list[i].vip[..] == item.vip[..] && list[i].vport == item.vport { return; }
    }
    list.push(item);
}

fn sync_agent_overlay(cfg: const AgentConfig&, active: AgentOverlayTarget[>..]&, last_manifest: u8[>..]&) {
    if cfg.routes_file.len == 0 { return; }
    var st: i32 = 0; var resp: u8[>..] = [];
    let err = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "GET", "/_k3s/overlay/topology", cfg.token[..], "", st, resp, "", 4000);
    if kboot_ddd::is_err(err) || st != 200 { return; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(resp[..], nodes, buf);
    if perr.len > 0 || !root { return; }
    var wanted: AgentOverlayTarget[>..] = [];
    var all_pods: AgentOverlayTarget[>..] = [];
    let pods_n = json::member(root, "pods");
    if pods_n {
        var cur = pods_n.first;
        while cur {
            let p_uid = jstr(cur, "uid");
            let p_ip = jstr(cur, "ip");
            let p_cid = jstr(cur, "cid");
            let p_nd = jstr(cur, "node");
            let p_nuid = jstr(cur, "nodeUid");
            let p_nip = jstr(cur, "nodeIp");
            let p_port, _ = json::as_i64(json::member(cur, "port"));
            let p_kp, _ = json::as_i64(json::member(cur, "kubeletPort"));
            let t = AgentOverlayTarget {
                vip: kboot_ddd::clip(p_ip, 31),
                vport: if p_port > 0 { p_port as! i32 } else { 80 },
                target_port: if p_port > 0 { p_port as! i32 } else { 80 },
                cid: kboot_ddd::clip(p_cid, 127),
                pod_uid: kboot_ddd::clip(p_uid, 63),
                pod_ip: kboot_ddd::clip(p_ip, 31),
                node_name: kboot_ddd::clip(p_nd, 63),
                node_uid: kboot_ddd::clip(p_nuid, 63),
                node_ip: kboot_ddd::clip(p_nip, 63),
                kubelet_port: p_kp as! i32,
                ..
            };
            all_pods.push(t);
            if p_nd != cfg.node_name[..] { push_agent_overlay(wanted, t); }
            cur .= cur.next;
        }
    }
    let svcs_n = json::member(root, "services");
    if svcs_n {
        var sc = svcs_n.first;
        while sc {
            let cip = jstr(sc, "clusterIP");
            let sp, _ = json::as_i64(json::member(sc, "port"));
            let tp, _ = json::as_i64(json::member(sc, "targetPort"));
            let eps = json::member(sc, "endpoints");
            if cip.len > 0 && sp > 0 && tp > 0 && eps {
                var ep = eps.first;
                while ep {
                    let euid = jstr(ep, "uid");
                    var matched = false;
                    for i in all_pods.len {
                        if all_pods[i].pod_uid[..] == euid {
                            var s_t = all_pods[i];
                            s_t.vip = kboot_ddd::clip(cip, 31);
                            s_t.vport = sp as! i32;
                            s_t.target_port = tp as! i32;
                            push_agent_overlay(wanted, s_t);
                            if all_pods[i].node_name[..] != cfg.node_name[..] {
                                var p_t = all_pods[i];
                                p_t.vport = tp as! i32;
                                p_t.target_port = tp as! i32;
                                push_agent_overlay(wanted, p_t);
                            }
                            matched = true;
                            break;
                        }
                    }
                    if matched { break; }
                    ep .= ep.next;
                }
            }
            sc .= sc.next;
        }
    }
    var next: AgentOverlayTarget[>..] = [];
    for i in active.len {
        var keep = false;
        for w in wanted.len {
            if wanted[w].vip[..] == active[i].vip[..] && wanted[w].vport == active[i].vport &&
               wanted[w].pod_uid[..] == active[i].pod_uid[..] && wanted[w].target_port == active[i].target_port {
                wanted[w].fd = active[i].fd;
                wanted[w].listen_port = active[i].listen_port;
                keep = true;
                break;
            }
        }
        if !keep && active[i].fd > 0 { net::close(active[i].fd); }
    }
    for w in wanted.len {
        if wanted[w].fd <= 0 {
            let lfd = net::listen_tcp("127.0.0.1", 0);
            if lfd > 0 {
                wanted[w].fd = lfd;
                wanted[w].listen_port = net::local_port(lfd);
            }
        }
        if wanted[w].fd > 0 && wanted[w].listen_port > 0 { next.push(wanted[w]); }
    }
    active.clear();
    for i in next.len { active.push(next[i]); }
    var manifest: u8[>..] = [];
    for i in active.len {
        format(manifest, active[i].vip[..], " ", active[i].vport, " 127.0.0.1 ", active[i].listen_port, "\n");
    }
    if manifest[..] != last_manifest[..] {
        if manifest.len > 0 || file_exists(cfg.routes_file[..]) {
            let _ = write_file_atomic(cfg.routes_file[..], manifest[..]);
        }
        last_manifest.clear();
        last_manifest.append(manifest[..]);
    }
}

fn run_agent_forever(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&, child: i64) -> i32 {
    var joined = false;
    var node_uid: u8[>..] = [];
    var overlay: AgentOverlayTarget[>..] = [];
    var last_manifest: u8[>..] = [];
    defer { for i in overlay.len { if overlay[i].fd > 0 { net::close(overlay[i].fd); } } }
    let interval = if cfg.tick_ms >= 100 { cfg.tick_ms } else { 500 };
    var next_hb: i64 = 0;
    while !tls_pki::shutdown_requested() {
        if runtime_host::stopped(child) {
            write_stderr("k3s agent: managed krun exited unexpectedly\n");
            return 1;
        }
        let now = kboot_ddd::now_ms();
        if now >= next_hb {
            let status = heartbeat_node(cfg,rt,node_uid);
            if status == 401 || status == 403 {
                write_stderr("k3s agent: node credential rejected\n");
                return 1;
            }
            if status == 200 || status == 201 {
                if !joined {
                    write_stderr(str("k3s agent joined https://", cfg.server_host[..], ":", cfg.server_port, " node=", cfg.node_name[..], " krun=", rt.socket_path[..], "\n"));
                    joined = true;
                }
                let _ = sync_agent_once(cfg,rt,node_uid[..]);
                sync_agent_overlay(cfg, overlay, last_manifest);
            }
            next_hb = now + interval;
        }
        for i in overlay.len {
            let cfd = net::accept(overlay[i].fd, 0);
            if cfd > 0 {
                var ln: u8[>..] = []; ln.append(cfg.node_name[..]);
                var rs: u8[>..] = []; rs.append(cfg.relay_secret[..]);
                let _ = thread_spawn(agent_overlay_conn_thread, cfd, rt, ln[..], rs[..], overlay[i]);
            }
        }
        sleep_ms(if overlay.len > 0 { 10 } else { 50 });
    }
    write_stderr("k3s agent shutting down gracefully\n");
    return 0;
}
