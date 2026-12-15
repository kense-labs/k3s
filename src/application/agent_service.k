// Application Layer: Multi-Node `k3s agent` Worker Node Daemon
// Connects to `k3s server` over verified HTTPS (TLS 1.3), heartbeats NodeLease,
// runs Pods scheduled onto its node in local krun runtime, reports status with CAS rollback,
// and executes finalizer-gated container cleanup.

namespace agent_service;

import std;
import os;
import json;
import src.infrastructure.pod_wire;
import kboot_ddd;
import src.domain.workload_ctx;
import src.domain.runtime_ctx;
import src.infrastructure.cri_runtime;
import src.infrastructure.runtime_host;
import src.infrastructure.tls_pki;

struct AgentConfig {
    server_host: u8[..127] = "127.0.0.1",
    node_ip: u8[..63] = "127.0.0.1",
    server_port: i32 = 6443,
    ca_cert_path: u8[..255] = "",
    token: u8[..127] = "",
    node_name: u8[..63] = "k3s-agent-1",
    tick_ms: i32 = 500,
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

fn heartbeat_node(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&, node_uid: u8[>..]&) -> i32 {
    var rt_ver: u8[>..] = [];
    if rt.socket_path.len == 0 || kboot_ddd::is_err(cri_runtime::version(rt, rt_ver)) {
        rt_ver.clear(); rt_ver.append("krun://agent-offline");
    }
    var body: u8[>..] = [];
    body.append("{\"metadata\":{\"name\":");
    json::format_string(body, cfg.node_name[..]);
    body.append("},\"ip\":");
    json::format_string(body, cfg.node_ip[..]);
    body.append(",\"runtimeVersion\":");
    json::format_string(body, rt_ver[..]);
    body.append(",\"arch\":");
    json::format_string(body, runtime_host::architecture()[..]);
    body.append(",\"ready\":");
    json::format_bool(body,cri_runtime::ready(rt));
    body.append(",\"leaseMs\":15000}");

    var status: i32 = 0;
    var resp: u8[>..] = [];
    let err = tls_pki::https_request(
        cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..],
        "POST", "/api/v1/nodes", cfg.token[..], body[..], status, resp,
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
    }
    return status;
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

fn run_agent_forever(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&, child: i64) -> i32 {
    var joined = false;
    var node_uid: u8[>..] = [];
    let interval = if cfg.tick_ms >= 100 { cfg.tick_ms } else { 500 };
    while !tls_pki::shutdown_requested() {
        if runtime_host::stopped(child) {
            write_stderr("k3s agent: managed krun exited unexpectedly\n");
            return 1;
        }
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
        }
        sleep_ms(interval);
    }
    write_stderr("k3s agent shutting down gracefully\n");
    return 0;
}
