// Application Layer: Multi-Node `k3s agent` Worker Node Daemon
// Connects to `k3s server` over verified OpenSSL 3 HTTPS (TLS 1.3), heartbeats NodeLease,
// runs Pods scheduled onto its node in local Kiri runtime, reports status with CAS rollback,
// and executes finalizer-gated container cleanup.

namespace agent_service;

import std;
import os;
import json;
import kboot_ddd;
import src.domain.workload_ctx;
import src.domain.runtime_ctx;
import src.infrastructure.kiri_runtime;
import src.infrastructure.tls_pki;

struct AgentConfig {
    server_host: u8[..127] = "127.0.0.1",
    server_port: i32 = 6443,
    ca_cert_path: u8[..255] = "",
    token: u8[..127] = "",
    node_name: u8[..63] = "k3s-agent-1",
    kiri_socket: u8[..255] = "",
    tick_ms: i32 = 500,
}

fn parse_https_url(url: const u8[:], host_out: u8[>..]&, port_out: i32&) -> bool {
    var rest = url;
    if starts_with(rest, "https://") { rest = rest[8..]; }
    else if starts_with(rest, "http://") { rest = rest[7..]; }
    let slash = find(rest, "/");
    if slash >= 0 { rest = rest[..slash]; }
    let colon = find(rest, ":");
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

fn heartbeat_node(cfg: const AgentConfig&, rt: const kiri_runtime::KiriClient&) -> bool {
    var rt_ver: u8[>..] = [];
    if rt.socket_path.len == 0 || kboot_ddd::is_err(kiri_runtime::kiri_version(rt, rt_ver)) {
        rt_ver.clear(); rt_ver.append("kiri://agent-offline");
    }
    var body: u8[>..] = [];
    body.append("{\"metadata\":{\"name\":");
    json::format_string(body, cfg.node_name[..]);
    body.append("},\"ip\":\"127.0.0.1\",\"runtimeVersion\":");
    json::format_string(body, rt_ver[..]);
    body.append(",\"arch\":\"arm64\",\"leaseMs\":15000}");

    var status: i32 = 0;
    var resp: u8[>..] = [];
    let err = tls_pki::https_request(
        cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..],
        "POST", "/api/v1/nodes", cfg.token[..], body[..], status, resp,
    );
    return !kboot_ddd::is_err(err) && (status == 200 || status == 201);
}

fn sync_agent_once(cfg: const AgentConfig&, rt: const kiri_runtime::KiriClient&) -> i64 {
    let _ = heartbeat_node(cfg, rt);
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
            let p_del = jstr(meta, "deletionTimestamp");
            let p_phase = jstr(st, "phase");

            var cid_raw: u8[..127] = "";
            let cstats = json::member(st, "containerStatuses");
            if cstats {
                var cs0 .= cstats.first;
                if cs0 {
                    var cid_uri = jstr(cs0, "containerID");
                    if starts_with(cid_uri, "kiri://") { cid_uri = cid_uri[7..]; }
                    cid_raw = kboot_ddd::clip(cid_uri, 127);
                }
            }

            if p_del.len > 0 || p_phase == "Terminating" {
                var rm_ok = true;
                if cid_raw.len > 0 {
                    let rerr = kiri_runtime::kiri_stop_and_remove(rt, cid_raw[..]);
                    if kboot_ddd::is_err(rerr) { rm_ok = false; }
                }
                if rm_ok {
                    var fpath: u8[>..] = [];
                    format(fpath, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/finalize");
                    var fst: i32 = 0; var fresp: u8[>..] = [];
                    let _ = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "POST", fpath[..], cfg.token[..], "{}", fst, fresp);
                    ops += 1;
                }
            } else if p_phase == "Scheduled" {
                var img: u8[..255] = "";
                var cmd: u8[..255] = "";
                var args: u8[..511] = "";
                var envj: u8[..1023] = "{}";
                var cport: i64 = 0;
                let ctrs = json::member(spec, "containers");
                if ctrs {
                    var c0 .= ctrs.first;
                    if c0 {
                        img = kboot_ddd::clip(jstr(c0, "image"), 255);
                        cmd = kboot_ddd::clip(jstr(c0, "k3sCommand"), 255);
                        args = kboot_ddd::clip(jstr(c0, "k3sArgs"), 511);
                        let ce = jstr(c0, "k3sEnv");
                        if ce.len >= 2 { envj = kboot_ddd::clip(ce, 1023); }
                        let pts = json::member(c0, "ports");
                        if pts {
                            var pf .= pts.first;
                            if pf {
                                let pv, okp = json::as_i64(json::member(pf, "containerPort"));
                                if okp { cport = pv; }
                            }
                        }
                    }
                }
                if img.len > 0 {
                    var pod = workload_ctx::PodAggregate {
                        meta: kboot_ddd::aggregate_reconstitute(p_uid, 1, 0, 0, 0),
                        ns: kboot_ddd::clip(p_ns, 63),
                        name: kboot_ddd::clip(p_name, 63),
                        image: img,
                        command: cmd,
                        args: args,
                        env_json: envj,
                        container_port: cport,
                        node_name: cfg.node_name,
                    };
                    var cname: u8[>..] = [];
                    var cbody: u8[>..] = [];
                    if runtime_ctx::kiri_container_name(pod, cname) && !kboot_ddd::is_err(runtime_ctx::build_kiri_create_body(pod, "{}", "{}", cbody)) {
                        var cid: u8[>..] = [];
                        if !kboot_ddd::is_err(kiri_runtime::kiri_create_container(rt, cname[..], cbody[..], cid)) {
                            if !kboot_ddd::is_err(kiri_runtime::kiri_start_container(rt, cid[..])) {
                                var kst = runtime_ctx::KiriContainerState { .. };
                                let _, _ = kiri_runtime::kiri_inspect_container(rt, cid[..], kst);
                                let pip = if kst.ip_address.len > 0 { kst.ip_address[..] } else { "127.0.0.1" };
                                let ver_n, _ = parse_int(p_rv);
                                var spath: u8[>..] = [];
                                format(spath, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/status");
                                var sbody: u8[>..] = [];
                                sbody.append("{\"phase\":\"Running\",\"containerID\":");
                                json::format_string(sbody, cid[..]);
                                sbody.append(",\"podIP\":");
                                json::format_string(sbody, pip);
                                format(sbody, ",\"exitCode\":0,\"message\":\"running on agent ", cfg.node_name[..], "\",\"expectedVersion\":", ver_n, "}");
                                var sst: i32 = 0; var sresp: u8[>..] = [];
                                let serr = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "PUT", spath[..], cfg.token[..], sbody[..], sst, sresp);
                                if kboot_ddd::is_err(serr) || sst != 200 {
                                    // CAS rollback compensation: prevent zombie container!
                                    let _ = kiri_runtime::kiri_stop_and_remove(rt, cid[..]);
                                } else {
                                    ops += 1;
                                }
                            } else {
                                let _ = kiri_runtime::kiri_stop_and_remove(rt, cid[..]);
                            }
                        }
                    }
                }
            } else if p_phase == "Running" && cid_raw.len > 0 {
                var kst = runtime_ctx::KiriContainerState { .. };
                let exists, ierr = kiri_runtime::kiri_inspect_container(rt, cid_raw[..], kst);
                if !kboot_ddd::is_err(ierr) {
                    let new_ph = if !exists { "Failed" } else { runtime_ctx::map_kiri_phase(kst) };
                    if new_ph != "Running" {
                        var spath: u8[>..] = [];
                        format(spath, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/status");
                        var sbody: u8[>..] = [];
                        sbody.append("{\"phase\":");
                        json::format_string(sbody, new_ph);
                        format(sbody, ",\"exitCode\":", kst.exit_code, ",\"message\":\"exited on agent\"}");
                        var sst: i32 = 0; var sresp: u8[>..] = [];
                        let _ = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "PUT", spath[..], cfg.token[..], sbody[..], sst, sresp);
                        ops += 1;
                    }
                }
            }
        }
        item .= item.next;
    }
    return ops;
}

fn run_agent_forever(cfg: const AgentConfig&) -> i32 {
    tls_pki::install_signals();
    let rt, rerr = kiri_runtime::connect(cfg.kiri_socket[..], 10000);
    if kboot_ddd::is_err(rerr) {
        write_stderr(str("fatal: k3s agent cannot reach Kiri runtime: ", rerr.message[..], "\n"));
        return 1;
    }
    write_stderr(str("k3s agent joined https://", cfg.server_host[..], ":", cfg.server_port, " node=", cfg.node_name[..], " kiri=", rt.socket_path[..], "\n"));
    let interval = if cfg.tick_ms >= 100 { cfg.tick_ms } else { 500 };
    while !tls_pki::shutdown_requested() {
        let _ = sync_agent_once(cfg, rt);
        sleep_ms(interval);
    }
    write_stderr("k3s agent shutting down gracefully\n");
    return 0;
}
