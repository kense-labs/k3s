// Application Layer: Multi-Node `k3s agent` Worker Node Daemon
// Connects to `k3s server` over verified HTTPS (TLS 1.3), heartbeats NodeLease,
// runs Pods scheduled onto its node in local krun runtime, reports status with CAS rollback,
// and executes finalizer-gated container cleanup.

namespace agent_service;

import std;
import os;
import sync;
import channel;
import net;
import json;
import base64;
import src.infrastructure.pod_wire;
import kboot_ddd;
import src.domain.workload_ctx;
import src.domain.runtime_ctx;
import src.domain.cluster_ctx;
import src.infrastructure.cri_runtime;
import src.infrastructure.runtime_host;
import src.infrastructure.tls_pki;
import src.infrastructure.node_relay;
import src.infrastructure.net_services;
import src.application.generic_store;
import src.application.controller_service;
import src.application.configmap_projection;

struct AgentConfig {
    server_host: u8[..127] = "127.0.0.1",
    server_urls: u8[..1023] = "",
    cp_urls_file: u8[..255] = "",
    active_cp: sync::AtomicI64 = sync::AtomicI64 { .. },
    node_ip: u8[..63] = "127.0.0.1",
    node_ip6: u8[..63] = "",
    external_ip: u8[..63] = "",
    server_port: i32 = 6443,
    ca_cert_path: u8[..255] = "",
    token: u8[..127] = "",
    node_name: u8[..63] = "k3s-agent-1",
    tick_ms: i32 = 500,
    kubelet_port: i32 = 0,
    pod_cidr: u8[..31] = "",
    routes_file: u8[..255] = "",
    relay_secret: u8[..63] = "",
    api_proxy_fd: i64 = 0,
    // Non-zero only when an external CRI runtime has not already bound its own
    // DNS/API VIP route sockets (e.g. started without KRUN_DNS_PROXY/KRUN_API_PROXY):
    // publish loopback forwarder routes for 10.43.0.10:53 and 10.43.0.1:443.
    ext_dns_port: i32 = 0,
    ext_api_port: i32 = 0,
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

fn append_unique_cp(url: const u8[:], hosts: u8[..127][>..]&, ports: i32[>..]&) {
    if hosts.len >= 16 { return; }
    var h: u8[>..] = [];
    var p: i32 = 6443;
    if !parse_https_url(trim(url), h, p) || h.len == 0 || h.len > 127 { return; }
    for i in hosts.len {
        if hosts[i][..] == h[..] && ports[i] == p { return; }
    }
    hosts.push(kboot_ddd::clip(h[..], 127));
    ports.push(p);
}

fn append_csv_cps(csv: const u8[:], hosts: u8[..127][>..]&, ports: i32[>..]&) {
    var pos: i64 = 0;
    while pos < csv.len && hosts.len < 16 {
        var end = pos;
        while end < csv.len && csv[end] != ',' && csv[end] != '\n' { end += 1; }
        let tok = trim(csv[pos..end]);
        pos = end + 1;
        if tok.len > 0 { append_unique_cp(tok, hosts, ports); }
    }
}

fn agent_collect_endpoints(cfg: const AgentConfig&, hosts: u8[..127][>..]&, ports: i32[>..]&) {
    hosts.clear(); ports.clear();
    if cfg.server_urls.len > 0 { append_csv_cps(cfg.server_urls[..], hosts, ports); }
    if cfg.cp_urls_file.len > 0 {
        var disk: u8[>..] = [];
        if read_file(cfg.cp_urls_file[..], disk) && disk.len > 0 {
            append_csv_cps(disk[..], hosts, ports);
        }
    }
    if cfg.server_host.len > 0 {
        let def_url = str("https://", cfg.server_host[..], ":", cfg.server_port);
        append_unique_cp(def_url[..], hosts, ports);
    }
}

// Failover-aware HTTPS client across all configured and dynamically discovered Raft control planes.
fn agent_https_request(cfg: const AgentConfig&, method: const u8[:], path: const u8[:],
                       body: const u8[:], status_out: i32&, resp_out: u8[>..]&,
                       extra_headers: const u8[:] = "", timeout_ms: i32 = 5000, lease_start_ms: i64 = 0) -> kboot_ddd::DomainError {
    var hosts: u8[..127][>..] = [];
    var ports: i32[>..] = [];
    agent_collect_endpoints(cfg, hosts, ports);
    if hosts.len == 0 {
        var wait = timeout_ms;
        if lease_start_ms > 0 {
            let budget = cluster_ctx::heartbeat_wait_ms(clock_ns() / 1000000 - lease_start_ms);
            if budget == 0 { return kboot_ddd::err_infra("lease_expired", "worker renewal deadline reached"); }
            wait = budget as! i32;
        }
        return tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..],
            method, path, cfg.token[..], body, status_out, resp_out, extra_headers, wait);
    }
    let total = hosts.len;
    var start: i64 = if cfg.active_cp.h != 0 { sync::atomic_i64_load(cfg.active_cp) } else { 0 };
    if start < 0 || start >= total { start = 0; }
    var last_err = kboot_ddd::ok_err();
    for step in total {
        let idx = cluster_ctx::next_control_plane_index(start, total, step);
        status_out = 0;
        resp_out.clear();
        var wait = timeout_ms;
        if lease_start_ms > 0 {
            let budget = cluster_ctx::heartbeat_wait_ms(clock_ns() / 1000000 - lease_start_ms);
            if budget == 0 { return kboot_ddd::err_infra("lease_expired", "worker renewal deadline reached"); }
            wait = budget as! i32;
        }
        let err = tls_pki::https_request(hosts[idx][..], ports[idx], cfg.ca_cert_path[..],
            method, path, cfg.token[..], body, status_out, resp_out, extra_headers, wait);
        if !kboot_ddd::is_err(err) && (status_out != 503 || step + 1 == total) {
            if cfg.active_cp.h != 0 && idx != start {
                sync::atomic_i64_store(cfg.active_cp, idx);
            }
            return err;
        }
        last_err = err;
    }
    return last_err;
}

fn heartbeat_node_ext(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&,
                      node_uid: u8[>..]&, relay_secret_out: u8[>..]&, pod_cidr_out: u8[>..]&,
                      relay_admin_out: u8[>..]&, lease_start_ms: i64 = 0) -> i32 {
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
    if cfg.external_ip.len > 0 {
        body.append(",\"externalIP\":");
        json::format_string(body, cfg.external_ip[..]);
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
    let err = agent_https_request(
        cfg, "POST", "/api/v1/nodes", body[..], status, resp,
        "X-Agent-Relay: 1\r\n", 5000, lease_start_ms,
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
        let ras = jstr(root, "relayAdminSecret");
        let pc = jstr(json::member(root, "spec"), "podCIDR");
        let rs_c: u8[..63] = kboot_ddd::clip(rs, 63);
        let ras_c: u8[..63] = kboot_ddd::clip(ras, 63);
        let pc_c: u8[..31] = kboot_ddd::clip(pc, 31);
        if rs_c.len > 0 { relay_secret_out.clear(); relay_secret_out.append(rs_c[..]); }
        if ras_c.len > 0 { relay_admin_out.clear(); relay_admin_out.append(ras_c[..]); }
        if pc_c.len > 0 { pod_cidr_out.clear(); pod_cidr_out.append(pc_c[..]); }
        // Persist dynamically discovered Raft control planes for seamless failover.
        let cps = json::member(root, "controlPlanes");
        if cps && cps.first && cfg.cp_urls_file.len > 0 {
            var cp_csv: u8[>..] = [];
            var ci .= cps.first;
            while ci {
                let cv, cok = json::as_string(ci);
                if cok && starts_with(cv, "https://") {
                    if cp_csv.len > 0 { cp_csv.push(','); }
                    cp_csv.append(cv);
                }
                ci .= ci.next;
            }
            if cp_csv.len > 0 { let _ = write_file_atomic(cfg.cp_urls_file[..], cp_csv[..]); }
            // Resolve against the merged list, including configured seeds. Never
            // add an endpoint from a hint or use its index in the wire array.
            let hint = jstr(root, "leaderUrl");
            var leader_host: u8[>..] = [];
            var leader_port: i32 = 6443;
            if cfg.active_cp.h != 0 && starts_with(hint, "https://") &&
               parse_https_url(hint, leader_host, leader_port) {
                var hosts: u8[..127][>..] = [];
                var ports: i32[>..] = [];
                agent_collect_endpoints(cfg, hosts, ports);
                for i in hosts.len {
                    if cluster_ctx::selectable_leader(i, hosts.len, hosts[i][..] == leader_host[..], ports[i] == leader_port) {
                        sync::atomic_i64_store(cfg.active_cp, i);
                        break;
                    }
                }
            }
        }
    }
    return status;
}

fn heartbeat_node(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&, node_uid: u8[>..]&, lease_start_ms: i64 = 0) -> i32 {
    var rs: u8[>..] = [];
    var pc: u8[>..] = [];
    var ras: u8[>..] = [];
    return heartbeat_node_ext(cfg, rt, node_uid, rs, pc, ras, lease_start_ms);
}

fn fetch_environment(cfg: const AgentConfig&, ns: const u8[:], name: const u8[:],
                     assignment: const u8[:], cm: u8[>..]&, sec: u8[>..]&) -> bool {
    let path = str("/api/v1/namespaces/",ns,"/pods/",name,"/environment");
    let body = str(assignment,"}");
    var status: i32 = 0; var response: u8[>..] = [];
    let err = agent_https_request(cfg, "POST", path[..], body[..], status, response, "X-Agent-Relay: 1\r\n");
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

fn norm_mount_path(s: const u8[:]) -> const u8[:] {
    return if s.len > 2 && s[s.len - 1] == '/' { s[..s.len - 1] } else { s };
}

fn safe_leaf(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 253 || s == "." || starts_with(s, "..") { return false; }
    for c in s {
        if !(c >= 'a' && c <= 'z') && !(c >= 'A' && c <= 'Z') && !(c >= '0' && c <= '9') &&
           c != '.' && c != '-' && c != '_' { return false; }
    }
    return true;
}

// Project emptyDir & ConfigMap volumes for Pods running on remote worker/follower nodes.
fn write_rel_file(base_dir: const u8[:], rel: const u8[:], val: const u8[:], mode: i32) -> bool {
    if rel.len == 0 || rel[0] == '/' || find(rel, "..") >= 0 { return false; }
    var cur: u8[>..] = [];
    cur.append(base_dir);
    var start: i64 = 0;
    for i in rel.len {
        if rel[i] == '/' {
            let seg = rel[start..i];
            if !safe_leaf(seg) { return false; }
            cur.push('/'); cur.append(seg);
            if stat_kind(cur[..], false) == 0 { let _ = make_dir(cur[..]); }
            if stat_kind(cur[..],false) != 2 { return false; }
            start = i + 1;
        }
    }
    let lf = rel[start..];
    if !safe_leaf(lf) { return false; }
    cur.push('/'); cur.append(lf);
    return write_file_atomic(cur[..], val) && chmod(cur[..], mode);
}

fn remote_remove_stale_files(dir: const u8[:], keep_nl: const u8[:]) {
    var entries: u8[>..] = [];
    if !list_dir(dir, entries) { return; }
    var pos: i64 = 0;
    while pos < entries.len {
        var end = pos;
        while end < entries.len && entries[end] != 10 { end += 1; }
        let name = entries[pos..end];
        if name.len > 0 && name != "." && name != ".." && !contains(name, 47) {
            let needle = str("\n", name, "\n");
            if find(keep_nl, needle[..]) < 0 {
                let child = str(dir, "/", name);
                if stat_kind(child[..], false) == 1 { let _ = delete_file(child[..]); }
            }
        }
        pos = end + 1;
    }
}

fn materialize_remote_kv_source(cfg: const AgentConfig&, pod: const workload_ctx::PodAggregate&,
                                volume: const u8[:], src_n: json::Node?, target: const u8[:], sub_path: const u8[:],
                                is_secret: bool, name_key: const u8[:], fallback_mode: i32,
                                sub_target_name: const u8[:] = "", prune_stale: bool = false) -> bool {
    let obj_name = jstr(src_n, name_key);
    let opt_v, opt_ok = json::as_bool(json::member(src_n, "optional"));
    let optional = opt_ok && opt_v;
    let dm_v, dm_ok = json::as_i64(json::member(src_n, "defaultMode"));
    let fmode: i32 = if dm_ok && dm_v >= 0 && dm_v <= 511 { dm_v as! i32 } else { fallback_mode };
    if obj_name.len == 0 {
        if prune_stale && sub_path.len == 0 { remote_remove_stale_files(target, "\n"); }
        return optional;
    }
    var st: i32 = 0; var resp: u8[>..] = [];
    let path = str("/api/v1/namespaces/",pod.ns[..],"/pods/",pod.name[..],"/volume-source");
    var body: u8[>..] = [];
    body.append("{\"uid\":"); json::format_string(body,pod.meta.id[..]);
    body.append(",\"nodeName\":"); json::format_string(body,pod.node_name[..]);
    body.append(",\"nodeUID\":"); json::format_string(body,pod.node_uid[..]);
    format(body,",\"expectedVersion\":",pod.meta.loaded_version,",\"volume\":");
    json::format_string(body,volume);
    body.append(",\"sourceName\":"); json::format_string(body,obj_name);
    body.append(",\"sourceKind\":"); json::format_string(body,if is_secret { "secret" } else if name_key == "path" { "clusterTrustBundle" } else { "configMap" });
    body.push('}');
    let err = agent_https_request(cfg, "POST", path[..], body[..], st, resp, "X-Agent-Relay: 1\r\n");
    if kboot_ddd::is_err(err) { return false; }
    if st == 404 && optional {
        if prune_stale && sub_path.len == 0 { remote_remove_stale_files(target, "\n"); }
        return true;
    }
    if st != 200 { return false; }
    var cn: json::Node[>..] = []; var cb: u8[>..] = [];
    let cr, cpe = json::parse(resp[..], cn, cb);
    if cpe.len > 0 || !cr { return false; }
    let data = json::member(cr, "data");
    if !data { return false; }
    if sub_path.len > 0 {
        let out_name: const u8[:] = if sub_target_name.len > 0 { sub_target_name } else { sub_path };
        let items = json::member(src_n, "items");
        if items && items.first {
            var it .= items.first;
            while it {
                if jstr(it, "path") == sub_path {
                    let k = jstr(it, "key");
                    let im_v, im_ok = json::as_i64(json::member(it, "mode"));
                    let imode: i32 = if im_ok && im_v >= 0 && im_v <= 511 { im_v as! i32 } else { fmode };
                    let raw_v, vok = json::as_string(json::member(data, k));
                    if vok {
                        if is_secret {
                            var dec: u8[>..] = [];
                            if base64::decode(dec, raw_v) { return write_rel_file(target, out_name, dec[..], imode); }
                            return false;
                        }
                        return write_rel_file(target, out_name, raw_v, imode);
                    }
                    return optional;
                }
                it .= it.next;
            }
        }
        let raw_v, vok = json::as_string(json::member(data, sub_path));
        if vok {
            if is_secret {
                var dec: u8[>..] = [];
                if base64::decode(dec, raw_v) { return write_rel_file(target, out_name, dec[..], fmode); }
                return false;
            }
            return write_rel_file(target, out_name, raw_v, fmode);
        }
        return optional;
    }
    var keep: u8[>..] = []; keep.push('\n');
    let items = json::member(src_n, "items");
    if items && items.first {
        var it .= items.first;
        while it {
            let k = jstr(it, "key");
            let p = jstr(it, "path");
            let im_v, im_ok = json::as_i64(json::member(it, "mode"));
            let imode: i32 = if im_ok && im_v >= 0 && im_v <= 511 { im_v as! i32 } else { fmode };
            let raw_v, vok = json::as_string(json::member(data, k));
            if vok && p.len > 0 {
                if is_secret {
                    var dec: u8[>..] = [];
                    if !base64::decode(dec, raw_v) || !write_rel_file(target, p, dec[..], imode) { return false; }
                } else {
                    if !write_rel_file(target, p, raw_v, imode) { return false; }
                }
                keep.append(p); keep.push('\n');
            } else if !optional {
                return false;
            }
            it .= it.next;
        }
        if prune_stale { remote_remove_stale_files(target, keep[..]); }
        return true;
    }
    var kv .= data.first;
    while kv {
        let val, vok = json::as_string(kv);
        if vok {
            if is_secret {
                var dec: u8[>..] = [];
                if !base64::decode(dec, val) || !write_rel_file(target, kv.key, dec[..], fmode) { return false; }
            } else {
                if !write_rel_file(target, kv.key, val, fmode) { return false; }
            }
            keep.append(kv.key); keep.push('\n');
        }
        kv .= kv.next;
    }
    if prune_stale { remote_remove_stale_files(target, keep[..]); }
    return true;
}

fn materialize_remote_dapi(pod: const workload_ctx::PodAggregate&, dapi_n: json::Node?,
                           target: const u8[:], fallback_mode: i32,
                           sub_path: const u8[:] = "", sub_target_name: const u8[:] = "") {
    let dm_v, dm_ok = json::as_i64(json::member(dapi_n, "defaultMode"));
    let fmode: i32 = if dm_ok && dm_v >= 0 && dm_v <= 511 { dm_v as! i32 } else { fallback_mode };
    let items = json::member(dapi_n, "items");
    if !items { return; }
    var it .= items.first;
    while it {
        let p = jstr(it, "path");
        if sub_path.len > 0 && p != sub_path { it .= it.next; continue; }
        let fp = jstr(json::member(it, "fieldRef"), "fieldPath");
        let rref = json::member(it, "resourceFieldRef");
        let im_v, im_ok = json::as_i64(json::member(it, "mode"));
        let imode: i32 = if im_ok && im_v >= 0 && im_v <= 511 { im_v as! i32 } else { fmode };
        var val: u8[>..] = [];
        if rref {
            cri_runtime::resolve_resource_field(pod, jstr(rref, "resource"), jstr(rref, "divisor"), val);
        } else if fp == "metadata.name" { val.append(pod.name[..]); }
        else if fp == "metadata.namespace" { val.append(pod.ns[..]); }
        else if fp == "metadata.uid" { val.append(pod.meta.id[..]); }
        else if fp == "spec.nodeName" { val.append(pod.node_name[..]); }
        else if fp == "status.podIP" { val.append(pod.pod_ip[..]); }
        else if fp == "metadata.labels" || fp == "metadata.annotations" {
            let src_j: const u8[:] = if fp == "metadata.labels" { pod.labels_json[..] } else { pod.annotations_json[..] };
            var mn: json::Node[>..] = []; var mb: u8[>..] = [];
            let mr, me = json::parse(src_j, mn, mb);
            if me.len == 0 && mr {
                var f .= mr.first;
                while f {
                    let s, sok = json::as_string(f);
                    if sok {
                        if val.len > 0 { val.push('\n'); }
                        format(val, f.key, "=\"", s, "\"");
                    }
                    f .= f.next;
                }
            }
        }
        let out_name: const u8[:] = if sub_path.len > 0 && sub_target_name.len > 0 { sub_target_name } else { p };
        if out_name.len > 0 { let _ = write_rel_file(target, out_name, val[..], imode); }
        it .= it.next;
    }
}

fn expand_subpath_expr(pod: const workload_ctx::PodAggregate&, expr: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let er, ee = json::parse(if pod.env_json.len > 2 { pod.env_json[..] } else { "{}" }, en, eb);
    var an: json::Node[>..] = []; var ab: u8[>..] = [];
    let ar, ae = json::parse(if pod.annotations_json.len > 2 { pod.annotations_json[..] } else { "{}" }, an, ab);
    var ln: json::Node[>..] = []; var lb: u8[>..] = [];
    let lr, le = json::parse(if pod.labels_json.len > 2 { pod.labels_json[..] } else { "{}" }, ln, lb);
    var i: i64 = 0;
    while i < expr.len {
        if expr[i] == '$' && i + 2 < expr.len && expr[i + 1] == '(' {
            var e = i + 2;
            while e < expr.len && expr[e] != ')' { e += 1; }
            if e < expr.len {
                let vn = expr[i + 2..e];
                var resolved = false;
                if ee.len == 0 && er {
                    let ev = json::member(er, vn);
                    if ev {
                        let s, ok = json::as_string(ev);
                        let fp_obj = if !ok { jstr(ev, "fieldPath") } else { "" };
                        let fp: const u8[:] = if ok && starts_with(s, "\x1fref:") { s[5..] } else { fp_obj };
                        if fp.len > 0 {
                            if fp == "metadata.name" { out.append(pod.name[..]); resolved = true; }
                            else if fp == "metadata.namespace" { out.append(pod.ns[..]); resolved = true; }
                            else if fp == "metadata.uid" { out.append(pod.meta.id[..]); resolved = true; }
                            else if fp == "spec.nodeName" { out.append(pod.node_name[..]); resolved = true; }
                            else if fp == "status.podIP" { out.append(pod.pod_ip[..]); resolved = true; }
                            else if starts_with(fp, "metadata.annotations['") && ends_with(fp, "']") && fp.len > 24 {
                                let ak = fp[22..fp.len - 2];
                                if ae.len == 0 && ar && json::member(ar, ak) {
                                    let av, aok = json::as_string(json::member(ar, ak));
                                    if aok && av.len > 0 { out.append(av); resolved = true; }
                                }
                            } else if starts_with(fp, "metadata.labels['") && ends_with(fp, "']") && fp.len > 19 {
                                let lk = fp[17..fp.len - 2];
                                if le.len == 0 && lr && json::member(lr, lk) {
                                    let lv, lok = json::as_string(json::member(lr, lk));
                                    if lok && lv.len > 0 { out.append(lv); resolved = true; }
                                }
                            }
                        } else if ok {
                            out.append(s); resolved = true;
                        }
                    }
                }
                if !resolved { return false; }
                i = e + 1;
                continue;
            }
        }
        out.push(expr[i]);
        i += 1;
    }
    return out.len > 0 && out[0] != '/' && find(out[..], "..") < 0 && find(out[..], "`") < 0;
}

fn fetch_remote_svc_env(cfg: const AgentConfig&, ns: const u8[:], cm_env: u8[>..]&) {
    var st: i32 = 0; var resp: u8[>..] = [];
    let spath = str("/api/v1/namespaces/", ns, "/services");
    let err = agent_https_request(cfg, "GET", spath[..], "", st, resp, "X-Agent-Relay: 1\r\n", 3000);
    if kboot_ddd::is_err(err) || st != 200 || resp.len < 4 { return; }
    var sn: json::Node[>..] = []; var sb: u8[>..] = [];
    let root, perr = json::parse(resp[..], sn, sb);
    let items = if perr.len == 0 && root { json::member(root, "items") } else { null };
    if !items || !items.first { return; }
    var out: u8[>..] = [];
    out.push('{');
    var first = true;
    if cm_env.len > 2 && cm_env[0] == '{' && cm_env[cm_env.len - 1] == '}' {
        out.append(cm_env[1..cm_env.len - 1]);
        first = false;
    }
    var it .= items.first;
    while it {
        let nm = jstr(json::member(it, "metadata"), "name");
        let spc = json::member(it, "spec");
        let cip = jstr(spc, "clusterIP");
        let ports = json::member(spc, "ports");
        var p0: i64 = 0; var pok = false;
        if ports && ports.first {
            let pv, okv = json::as_i64(json::member(ports.first, "port"));
            p0 = pv; pok = okv;
        }
        if nm.len > 0 && cip.len > 0 && cip != "None" && pok && p0 > 0 {
            var pfx: u8[>..] = [];
            for ci in nm.len {
                let ch = nm[ci];
                if ch >= 'a' && ch <= 'z' { pfx.push(ch - 32); }
                else if ch == '-' { pfx.push('_'); }
                else { pfx.push(ch); }
            }
            if pfx.len > 0 {
                if !first { out.push(','); }
                first = false;
                json::format_string(out, str(pfx[..], "_SERVICE_HOST")[..]); out.push(':'); json::format_string(out, cip);
                out.push(',');
                json::format_string(out, str(pfx[..], "_SERVICE_PORT")[..]); out.push(':'); json::format_string(out, str(p0)[..]);
                out.push(',');
                json::format_string(out, str(pfx[..], "_PORT")[..]); out.push(':'); json::format_string(out, str("tcp://", cip, ":", p0)[..]);
                out.push(',');
                json::format_string(out, str(pfx[..], "_PORT_", p0, "_TCP")[..]); out.push(':'); json::format_string(out, str("tcp://", cip, ":", p0)[..]);
                out.push(',');
                json::format_string(out, str(pfx[..], "_PORT_", p0, "_TCP_PROTO")[..]); out.push(':'); json::format_string(out, "tcp");
                out.push(',');
                json::format_string(out, str(pfx[..], "_PORT_", p0, "_TCP_PORT")[..]); out.push(':'); json::format_string(out, str(p0)[..]);
                out.push(',');
                json::format_string(out, str(pfx[..], "_PORT_", p0, "_TCP_ADDR")[..]); out.push(':'); json::format_string(out, cip);
            }
        }
        it .= it.next;
    }
    out.push('}');
    cm_env.clear();
    cm_env.append(out[..]);
}

fn project_remote_mount_list(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&,
                             pod: const workload_ctx::PodAggregate&,
                             volumes: json::Node?, mounts: json::Node?,
                             root: const u8[:], cname: const u8[:], slot_idx: i64&,
                             multi_out: u8[>..]&, prune_stale: bool) -> bool {
    if !volumes || !mounts || !mounts.first { return true; }
    var m .= mounts.first;
    while m {
        let mname = jstr(m, "name");
        if mname == "kube-api-access-k3s" { m .= m.next; continue; }
        let mpath = norm_mount_path(jstr(m, "mountPath"));
        var sp_buf: u8[>..] = [];
        let sp_raw = jstr(m, "subPath");
        let spe_raw = jstr(m, "subPathExpr");
        if sp_raw.len > 0 {
            sp_buf.append(sp_raw);
        } else if spe_raw.len > 0 {
            if !expand_subpath_expr(pod, spe_raw, sp_buf) { return false; }
        }
        let sp = sp_buf[..];
        let ro_v, ro_ok = json::as_bool(json::member(m, "readOnly"));
        if mpath.len < 2 || mpath[0] != '/' { m .= m.next; continue; }
        let idx = slot_idx;
        slot_idx += 1;
        var target: u8[>..] = [];
        format(target, root, "/m_", idx);
        if stat_kind(target[..], false) == 0 { let _ = make_dir(target[..]); }
        var v .= volumes.first;
        while v && jstr(v, "name") != mname { v .= v.next; }
        var is_ed_vol = false;
        var is_pvc_vol = false;
        var host_path_direct: u8[>..] = [];
        if v {
            let cm_n = json::member(v, "configMap");
            let sec_n = json::member(v, "secret");
            let proj_n = json::member(v, "projected");
            let dapi_n = json::member(v, "downwardAPI");
            let ed_n = json::member(v, "emptyDir");
            let hp_n = json::member(v, "hostPath");
            let img_n = json::member(v, "image");
            let pvc_n = json::member(v, "persistentVolumeClaim");
            if ed_n {
                is_ed_vol = true;
                let _ = chmod(target[..], 511);
            } else if pvc_n {
                let cname_p = jstr(pvc_n, "claimName");
                if !safe_leaf(cname_p) || !safe_leaf(pod.ns[..]) { return false; }
                // Verify PVC exists and is Bound on the control plane before mounting.
                var pst: i32 = 0; var presp: u8[>..] = [];
                let ppath = str("/api/v1/namespaces/", pod.ns[..], "/persistentvolumeclaims/", cname_p);
                let perr_p = agent_https_request(cfg, "GET", ppath[..], "", pst, presp, "X-Agent-Relay: 1\r\n");
                if kboot_ddd::is_err(perr_p) || pst != 200 || presp.len <= 2 { return false; }
                var pn_p: json::Node[>..] = []; var pb_p: u8[>..] = [];
                let pr_p, pe_p = json::parse(presp[..], pn_p, pb_p);
                if pe_p.len > 0 || !pr_p || jstr(json::member(pr_p, "status"), "phase") != "Bound" { return false; }
                let storage_base = if rt.receipt_dir.len > 0 { str(rt.receipt_dir[..], "/storage") } else { str(root, "/pvc") };
                if stat_kind(storage_base[..], false) == 0 { let _ = make_dir_all(storage_base[..]); }
                let pvc_dir = str(storage_base[..], "/", pod.ns[..], "_", cname_p);
                if stat_kind(pvc_dir[..], false) == 0 {
                    if !make_dir(pvc_dir[..]) { return false; }
                    let _ = chmod(pvc_dir[..], 511);
                }
                if stat_kind(pvc_dir[..], false) != 2 { return false; }
                if sp.len > 0 {
                    if !configmap_projection::safe_subpath_under(pvc_dir[..], sp, host_path_direct) { return false; }
                } else {
                    host_path_direct.append(pvc_dir[..]);
                }
                let pvc_ro, pvc_ro_ok = json::as_bool(json::member(pvc_n, "readOnly"));
                is_pvc_vol = !(pvc_ro_ok && pvc_ro);
            } else if hp_n {
                let hp = jstr(hp_n, "path");
                let hpt = jstr(hp_n, "type");
                var blocked_root: u8[>..] = [];
                var ls_r: i64 = root.len - 1;
                while ls_r > 0 && root[ls_r] != '/' { ls_r -= 1; }
                let b_raw: const u8[:] = if ls_r > 0 { root[..ls_r] } else { root };
                if !realpath(b_raw, blocked_root) { blocked_root.clear(); blocked_root.append(b_raw); }
                var allow_pfx: u8[>..] = [];
                configmap_projection::effective_allow_host_path_prefix(allow_pfx);
                var hp_ok = workload_ctx::host_path_allowed(hp, blocked_root[..], allow_pfx[..]);
                if hp_ok {
                    var probe: u8[>..] = [];
                    probe.append(hp);
                    var resolved: u8[>..] = [];
                    var found_real = false;
                    while probe.len > 1 {
                        if realpath(probe[..], resolved) {
                            hp_ok = workload_ctx::host_path_allowed(resolved[..], blocked_root[..], allow_pfx[..]);
                            found_real = true;
                            break;
                        }
                        var ls: i64 = probe.len - 1;
                        while ls > 0 && probe[ls] != '/' { ls -= 1; }
                        if ls <= 0 { break; }
                        probe.resize(ls, 0);
                    }
                    if !found_real { hp_ok = false; }
                }
                if !hp_ok { return false; }
                if stat_kind(hp, false) == 0 {
                    if hpt == "DirectoryOrCreate" || hpt == "FileOrCreate" {
                        if !configmap_projection::host_path_create_allowed(hp) { return false; }
                        var hp_pos: i64 = 1;
                        let lim = if hpt == "FileOrCreate" {
                            var ls: i64 = hp.len - 1;
                            while ls > 0 && hp[ls] != '/' { ls -= 1; }
                            ls
                        } else { hp.len };
                        while hp_pos <= lim {
                            if hp_pos == lim || hp[hp_pos] == '/' {
                                let sub = hp[..hp_pos];
                                if sub.len > 1 && stat_kind(sub, false) == 0 {
                                    let _ = make_dir(sub);
                                    let _ = chmod(sub, 488);
                                }
                            }
                            hp_pos += 1;
                        }
                        if hpt == "FileOrCreate" {
                            let _ = os::write_file(hp, "");
                            let _ = chmod(hp, 416);
                        }
                    }
                }
                is_ed_vol = true;
                if sp.len > 0 {
                    if !configmap_projection::safe_subpath_under(hp, sp, host_path_direct) { return false; }
                } else {
                    host_path_direct.append(hp);
                }
            } else if img_n {
                let iref = jstr(img_n, "reference");
                let ipp = jstr(img_n, "pullPolicy");
                if iref.len == 0 || !workload_ctx::image_ref_valid(iref) || !workload_ctx::mount_field_safe(iref) ||
                   !cri_runtime::ensure_image_local(rt, iref, ipp, prune_stale) { return false; }
                host_path_direct.append("image://");
                host_path_direct.append(iref);
            } else if cm_n {
                if !materialize_remote_kv_source(cfg, pod, mname, cm_n, target[..], sp, false, "name", 420, "", prune_stale) { return false; }
            } else if sec_n {
                if !materialize_remote_kv_source(cfg, pod, mname, sec_n, target[..], sp, true, "secretName", 420, "", prune_stale) { return false; }
            } else if dapi_n {
                materialize_remote_dapi(pod, dapi_n, target[..], 420, sp, "");
            } else if proj_n {
                let pdm_v, pdm_ok = json::as_i64(json::member(proj_n, "defaultMode"));
                let pmode: i32 = if pdm_ok && pdm_v >= 0 && pdm_v <= 511 { pdm_v as! i32 } else { 420 };
                let srcs = json::member(proj_n, "sources");
                if srcs {
                    let sf0 .= srcs.first;
                    let single_src = sf0 && !sf0.next;
                    let proj_prune = prune_stale && single_src;
                    var ps .= srcs.first;
                    while ps {
                        let pcm = json::member(ps, "configMap");
                        let psec = json::member(ps, "secret");
                        let pdapi = json::member(ps, "downwardAPI");
                        let psat = json::member(ps, "serviceAccountToken");
                        let pctb = json::member(ps, "clusterTrustBundle");
                        let pcert = json::member(ps, "podCertificate");
                        if pcm {
                            if !materialize_remote_kv_source(cfg, pod, mname, pcm, target[..], sp, false, "name", pmode, "", proj_prune) { return false; }
                        } else if psec {
                            if !materialize_remote_kv_source(cfg, pod, mname, psec, target[..], sp, true, "name", pmode, "", proj_prune) { return false; }
                        } else if pdapi {
                            materialize_remote_dapi(pod, pdapi, target[..], pmode, sp, "");
                        } else if pctb {
                            if !materialize_remote_kv_source(cfg,pod,mname,pctb,target[..],sp,false,"path",pmode,"",proj_prune) { return false; }
                        } else if psat {
                            let spath = jstr(psat, "path");
                            if spath.len == 0 || spath[0] == '/' || find(spath,"..") >= 0 { return false; }
                            let seconds, ok = json::as_i64(json::member(psat,"expirationSeconds"));
                            let ttl = workload_ctx::projection_lifetime(if ok { seconds } else { 3600 });
                            let now = kboot_ddd::now_ms()/1000;
                            let written = stat_mtime(str(target[..],"/",spath)[..],false);
                            if !prune_stale || written <= 0 || written > now || now-written >= ttl*2/3 {
                                var token: u8[>..] = []; var mounted = false;
                                if !request_identity(cfg,pod,mname,spath,token,mounted) || !mounted ||
                                   !write_rel_file(target[..],spath,token[..],pmode) { return false; }
                            }
                        } else if pcert {
                            if !project_certificate(cfg,pod,mname,pcert,target[..],pmode) { return false; }
                        }
                        ps .= ps.next;
                    }
                }
            }
        }
        // Resolve host path: for emptyDir share per-volume directory across containers; for subPath bind exact file/dir
        var hpath: u8[>..] = [];
        if host_path_direct.len > 0 {
            hpath.append(host_path_direct[..]);
        } else if is_ed_vol {
            var vol_root: u8[>..] = [];
            format(vol_root, root, "/vol_", mname);
            if stat_kind(vol_root[..], false) == 0 { let _ = make_dir(vol_root[..]); let _ = chmod(vol_root[..], 511); }
            var root_real: u8[>..] = [];
            if !realpath(vol_root[..], root_real) || root_real.len == 0 { return false; }
            hpath.append(root_real[..]);
            if sp.len > 0 {
                if sp[0] == '/' || contains(sp, 0) { return false; }
                var sp_pos: i64 = 0;
                while sp_pos < sp.len {
                    var sp_end = sp_pos;
                    while sp_end < sp.len && sp[sp_end] != '/' { sp_end += 1; }
                    let seg = sp[sp_pos..sp_end];
                    if seg == "." || seg == ".." { return false; }
                    if seg.len > 0 {
                        hpath.push('/'); hpath.append(seg);
                        let k = stat_kind(hpath[..], false);
                        if k == 3 { return false; }
                        if k == 0 { let _ = make_dir(hpath[..]); let _ = chmod(hpath[..], 511); }
                        else if k != 1 && k != 2 { return false; }
                        var seg_real: u8[>..] = [];
                        if !realpath(hpath[..], seg_real) || !workload_ctx::host_path_matches_prefix(seg_real[..], root_real[..]) {
                            return false;
                        }
                    }
                    sp_pos = sp_end + 1;
                }
            }
        } else if sp.len > 0 {
            if sp[0] == '/' || find(sp, "..") >= 0 || contains(sp, 0) { return false; }
            format(hpath, target[..], "/", sp);
            if stat_kind(hpath[..], false) == 3 { return false; }
        } else {
            hpath.append(target[..]);
        }
        let ro_flag: u8 = if (ro_ok && ro_v) || (!is_ed_vol && !is_pvc_vol && host_path_direct.len == 0) { '1' } else { '0' };
        if !workload_ctx::mount_field_safe(cname) || !workload_ctx::mount_field_safe(mpath) || !workload_ctx::mount_field_safe(hpath[..]) {
            return false;
        }
        multi_out.append(cname); multi_out.push('\t');
        multi_out.append(mpath); multi_out.push('\t');
        multi_out.append(hpath[..]); multi_out.push('\t');
        multi_out.push(ro_flag); multi_out.push('\n');
        m .= m.next;
    }
    return true;
}

fn read_termination_msg_file(log_path: const u8[:], tmpath_in: const u8[:], out: u8[>..]&) {
    out.clear();
    if log_path.len < 5 { return; }
    let tmpath: const u8[:] = if tmpath_in.len > 1 && tmpath_in[0] == '/' && find(tmpath_in, "..") < 0 { tmpath_in } else { "/dev/termination-log" };
    var cdir: u8[>..] = [];
    let li = find(log_path, "/logs/");
    if li > 0 && ends_with(log_path, ".log") {
        cdir.append(log_path[..li]);
        cdir.append("/containers/");
        cdir.append(log_path[li + 6..log_path.len - 4]);
    } else if ends_with(log_path, "/log") {
        cdir.append(log_path[..log_path.len - 4]);
    }
    if cdir.len == 0 { return; }
    var tmb: u8[>..] = [];
    if !os::read_file(str(cdir[..], "/upper", tmpath)[..], tmb) || tmb.len == 0 {
        tmb.clear();
        let _ = os::read_file(str(cdir[..], "/rootfs", tmpath)[..], tmb);
    }
    if tmb.len > 0 {
        let tmax = if tmb.len > 250 { 250 } else { tmb.len };
        out.append(tmb[..tmax]);
    }
}

fn project_remote_volumes(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&,
                          base_dir: const u8[:],
                          pod: workload_ctx::PodAggregate&, bind: u8[>..]&,
                          prune_stale: bool = false) -> bool {
    bind.clear();
    if pod.extra.len <= 2 || base_dir.len == 0 { return true; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let spec, err = json::parse(pod.extra[..], nodes, buf);
    if err.len > 0 || !spec { return true; }
    let volumes = json::member(spec, "volumes");
    let mounts = json::member(spec, "volumeMounts");
    let sidecars = json::member(spec, "sidecars");
    let inits = json::member(spec, "initContainers");
    let sctls = json::member(spec, "sysctls");
    if !volumes && !sctls { return true; }
    if pod.meta.id.len == 0 || contains(pod.meta.id[..],47) { return false; }
    let parent = str(base_dir,"/.k3s-identities");
    if stat_kind(parent[..],false) == 0 && (!make_dir(parent[..]) || !chmod(parent[..],448)) { return false; }
    if stat_kind(parent[..],false) != 2 || stat_mode(parent[..],false) != 448 { return false; }
    let root = str(parent[..], "/.k3s-agent-vol-", pod.meta.id[..]);
    if stat_kind(root[..], false) == 0 {
        let _ = make_dir(root[..]);
    }
    if stat_kind(root[..], false) != 2 { return false; }
    let _ = chmod(root[..], 493);
    var multi: u8[>..] = [];
    multi.append("multi:");
    var slot_idx: i64 = 0;
    if mounts && mounts.first {
        let c0_nm: const u8[:] = if pod.container_name.len > 0 { pod.container_name[..] } else { "main" };
        if !project_remote_mount_list(cfg, rt, pod, volumes, mounts, root[..], c0_nm, slot_idx, multi, prune_stale) { return false; }
    }
    if sidecars {
        var sc .= sidecars.first;
        while sc {
            let sm = json::member(sc, "volumeMounts");
            if sm && sm.first {
                let snm = jstr(sc, "name");
                let eff_snm: const u8[:] = if snm.len > 0 { snm } else { "sidecar" };
                if !project_remote_mount_list(cfg, rt, pod, volumes, sm, root[..], eff_snm, slot_idx, multi, prune_stale) { return false; }
            }
            sc .= sc.next;
        }
    }
    if inits {
        var ic .= inits.first;
        while ic {
            let im = json::member(ic, "volumeMounts");
            if im && im.first {
                let inm = jstr(ic, "name");
                let eff_inm: const u8[:] = if inm.len > 0 { inm } else { "init" };
                if !project_remote_mount_list(cfg, rt, pod, volumes, im, root[..], eff_inm, slot_idx, multi, prune_stale) { return false; }
            }
            ic .= ic.next;
        }
    }
    if sctls && sctls.first {
        var sc_i .= sctls.first;
        while sc_i {
            let sn = jstr(sc_i, "name");
            let sv = jstr(sc_i, "value");
            if sn.len > 0 && sn.len <= 128 && find(sn, "..") < 0 && find(sn, "/") < 0 {
                var gpath: u8[>..] = [];
                gpath.append("/proc/sys/");
                for k in sn.len { gpath.push(if sn[k] == '.' { '/' } else { sn[k] }); }
                var sfile: u8[>..] = [];
                format(sfile, root[..], "/sysctl_", slot_idx);
                slot_idx += 1;
                if write_file_atomic(sfile[..], str(sv, "\n")[..]) {
                    let _ = chmod(sfile[..], 292);
                    multi.append("*\t");
                    multi.append(gpath[..]); multi.push('\t');
                    multi.append(sfile[..]); multi.append("\t1\n");
                }
            }
            sc_i .= sc_i.next;
        }
    }
    if slot_idx > 0 {
        bind.append(multi[..]);
    }
    return true;
}

fn request_identity(cfg: const AgentConfig&, pod: const workload_ctx::PodAggregate&,
                    volume: const u8[:], source_path: const u8[:], token: u8[>..]&, mounted: bool&) -> bool {
    mounted = false;
    token.clear();
    var st: i32 = 0; var resp: u8[>..] = [];
    let path = str("/api/v1/namespaces/",pod.ns[..],"/pods/",pod.name[..],"/identity");
    var body: u8[>..] = [];
    body.append("{\"uid\":"); json::format_string(body,pod.meta.id[..]);
    body.append(",\"nodeName\":"); json::format_string(body,pod.node_name[..]);
    body.append(",\"nodeUID\":"); json::format_string(body,pod.node_uid[..]);
    if volume.len > 0 {
        body.append(",\"volume\":"); json::format_string(body,volume);
        body.append(",\"path\":"); json::format_string(body,source_path);
    }
    format(body,",\"expectedVersion\":",pod.meta.loaded_version,"}");
    let terr = agent_https_request(cfg, "POST", path[..], body[..], st, resp, "X-Agent-Relay: 1\r\n");
    if kboot_ddd::is_err(terr) || st != 200 { return false; }
    var tn: json::Node[>..] = []; var tb: u8[>..] = [];
    let tr, tpe = json::parse(resp[..],tn,tb);
    if tpe.len > 0 || !tr { return false; }
    let enabled, valid = json::as_bool(json::member(tr,"mounted"));
    if !valid { return false; }
    mounted = enabled;
    if !enabled { return true; }
    let tok = jstr(tr,"token");
    if tok.len == 0 { return false; }
    token.append(tok);
    return true;
}

fn retire_identity(base: const u8[:], uid: const u8[:]) -> bool {
    if !retire_automatic_identity(base,uid) { return false; }
    let path = str(base,"/.k3s-identities/.k3s-agent-vol-",uid);
    if stat_kind(path[..],false) == 0 { return true; }
    return stat_kind(path[..],false) == 2 && controller_service::remove_volume_tree(path[..]);
}

fn retire_automatic_identity(base: const u8[:], uid: const u8[:]) -> bool {
    if base.len == 0 || uid.len == 0 || contains(uid,47) { return false; }
    let parent = str(base,"/.k3s-identities");
    if stat_kind(parent[..],false) == 0 { return true; }
    if stat_kind(parent[..],false) != 2 || stat_mode(parent[..],false) != 448 { return false; }
    let root = str(parent[..],"/.k3s-agent-sa-",uid);
    if stat_kind(root[..],false) == 0 { return true; }
    if stat_kind(root[..],false) != 2 { return false; }
    remote_remove_stale_files(root[..],"");
    return delete_dir(root[..]);
}

// Check freshness before reconstructing any Pod data. An opted-out Pod has no directory.
fn refresh_identity(cfg: const AgentConfig&, base: const u8[:], uid: const u8[:], ns: const u8[:],
                    name: const u8[:], node_uid: const u8[:], version: i64) {
    if base.len == 0 || uid.len == 0 || contains(uid,47) { return; }
    let parent = str(base,"/.k3s-identities");
    if stat_kind(parent[..],false) != 2 || stat_mode(parent[..],false) != 448 { return; }
    let root = str(parent[..],"/.k3s-agent-sa-",uid);
    if stat_kind(root[..],false) != 2 { return; }
    let now = kboot_ddd::now_ms()/1000;
    let written = stat_mtime(str(root[..],"/token")[..],false);
    if written > 0 && now >= written && now-written < 2400 { return; }
    var pod = workload_ctx::PodAggregate {
        meta: kboot_ddd::aggregate_reconstitute(uid,version,0,0,0),
        ns: kboot_ddd::clip(ns,63), name: kboot_ddd::clip(name,253),
        node_name: cfg.node_name, node_uid: kboot_ddd::clip(node_uid,63),
    };
    var renewed: u8[>..] = [];
    let _ = project_remote_sa(cfg,base,pod,renewed,true);
}

fn project_remote_sa(cfg: const AgentConfig&, base_dir: const u8[:],
                     pod: const workload_ctx::PodAggregate&, sa_dir_out: u8[>..]&, refresh: bool = false) -> bool {
    sa_dir_out.clear();
    if base_dir.len == 0 || cfg.ca_cert_path.len == 0 || pod.meta.id.len == 0 || contains(pod.meta.id[..],47) { return false; }
    let parent = str(base_dir,"/.k3s-identities");
    let root = str(parent[..], "/.k3s-agent-sa-", pod.meta.id[..]);
    var token: u8[>..] = []; var mounted = false;
    if !request_identity(cfg,pod,"","",token,mounted) { return false; }
    if !mounted { return retire_automatic_identity(base_dir,pod.meta.id[..]); }
    let tok = token[..];
    var ca_pem: u8[>..] = [];
    if !read_file(cfg.ca_cert_path[..], ca_pem) || ca_pem.len == 0 { return false; }
    // Only the leaf directory is bind-mounted into the guest.
    if stat_kind(parent[..],false) == 0 {
        if refresh || !make_dir(parent[..]) || !chmod(parent[..],448) { return false; }
    }
    if stat_kind(parent[..],false) != 2 || stat_mode(parent[..],false) != 448 { return false; }
    if stat_kind(root[..],false) == 0 && (refresh || !make_dir(root[..])) { return false; }
    if stat_kind(root[..],false) != 2 || !chmod(root[..],493) { return false; }
    let ok = write_file_atomic(str(root[..], "/ca.crt")[..], ca_pem[..]) && chmod(str(root[..], "/ca.crt")[..], 420) &&
             write_file_atomic(str(root[..], "/namespace")[..], pod.ns[..]) && chmod(str(root[..], "/namespace")[..], 420) &&
             write_file_atomic(str(root[..], "/token")[..], tok) && chmod(str(root[..], "/token")[..], 420);
    if !ok {
        if !refresh { let _ = retire_automatic_identity(base_dir,pod.meta.id[..]); }
        return false;
    }
    sa_dir_out.append(root[..]);
    return true;
}

fn run_lifecycle_hook(rt: const cri_runtime::RuntimeClient&, cfg: const AgentConfig&,
                      pod_uid: const u8[:], node_uid: const u8[:], cid: const u8[:],
                      pod_ip: const u8[:], hook: json::Node?) {
    guard hook else { return; }
    let ex_n = json::member(hook, "exec");
    if ex_n {
        let cmd_n = json::member(ex_n, "command");
        if cmd_n && cmd_n.first && cid.len > 0 {
            var cjson: u8[>..] = [];
            generic_store::write_json(cmd_n, cjson, 0);
            for attempt in 6 {
                var ob: u8[>..] = []; var eb: u8[>..] = []; var ec: i64 = -1;
                let ex_err = cri_runtime::exec_container_argv(rt, cid, pod_uid, cfg.node_name[..], cjson[..], ob, eb, ec, node_uid);
                if !kboot_ddd::is_err(ex_err) && ec == 0 { break; }
                if attempt + 1 < 6 { sleep_ms(500); }
            }
        }
        return;
    }
    let hg = json::member(hook, "httpGet");
    if hg {
        let h_raw = jstr(hg, "host");
        let port_v, pok = json::as_i64(json::member(hg, "port"));
        let port_sv, psok = parse_int(jstr(hg, "port"));
        var cur_port: i32 = if pok && port_v > 0 && port_v <= 65535 { port_v as! i32 }
                            else if psok && port_sv > 0 && port_sv <= 65535 { port_sv as! i32 }
                            else { 80 };
        let p_raw = jstr(hg, "path");
        let sch_raw = jstr(hg, "scheme");
        var cur_tls = sch_raw == "HTTPS" || sch_raw == "https";
        var cur_host: u8[>..] = [];
        cur_host.append(if h_raw.len > 0 { h_raw } else if pod_ip.len > 0 { pod_ip } else { "127.0.0.1" });
        var cur_path: u8[>..] = [];
        if p_raw.len == 0 { cur_path.push('/'); }
        else {
            if p_raw[0] != '/' { cur_path.push('/'); }
            cur_path.append(p_raw);
        }
        for _ in 6 {
            if cur_host[..] != pod_ip && cur_host[..] != "127.0.0.1" {
                var hb: u8[>..] = [];
                hb.append("{\"host\":"); json::format_string(hb, cur_host[..]);
                format(hb, ",\"port\":", cur_port, ",\"path\":"); json::format_string(hb, cur_path[..]);
                if cur_tls { hb.append(",\"scheme\":\"HTTPS\""); }
                hb.push('}');
                for attempt in 15 {
                    var hst: i32 = 0; var hresp: u8[>..] = [];
                    let herr = agent_https_request(cfg, "POST", "/internal/agent/http-hook", hb[..], hst, hresp, "X-Agent-Relay: 1\r\n");
                    if !kboot_ddd::is_err(herr) && hst == 200 { break; }
                    if attempt + 1 < 15 { sleep_ms(200); }
                }
                return;
            }
            var fd: i64 = -1;
            let is_self_pod = cid.len > 0 && pod_ip.len > 0 && (cur_host[..] == pod_ip || cur_host[..] == "127.0.0.1");
            for attempt in 35 {
                if is_self_pod {
                    fd = cri_runtime::dial_pod_tcp(rt, cid, pod_uid, cfg.node_name[..], pod_ip, cur_port, node_uid);
                } else {
                    fd = net::connect_tcp(cur_host[..], cur_port, 1500);
                }
                if fd > 0 { break; }
                if attempt + 1 < 35 { sleep_ms(200); }
            }
            if fd <= 0 { return; }
            let _ = net::set_timeout(fd, 8000, 8000);
            if cur_tls {
                var sc: i32 = 0; var hbody: u8[>..] = []; var empty_ca: u8[>..] = [];
                let _ = tls_pki::https_request_on_fd(fd, cur_host[..], cur_port, empty_ca[..], "GET", cur_path[..], "", sc, hbody, 3000);
                net::close(fd);
                return;
            }
            if !tls_pki::http_path_safe(cur_path[..]) || !tls_pki::http_path_safe(cur_host[..]) {
                net::close(fd);
                return;
            }
            var req_h: u8[>..] = [];
            format(req_h, "GET ", cur_path[..], " HTTP/1.1\r\nHost: ", cur_host[..], ":", cur_port, "\r\nConnection: close\r\n\r\n");
            let _ = net::write_all(fd, req_h[..]);
            var rbuf: u8[>..] = [];
            let _ = net::read_some(fd, rbuf, 2048);
            net::close(fd);
            if rbuf.len == 0 || find(rbuf[..], " 500 ") >= 0 || find(rbuf[..], " 502 ") >= 0 || find(rbuf[..], " 503 ") >= 0 {
                sleep_ms(200);
                continue;
            }
            var nt: bool = false; var nh: u8[>..] = []; var np: i32 = 80; var npath: u8[>..] = [];
            if !kubelet_service::parse_http_redirect(rbuf[..], cur_tls, cur_host[..], cur_port, nt, nh, np, npath) { return; }
            cur_tls = nt; cur_host.clear(); cur_host.append(nh[..]); cur_port = np; cur_path.clear(); cur_path.append(npath[..]);
        }
    }
}

// Per-Pod exponential ImagePullBackOff cache for Worker Agent (fixed-size: zero shrink).
var g_agent_bo_uids: u8[..63][128] = [""; 128];
var g_agent_bo_until: i64[128] = [0; 128];
var g_agent_bo_steps: i64[128] = [0; 128];
var g_agent_bo_len: i64 = 0;

fn agent_backoff_active(uid: const u8[:], now_ms: i64) -> bool {
    for i in g_agent_bo_len {
        if g_agent_bo_uids[i][..] == uid { return g_agent_bo_until[i] > now_ms; }
    }
    return false;
}

fn agent_backoff_record(uid: const u8[:], now_ms: i64) {
    for i in g_agent_bo_len {
        if g_agent_bo_uids[i][..] == uid {
            g_agent_bo_steps[i] += 1;
            g_agent_bo_until[i] = now_ms + workload_ctx::crash_loop_backoff_ms(g_agent_bo_steps[i]);
            return;
        }
    }
    if g_agent_bo_len < 128 {
        g_agent_bo_uids[g_agent_bo_len] = kboot_ddd::clip(uid, 63);
        g_agent_bo_steps[g_agent_bo_len] = 1;
        g_agent_bo_until[g_agent_bo_len] = now_ms + workload_ctx::crash_loop_backoff_ms(1);
        g_agent_bo_len += 1;
    }
}

fn agent_backoff_clear(uid: const u8[:]) {
    for i in g_agent_bo_len {
        if g_agent_bo_uids[i][..] == uid {
            g_agent_bo_steps[i] = 0;
            g_agent_bo_until[i] = 0;
            return;
        }
    }
}

fn agent_backoff_prune(live_uids_nl: const u8[:]) {
    var w: i64 = 0;
    for i in g_agent_bo_len {
        let needle = str("\n", g_agent_bo_uids[i][..], "\n");
        if find(live_uids_nl, needle[..]) >= 0 {
            if w != i {
                g_agent_bo_uids[w] = g_agent_bo_uids[i];
                g_agent_bo_until[w] = g_agent_bo_until[i];
                g_agent_bo_steps[w] = g_agent_bo_steps[i];
            }
            w += 1;
        }
    }
    g_agent_bo_len = w;
}

fn resolve_remote_pull_auth(cfg: const AgentConfig&, pod: const workload_ctx::PodAggregate&, auth_pb: u8[>..]&) {
    auth_pb.clear();
    if pod.extra.len <= 2 || find(pod.extra[..], "\"imagePullSecrets\"") < 0 { return; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(pod.extra[..], nodes, buf);
    let ips = if perr.len == 0 && root { json::member(root, "imagePullSecrets") } else { null };
    if !ips || !ips.first { return; }
    var cur .= ips.first;
    while cur {
        let obj_nm = pod_wire::field(cur, "name");
        let str_nm, str_ok = json::as_string(cur);
        let sname: const u8[:] = if obj_nm.len > 0 { obj_nm } else if str_ok { str_nm } else { "" };
        if sname.len > 0 && safe_leaf(sname) && safe_leaf(pod.ns[..]) {
            var st: i32 = 0; var resp: u8[>..] = [];
            let spath = str("/api/v1/namespaces/", pod.ns[..], "/secrets/", sname);
            let err = agent_https_request(cfg, "GET", spath[..], "", st, resp, "X-Agent-Relay: 1\r\n");
            if !kboot_ddd::is_err(err) && st == 200 && resp.len > 2 {
                var sn: json::Node[>..] = []; var sb: u8[>..] = [];
                let sr, se = json::parse(resp[..], sn, sb);
                let data_n = if se.len == 0 && sr { json::member(sr, "data") } else { null };
                if data_n {
                    let b64_dc = jstr(data_n, ".dockerconfigjson");
                    if b64_dc.len > 0 {
                        var dc: u8[>..] = [];
                        if base64::decode(dc, b64_dc) && cri_runtime::encode_dockerconfig_auth(dc[..], pod.image[..], auth_pb) {
                            return;
                        }
                    }
                }
            }
        }
        cur .= cur.next;
    }
}

fn gc_agent_orphans(rt: const cri_runtime::RuntimeClient&, node_name: const u8[:], node_uid: const u8[:], live_uids_nl: const u8[:]) -> i64 {
    var removed: i64 = 0;
    var ids: u8[..127][>..] = []; var uids: u8[..127][>..] = [];
    if cri_runtime::list_owned(rt, node_name, node_uid, ids, uids) {
        for i in ids.len {
            let needle = str("\n", uids[i][..], "\n");
            if find(live_uids_nl, needle[..]) < 0 {
                if cri_runtime::remove_sandbox(rt, ids[i][..]) { removed += 1; }
                let _ = retire_identity(rt.receipt_dir[..], uids[i][..]);
            }
        }
    }
    // Reclaim orphan projected volume trees under /.k3s-identities/.k3s-agent-vol-<uid>
    if rt.receipt_dir.len > 0 {
        let parent = str(rt.receipt_dir[..], "/.k3s-identities");
        var ents: u8[>..] = [];
        if stat_kind(parent[..], false) == 2 && list_dir(parent[..], ents) {
            var pos: i64 = 0;
            while pos < ents.len {
                var end = pos;
                while end < ents.len && ents[end] != '\n' { end += 1; }
                let nm = ents[pos..end];
                if starts_with(nm, ".k3s-agent-vol-") && nm.len > 15 {
                    let vuid = nm[15..];
                    let needle = str("\n", vuid, "\n");
                    if find(live_uids_nl, needle[..]) < 0 {
                        let _ = controller_service::remove_volume_tree(str(parent[..], "/", nm)[..]);
                    }
                }
                pos = end + 1;
            }
        }
    }
    return removed;
}

fn agent_current_cp(cfg: const AgentConfig&, host_out: u8[>..]&, port_out: i32&) {
    host_out.clear();
    port_out = cfg.server_port;
    var hosts: u8[..127][>..] = [];
    var ports: i32[>..] = [];
    agent_collect_endpoints(cfg, hosts, ports);
    if hosts.len == 0 {
        host_out.append(cfg.server_host[..]);
        return;
    }
    var idx: i64 = if cfg.active_cp.h != 0 { sync::atomic_i64_load(cfg.active_cp) } else { 0 };
    if idx < 0 || idx >= hosts.len { idx = 0; }
    host_out.append(hosts[idx][..]);
    port_out = ports[idx];
}

fn sync_agent_once(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&, node_uid: const u8[:]) -> i64 {
    var status: i32 = 0;
    var resp: u8[>..] = [];
    let err = agent_https_request(cfg, "GET", "/api/v1/pods", "", status, resp, "X-Agent-Relay: 1\r\n");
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
    var failed_imgs: u8[>..] = [];
    failed_imgs.push('\n');
    var live_uids_nl: u8[>..] = [];
    live_uids_nl.push('\n');
    let sync_now_ms = kboot_ddd::now_ms();
    var start_failures: i64 = 0;
    for pass in 2 {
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
            if pass == 0 && p_uid.len > 0 { live_uids_nl.append(p_uid); live_uids_nl.push('\n'); }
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
            // Pass 0: Terminating & Running pods first so live pods never wait behind slow image pulls.
            let is_pending_sched = p_phase == "Scheduled" || p_phase == "Pending";
            if pass == 0 && p_del.len == 0 && is_pending_sched { item .= item.next; continue; }
            if pass == 1 && (p_del.len > 0 || !is_pending_sched) { item .= item.next; continue; }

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
                let hook_t0_a = kboot_ddd::now_ms();
                let pip_d = jstr(st, "podIP");
                let ctrs_d = json::member(spec, "containers");
                if ctrs_d && cid_raw.len > 0 {
                    var cd_i .= ctrs_d.first;
                    var is_first_d = true;
                    while cd_i {
                        let pre_s = json::member(json::member(cd_i, "lifecycle"), "preStop");
                        if pre_s {
                            if is_first_d {
                                run_lifecycle_hook(rt, cfg, p_uid, node_uid, cid_raw[..], pip_d, pre_s);
                            } else {
                                var sc_cid: u8[>..] = [];
                                let cnm_d = jstr(cd_i, "name");
                                if cnm_d.len > 0 && cri_runtime::find_pod_container_id(rt, p_uid, cfg.node_name[..], node_uid, cnm_d, sc_cid) {
                                    run_lifecycle_hook(rt, cfg, p_uid, node_uid, sc_cid[..], pip_d, pre_s);
                                }
                            }
                        }
                        is_first_d = false;
                        cd_i .= cd_i.next;
                    }
                }
                let inits_d = json::member(spec, "initContainers");
                if inits_d && cid_raw.len > 0 {
                    var id_i .= inits_d.first;
                    while id_i {
                        let pre_s = json::member(json::member(id_i, "lifecycle"), "preStop");
                        if pre_s {
                            var ic_cid: u8[>..] = [];
                            let inm_d = jstr(id_i, "name");
                            if inm_d.len > 0 && cri_runtime::find_pod_container_id(rt, p_uid, cfg.node_name[..], node_uid, inm_d, ic_cid) {
                                run_lifecycle_hook(rt, cfg, p_uid, node_uid, ic_cid[..], pip_d, pre_s);
                            }
                        }
                        id_i .= id_i.next;
                    }
                }
                var sg_a: i64 = -1; var dg_a: i64 = -1;
                let sgv_a, sgok_a = json::as_i64(json::member(spec, "terminationGracePeriodSeconds"));
                if sgok_a && sgv_a >= 0 { sg_a = sgv_a; }
                let dgv_a, dgok_a = json::as_i64(json::member(meta, "deletionGracePeriodSeconds"));
                if dgok_a && dgv_a >= 0 { dg_a = dgv_a; }
                let grace_raw_a = workload_ctx::effective_grace_period_sec(sg_a, dg_a);
                let hook_el_a = (kboot_ddd::now_ms() - hook_t0_a) / 1000;
                let grace_a: i64 = if grace_raw_a <= 0 { 0 } else if hook_el_a >= grace_raw_a { 1 } else { grace_raw_a - hook_el_a };
                let rm_ok = cri_runtime::cleanup_pod(rt,cfg.node_name[..],node_uid,p_uid,grace_a);
                if rm_ok && retire_identity(rt.receipt_dir[..],p_uid) {
                    var fpath: u8[>..] = [];
                    format(fpath, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/finalize");
                    var fst: i32 = 0; var fresp: u8[>..] = [];
                    assignment.push('}');
                    let ferr = agent_https_request(cfg, "POST", fpath[..], assignment[..], fst, fresp, "X-Agent-Relay: 1\r\n");
                    if !kboot_ddd::is_err(ferr) && fst == 200 { ops += 1; }
                }
            } else if is_pending_sched {
                if agent_backoff_active(p_uid, sync_now_ms) { item .= item.next; continue; }
                // Also respect server-recorded CrashLoopBackOff / ImagePullBackOff waiting state.
                if cstats && cstats.first {
                    let w_rsn = jstr(json::member(json::member(cstats.first, "state"), "waiting"), "reason");
                    if w_rsn == "CrashLoopBackOff" || w_rsn == "ImagePullBackOff" {
                        item .= item.next; continue;
                    }
                }
                if !listed {
                    available = cri_runtime::worker_inventory(rt,node_name,node_uid,inventory);
                    listed = true;
                }
                if !available { item .= item.next; continue; }
                var c = pod_wire::Container { .. };
                if pod_wire::container(spec,c,true) {
                    let needs_sources = c.cm.len > 0 || c.secret.len > 0 || find(c.env[..], "KeyRef") >= 0 || find(c.extra[..], "\"envFrom\"") >= 0;
                    var lbl_s: u8[>..] = [];
                    let lbl_n = json::member(meta, "labels");
                    if lbl_n { generic_store::write_json(lbl_n, lbl_s, 0); } else { lbl_s.append("{}"); }
                    var ann_s: u8[>..] = [];
                    let ann_n = json::member(meta, "annotations");
                    if ann_n { generic_store::write_json(ann_n, ann_s, 0); } else { ann_s.append("{}"); }
                    let rp_s = jstr(spec, "restartPolicy");
                    var pod = workload_ctx::PodAggregate {
                        container_name: pod_wire::container_name(c.extra[..]),
                        security: c.security,
                        meta: kboot_ddd::aggregate_reconstitute(p_uid, ver_n, 0, 0, 0),
                        annotations_json: kboot_ddd::clip(ann_s[..], 4095),
                        ns: kboot_ddd::clip(p_ns, 63),
                        name: kboot_ddd::clip(p_name, 253),
                        image: c.image,
                        command: c.command,
                        args: c.args,
                        env_json: c.env,
                        labels_json: kboot_ddd::clip(lbl_s[..], 511),
                        container_port: c.port, host_port: c.host,
                        restart_policy: kboot_ddd::clip(if rp_s.len > 0 { rp_s } else { "Always" }, 15),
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
                    if !recovered { fetch_remote_svc_env(cfg, p_ns, cm); }
                    var bind_dir: u8[>..] = [];
                    if !recovered && !project_remote_volumes(cfg, rt, rt.receipt_dir[..], pod, bind_dir) {
                        write_stderr(str("k3s agent: volume projection failed for ", p_ns, "/", p_name, "\n"));
                        item .= item.next; continue;
                    }
                    var sa_dir: u8[>..] = [];
                    if !recovered && !project_remote_sa(cfg,rt.receipt_dir[..],pod,sa_dir) {
                        write_stderr("k3s agent: pod identity unavailable\n");
                        item .= item.next; continue;
                    }
                    if !recovered {
                        let img_needle = str("\n", pod.image[..], "\n");
                        if start_failures >= 1 && find(failed_imgs[..], img_needle[..]) >= 0 {
                            item .= item.next; continue;
                        }
                    }
                    if !recovered && find(pod.extra[..], "\"subPathExpr\"") >= 0 && (find(pod.extra[..], "`") >= 0 || find(pod.env_json[..], "`") >= 0 || find(pod.env_json[..], ":\"..\"") >= 0 || find(pod.env_json[..], "../") >= 0 || find(pod.extra[..], "\"subPathExpr\":\"..") >= 0 || find(pod.extra[..], "../") >= 0) {
                        item .= item.next; continue;
                    }
                    if !recovered && (pod.host_port > 0 || find(pod.extra[..], "\"hostPort\"") >= 0) {
                        var hp_busy = false;
                        var chk_it .= items.first;
                        while chk_it && !hp_busy {
                            let cm = json::member(chk_it, "metadata");
                            let cst = json::member(chk_it, "status");
                            let csp = json::member(chk_it, "spec");
                            if jstr(cm, "uid") != p_uid && jstr(cm, "deletionTimestamp").len == 0 && jstr(cst, "phase") == "Running" && jstr(csp, "nodeName") == node_name {
                                // Compare all containers + initContainers hostPorts (including `::` IPv6 wildcard).
                                let list_keys = ["containers", "initContainers"];
                                for lk1 in list_keys {
                                    let ocl = json::member(csp, lk1);
                                    if !ocl { continue; }
                                    var oc .= ocl.first;
                                    while oc && !hp_busy {
                                        let cps = json::member(oc, "ports");
                                        if cps {
                                            var cpi .= cps.first;
                                            while cpi && !hp_busy {
                                                let ohp, ohpok = json::as_i64(json::member(cpi, "hostPort"));
                                                if ohpok && ohp > 0 {
                                                    let ohip = jstr(cpi, "hostIP");
                                                    let opr_r = jstr(cpi, "protocol");
                                                    let opr: const u8[:] = if opr_r.len > 0 { opr_r } else { "TCP" };
                                                    for lk2 in list_keys {
                                                        let mcl = json::member(spec, lk2);
                                                        if !mcl { continue; }
                                                        var mc .= mcl.first;
                                                        while mc && !hp_busy {
                                                            let mps = json::member(mc, "ports");
                                                            if mps {
                                                                var mpi .= mps.first;
                                                                while mpi {
                                                                    let mhp, mhpok = json::as_i64(json::member(mpi, "hostPort"));
                                                                    let mhip = jstr(mpi, "hostIP");
                                                                    let mpr_r = jstr(mpi, "protocol");
                                                                    let mpr: const u8[:] = if mpr_r.len > 0 { mpr_r } else { "TCP" };
                                                                    let ip_ov = mhip.len == 0 || mhip == "0.0.0.0" || mhip == "::" || ohip.len == 0 || ohip == "0.0.0.0" || ohip == "::" || mhip == ohip;
                                                                    if mhpok && mhp == ohp && mpr == opr && ip_ov { hp_busy = true; break; }
                                                                    mpi .= mpi.next;
                                                                }
                                                            }
                                                            mc .= mc.next;
                                                        }
                                                    }
                                                }
                                                cpi .= cpi.next;
                                            }
                                        }
                                        oc .= oc.next;
                                    }
                                }
                            }
                            chk_it .= chk_it.next;
                        }
                        if hp_busy {
                            var spath_f: u8[>..] = [];
                            format(spath_f, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/status");
                            var sbody_f: u8[>..] = [];
                            sbody_f.append(assignment[..]);
                            sbody_f.append(",\"phase\":\"Failed\",\"containerID\":\"\",\"exitCode\":1,\"message\":\"Pod failed due to conflicting hostPort\"}");
                            var sst_f: i32 = 0; var sresp_f: u8[>..] = [];
                            let _ = agent_https_request(cfg, "PUT", spath_f[..], sbody_f[..], sst_f, sresp_f, "X-Agent-Relay: 1\r\n");
                            item .= item.next; continue;
                        }
                    }
                    var pull_auth: u8[>..] = [];
                    if !recovered { resolve_remote_pull_auth(cfg, pod, pull_auth); }
                    if recovered || cri_runtime::start_pod(rt,pod,cm[..],sec[..],bind_dir[..],cfg.node_ip[..],cid,kst,sa_dir[..],pull_auth[..]) {
                        agent_backoff_clear(p_uid);
                        let phase,code,obs_msg = runtime_ctx::observation(true,kst,"",true);
                        if phase.len == 0 { item .= item.next; continue; }
                        let is_init_fail = starts_with(kst.id[..], "init-failed");
                        var log_msg_buf: u8[>..] = [];
                        if (phase == "Succeeded" || phase == "Failed") && !is_init_fail {
                            let ctrs_t0 = json::member(spec, "containers");
                            let tmpath0 = if ctrs_t0 && ctrs_t0.first { jstr(ctrs_t0.first, "terminationMessagePath") } else { "" };
                            read_termination_msg_file(kst.log_path[..], tmpath0, log_msg_buf);
                        }
                        if log_msg_buf.len == 0 && phase == "Failed" && code != 0 && !is_init_fail &&
                           find(pod.extra[..], "\"FallbackToLogsOnError\"") >= 0 {
                            var raw_l: u8[>..] = [];
                            if !kboot_ddd::is_err(cri_runtime::read_container_log(kst, raw_l)) && raw_l.len > 0 {
                                let lstart = if raw_l.len > 250 { raw_l.len - 250 } else { 0 };
                                log_msg_buf.append(raw_l[lstart..]);
                            }
                        }
                        var init_fail_msg: u8[>..] = [];
                        if is_init_fail {
                            format(init_fail_msg, "initContainer failed:", if kst.id.len > 12 { kst.id[12..] } else { "0" });
                        }
                        let msg: const u8[:] = if is_init_fail { init_fail_msg[..] }
                            else if log_msg_buf.len > 0 { log_msg_buf[..] }
                            else { obs_msg };
                        if !recovered && phase == "Running" {
                            let ctrs_p = json::member(spec, "containers");
                            if ctrs_p {
                                var cp_i .= ctrs_p.first;
                                var is_first_p = true;
                                while cp_i {
                                    let post_s = json::member(json::member(cp_i, "lifecycle"), "postStart");
                                    if post_s {
                                        if is_first_p {
                                            run_lifecycle_hook(rt, cfg, p_uid, node_uid, kst.id[..], kst.ip_address[..], post_s);
                                        } else {
                                            var sc_cid: u8[>..] = [];
                                            let cnm_p = jstr(cp_i, "name");
                                            if cnm_p.len > 0 && cri_runtime::find_pod_container_id(rt, p_uid, cfg.node_name[..], node_uid, cnm_p, sc_cid) {
                                                run_lifecycle_hook(rt, cfg, p_uid, node_uid, sc_cid[..], kst.ip_address[..], post_s);
                                            }
                                        }
                                    }
                                    is_first_p = false;
                                    cp_i .= cp_i.next;
                                }
                            }
                            let inits_p = json::member(spec, "initContainers");
                            if inits_p {
                                var ip_i .= inits_p.first;
                                while ip_i {
                                    let post_s = json::member(json::member(ip_i, "lifecycle"), "postStart");
                                    if post_s {
                                        var ic_cid: u8[>..] = [];
                                        let inm_p = jstr(ip_i, "name");
                                        if inm_p.len > 0 && cri_runtime::find_pod_container_id(rt, p_uid, cfg.node_name[..], node_uid, inm_p, ic_cid) {
                                            run_lifecycle_hook(rt, cfg, p_uid, node_uid, ic_cid[..], kst.ip_address[..], post_s);
                                        }
                                    }
                                    ip_i .= ip_i.next;
                                }
                            }
                        }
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
                        let serr = agent_https_request(cfg, "PUT", spath[..], sbody[..], sst, sresp, "X-Agent-Relay: 1\r\n");
                        // A lost response can hide a committed write. On the next list a
                        // Scheduled Pod resumes this container, a Running Pod inspects it.
                        if !kboot_ddd::is_err(serr) {
                            if sst == 200 {
                                ops += 1;
                                if phase == "Running" && rt.private_kubelet && pod.host_port > 0 {
                                    pod.phase = kboot_ddd::clip("Running", 15);
                                    pod.runtime_container_id = kst.id;
                                    pod.pod_ip = kst.ip_address;
                                    let _ = cri_runtime::publish_host_ports(rt, pod, kst);
                                }
                                if (phase == "Succeeded" || phase == "Failed") && (pod.restart_policy[..] == "Always" || (pod.restart_policy[..] == "OnFailure" && code != 0)) {
                                    let _ = cri_runtime::cleanup_pod(rt, cfg.node_name[..], node_uid, p_uid);
                                }
                            } else if workload_ctx::rollback_new_sandbox(sst, recovered) {
                                // A timed-out PUT may already have committed. A retry can
                                // then conflict with our own write. Leave ambiguous cases
                                // for the next assignment list and UID-based orphan GC.
                                let _ = cri_runtime::remove_sandbox(rt,kst.sandbox_id[..]);
                            }
                        }
                    } else {
                        start_failures += 1;
                        failed_imgs.append(pod.image[..]); failed_imgs.push('\n');
                        if kst.image_rejected { agent_backoff_record(p_uid, sync_now_ms); }
                        write_stderr(str("k3s agent: start_pod failed for ", p_ns, "/", p_name, " image=", pod.image[..], "\n"));
                    }
                } else {
                    write_stderr(str("k3s agent: pod_wire rejected ", p_ns, "/", p_name, "\n"));
                }
            } else if p_phase == "Failed" && cid_raw.len > 0 && find(jstr(st, "message"), "deadline") >= 0 {
                // Clean up containers on Worker Agent when activeDeadlineSeconds marks a Pod Failed.
                if cri_runtime::cleanup_pod(rt, cfg.node_name[..], node_uid, p_uid, 1) {
                    ops += 1;
                }
            } else if p_phase == "Running" && cid_raw.len > 0 {
                // Launch any newly-added ephemeralContainers inside this running Pod's sandbox.
                let ephem_c = json::member(spec, "ephemeralContainers");
                if ephem_c && ephem_c.first {
                    var epod_sec = workload_ctx::PodSecurityPosture { .. };
                    let _ = pod_wire::read_context(json::member(spec, "securityContext"), true, epod_sec);
                    var epod = workload_ctx::PodAggregate {
                        security: epod_sec,
                        meta: kboot_ddd::aggregate_reconstitute(p_uid, ver_n, 0, 0, 0),
                        ns: kboot_ddd::clip(p_ns, 63),
                        name: kboot_ddd::clip(p_name, 253),
                        node_name: cfg.node_name,
                        node_uid: kboot_ddd::clip(node_uid, 63),
                    };
                    var ec_i .= ephem_c.first;
                    while ec_i {
                        let ecn = jstr(ec_i, "name");
                        if ecn.len > 0 {
                            var ec_sec = epod_sec;
                            let ec_sc_ok = pod_wire::read_context(json::member(ec_i, "securityContext"), false, ec_sec);
                            let ec_esc = (!epod_sec.privileged && ec_sec.privileged) ||
                                         (epod_sec.run_as_non_root && ec_sec.uid == 0 && !ec_sec.run_as_non_root);
                            var ec_cid: u8[>..] = [];
                            if ec_sc_ok && !ec_esc && !cri_runtime::find_pod_container_id(rt, p_uid, cfg.node_name[..], node_uid, ecn, ec_cid) {
                                let _ = cri_runtime::start_ephemeral_container(rt, epod, cid_raw[..], ec_i, cfg.node_ip[..]);
                            }
                        }
                        ec_i .= ec_i.next;
                    }
                }
                refresh_identity(cfg,rt.receipt_dir[..],p_uid,p_ns,p_name,node_uid,ver_n);
                // Periodically refresh projected/ConfigMap/Secret/DownwardAPI volumes for running Pods.
                var rc = pod_wire::Container { .. };
                let rc_ok = pod_wire::container(spec, rc, true);
                if rc_ok && rc.extra.len > 2 && find(rc.extra[..], "\"volumes\"") >= 0 &&
                   (find(rc.extra[..], "\"configMap\"") >= 0 || find(rc.extra[..], "\"secret\"") >= 0 ||
                    find(rc.extra[..], "\"projected\"") >= 0 || find(rc.extra[..], "\"downwardAPI\"") >= 0) {
                    var rlbl_s: u8[>..] = [];
                    let rlbl_n = json::member(meta, "labels");
                    if rlbl_n { generic_store::write_json(rlbl_n, rlbl_s, 0); } else { rlbl_s.append("{}"); }
                    var rann_s: u8[>..] = [];
                    let rann_n = json::member(meta, "annotations");
                    if rann_n { generic_store::write_json(rann_n, rann_s, 0); } else { rann_s.append("{}"); }
                    var rpod = workload_ctx::PodAggregate {
                        meta: kboot_ddd::aggregate_reconstitute(p_uid, ver_n, 0, 0, 0),
                        annotations_json: kboot_ddd::clip(rann_s[..], 4095),
                        ns: kboot_ddd::clip(p_ns, 63),
                        name: kboot_ddd::clip(p_name, 253),
                        labels_json: kboot_ddd::clip(rlbl_s[..], 511),
                        node_name: cfg.node_name,
                        node_uid: kboot_ddd::clip(node_uid,63),
                        pod_ip: kboot_ddd::clip(jstr(st, "podIP"), 31),
                        extra: rc.extra,
                    };
                    var rbind: u8[>..] = [];
                    let _ = project_remote_volumes(cfg, rt, rt.receipt_dir[..], rpod, rbind, true);
                }
                var kst = runtime_ctx::ContainerState { .. };
                let exists, ierr = cri_runtime::inspect_container(rt, cid_raw[..], p_uid, node_name, kst, node_uid);
                if !kboot_ddd::is_err(ierr) {
                    // Replay hostPort publication on Raft followers/agents after status commit.
                    if exists && rt.private_kubelet && rc_ok && rc.host > 0 {
                        var hpod = workload_ctx::PodAggregate {
                            meta: kboot_ddd::aggregate_reconstitute(p_uid, ver_n, 0, 0, 0),
                            ns: kboot_ddd::clip(p_ns, 63),
                            name: kboot_ddd::clip(p_name, 253),
                            image: rc.image,
                            host_port: rc.host,
                            phase: kboot_ddd::clip("Running", 15),
                            node_name: cfg.node_name,
                            node_uid: kboot_ddd::clip(node_uid, 63),
                            runtime_container_id: kboot_ddd::clip(cid_raw[..], 127),
                            pod_ip: kboot_ddd::clip(jstr(st, "podIP"), 31),
                        };
                        var hrec = runtime_ctx::RuntimeIdentity { .. };
                        if runtime_ctx::live_identity(hpod, kst, hrec) {
                            let _ = cri_runtime::publish_host_ports(rt, hpod, kst);
                        }
                    }
                    let new_ph,code,obs_msg2 = runtime_ctx::observation(exists,kst,jstr(st,"podIP"));
                    // Execute Startup/Readiness/Liveness probes locally on Worker Agent (non-blocking periodSeconds).
                    if new_ph.len == 0 && exists && rc_ok && rc.extra.len > 2 &&
                       (find(rc.extra[..], "\"startupProbe\"") >= 0 || find(rc.extra[..], "\"readinessProbe\"") >= 0 || find(rc.extra[..], "\"livenessProbe\"") >= 0) {
                        var pn_a: json::Node[>..] = []; var pb_a: u8[>..] = [];
                        let ex_a, pe_a = json::parse(rc.extra[..], pn_a, pb_a);
                        if pe_a.len == 0 && ex_a {
                            var ppod = workload_ctx::PodAggregate {
                                meta: kboot_ddd::aggregate_reconstitute(p_uid, ver_n, 0, 0, 0),
                                ns: kboot_ddd::clip(p_ns, 63),
                                name: kboot_ddd::clip(p_name, 253),
                                node_name: cfg.node_name,
                                node_uid: kboot_ddd::clip(node_uid, 63),
                                runtime_container_id: kboot_ddd::clip(cid_raw[..], 127),
                                pod_ip: kboot_ddd::clip(jstr(st, "podIP"), 31),
                                extra: rc.extra,
                            };
                            var cur_rdy = true;
                            if cstats && cstats.first {
                                let rv_c, rok_c = json::as_bool(json::member(cstats.first, "ready"));
                                if rok_c { cur_rdy = rv_c; }
                            }
                            let pslot_a = kubelet_service::probe_state_slot(p_uid, cid_raw[..], sync_now_ms);
                            let started_a = kubelet_service::g_probe_states[pslot_a].started_at_ms;
                            var probe_done = false;
                            let sp_a = json::member(ex_a, "startupProbe");
                            if sp_a && !kubelet_service::g_probe_states[pslot_a].startup_passed {
                                let sd_s, sd_ok = json::as_i64(json::member(sp_a, "initialDelaySeconds"));
                                let sd_ms = if sd_ok && sd_s > 0 { sd_s * 1000 } else { 0 };
                                let sft_v, sft_ok = json::as_i64(json::member(sp_a, "failureThreshold"));
                                let sft: i64 = if sft_ok && sft_v >= 1 { sft_v } else { 30 };
                                let sper_ms = kubelet_service::probe_period_ms(sp_a);
                                if sync_now_ms - started_a >= sd_ms && (kubelet_service::g_probe_states[pslot_a].last_startup_ms == 0 || sync_now_ms - kubelet_service::g_probe_states[pslot_a].last_startup_ms >= sper_ms) {
                                    kubelet_service::g_probe_states[pslot_a].last_startup_ms = sync_now_ms;
                                    if kubelet_service::eval_probe(rt, ppod, ex_a, sp_a) {
                                        kubelet_service::g_probe_states[pslot_a].startup_passed = true;
                                        kubelet_service::g_probe_states[pslot_a].startup_fails = 0;
                                    } else {
                                        kubelet_service::g_probe_states[pslot_a].startup_fails += 1;
                                        if kubelet_service::g_probe_states[pslot_a].startup_fails >= sft {
                                            kubelet_service::g_probe_states[pslot_a].startup_fails = 0;
                                            let _ = cri_runtime::cleanup_pod(rt, cfg.node_name[..], node_uid, p_uid, 1);
                                            var spath_p: u8[>..] = []; format(spath_p, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/status");
                                            var sbody_p: u8[>..] = []; sbody_p.append(assignment[..]); sbody_p.append(",\"probeRestart\":true}");
                                            var pst_p: i32 = 0; var presp_p: u8[>..] = [];
                                            let _ = agent_https_request(cfg, "PUT", spath_p[..], sbody_p[..], pst_p, presp_p, "X-Agent-Relay: 1\r\n");
                                            ops += 1;
                                        }
                                    }
                                }
                                probe_done = true;
                            }
                            if !probe_done {
                                let rp_a = json::member(ex_a, "readinessProbe");
                                if rp_a {
                                    let rd_s, rd_ok = json::as_i64(json::member(rp_a, "initialDelaySeconds"));
                                    let rd_ms = if rd_ok && rd_s > 0 { rd_s * 1000 } else { 0 };
                                    let rper_ms = kubelet_service::probe_period_ms(rp_a);
                                    let rst_v, rst_ok = json::as_i64(json::member(rp_a, "successThreshold"));
                                    let rst: i64 = if rst_ok && rst_v >= 1 { rst_v } else { 1 };
                                    let rft_v, rft_ok = json::as_i64(json::member(rp_a, "failureThreshold"));
                                    let rft: i64 = if rft_ok && rft_v >= 1 { rft_v } else { 1 };
                                    var send_rdy: i32 = -1;
                                    if sync_now_ms - started_a < rd_ms {
                                        if cur_rdy { send_rdy = 0; }
                                    } else if kubelet_service::g_probe_states[pslot_a].last_ready_ms == 0 || sync_now_ms - kubelet_service::g_probe_states[pslot_a].last_ready_ms >= rper_ms {
                                        kubelet_service::g_probe_states[pslot_a].last_ready_ms = sync_now_ms;
                                        if kubelet_service::eval_probe(rt, ppod, ex_a, rp_a) {
                                            kubelet_service::g_probe_states[pslot_a].ready_fails = 0;
                                            kubelet_service::g_probe_states[pslot_a].ready_succs += 1;
                                            if kubelet_service::g_probe_states[pslot_a].ready_succs >= rst && !cur_rdy { send_rdy = 1; }
                                        } else {
                                            kubelet_service::g_probe_states[pslot_a].ready_succs = 0;
                                            kubelet_service::g_probe_states[pslot_a].ready_fails += 1;
                                            if kubelet_service::g_probe_states[pslot_a].ready_fails >= rft && cur_rdy { send_rdy = 0; }
                                        }
                                    }
                                    if send_rdy >= 0 {
                                        var spath_p: u8[>..] = []; format(spath_p, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/status");
                                        var sbody_p: u8[>..] = []; sbody_p.append(assignment[..]);
                                        sbody_p.append(if send_rdy == 1 { ",\"probeReady\":true}" } else { ",\"probeReady\":false}" });
                                        var pst_p: i32 = 0; var presp_p: u8[>..] = [];
                                        let _ = agent_https_request(cfg, "PUT", spath_p[..], sbody_p[..], pst_p, presp_p, "X-Agent-Relay: 1\r\n");
                                        ops += 1;
                                    }
                                }
                                let lp_a = json::member(ex_a, "livenessProbe");
                                if lp_a {
                                    let ld_s, ld_ok = json::as_i64(json::member(lp_a, "initialDelaySeconds"));
                                    let ld_ms = if ld_ok && ld_s > 0 { ld_s * 1000 } else { 0 };
                                    let lft_v, lft_ok = json::as_i64(json::member(lp_a, "failureThreshold"));
                                    let lft: i64 = if lft_ok && lft_v >= 1 { lft_v } else { 3 };
                                    let lper_ms = kubelet_service::probe_period_ms(lp_a);
                                    if sync_now_ms - started_a >= ld_ms && (kubelet_service::g_probe_states[pslot_a].last_live_ms == 0 || sync_now_ms - kubelet_service::g_probe_states[pslot_a].last_live_ms >= lper_ms) {
                                        kubelet_service::g_probe_states[pslot_a].last_live_ms = sync_now_ms;
                                        if kubelet_service::eval_probe(rt, ppod, ex_a, lp_a) {
                                            kubelet_service::g_probe_states[pslot_a].live_fails = 0;
                                        } else {
                                            kubelet_service::g_probe_states[pslot_a].live_fails += 1;
                                            if kubelet_service::g_probe_states[pslot_a].live_fails >= lft {
                                                kubelet_service::g_probe_states[pslot_a].live_fails = 0;
                                                let _ = cri_runtime::cleanup_pod(rt, cfg.node_name[..], node_uid, p_uid, 1);
                                                var spath_p: u8[>..] = []; format(spath_p, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/status");
                                                var sbody_p: u8[>..] = []; sbody_p.append(assignment[..]); sbody_p.append(",\"probeRestart\":true}");
                                                var pst_p: i32 = 0; var presp_p: u8[>..] = [];
                                                let _ = agent_https_request(cfg, "PUT", spath_p[..], sbody_p[..], pst_p, presp_p, "X-Agent-Relay: 1\r\n");
                                                ops += 1;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if new_ph.len > 0 {
                        var log_msg2: u8[>..] = [];
                        let ctrs_m = json::member(spec, "containers");
                        let tmpol_m = if ctrs_m && ctrs_m.first { jstr(ctrs_m.first, "terminationMessagePolicy") } else { "" };
                        let tmpath_m = if ctrs_m && ctrs_m.first { jstr(ctrs_m.first, "terminationMessagePath") } else { "" };
                        if new_ph == "Succeeded" || new_ph == "Failed" {
                            read_termination_msg_file(kst.log_path[..], tmpath_m, log_msg2);
                        }
                        if log_msg2.len == 0 && new_ph == "Failed" && code != 0 && tmpol_m == "FallbackToLogsOnError" {
                            var raw_l2: u8[>..] = [];
                            if !kboot_ddd::is_err(cri_runtime::read_container_log(kst, raw_l2)) && raw_l2.len > 0 {
                                let lstart2 = if raw_l2.len > 250 { raw_l2.len - 250 } else { 0 };
                                log_msg2.append(raw_l2[lstart2..]);
                            }
                        }
                        let msg: const u8[:] = if log_msg2.len > 0 { log_msg2[..] } else { obs_msg2 };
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
                        let serr = agent_https_request(cfg, "PUT", spath[..], sbody[..], sst, sresp, "X-Agent-Relay: 1\r\n");
                        if !kboot_ddd::is_err(serr) && sst == 200 {
                            ops += 1;
                            let rp_cur = jstr(spec, "restartPolicy");
                            if (new_ph == "Succeeded" || new_ph == "Failed") && (rp_cur == "Always" || rp_cur.len == 0 || (rp_cur == "OnFailure" && code != 0)) {
                                let _ = cri_runtime::cleanup_pod(rt, cfg.node_name[..], node_uid, p_uid);
                            }
                        }
                    }
                }
            }
        }
        item .= item.next;
    }
    }
    ops += gc_agent_orphans(rt, cfg.node_name[..], node_uid, live_uids_nl[..]);
    agent_backoff_prune(live_uids_nl[..]);
    return ops;
}

struct AgentBackend {
    cid: u8[..127] = "",
    pod_uid: u8[..63] = "",
    pod_ip: u8[..31] = "",
    node_name: u8[..63] = "",
    node_uid: u8[..63] = "",
    node_ip: u8[..63] = "",
    kubelet_port: i32 = 0,
    port_override: i32 = 0,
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
    send_src: bool = false,
    is_udp: bool = false,
    has_netpol: bool = false,
    session_affinity: bool = false,
    backend_count: i64 = 0,
    backends: AgentBackend[64] = [AgentBackend { .. }; 64],
    fd: i64 = 0,
}

struct AgentLbTarget {
    port: i32 = 0,
    target_port: i32 = 0,
    cid: u8[..127] = "",
    pod_uid: u8[..63] = "",
    pod_ip: u8[..31] = "",
    node_name: u8[..63] = "",
    node_uid: u8[..63] = "",
    node_ip: u8[..63] = "",
    kubelet_port: i32 = 0,
    etp: u8[..15] = "Cluster",
    lb_ranges: u8[..511] = "[]",
    has_netpol: bool = true,
    session_affinity: bool = false,
    backend_count: i64 = 0,
    backends: AgentBackend[64] = [AgentBackend { .. }; 64],
    fd: i64 = 0,
    fd6: i64 = 0,
}

fn hash_ip_pick(ip: const u8[:], n: i64) -> i64 {
    if n <= 1 { return 0; }
    var h: u64 = 14695981039346656037;
    for i in ip.len {
        h ^= ip[i];
        h = h * 1099511628211;
    }
    return (h % (n as u64)) as i64;
}

fn overlay_allowed(cfg: const AgentConfig&, source: const u8[:], uid: const u8[:], port: i32, udp: bool) -> bool {
    if uid.len == 0 || port <= 0 || port > 65535 { return false; }
    var body: u8[>..] = [];
    body.append("{\"srcIp\":"); json::format_string(body,source);
    body.append(",\"dstUid\":"); json::format_string(body,uid);
    format(body,",\"port\":",port,",\"protocol\":\"",if udp { "UDP" } else { "TCP" },"\"}");
    var code: i32 = 0; var response: u8[>..] = [];
    let err = agent_https_request(cfg, "POST", "/_k3s/overlay/allow", body[..], code, response, "", 2000);
    return !kboot_ddd::is_err(err) && code == 200 && response[..] == "{\"allowed\":true}";
}

var g_agent_mux_ch: channel::Channel<node_relay::PlainMuxPair> = channel::Channel<node_relay::PlainMuxPair> { .. };

struct AgentDialJob {
    kind: i32 = 0, // 1 = overlay, 2 = lb, 3 = tcp_fwd
    cfd: i64 = 0,
    rr_seq: i64 = 0,
    ov: AgentOverlayTarget = AgentOverlayTarget { .. },
    lb: AgentLbTarget = AgentLbTarget { .. },
    dst_host: u8[..127] = "",
    dst_port: i32 = 0,
}

struct AgentUdpJob {
    fd: i64 = 0,
    uport: i32 = 0,
    rr_seq: i64 = 0,
    upeer: u8[..63] = "",
    payload: u8[..4096] = "",
    tgt: AgentOverlayTarget = AgentOverlayTarget { .. },
}

fn handle_agent_overlay_conn(cfd: i64, rt: const cri_runtime::RuntimeClient&, cfg: const AgentConfig&,
                             tgt: const AgentOverlayTarget&, rr_seq: i64,
                             mux_ch: channel::Channel<node_relay::PlainMuxPair>) {
    var own_cfd = true;
    defer if own_cfd { net::close(cfd); };
    var src_ip: u8[>..] = [];
    if tgt.send_src {
        var line: u8[>..] = [];
        if node_relay::read_line(cfd, line, 64) && starts_with(line[..], "SRC ") && line.len > 4 {
            src_ip.append(line[4..]);
        }
    }
    let bcnt = if tgt.backend_count > 0 { tgt.backend_count } else { 1 };
    let start_idx: i64 = if bcnt <= 1 { 0 }
        else if tgt.session_affinity && src_ip.len > 0 { hash_ip_pick(src_ip[..], bcnt) }
        else { ((rr_seq % bcnt) + bcnt) % bcnt };
    var ufd: i64 = -1;
    for step in bcnt {
        let bi = (start_idx + step) % bcnt;
        var b = AgentBackend {
            cid: tgt.cid, pod_uid: tgt.pod_uid, pod_ip: tgt.pod_ip,
            node_name: tgt.node_name, node_uid: tgt.node_uid, node_ip: tgt.node_ip,
            kubelet_port: tgt.kubelet_port,
        };
        if tgt.backend_count > 0 { b = tgt.backends[bi]; }
        let dial_p = if b.port_override > 0 { b.port_override } else { tgt.target_port };
        if tgt.has_netpol && !overlay_allowed(cfg,src_ip[..],b.pod_uid[..],dial_p,false) { return; }
        if b.node_name[..] == cfg.node_name[..] {
            ufd = cri_runtime::dial_pod_tcp(rt, b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], dial_p, b.node_uid[..], src_ip[..]);
        } else if b.kubelet_port > 0 && cfg.relay_secret.len > 0 {
            ufd = node_relay::remote_dial_pod(b.node_ip[..], b.kubelet_port, cfg.relay_secret[..], b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], dial_p, b.node_uid[..], src_ip[..]);
        }
        if ufd > 0 { break; }
    }
    if ufd <= 0 { return; }
    if mux_ch.id != 0 && channel::try_send<node_relay::PlainMuxPair>(mux_ch, node_relay::PlainMuxPair { a: cfd, b: ufd, .. }) == 1 {
        own_cfd = false;
        return;
    }
    defer net::close(ufd);
    node_relay::pump_pair(cfd, ufd);
}

fn handle_agent_lb_conn(cfd: i64, rt: const cri_runtime::RuntimeClient&, cfg: const AgentConfig&,
                        tgt: const AgentLbTarget&, rr_seq: i64,
                        mux_ch: channel::Channel<node_relay::PlainMuxPair>) {
    var own_cfd = true;
    defer if own_cfd { net::close(cfd); };
    let local_node = cfg.node_name[..];
    let secret = cfg.relay_secret[..];
    var peer_ip: u8[>..] = []; var peer_port: i32 = 0;
    let got_peer = net::peer_addr(cfd, peer_ip, peer_port);
    if tgt.lb_ranges.len >= 4 && tgt.lb_ranges[..] != "[]" {
        if !got_peer || !net_services::lb_source_allowed(tgt.lb_ranges[..], peer_ip[..]) {
            if net::poll_read(cfd, 30) > 0 {
                var probe: u8[>..] = [];
                let pn = net::read_some(cfd, probe, 8);
                if pn >= 4 && (starts_with(probe[..], "GET ") || starts_with(probe[..], "POST") ||
                               starts_with(probe[..], "PUT ") || starts_with(probe[..], "HEAD") ||
                               starts_with(probe[..], "DELE") || starts_with(probe[..], "PATC") ||
                               starts_with(probe[..], "OPTI")) {
                    let _ = net::write_all(cfd, "HTTP/1.1 403 Forbidden\r\nContent-Length: 45\r\nConnection: close\r\n\r\nk3s proxy: blocked by loadBalancerSourceRanges\n");
                }
            }
            return;
        }
    }
    let eff_src: const u8[:] = if tgt.etp[..] == "Local" {
        if got_peer && peer_ip.len > 0 { peer_ip[..] } else { "127.0.0.1" }
    } else {
        "10.42.0.1"
    };
    let bcnt = if tgt.backend_count > 0 { tgt.backend_count } else { 1 };
    let start_idx: i64 = if bcnt <= 1 { 0 }
        else if tgt.session_affinity && got_peer && peer_ip.len > 0 { hash_ip_pick(peer_ip[..], bcnt) }
        else { ((rr_seq % bcnt) + bcnt) % bcnt };
    var ufd: i64 = -1;
    for step in bcnt {
        let bi = (start_idx + step) % bcnt;
        var b = AgentBackend {
            cid: tgt.cid, pod_uid: tgt.pod_uid, pod_ip: tgt.pod_ip,
            node_name: tgt.node_name, node_uid: tgt.node_uid, node_ip: tgt.node_ip,
            kubelet_port: tgt.kubelet_port,
        };
        if tgt.backend_count > 0 { b = tgt.backends[bi]; }
        let dial_p = if b.port_override > 0 { b.port_override } else { tgt.target_port };
        if tgt.has_netpol && !overlay_allowed(cfg, eff_src, b.pod_uid[..], dial_p, false) { return; }
        if b.node_name[..] == local_node[..] {
            ufd = cri_runtime::dial_pod_tcp(rt, b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], dial_p, b.node_uid[..], eff_src);
        } else if b.kubelet_port > 0 && secret.len > 0 {
            ufd = node_relay::remote_dial_pod(b.node_ip[..], b.kubelet_port, secret[..], b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], dial_p, b.node_uid[..], eff_src);
        }
        if ufd > 0 { break; }
    }
    if ufd <= 0 {
        // Binary L4 safety: ONLY write HTTP 503 if client actually sent an HTTP verb.
        if net_services::client_sent_http_verb(cfd) {
            let _ = net::write_all(cfd, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 23\r\nConnection: close\r\n\r\nk3s proxy: no endpoints\n");
        }
        return;
    }
    if mux_ch.id != 0 && channel::try_send<node_relay::PlainMuxPair>(mux_ch, node_relay::PlainMuxPair { a: cfd, b: ufd, .. }) == 1 {
        own_cfd = false;
        return;
    }
    defer net::close(ufd);
    node_relay::pump_pair(cfd, ufd);
}

thread_fn agent_dial_worker_thread(dch: channel::ByteChannel, mux_ch: channel::Channel<node_relay::PlainMuxPair>,
                                   rt: cri_runtime::RuntimeClient, cfg: AgentConfig) {
    var raw: u8[>..] = [];
    loop {
        raw.clear();
        if !channel::recv_async(dch, raw).join() { return; }
        let jobs, ok = from_bytes<AgentDialJob[>..]>(raw[..]);
        if !ok || jobs.len != 1 { continue; }
        for j in jobs {
            if j.kind == 1 {
                handle_agent_overlay_conn(j.cfd, rt, cfg, j.ov, j.rr_seq, mux_ch);
            } else if j.kind == 2 {
                handle_agent_lb_conn(j.cfd, rt, cfg, j.lb, j.rr_seq, mux_ch);
            } else if j.kind == 3 {
                let ufd = net::connect_tcp(j.dst_host[..], j.dst_port, 5000);
                if ufd > 0 {
                    if mux_ch.id == 0 || channel::try_send<node_relay::PlainMuxPair>(mux_ch, node_relay::PlainMuxPair { a: j.cfd, b: ufd, .. }) != 1 {
                        node_relay::pump_pair(j.cfd, ufd);
                        net::close(ufd);
                        net::close(j.cfd);
                    }
                } else {
                    net::close(j.cfd);
                }
            } else if j.cfd > 0 {
                net::close(j.cfd);
            }
        }
    }
}

thread_fn agent_udp_worker_thread(uch: channel::ByteChannel, rt: cri_runtime::RuntimeClient, cfg: AgentConfig) {
    var raw: u8[>..] = [];
    var ureply: u8[>..] = [];
    loop {
        raw.clear();
        if !channel::recv_async(uch, raw).join() { return; }
        let jobs, ok = from_bytes<AgentUdpJob[>..]>(raw[..]);
        if !ok || jobs.len != 1 { continue; }
        for job in jobs {
            let tgt = job.tgt;
            // Parse optional `SRC <pod_ip>\n` header prepended by krun udpsrc overlay bridge.
            var eff_src: u8[..63] = job.upeer;
            var body_off: i64 = 0;
            if job.payload.len > 5 && starts_with(job.payload[..], "SRC ") {
                let nl = find(job.payload[..], "\n");
                if nl > 4 && nl < 64 {
                    eff_src = kboot_ddd::clip(job.payload[4..nl], 63);
                    body_off = nl + 1;
                }
            }
            let pl = job.payload[body_off..];
            let bcnt = if tgt.backend_count > 0 { tgt.backend_count } else { 1 };
            let start_idx: i64 = if bcnt <= 1 { 0 }
                else if tgt.session_affinity && eff_src.len > 0 { hash_ip_pick(eff_src[..], bcnt) }
                else { ((job.rr_seq % bcnt) + bcnt) % bcnt };
            ureply.clear();
            var ok_u = false;
            for step in bcnt {
                let bi = (start_idx + step) % bcnt;
                var b = AgentBackend {
                    cid: tgt.cid, pod_uid: tgt.pod_uid, pod_ip: tgt.pod_ip,
                    node_name: tgt.node_name, node_uid: tgt.node_uid, node_ip: tgt.node_ip,
                    kubelet_port: tgt.kubelet_port,
                };
                if tgt.backend_count > 0 { b = tgt.backends[bi]; }
                let udp_p = if b.port_override > 0 { b.port_override } else { tgt.target_port };
                if tgt.has_netpol && !overlay_allowed(cfg, eff_src[..], b.pod_uid[..], udp_p, true) { break; }
                if b.node_name[..] == cfg.node_name[..] {
                    ok_u = cri_runtime::udp_pod_roundtrip(rt, b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], udp_p, pl, ureply, b.node_uid[..]);
                } else if b.kubelet_port > 0 && cfg.relay_secret.len > 0 {
                    ok_u = node_relay::remote_udp_pod_roundtrip(b.node_ip[..], b.kubelet_port, cfg.relay_secret[..], b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], udp_p, b.node_uid[..], pl, ureply, eff_src[..]);
                }
                if ok_u { break; }
            }
            if ok_u { let _ = net::sendto(job.fd, ureply[..], job.upeer[..], job.uport); }
        }
    }
}

fn push_agent_overlay(list: AgentOverlayTarget[>..]&, item: AgentOverlayTarget) {
    if list.len >= 2048 || item.vip.len == 0 || item.vport <= 0 || item.target_port <= 0 { return; }
    for i in list.len {
        if list[i].vip[..] == item.vip[..] && list[i].vport == item.vport && list[i].is_udp == item.is_udp { return; }
    }
    list.push(item);
}

fn serialize_ranges_json(node: json::Node?, out: u8[>..]&) {
    out.clear();
    if !node || !node.first { out.append("[]"); return; }
    out.push('[');
    var c .= node.first;
    var n: i64 = 0;
    while c {
        let s, ok = json::as_string(c);
        if ok && s.len > 0 {
            if n > 0 { out.push(','); }
            json::format_string(out, s);
            n += 1;
        }
        c .= c.next;
    }
    out.push(']');
}

fn sync_agent_overlay(cfg: const AgentConfig&, active: AgentOverlayTarget[>..]&, last_manifest: u8[>..]&,
                      lb_active: AgentLbTarget[>..]&, ing80_bound: bool = false, ing443_bound: bool = false) {
    if cfg.routes_file.len == 0 { return; }
    var st: i32 = 0; var resp: u8[>..] = [];
    let err = agent_https_request(cfg, "GET", "/_k3s/overlay/topology", "", st, resp, "", 4000);
    if kboot_ddd::is_err(err) || st != 200 { return; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(resp[..], nodes, buf);
    if perr.len > 0 || !root { return; }
    var wanted: AgentOverlayTarget[>..] = [];
    var lb_wanted: AgentLbTarget[>..] = [];
    var all_pods: AgentOverlayTarget[>..] = [];
    let has_np_val, has_np_ok = json::as_bool(json::member(root,"hasNetPol"));
    let has_netpol = !has_np_ok || has_np_val;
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
                has_netpol: has_netpol,
                send_src: true,
                ..
            };
            all_pods.push(t);
            if p_nd != cfg.node_name[..] {
                // A UDP-only container port must not also publish a TCP `src` route on
                // the same VIP:vport (which otherwise triggers krun's has_udp peer teardown).
                var pport_udp_only = false;
                let p_ports = json::member(cur, "ports");
                if p_ports {
                    var pu .= p_ports.first;
                    while pu {
                        let uv, uok = json::as_i64(json::member(pu, "port"));
                        if uok && uv == p_port && jstr(pu, "protocol") == "UDP" { pport_udp_only = true; break; }
                        pu .= pu.next;
                    }
                }
                if !pport_udp_only { push_agent_overlay(wanted, t); }
                if p_port <= 0 {
                    var t8080 = t; t8080.vport = 8080; t8080.target_port = 8080;
                    push_agent_overlay(wanted, t8080);
                    var t8081 = t; t8081.vport = 8081; t8081.target_port = 8081; t8081.is_udp = true;
                    push_agent_overlay(wanted, t8081);
                }
                if p_ports {
                    var pp .= p_ports.first;
                    while pp {
                        let pv, pok = json::as_i64(json::member(pp, "port"));
                        if pok && pv > 0 && pv <= 65535 {
                            let pr = jstr(pp, "protocol");
                            var pt = t;
                            pt.vport = pv as! i32;
                            pt.target_port = pv as! i32;
                            pt.is_udp = (pr == "UDP");
                            push_agent_overlay(wanted, pt);
                        }
                        pp .= pp.next;
                    }
                }
            }
            cur .= cur.next;
        }
    }
    let svcs_n = json::member(root, "services");
    if svcs_n {
        var sc = svcs_n.first;
        while sc {
            let cip = jstr(sc, "clusterIP");
            let sp0, _ = json::as_i64(json::member(sc, "port"));
            let tp0, _ = json::as_i64(json::member(sc, "targetPort"));
            let np0, _ = json::as_i64(json::member(sc, "nodePort"));
            let stype = jstr(sc, "serviceType");
            let itp = jstr(sc, "internalTrafficPolicy");
            let etp = jstr(sc, "externalTrafficPolicy");
            let saff = jstr(sc, "sessionAffinity") == "ClientIP";
            var lbsr_buf: u8[>..] = [];
            serialize_ranges_json(json::member(sc, "lbSourceRanges"), lbsr_buf);
            let eps = json::member(sc, "endpoints");
            if cip.len > 0 && eps {
                var int_b: AgentBackend[64] = [AgentBackend { .. }; 64];
                var int_cnt: i64 = 0;
                var ext_b: AgentBackend[64] = [AgentBackend { .. }; 64];
                var ext_cnt: i64 = 0;
                var ep = eps.first;
                while ep {
                    let euid = jstr(ep, "uid");
                    let eip = jstr(ep, "ip");
                    for i in all_pods.len {
                        let uid_match = euid.len > 0 && all_pods[i].pod_uid[..] == euid;
                        let ip_match = euid.len == 0 && eip.len > 0 && all_pods[i].pod_ip[..] == eip;
                        if uid_match || ip_match {
                            let is_loc = all_pods[i].node_name[..] == cfg.node_name[..];
                            let bk = AgentBackend {
                                cid: all_pods[i].cid, pod_uid: all_pods[i].pod_uid, pod_ip: all_pods[i].pod_ip,
                                node_name: all_pods[i].node_name, node_uid: all_pods[i].node_uid,
                                node_ip: all_pods[i].node_ip, kubelet_port: all_pods[i].kubelet_port,
                            };
                            if (itp != "Local" || is_loc) && int_cnt < 64 { int_b[int_cnt] = bk; int_cnt += 1; }
                            if (etp != "Local" || is_loc) && ext_cnt < 64 { ext_b[ext_cnt] = bk; ext_cnt += 1; }
                            if !is_loc && tp0 > 0 {
                                var p_t = all_pods[i];
                                p_t.vport = tp0 as! i32;
                                p_t.target_port = tp0 as! i32;
                                push_agent_overlay(wanted, p_t);
                            }
                            break;
                        }
                    }
                    ep .= ep.next;
                }
                // Build port list from `ports` array (multi-port) or single port/targetPort/nodePort
                var p_sp: i64[8] = [0; 8]; var p_tp: i64[8] = [0; 8]; var p_np: i64[8] = [0; 8]; var p_udp: bool[8] = [false; 8];
                var p_nm: u8[..31][8] = [""; 8]; var p_named: bool[8] = [false; 8];
                var p_cnt: i64 = 0;
                let ports_n = json::member(sc, "ports");
                if ports_n && ports_n.first {
                    var pn .= ports_n.first;
                    while pn && p_cnt < 8 {
                        let pr = jstr(pn, "protocol");
                        let p1, ok1 = json::as_i64(json::member(pn, "port"));
                        let t1, ok2 = json::as_i64(json::member(pn, "targetPort"));
                        let t1s = jstr(pn, "targetPort");
                        let n1, ok3 = json::as_i64(json::member(pn, "nodePort"));
                        if (pr.len == 0 || pr == "TCP" || pr == "UDP") && ok1 && p1 > 0 {
                            p_sp[p_cnt] = p1;
                            p_tp[p_cnt] = if ok2 && t1 > 0 { t1 } else if tp0 > 0 { tp0 } else { p1 };
                            p_np[p_cnt] = if ok3 && n1 >= 30000 { n1 } else if p_cnt == 0 && np0 >= 30000 { np0 } else { 0 };
                            p_udp[p_cnt] = (pr == "UDP");
                            p_nm[p_cnt] = kboot_ddd::clip(jstr(pn, "name"), 31);
                            p_named[p_cnt] = !ok2 && t1s.len > 0;
                            p_cnt += 1;
                        }
                        pn .= pn.next;
                    }
                }
                if p_cnt == 0 && sp0 > 0 && tp0 > 0 {
                    p_sp[0] = sp0; p_tp[0] = tp0; p_np[0] = np0; p_udp[0] = false; p_cnt = 1;
                }
                for pi in p_cnt {
                    let sp = p_sp[pi]; let tp = p_tp[pi]; let np = p_np[pi]; let is_u = p_udp[pi];
                    var eff_int_b = int_b; var eff_int_cnt = int_cnt;
                    var eff_ext_b = ext_b; var eff_ext_cnt = ext_cnt;
                    if p_named[pi] {
                        eff_int_cnt = 0; eff_ext_cnt = 0;
                        var ep2 = eps.first;
                        while ep2 {
                            let ep_ports = json::member(ep2, "ports");
                            var res_p: i64 = 0;
                            if ep_ports {
                                var epc .= ep_ports.first;
                                while epc {
                                    let en = jstr(epc, "name");
                                    let ev, evok = json::as_i64(json::member(epc, "port"));
                                    if evok && ev > 0 && (p_nm[pi].len == 0 || en == p_nm[pi][..]) { res_p = ev; break; }
                                    epc .= epc.next;
                                }
                            }
                            if res_p > 0 {
                                let euid2 = jstr(ep2, "uid"); let eip2 = jstr(ep2, "ip");
                                for ai in all_pods.len {
                                    let um = euid2.len > 0 && all_pods[ai].pod_uid[..] == euid2;
                                    let im = euid2.len == 0 && eip2.len > 0 && all_pods[ai].pod_ip[..] == eip2;
                                    if um || im {
                                        let is_loc2 = all_pods[ai].node_name[..] == cfg.node_name[..];
                                        let bk2 = AgentBackend {
                                            cid: all_pods[ai].cid, pod_uid: all_pods[ai].pod_uid, pod_ip: all_pods[ai].pod_ip,
                                            node_name: all_pods[ai].node_name, node_uid: all_pods[ai].node_uid,
                                            node_ip: all_pods[ai].node_ip, kubelet_port: all_pods[ai].kubelet_port,
                                            port_override: res_p as! i32,
                                        };
                                        if (itp != "Local" || is_loc2) && eff_int_cnt < 64 { eff_int_b[eff_int_cnt] = bk2; eff_int_cnt += 1; }
                                        if (etp != "Local" || is_loc2) && eff_ext_cnt < 64 { eff_ext_b[eff_ext_cnt] = bk2; eff_ext_cnt += 1; }
                                        break;
                                    }
                                }
                            }
                            ep2 .= ep2.next;
                        }
                    }
                    if eff_int_cnt > 0 {
                        let first_tp: i32 = if eff_int_b[0].port_override > 0 { eff_int_b[0].port_override } else { tp as! i32 };
                        var s_t = AgentOverlayTarget {
                            vip: kboot_ddd::clip(cip, 31),
                            vport: sp as! i32,
                            target_port: first_tp,
                            cid: eff_int_b[0].cid, pod_uid: eff_int_b[0].pod_uid, pod_ip: eff_int_b[0].pod_ip,
                            node_name: eff_int_b[0].node_name, node_uid: eff_int_b[0].node_uid,
                            node_ip: eff_int_b[0].node_ip, kubelet_port: eff_int_b[0].kubelet_port,
                            send_src: !is_u, is_udp: is_u, has_netpol: has_netpol, session_affinity: saff,
                            backend_count: eff_int_cnt, backends: eff_int_b, ..
                        };
                        push_agent_overlay(wanted, s_t);
                        for bi in eff_int_cnt {
                            if eff_int_b[bi].node_name[..] != cfg.node_name[..] {
                                let btp: i32 = if eff_int_b[bi].port_override > 0 { eff_int_b[bi].port_override } else { tp as! i32 };
                                var pt = AgentOverlayTarget {
                                    vip: eff_int_b[bi].pod_ip, vport: btp, target_port: btp,
                                    cid: eff_int_b[bi].cid, pod_uid: eff_int_b[bi].pod_uid, pod_ip: eff_int_b[bi].pod_ip,
                                    node_name: eff_int_b[bi].node_name, node_uid: eff_int_b[bi].node_uid,
                                    node_ip: eff_int_b[bi].node_ip, kubelet_port: eff_int_b[bi].kubelet_port,
                                    send_src: !is_u, is_udp: is_u, has_netpol: has_netpol, ..
                                };
                                push_agent_overlay(wanted, pt);
                            }
                        }
                    }
                    let port_taken = sp == cfg.server_port || (sp == 80 && ing80_bound) || (sp == 443 && ing443_bound);
                    if stype == "LoadBalancer" && !port_taken && lb_wanted.len < 256 && eff_ext_cnt > 0 {
                        let first_etp: i32 = if eff_ext_b[0].port_override > 0 { eff_ext_b[0].port_override } else { tp as! i32 };
                        lb_wanted.push(AgentLbTarget {
                            port: sp as! i32, target_port: first_etp,
                            cid: eff_ext_b[0].cid, pod_uid: eff_ext_b[0].pod_uid, pod_ip: eff_ext_b[0].pod_ip,
                            node_name: eff_ext_b[0].node_name, node_uid: eff_ext_b[0].node_uid,
                            node_ip: eff_ext_b[0].node_ip, kubelet_port: eff_ext_b[0].kubelet_port,
                            etp: kboot_ddd::clip(if etp.len > 0 { etp } else { "Cluster" }, 15),
                            lb_ranges: kboot_ddd::clip(lbsr_buf[..], 511),
                            has_netpol: has_netpol,
                            session_affinity: saff, backend_count: eff_ext_cnt, backends: eff_ext_b,
                            fd: 0, fd6: 0,
                        });
                    }
                    if np >= 30000 && np <= 32767 && lb_wanted.len < 256 && eff_ext_cnt > 0 {
                        let first_etp2: i32 = if eff_ext_b[0].port_override > 0 { eff_ext_b[0].port_override } else { tp as! i32 };
                        lb_wanted.push(AgentLbTarget {
                            port: np as! i32, target_port: first_etp2,
                            cid: eff_ext_b[0].cid, pod_uid: eff_ext_b[0].pod_uid, pod_ip: eff_ext_b[0].pod_ip,
                            node_name: eff_ext_b[0].node_name, node_uid: eff_ext_b[0].node_uid,
                            node_ip: eff_ext_b[0].node_ip, kubelet_port: eff_ext_b[0].kubelet_port,
                            etp: kboot_ddd::clip(if etp.len > 0 { etp } else { "Cluster" }, 15),
                            lb_ranges: "[]",
                            has_netpol: has_netpol,
                            session_affinity: saff, backend_count: eff_ext_cnt, backends: eff_ext_b,
                            fd: 0, fd6: 0,
                        });
                    }
                }
            }
            sc .= sc.next;
        }
    }
    // Listener sockets are identified only by their local bind/protocol identity.
    // Policy existence (`has_netpol`), backend targetPort and endpoint/backend lists
    // are per-connection metadata refreshed below in `next`; reusing the fd/port
    // avoids closing listeners and forcing krun VIP bridge teardown/rebind on
    // NetworkPolicy create/delete or backend changes.
    var next: AgentOverlayTarget[>..] = [];
    for i in active.len {
        var keep = false;
        for w in wanted.len {
            if wanted[w].fd <= 0 && wanted[w].vip[..] == active[i].vip[..] && wanted[w].vport == active[i].vport &&
               wanted[w].send_src == active[i].send_src && wanted[w].is_udp == active[i].is_udp {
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
            let lfd = if wanted[w].is_udp { net::bind_udp("127.0.0.1", 0) } else { net::listen_tcp("127.0.0.1", 0) };
            if lfd > 0 {
                wanted[w].fd = lfd;
                wanted[w].listen_port = net::local_port(lfd);
            }
        }
        if wanted[w].fd > 0 && wanted[w].listen_port > 0 { next.push(wanted[w]); }
    }
    active.clear();
    for i in next.len { active.push(next[i]); }
    var lb_next: AgentLbTarget[>..] = [];
    for i in lb_active.len {
        var keep = false;
        for w in lb_wanted.len {
            if lb_wanted[w].port == lb_active[i].port {
                lb_wanted[w].fd = lb_active[i].fd;
                lb_wanted[w].fd6 = lb_active[i].fd6;
                keep = true;
                break;
            }
        }
        if !keep {
            if lb_active[i].fd > 0 { net::close(lb_active[i].fd); }
            if lb_active[i].fd6 > 0 { net::close(lb_active[i].fd6); }
        }
    }
    for w in lb_wanted.len {
        if lb_wanted[w].fd <= 0 {
            lb_wanted[w].fd = net::listen_tcp("0.0.0.0", lb_wanted[w].port);
        }
        if lb_wanted[w].fd6 <= 0 && cfg.node_ip6.len > 0 {
            lb_wanted[w].fd6 = net::listen_tcp(cfg.node_ip6[..], lb_wanted[w].port);
        }
        if lb_wanted[w].fd > 0 || lb_wanted[w].fd6 > 0 { lb_next.push(lb_wanted[w]); }
    }
    lb_active.clear();
    for i in lb_next.len { lb_active.push(lb_next[i]); }
    var manifest: u8[>..] = [];
    for i in active.len {
        if active[i].is_udp {
            format(manifest, active[i].vip[..], " ", active[i].vport, " 127.0.0.1 ", active[i].listen_port, " udpsrc\n");
        } else if active[i].send_src {
            format(manifest, active[i].vip[..], " ", active[i].vport, " 127.0.0.1 ", active[i].listen_port, " src\n");
        } else {
            format(manifest, active[i].vip[..], " ", active[i].vport, " 127.0.0.1 ", active[i].listen_port, "\n");
        }
    }
    for i in lb_active.len {
        if lb_active[i].port >= 30000 && lb_active[i].port <= 32767 {
            if cfg.node_ip.len > 0 {
                format(manifest, cfg.node_ip[..], " ", lb_active[i].port, " 127.0.0.1 ", lb_active[i].port, "\n");
            }
            if cfg.server_host.len > 0 && cfg.server_host[..] != cfg.node_ip[..] && cfg.server_host[..] != "127.0.0.1" {
                format(manifest, cfg.server_host[..], " ", lb_active[i].port, " 127.0.0.1 ", lb_active[i].port, "\n");
            }
        }
    }
    // External CRI without KRUN_DNS_PROXY / KRUN_API_PROXY: bridge cluster DNS
    // and API virtual IPs straight to the agent's local loopback forwarders.
    // Plain TCP / `udp` flags omit the `SRC` header expected by overlay targets,
    // because the DNS and API forwarders expect raw unmodified payloads.
    if cfg.ext_dns_port > 0 {
        format(manifest, "10.43.0.10 53 127.0.0.1 ", cfg.ext_dns_port, "\n");
        format(manifest, "10.43.0.10 53 127.0.0.1 ", cfg.ext_dns_port, " udp\n");
    }
    if cfg.ext_api_port > 0 {
        format(manifest, "10.43.0.1 443 127.0.0.1 ", cfg.ext_api_port, "\n");
    }
    if manifest[..] != last_manifest[..] {
        if manifest.len > 0 || file_exists(cfg.routes_file[..]) {
            // Retry on the next reconciliation if publication failed.
            if !write_file_atomic(cfg.routes_file[..], manifest[..]) { return; }
        }
        last_manifest.clear();
        last_manifest.append(manifest[..]);
    }
}

thread_fn agent_tcp_fwd_thread(cfd: i64, dst_host: u8[], dst_port: i32) {
    defer net::close(cfd);
    let ufd = net::connect_tcp(dst_host[..], dst_port, 5000);
    if ufd <= 0 { return; }
    defer net::close(ufd);
    node_relay::pump_pair(cfd, ufd);
}

struct AgentProxyStop { stop: bool = true, }

// Dedicated OS thread accepting 10.43.0.1:443 API connections with live active_cp failover so
// blocking sync_agent_once never stalls TLS handshakes and leader failover redirects seamlessly.
thread_fn agent_api_proxy_thread(api_fd: i64, cfg: AgentConfig) {
    loop {
        let capi = net::accept(api_fd, 50);
        let _, stopped = qpoll<AgentProxyStop>();
        let shutdown = tls_pki::shutdown_requested();
        if cluster_ctx::proxy_should_forward(capi,stopped,shutdown) {
            var dh: u8[>..] = []; var dp: i32 = cfg.server_port;
            agent_current_cp(cfg, dh, dp);
            let worker = thread_spawn(agent_tcp_fwd_thread, capi, dh[..], dp);
            if !cluster_ctx::proxy_thread_started(worker) { net::close(capi); }
        } else if capi > 0 { net::close(capi); }
        if stopped { break; }
        if shutdown { let _ = qget<AgentProxyStop>(); break; }
    }
}

struct AgentSyncStop { stop: bool = true, }

// Dedicated OS thread running pod lifecycle reconciliation (image pulls, initContainers,
// postStart/preStop exec hooks) so blocking CRI operations never stall the main thread's
// overlay/ClusterIP accept loop or Node lease heartbeats.
thread_fn agent_sync_thread(cfg: AgentConfig, rt: cri_runtime::RuntimeClient, sync_uid: u8[]) {
    let interval = if cfg.tick_ms >= 100 { cfg.tick_ms } else { 500 };
    var next_trim_ns: i64 = 0;
    while !tls_pki::shutdown_requested() {
        let _, stp = qpoll<AgentSyncStop>();
        if stp { return; }
        let _ = sync_agent_once(cfg, rt, sync_uid[..]);
        let tnow = clock_ns();
        if tnow >= next_trim_ns {
            let _ = trim_memory();
            next_trim_ns = tnow + 60000000000;
        }
        var waited: i64 = 0;
        while waited < interval && !tls_pki::shutdown_requested() {
            let _, stp2 = qpoll<AgentSyncStop>();
            if stp2 { return; }
            let step = if interval - waited > 50 { 50 } else { interval - waited };
            sleep_ms(step);
            waited += step;
        }
    }
}

fn run_agent_forever(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&, child: i64) -> i32 {
    var joined = false;
    var node_uid: u8[>..] = [];
    var overlay: AgentOverlayTarget[>..] = [];
    var lb_active: AgentLbTarget[>..] = [];
    var last_manifest: u8[>..] = [];
    var agent_rr: i64 = 0;
    defer {
        for i in overlay.len { if overlay[i].fd > 0 { net::close(overlay[i].fd); } }
        for i in lb_active.len {
            if lb_active[i].fd > 0 { net::close(lb_active[i].fd); }
            if lb_active[i].fd6 > 0 { net::close(lb_active[i].fd6); }
        }
    }
    var ing80_fd: i64 = 0;
    var ing80_fd6: i64 = 0;
    var ing443_fd: i64 = 0;
    var ing443_fd6: i64 = 0;
    if cfg.server_host[..] != "127.0.0.1" && cfg.server_host[..] != "localhost" && file_exists("/etc/rancher/k3s/config.yaml") {
        ing80_fd = net::listen_tcp("0.0.0.0", 80);
        ing443_fd = net::listen_tcp("0.0.0.0", 443);
        if cfg.node_ip6.len > 0 {
            ing80_fd6 = net::listen_tcp(cfg.node_ip6[..], 80);
            ing443_fd6 = net::listen_tcp(cfg.node_ip6[..], 443);
        }
    }
    defer {
        if ing80_fd > 0 { net::close(ing80_fd); }
        if ing80_fd6 > 0 { net::close(ing80_fd6); }
        if ing443_fd > 0 { net::close(ing443_fd); }
        if ing443_fd6 > 0 { net::close(ing443_fd6); }
    }
    let interval = if cfg.tick_ms >= 100 { cfg.tick_ms } else { 500 };
    var proxy_tid: i64 = -1;
    if cfg.api_proxy_fd > 0 {
        proxy_tid = thread_spawn(agent_api_proxy_thread, cfg.api_proxy_fd, cfg);
        if !cluster_ctx::proxy_thread_started(proxy_tid) { write_stderr("k3s agent: cannot start API proxy\n"); return 1; }
    }
    defer {
        if cluster_ctx::proxy_thread_started(proxy_tid) {
            qput(AgentProxyStop { .. });
            thread_wait(proxy_tid);
        }
    }
    var sync_tid: i64 = -1;
    defer {
        if cluster_ctx::proxy_thread_started(sync_tid) {
            qput(AgentSyncStop { .. });
            thread_wait(sync_tid);
        }
    }
    let mux_ch = channel::open<node_relay::PlainMuxPair>(256);
    node_relay::init_client_dial_mux();
    defer node_relay::stop_client_dial_mux();
    var mux_tids: i64[2] = [-1; 2];
    if mux_ch.id != 0 {
        g_agent_mux_ch = mux_ch;
        for mi in 2 { mux_tids[mi] = thread_spawn(node_relay::plain_relay_mux_thread, mux_ch); }
    }
    let dial_ch = channel::open_bytes(64, 65536);
    var dial_tids: i64[8] = [-1; 8];
    if dial_ch.id != 0 {
        for di in 8 { dial_tids[di] = thread_spawn(agent_dial_worker_thread, dial_ch, mux_ch, rt, cfg); }
    }
    let udp_ch = channel::open_bytes(64, 65536);
    var udp_tids: i64[2] = [-1; 2];
    if udp_ch.id != 0 {
        for ui in 2 { udp_tids[ui] = thread_spawn(agent_udp_worker_thread, udp_ch, rt, cfg); }
    }
    defer {
        if dial_ch.id != 0 { channel::close(dial_ch); }
        for di in 8 { if cluster_ctx::proxy_thread_started(dial_tids[di]) { thread_wait(dial_tids[di]); } }
        if dial_ch.id != 0 { channel::release(dial_ch); }
        if udp_ch.id != 0 { channel::close(udp_ch); }
        for ui in 2 { if cluster_ctx::proxy_thread_started(udp_tids[ui]) { thread_wait(udp_tids[ui]); } }
        if udp_ch.id != 0 { channel::release(udp_ch); }
        if mux_ch.id != 0 { channel::close(mux_ch); }
        for mi in 2 { if cluster_ctx::proxy_thread_started(mux_tids[mi]) { thread_wait(mux_tids[mi]); } }
        if mux_ch.id != 0 { channel::release(mux_ch); g_agent_mux_ch = channel::Channel<node_relay::PlainMuxPair> { .. }; }
    };
    var next_hb: i64 = 0;
    var last_hb_ok_ms: i64 = 0;
    var overlay_due: i64 = 0;
    while !tls_pki::shutdown_requested() {
        if runtime_host::stopped(child) {
            write_stderr("k3s agent: managed krun exited unexpectedly\n");
            return 1;
        }
        let now = clock_ns() / 1000000;
        if now >= next_hb && cluster_ctx::renewal_due(last_hb_ok_ms, now) {
            let status = heartbeat_node(cfg,rt,node_uid,last_hb_ok_ms);
            let finished = clock_ns() / 1000000;
            let expired = last_hb_ok_ms > 0 && cluster_ctx::heartbeat_wait_ms(finished - last_hb_ok_ms) == 0;
            if expired || (status != 200 && status != 201) {
                write_stderr(str("k3s agent: heartbeat status=",status," elapsed_ms=",finished-now,
                                 " expired=",expired,"\n"));
            }
            if status == 401 || status == 403 {
                write_stderr("k3s agent: node credential rejected\n");
                return 1;
            }
            if !expired && (status == 200 || status == 201) && finished >= now && finished - now < 15000 {
                // Date a successful lease from send time, never from a delayed reply.
                last_hb_ok_ms = now;
                if !joined {
                    write_stderr(str("k3s agent joined https://", cfg.server_host[..], ":", cfg.server_port, " node=", cfg.node_name[..], " krun=", rt.socket_path[..], "\n"));
                    joined = true;
                    var suid: u8[>..] = []; suid.append(node_uid[..]);
                    sync_tid = thread_spawn(agent_sync_thread, cfg, rt, suid[..]);
                }
                overlay_due = 0;
            } else if joined && expired && node_uid.len > 0 {
                // Lease expired + control-plane evacuation threshold crossed: self-fence local sandboxes
                // so partitioned worker pods cannot dual-run after being rescheduled onto healthy nodes.
                let _ = gc_agent_orphans(rt, cfg.node_name[..], node_uid[..], "\n");
                last_hb_ok_ms = 0;
                write_stderr(str("k3s agent: node lease lost >20s; self-fenced local sandboxes on ", cfg.node_name[..], "\n"));
            }
            next_hb = now + interval;
        }
        if joined && last_hb_ok_ms > 0 && now >= overlay_due && !cluster_ctx::renewal_due(last_hb_ok_ms, now) {
            sync_agent_overlay(cfg, overlay, last_manifest, lb_active, ing80_fd > 0 || ing80_fd6 > 0, ing443_fd > 0 || ing443_fd6 > 0);
            overlay_due = now + interval;
        }
        for ing_fd_i in 4 {
            let ifd = if ing_fd_i == 0 { ing80_fd } else if ing_fd_i == 1 { ing80_fd6 } else if ing_fd_i == 2 { ing443_fd } else { ing443_fd6 };
            let iport: i32 = if ing_fd_i < 2 { 80 } else { 443 };
            if ifd <= 0 { continue; }
            for _ in 32 {
                let cfd_i = net::accept(ifd, 0);
                if cfd_i <= 0 { break; }
                var dh: u8[>..] = []; var dp: i32 = iport;
                agent_current_cp(cfg, dh, dp);
                let dj = AgentDialJob { kind: 3, cfd: cfd_i, dst_host: kboot_ddd::clip(dh[..], 127), dst_port: iport, .. };
                let raw_dj = to_bytes([dj]);
                if dial_ch.id == 0 || channel::try_send(dial_ch, raw_dj[..]) != 1 { net::close(cfd_i); }
            }
        }
        for i in overlay.len {
            if overlay[i].is_udp {
                for _ in 32 {
                    var upkt: u8[>..] = []; var upeer: u8[>..] = []; var uport: i32 = 0;
                    if net::recvfrom(overlay[i].fd, upkt, 4096, upeer, uport, 0) <= 0 { break; }
                    agent_rr += 1;
                    if udp_ch.id != 0 {
                        let uj = AgentUdpJob {
                            fd: overlay[i].fd, uport: uport, rr_seq: agent_rr,
                            upeer: kboot_ddd::clip(upeer[..], 63),
                            payload: kboot_ddd::clip(upkt[..], 4096),
                            tgt: overlay[i],
                        };
                        let raw_uj = to_bytes([uj]);
                        let _ = channel::try_send(udp_ch, raw_uj[..]);
                    }
                }
                continue;
            }
            for _ in 32 {
                let cfd = net::accept(overlay[i].fd, 0);
                if cfd <= 0 { break; }
                agent_rr += 1;
                let dj = AgentDialJob { kind: 1, cfd: cfd, rr_seq: agent_rr, ov: overlay[i], .. };
                let raw_dj = to_bytes([dj]);
                if dial_ch.id == 0 || channel::try_send(dial_ch, raw_dj[..]) != 1 { net::close(cfd); }
            }
        }
        for i in lb_active.len {
            if lb_active[i].fd > 0 {
                for _ in 32 {
                    let lcfd = net::accept(lb_active[i].fd, 0);
                    if lcfd <= 0 { break; }
                    agent_rr += 1;
                    let dj = AgentDialJob { kind: 2, cfd: lcfd, rr_seq: agent_rr, lb: lb_active[i], .. };
                    let raw_dj = to_bytes([dj]);
                    if dial_ch.id == 0 || channel::try_send(dial_ch, raw_dj[..]) != 1 { net::close(lcfd); }
                }
            }
            if lb_active[i].fd6 > 0 {
                for _ in 32 {
                    let lcfd6 = net::accept(lb_active[i].fd6, 0);
                    if lcfd6 <= 0 { break; }
                    agent_rr += 1;
                    let dj = AgentDialJob { kind: 2, cfd: lcfd6, rr_seq: agent_rr, lb: lb_active[i], .. };
                    let raw_dj = to_bytes([dj]);
                    if dial_ch.id == 0 || channel::try_send(dial_ch, raw_dj[..]) != 1 { net::close(lcfd6); }
                }
            }
        }
        sleep_ms(if overlay.len > 0 || lb_active.len > 0 || ing80_fd > 0 || ing443_fd > 0 { 10 } else { 50 });
    }
    write_stderr("k3s agent shutting down gracefully\n");
    return 0;
}

fn project_certificate(cfg: const AgentConfig&, pod: const workload_ctx::PodAggregate&,
                       volume: const u8[:], source: json::Node?, target: const u8[:], mode: i32) -> bool {
    let bundle = jstr(source,"credentialBundlePath");
    let key = jstr(source,"keyPath");
    let chain = jstr(source,"certificateChainPath");
    let path = if bundle.len > 0 { bundle } else { chain };
    if path.len == 0 || path[0] == '/' || find(path,"..") >= 0 || jstr(source,"keyType") != "ECDSAP256" { return false; }
    if stat_kind(str(target,"/",path)[..],false) == 1 &&
       (key.len == 0 || stat_kind(str(target,"/",key)[..],false) == 1) &&
       (chain.len == 0 || stat_kind(str(target,"/",chain)[..],false) == 1) { return true; }
    var spki: u8[>..] = []; var csr: u8[>..] = []; var pem: u8[>..] = [];
    if !tls_pki::build_p256_pod_cert_req(pod.meta.id[..],spki,csr,pem) { return false; }
    var encoded: u8[>..] = []; base64::encode(encoded,csr[..]);
    let url = str("/api/v1/namespaces/",pod.ns[..],"/pods/",pod.name[..],"/certificate");
    var body: u8[>..] = [];
    body.append("{\"uid\":"); json::format_string(body,pod.meta.id[..]);
    body.append(",\"nodeName\":"); json::format_string(body,pod.node_name[..]);
    body.append(",\"nodeUID\":"); json::format_string(body,pod.node_uid[..]);
    body.append(",\"volume\":"); json::format_string(body,volume);
    body.append(",\"path\":"); json::format_string(body,path);
    body.append(",\"stubPKCS10Request\":"); json::format_string(body,encoded[..]);
    format(body,",\"expectedVersion\":",pod.meta.loaded_version,"}");
    for attempt in 41 {
        var st: i32 = 0; var resp: u8[>..] = [];
        let err = agent_https_request(cfg, "POST", url[..], body[..], st, resp, "X-Agent-Relay: 1\r\n");
        if kboot_ddd::is_err(err) || st != 200 { return false; }
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, perr = json::parse(resp[..],nodes,buf);
        if perr.len != 0 || !root { return false; }
        if attempt == 0 {
            let name = str(jstr(json::member(root,"metadata"),"name"));
            if name.len == 0 { return false; }
            body.pop();
            body.append(",\"requestName\":"); json::format_string(body,name[..]); body.push('}');
            continue;
        }
        let cc = jstr(root,"certificateChain");
        if cc.len == 0 { sleep_ms(100); continue; }
        if !tls_pki::pod_certificate_matches(cc,spki[..]) { return false; }
        if key.len > 0 && !write_rel_file(target,key,pem[..],mode) { return false; }
        if chain.len > 0 && !write_rel_file(target,chain,cc,mode) { return false; }
        if bundle.len > 0 {
            if pem.len == 0 { return false; }
            if pem[pem.len-1] != '\n' { pem.push('\n'); }
            pem.append(cc);
            if !write_rel_file(target,bundle,pem[..],mode) { return false; }
        }
        return true;
    }
    return false;
}
