// Application Layer: Multi-Node `k3s agent` Worker Node Daemon
// Connects to `k3s server` over verified HTTPS (TLS 1.3), heartbeats NodeLease,
// runs Pods scheduled onto its node in local krun runtime, reports status with CAS rollback,
// and executes finalizer-gated container cleanup.

namespace agent_service;

import std;
import os;
import net;
import json;
import base64;
import src.infrastructure.pod_wire;
import kboot_ddd;
import src.domain.workload_ctx;
import src.domain.runtime_ctx;
import src.infrastructure.cri_runtime;
import src.infrastructure.runtime_host;
import src.infrastructure.tls_pki;
import src.infrastructure.node_relay;
import src.infrastructure.net_services;
import src.application.generic_store;
import src.application.controller_service;

struct AgentConfig {
    server_host: u8[..127] = "127.0.0.1",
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
        "POST",path[..],cfg.token[..],body[..],status,response,"X-Agent-Relay: 1\r\n");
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
    body.append(",\"sourceKind\":"); json::format_string(body,if is_secret { "secret" } else { "configMap" });
    body.push('}');
    let err = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..],
        "POST", path[..], cfg.token[..], body[..], st, resp, "X-Agent-Relay: 1\r\n");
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
    let err = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "GET", spath[..], cfg.token[..], "", st, resp, "X-Agent-Relay: 1\r\n", 3000);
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
        var host_path_direct: u8[>..] = [];
        if v {
            let cm_n = json::member(v, "configMap");
            let sec_n = json::member(v, "secret");
            let proj_n = json::member(v, "projected");
            let dapi_n = json::member(v, "downwardAPI");
            let ed_n = json::member(v, "emptyDir");
            let hp_n = json::member(v, "hostPath");
            let img_n = json::member(v, "image");
            if ed_n {
                is_ed_vol = true;
                let _ = chmod(target[..], 511);
            } else if hp_n {
                let hp = jstr(hp_n, "path");
                let hpt = jstr(hp_n, "type");
                if hp.len > 0 && hp[0] == '/' && find(hp, "..") < 0 {
                    if stat_kind(hp, false) == 0 {
                        if hpt == "DirectoryOrCreate" || hpt == "FileOrCreate" {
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
                                        let _ = chmod(sub, 511);
                                    }
                                }
                                hp_pos += 1;
                            }
                            if hpt == "FileOrCreate" {
                                let _ = os::write_file(hp, "");
                                let _ = chmod(hp, 438);
                            }
                        }
                    }
                    is_ed_vol = true;
                    host_path_direct.append(hp);
                }
            } else if img_n {
                let iref = jstr(img_n, "reference");
                let ipp = jstr(img_n, "pullPolicy");
                if iref.len == 0 || !cri_runtime::ensure_image_local(rt, iref, ipp == "Always") { return false; }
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
                            let cpath = jstr(pctb, "path");
                            let cname_b = jstr(pctb, "name");
                            let csigner = jstr(pctb, "signerName");
                            let copt_v, copt_ok = json::as_bool(json::member(pctb, "optional"));
                            let copt = copt_ok && copt_v;
                            if cpath.len > 0 {
                                var cst: i32 = 0; var cresp: u8[>..] = [];
                                var cendpoint: u8[>..] = [];
                                cendpoint.append("/apis/certificates.k8s.io/v1/clustertrustbundles");
                                if cname_b.len > 0 { cendpoint.push('/'); cendpoint.append(cname_b); }
                                let cerr = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..],
                                    "GET", cendpoint[..], cfg.token[..], "", cst, cresp, "X-Agent-Relay: 1\r\n");
                                var pem_out: u8[>..] = [];
                                if !kboot_ddd::is_err(cerr) && cst == 200 {
                                    var cn: json::Node[>..] = []; var cb: u8[>..] = [];
                                    let cr, cpe = json::parse(cresp[..], cn, cb);
                                    if cpe.len == 0 && cr {
                                        if cname_b.len > 0 {
                                            pem_out.append(jstr(json::member(cr, "spec"), "trustBundle"));
                                        } else {
                                            let cits = json::member(cr, "items");
                                            if cits {
                                                var ci .= cits.first;
                                                while ci {
                                                    let spc = json::member(ci, "spec");
                                                    var sel_ok = csigner.len == 0 || jstr(spc, "signerName") == csigner;
                                                    if sel_ok {
                                                        let ctb_sel = json::member(pctb, "labelSelector");
                                                        if !ctb_sel {
                                                            sel_ok = false;
                                                        } else {
                                                            let ci_lbls = json::member(json::member(ci, "metadata"), "labels");
                                                            let ml = json::member(ctb_sel, "matchLabels");
                                                            if ml {
                                                                var mf .= ml.first;
                                                                while mf {
                                                                    let mv, mok = json::as_string(mf);
                                                                    if mok && (!ci_lbls || !json::member(ci_lbls, mf.key) || jstr(ci_lbls, mf.key) != mv) { sel_ok = false; break; }
                                                                    mf .= mf.next;
                                                                }
                                                            }
                                                            let me = json::member(ctb_sel, "matchExpressions");
                                                            if sel_ok && me {
                                                                var ef .= me.first;
                                                                while ef {
                                                                    let ek = jstr(ef, "key");
                                                                    let eop = jstr(ef, "operator");
                                                                    let has_k = ci_lbls && json::member(ci_lbls, ek);
                                                                    let got = if has_k { jstr(ci_lbls, ek) } else { "" };
                                                                    if eop == "Exists" && !has_k { sel_ok = false; break; }
                                                                    if eop == "DoesNotExist" && has_k { sel_ok = false; break; }
                                                                    if eop == "In" || eop == "NotIn" {
                                                                        var inv = false;
                                                                        let evs = json::member(ef, "values");
                                                                        if evs && has_k {
                                                                            var vi .= evs.first;
                                                                            while vi {
                                                                                let vs, vok = json::as_string(vi);
                                                                                if vok && vs == got { inv = true; break; }
                                                                                vi .= vi.next;
                                                                            }
                                                                        }
                                                                        if (eop == "In" && !inv) || (eop == "NotIn" && inv) { sel_ok = false; break; }
                                                                    }
                                                                    ef .= ef.next;
                                                                }
                                                            }
                                                        }
                                                    }
                                                    if sel_ok {
                                                        let tb = jstr(spc, "trustBundle");
                                                        if tb.len > 0 {
                                                            if pem_out.len > 0 && pem_out[pem_out.len - 1] != '\n' { pem_out.push('\n'); }
                                                            pem_out.append(tb);
                                                        }
                                                    }
                                                    ci .= ci.next;
                                                }
                                            }
                                        }
                                    }
                                }
                                if pem_out.len > 0 || copt {
                                    let _ = write_rel_file(target[..], cpath, pem_out[..], pmode);
                                } else {
                                    return false;
                                }
                            }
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
                            let signer_nm = jstr(pcert, "signerName");
                            let bundle_p = jstr(pcert, "credentialBundlePath");
                            let key_p = jstr(pcert, "keyPath");
                            let chain_p = jstr(pcert, "certificateChainPath");
                            let max_exp_v, max_exp_ok = json::as_i64(json::member(pcert, "maxExpirationSeconds"));
                            let max_exp: i64 = if max_exp_ok && max_exp_v > 0 { max_exp_v } else { 86400 };
                            let check_path: const u8[:] = if bundle_p.len > 0 { bundle_p } else if chain_p.len > 0 { chain_p } else { "" };
                            let existing_f = if check_path.len > 0 { str(target[..], "/", check_path) } else { str("") };
                            if signer_nm.len > 0 && check_path.len > 0 && stat_kind(existing_f[..], false) == 0 {
                                var spki_der: u8[>..] = []; var pop_sig: u8[>..] = []; var key_pem: u8[>..] = [];
                                if tls_pki::build_p256_pod_cert_req(pod.meta.id[..], spki_der, pop_sig, key_pem) {
                                    var spki_b64: u8[>..] = []; var pop_b64: u8[>..] = [];
                                    base64::encode(spki_b64, spki_der[..]);
                                    base64::encode(pop_b64, pop_sig[..]);
                                    var sa_nm: u8[..63] = "default";
                                    if pod.extra.len > 2 {
                                        var pn2: json::Node[>..] = []; var pb2: u8[>..] = [];
                                        let pr2, pe2 = json::parse(pod.extra[..], pn2, pb2);
                                        if pe2.len == 0 && pr2 {
                                            let san = jstr(pr2, "serviceAccountName");
                                            if san.len > 0 { sa_nm = kboot_ddd::clip(san, 63); }
                                        }
                                    }
                                    var pcr_body: u8[>..] = [];
                                    pcr_body.append("{\"apiVersion\":\"certificates.k8s.io/v1\",\"kind\":\"PodCertificateRequest\",\"metadata\":{\"generateName\":\"pcr-\",\"namespace\":");
                                    json::format_string(pcr_body, pod.ns[..]);
                                    pcr_body.append("},\"spec\":{\"podName\":"); json::format_string(pcr_body, pod.name[..]);
                                    pcr_body.append(",\"podUID\":"); json::format_string(pcr_body, pod.meta.id[..]);
                                    pcr_body.append(",\"serviceAccountName\":"); json::format_string(pcr_body, sa_nm[..]);
                                    pcr_body.append(",\"serviceAccountUID\":\"sa-uid\",\"nodeName\":"); json::format_string(pcr_body, cfg.node_name[..]);
                                    pcr_body.append(",\"nodeUID\":\"node-uid\",\"signerName\":"); json::format_string(pcr_body, signer_nm);
                                    format(pcr_body, ",\"maxExpirationSeconds\":", max_exp, ",\"pkixPublicKey\":");
                                    json::format_string(pcr_body, spki_b64[..]);
                                    pcr_body.append(",\"stubPKCS10Request\":");
                                    json::format_string(pcr_body, pop_b64[..]);
                                    pcr_body.append(",\"proofOfPossession\":");
                                    json::format_string(pcr_body, pop_b64[..]);
                                    let uann = json::member(pcert, "userAnnotations");
                                    if uann && uann.first {
                                        pcr_body.append(",\"unverifiedUserAnnotations\":");
                                        generic_store::write_json(uann, pcr_body, 0);
                                    }
                                    pcr_body.append("}}");
                                    var pst: i32 = 0; var presp: u8[>..] = [];
                                    let pcr_col = str("/apis/certificates.k8s.io/v1/namespaces/", pod.ns[..], "/podcertificaterequests");
                                    let perr2 = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..],
                                        "POST", pcr_col[..], cfg.token[..], pcr_body[..], pst, presp, "X-Agent-Relay: 1\r\n");
                                    if !kboot_ddd::is_err(perr2) && (pst == 200 || pst == 201) {
                                        var crn: json::Node[>..] = []; var crb: u8[>..] = [];
                                        let crr, cre = json::parse(presp[..], crn, crb);
                                        let pcr_nm = if cre.len == 0 && crr { jstr(json::member(crr, "metadata"), "name") } else { "" };
                                        if pcr_nm.len > 0 {
                                            let get_p = str(pcr_col[..], "/", pcr_nm);
                                            var cert_chain: u8[>..] = [];
                                            for _ in 40 {
                                                var gst: i32 = 0; var gresp: u8[>..] = [];
                                                let gerr = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..],
                                                    "GET", get_p[..], cfg.token[..], "", gst, gresp, "X-Agent-Relay: 1\r\n");
                                                if !kboot_ddd::is_err(gerr) && gst == 200 {
                                                    var gn: json::Node[>..] = []; var gb: u8[>..] = [];
                                                    let gr, ge = json::parse(gresp[..], gn, gb);
                                                    let cc = if ge.len == 0 && gr { jstr(json::member(gr, "status"), "certificateChain") } else { "" };
                                                    if cc.len > 0 { cert_chain.append(cc); break; }
                                                }
                                                sleep_ms(100);
                                            }
                                            if cert_chain.len > 0 {
                                                if bundle_p.len > 0 {
                                                    var bund: u8[>..] = [];
                                                    bund.append(key_pem[..]);
                                                    if bund.len > 0 && bund[bund.len - 1] != '\n' { bund.push('\n'); }
                                                    bund.append(cert_chain[..]);
                                                    let _ = write_rel_file(target[..], bundle_p, bund[..], pmode);
                                                }
                                                if key_p.len > 0 { let _ = write_rel_file(target[..], key_p, key_pem[..], pmode); }
                                                if chain_p.len > 0 { let _ = write_rel_file(target[..], chain_p, cert_chain[..], pmode); }
                                            } else {
                                                return false;
                                            }
                                        }
                                    } else {
                                        return false;
                                    }
                                }
                            }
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
            format(hpath, root, "/vol_", mname);
            if stat_kind(hpath[..], false) == 0 { let _ = make_dir(hpath[..]); let _ = chmod(hpath[..], 511); }
            if sp.len > 0 && find(sp, "..") < 0 {
                var sp_pos: i64 = 0;
                while sp_pos < sp.len {
                    var sp_end = sp_pos;
                    while sp_end < sp.len && sp[sp_end] != '/' { sp_end += 1; }
                    if sp_end > sp_pos {
                        hpath.push('/'); hpath.append(sp[sp_pos..sp_end]);
                        if stat_kind(hpath[..], false) == 0 { let _ = make_dir(hpath[..]); let _ = chmod(hpath[..], 511); }
                    }
                    sp_pos = sp_end + 1;
                }
            }
        } else if sp.len > 0 && find(sp, "..") < 0 {
            format(hpath, target[..], "/", sp);
        } else {
            hpath.append(target[..]);
        }
        let ro_flag: u8 = if (ro_ok && ro_v) || !is_ed_vol { '1' } else { '0' };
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
    let terr = tls_pki::https_request(cfg.server_host[..],cfg.server_port,cfg.ca_cert_path[..],
        "POST",path[..],cfg.token[..],body[..],st,resp,"X-Agent-Relay: 1\r\n");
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
                    let herr = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..],
                        "POST", "/internal/agent/http-hook", cfg.token[..], hb[..], hst, hresp, "X-Agent-Relay: 1\r\n");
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

fn sync_agent_once(cfg: const AgentConfig&, rt: const cri_runtime::RuntimeClient&, node_uid: const u8[:]) -> i64 {
    var status: i32 = 0;
    var resp: u8[>..] = [];
    let err = tls_pki::https_request(
        cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..],
        "GET", "/api/v1/pods", cfg.token[..], "", status, resp,
        "X-Agent-Relay: 1\r\n",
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
    var failed_imgs: u8[>..] = [];
    failed_imgs.push('\n');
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
                let pip_d = jstr(st, "podIP");
                let ctrs_d = json::member(spec, "containers");
                if ctrs_d && cid_raw.len > 0 {
                    var cd_i .= ctrs_d.first;
                    var is_first_d = true;
                    while cd_i {
                        let pre_s = json::member(json::member(cd_i, "lifecycle"), "preStop");
                        if pre_s {
                            var sc_cid: u8[>..] = [];
                            let cnm_d = jstr(cd_i, "name");
                            let h_cid: const u8[:] = if !is_first_d && cnm_d.len > 0 && cri_runtime::find_pod_container_id(rt, p_uid, cfg.node_name[..], node_uid, cnm_d, sc_cid) { sc_cid[..] } else { cid_raw[..] };
                            run_lifecycle_hook(rt, cfg, p_uid, node_uid, h_cid, pip_d, pre_s);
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
                            let h_cid: const u8[:] = if inm_d.len > 0 && cri_runtime::find_pod_container_id(rt, p_uid, cfg.node_name[..], node_uid, inm_d, ic_cid) { ic_cid[..] } else { cid_raw[..] };
                            run_lifecycle_hook(rt, cfg, p_uid, node_uid, h_cid, pip_d, pre_s);
                        }
                        id_i .= id_i.next;
                    }
                }
                let rm_ok = cri_runtime::cleanup_pod(rt,cfg.node_name[..],node_uid,p_uid);
                if rm_ok && retire_identity(rt.receipt_dir[..],p_uid) {
                    var fpath: u8[>..] = [];
                    format(fpath, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/finalize");
                    var fst: i32 = 0; var fresp: u8[>..] = [];
                    assignment.push('}');
                    let ferr = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "POST", fpath[..], cfg.token[..], assignment[..], fst, fresp, "X-Agent-Relay: 1\r\n");
                    if !kboot_ddd::is_err(ferr) && fst == 200 { ops += 1; }
                }
            } else if is_pending_sched {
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
                    if !recovered && pod.host_port > 0 {
                        var hp_busy = false;
                        let my_ctrs = json::member(spec, "containers");
                        let my_ports = if my_ctrs && my_ctrs.first { json::member(my_ctrs.first, "ports") } else { null };
                        var chk_it .= items.first;
                        while chk_it {
                            let cm = json::member(chk_it, "metadata");
                            let cst = json::member(chk_it, "status");
                            let csp = json::member(chk_it, "spec");
                            if jstr(cm, "uid") != p_uid && jstr(cm, "deletionTimestamp").len == 0 && jstr(cst, "phase") == "Running" && jstr(csp, "nodeName") == node_name {
                                let ccs = json::member(csp, "containers");
                                if ccs && ccs.first {
                                    let cps = json::member(ccs.first, "ports");
                                    if cps {
                                        var cpi .= cps.first;
                                        while cpi {
                                            let ohp, ohpok = json::as_i64(json::member(cpi, "hostPort"));
                                            if ohpok && ohp > 0 {
                                                let ohip = jstr(cpi, "hostIP");
                                                let opr_r = jstr(cpi, "protocol");
                                                let opr: const u8[:] = if opr_r.len > 0 { opr_r } else { "TCP" };
                                                if my_ports && my_ports.first {
                                                    var mpi .= my_ports.first;
                                                    while mpi {
                                                        let mhp, mhpok = json::as_i64(json::member(mpi, "hostPort"));
                                                        let mhip = jstr(mpi, "hostIP");
                                                        let mpr_r = jstr(mpi, "protocol");
                                                        let mpr: const u8[:] = if mpr_r.len > 0 { mpr_r } else { "TCP" };
                                                        let ip_ov = mhip.len == 0 || mhip == "0.0.0.0" || ohip.len == 0 || ohip == "0.0.0.0" || mhip == ohip;
                                                        if mhpok && mhp == ohp && mpr == opr && ip_ov { hp_busy = true; break; }
                                                        mpi .= mpi.next;
                                                    }
                                                } else if ohp == pod.host_port {
                                                    hp_busy = true;
                                                }
                                                if hp_busy { break; }
                                            }
                                            cpi .= cpi.next;
                                        }
                                    }
                                }
                            }
                            if hp_busy { break; }
                            chk_it .= chk_it.next;
                        }
                        if hp_busy {
                            var spath_f: u8[>..] = [];
                            format(spath_f, "/api/v1/namespaces/", p_ns, "/pods/", p_name, "/status");
                            var sbody_f: u8[>..] = [];
                            sbody_f.append(assignment[..]);
                            sbody_f.append(",\"phase\":\"Failed\",\"containerID\":\"\",\"exitCode\":1,\"message\":\"Pod failed due to conflicting hostPort\"}");
                            var sst_f: i32 = 0; var sresp_f: u8[>..] = [];
                            let _ = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "POST", spath_f[..], cfg.token[..], sbody_f[..], sst_f, sresp_f, "X-Agent-Relay: 1\r\n");
                            item .= item.next; continue;
                        }
                    }
                    if recovered || cri_runtime::start_pod(rt,pod,cm[..],sec[..],bind_dir[..],cfg.node_ip[..],cid,kst,sa_dir[..]) {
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
                                        var sc_cid: u8[>..] = [];
                                        let cnm_p = jstr(cp_i, "name");
                                        let h_cid: const u8[:] = if !is_first_p && cnm_p.len > 0 && cri_runtime::find_pod_container_id(rt, p_uid, cfg.node_name[..], node_uid, cnm_p, sc_cid) { sc_cid[..] } else { kst.id[..] };
                                        run_lifecycle_hook(rt, cfg, p_uid, node_uid, h_cid, kst.ip_address[..], post_s);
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
                                        let h_cid: const u8[:] = if inm_p.len > 0 && cri_runtime::find_pod_container_id(rt, p_uid, cfg.node_name[..], node_uid, inm_p, ic_cid) { ic_cid[..] } else { kst.id[..] };
                                        run_lifecycle_hook(rt, cfg, p_uid, node_uid, h_cid, kst.ip_address[..], post_s);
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
                        let serr = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "PUT", spath[..], cfg.token[..], sbody[..], sst, sresp, "X-Agent-Relay: 1\r\n");
                        // A lost response can hide a committed write. On the next list a
                        // Scheduled Pod resumes this container, a Running Pod inspects it.
                        if !kboot_ddd::is_err(serr) {
                            if sst == 200 {
                                ops += 1;
                                if (phase == "Succeeded" || phase == "Failed") && (pod.restart_policy[..] == "Always" || (pod.restart_policy[..] == "OnFailure" && code != 0)) {
                                    let _ = cri_runtime::cleanup_pod(rt, cfg.node_name[..], node_uid, p_uid);
                                }
                            } else if !recovered && (sst == 404 || sst == 409 || sst == 422) {
                                let _ = cri_runtime::remove_sandbox(rt,kst.sandbox_id[..]);
                            }
                        }
                    } else {
                        start_failures += 1;
                        failed_imgs.append(pod.image[..]); failed_imgs.push('\n');
                        write_stderr(str("k3s agent: start_pod failed for ", p_ns, "/", p_name, " image=", pod.image[..], "\n"));
                    }
                } else {
                    write_stderr(str("k3s agent: pod_wire rejected ", p_ns, "/", p_name, "\n"));
                }
            } else if p_phase == "Running" && cid_raw.len > 0 {
                // Launch any newly-added ephemeralContainers inside this running Pod's sandbox.
                let ephem_c = json::member(spec, "ephemeralContainers");
                if ephem_c && ephem_c.first {
                    var epod = workload_ctx::PodAggregate {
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
                            var ec_cid: u8[>..] = [];
                            if !cri_runtime::find_pod_container_id(rt, p_uid, cfg.node_name[..], node_uid, ecn, ec_cid) {
                                let _ = cri_runtime::start_ephemeral_container(rt, epod, cid_raw[..], ec_i, cfg.node_ip[..]);
                            }
                        }
                        ec_i .= ec_i.next;
                    }
                }
                refresh_identity(cfg,rt.receipt_dir[..],p_uid,p_ns,p_name,node_uid,ver_n);
                // Periodically refresh projected/ConfigMap/Secret/DownwardAPI volumes for running Pods.
                var rc = pod_wire::Container { .. };
                if pod_wire::container(spec, rc, true) && rc.extra.len > 2 && find(rc.extra[..], "\"volumes\"") >= 0 &&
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
                    let new_ph,code,obs_msg2 = runtime_ctx::observation(exists,kst,jstr(st,"podIP"));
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
                        let serr = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "PUT", spath[..], cfg.token[..], sbody[..], sst, sresp, "X-Agent-Relay: 1\r\n");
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
    backends: AgentBackend[16] = [AgentBackend { .. }; 16],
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
    session_affinity: bool = false,
    backend_count: i64 = 0,
    backends: AgentBackend[16] = [AgentBackend { .. }; 16],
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

thread_fn agent_overlay_conn_thread(cfd: i64, rt: cri_runtime::RuntimeClient, cfg: AgentConfig,
                                    tgt: AgentOverlayTarget, rr_seq: i64) {
    defer net::close(cfd);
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
        if tgt.has_netpol {
            var req_b: u8[>..] = [];
            req_b.append("{\"srcIp\":"); json::format_string(req_b, src_ip[..]);
            req_b.append(",\"dstUid\":"); json::format_string(req_b, b.pod_uid[..]);
            format(req_b, ",\"port\":", dial_p, "}");
            var ast: i32 = 0; var aresp: u8[>..] = [];
            let aerr = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "POST", "/_k3s/overlay/allow", cfg.token[..], req_b[..], ast, aresp, "", 2000);
            if kboot_ddd::is_err(aerr) || ast != 200 { return; }
        }
        if b.node_name[..] == cfg.node_name[..] {
            ufd = cri_runtime::dial_pod_tcp(rt, b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], dial_p, b.node_uid[..], src_ip[..]);
        } else if b.kubelet_port > 0 && cfg.relay_secret.len > 0 {
            ufd = node_relay::remote_dial_pod(b.node_ip[..], b.kubelet_port, cfg.relay_secret[..], b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], dial_p, b.node_uid[..], src_ip[..]);
        }
        if ufd > 0 { break; }
    }
    if ufd <= 0 { return; }
    defer net::close(ufd);
    node_relay::pump_pair(cfd, ufd);
}

thread_fn agent_lb_conn_thread(cfd: i64, rt: cri_runtime::RuntimeClient, local_node: u8[],
                               secret: u8[], tgt: AgentLbTarget, rr_seq: i64) {
    defer net::close(cfd);
    var peer_ip: u8[>..] = []; var peer_port: i32 = 0;
    let got_peer = net::peer_addr(cfd, peer_ip, peer_port);
    if tgt.lb_ranges.len >= 4 && tgt.lb_ranges[..] != "[]" {
        if !got_peer || !net_services::lb_source_allowed(tgt.lb_ranges[..], peer_ip[..]) {
            let _ = net::write_all(cfd, "HTTP/1.1 403 Forbidden\r\nContent-Length: 45\r\nConnection: close\r\n\r\nk3s proxy: blocked by loadBalancerSourceRanges\n");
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
        if b.node_name[..] == local_node[..] {
            ufd = cri_runtime::dial_pod_tcp(rt, b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], dial_p, b.node_uid[..], eff_src);
        } else if b.kubelet_port > 0 && secret.len > 0 {
            ufd = node_relay::remote_dial_pod(b.node_ip[..], b.kubelet_port, secret[..], b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], dial_p, b.node_uid[..], eff_src);
        }
        if ufd > 0 { break; }
    }
    if ufd <= 0 {
        let _ = net::write_all(cfd, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 23\r\nConnection: close\r\n\r\nk3s proxy: no endpoints\n");
        return;
    }
    defer net::close(ufd);
    node_relay::pump_pair(cfd, ufd);
}

fn push_agent_overlay(list: AgentOverlayTarget[>..]&, item: AgentOverlayTarget) {
    if list.len >= 200 || item.vip.len == 0 || item.vport <= 0 || item.target_port <= 0 { return; }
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
                      lb_active: AgentLbTarget[>..]&) {
    if cfg.routes_file.len == 0 { return; }
    var st: i32 = 0; var resp: u8[>..] = [];
    let err = tls_pki::https_request(cfg.server_host[..], cfg.server_port, cfg.ca_cert_path[..], "GET", "/_k3s/overlay/topology", cfg.token[..], "", st, resp, "", 4000);
    if kboot_ddd::is_err(err) || st != 200 { return; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(resp[..], nodes, buf);
    if perr.len > 0 || !root { return; }
    var wanted: AgentOverlayTarget[>..] = [];
    var lb_wanted: AgentLbTarget[>..] = [];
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
            if p_nd != cfg.node_name[..] {
                push_agent_overlay(wanted, t);
                if p_port <= 0 {
                    var t8080 = t; t8080.vport = 8080; t8080.target_port = 8080;
                    push_agent_overlay(wanted, t8080);
                    var t8081 = t; t8081.vport = 8081; t8081.target_port = 8081; t8081.is_udp = true;
                    push_agent_overlay(wanted, t8081);
                }
                let p_ports = json::member(cur, "ports");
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
    let has_np_val, has_np_ok = json::as_bool(json::member(root, "hasNetPol"));
    let has_netpol = has_np_ok && has_np_val;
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
                var int_b: AgentBackend[16] = [AgentBackend { .. }; 16];
                var int_cnt: i64 = 0;
                var ext_b: AgentBackend[16] = [AgentBackend { .. }; 16];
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
                            if (itp != "Local" || is_loc) && int_cnt < 16 { int_b[int_cnt] = bk; int_cnt += 1; }
                            if (etp != "Local" || is_loc) && ext_cnt < 16 { ext_b[ext_cnt] = bk; ext_cnt += 1; }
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
                                        if (itp != "Local" || is_loc2) && eff_int_cnt < 16 { eff_int_b[eff_int_cnt] = bk2; eff_int_cnt += 1; }
                                        if (etp != "Local" || is_loc2) && eff_ext_cnt < 16 { eff_ext_b[eff_ext_cnt] = bk2; eff_ext_cnt += 1; }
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
                                    node_ip: eff_int_b[bi].node_ip, kubelet_port: eff_int_b[bi].kubelet_port, ..
                                };
                                push_agent_overlay(wanted, pt);
                            }
                        }
                    }
                    if stype == "LoadBalancer" && sp != 80 && sp != 443 && sp != 6443 && lb_wanted.len < 32 && eff_ext_cnt > 0 {
                        let first_etp: i32 = if eff_ext_b[0].port_override > 0 { eff_ext_b[0].port_override } else { tp as! i32 };
                        lb_wanted.push(AgentLbTarget {
                            port: sp as! i32, target_port: first_etp,
                            cid: eff_ext_b[0].cid, pod_uid: eff_ext_b[0].pod_uid, pod_ip: eff_ext_b[0].pod_ip,
                            node_name: eff_ext_b[0].node_name, node_uid: eff_ext_b[0].node_uid,
                            node_ip: eff_ext_b[0].node_ip, kubelet_port: eff_ext_b[0].kubelet_port,
                            etp: kboot_ddd::clip(if etp.len > 0 { etp } else { "Cluster" }, 15),
                            lb_ranges: kboot_ddd::clip(lbsr_buf[..], 511),
                            session_affinity: saff, backend_count: eff_ext_cnt, backends: eff_ext_b,
                            fd: 0, fd6: 0,
                        });
                    }
                    if np >= 30000 && np <= 32767 && lb_wanted.len < 32 && eff_ext_cnt > 0 {
                        let first_etp2: i32 = if eff_ext_b[0].port_override > 0 { eff_ext_b[0].port_override } else { tp as! i32 };
                        lb_wanted.push(AgentLbTarget {
                            port: np as! i32, target_port: first_etp2,
                            cid: eff_ext_b[0].cid, pod_uid: eff_ext_b[0].pod_uid, pod_ip: eff_ext_b[0].pod_ip,
                            node_name: eff_ext_b[0].node_name, node_uid: eff_ext_b[0].node_uid,
                            node_ip: eff_ext_b[0].node_ip, kubelet_port: eff_ext_b[0].kubelet_port,
                            etp: kboot_ddd::clip(if etp.len > 0 { etp } else { "Cluster" }, 15),
                            lb_ranges: "[]",
                            session_affinity: saff, backend_count: eff_ext_cnt, backends: eff_ext_b,
                            fd: 0, fd6: 0,
                        });
                    }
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
               wanted[w].target_port == active[i].target_port &&
               wanted[w].send_src == active[i].send_src && wanted[w].is_udp == active[i].is_udp && wanted[w].has_netpol == active[i].has_netpol {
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
            format(manifest, active[i].vip[..], " ", active[i].vport, " 127.0.0.1 ", active[i].listen_port, " udp\n");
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
    if manifest[..] != last_manifest[..] {
        if manifest.len > 0 || file_exists(cfg.routes_file[..]) {
            let _ = write_file_atomic(cfg.routes_file[..], manifest[..]);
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

// Dedicated OS thread accepting 10.43.0.1:443 API connections so blocking sync_agent_once
// (image pulls / init containers) never stalls TLS handshakes from Pods running on agent nodes.
thread_fn agent_api_proxy_thread(api_fd: i64, dst_host: u8[], dst_port: i32) {
    while !tls_pki::shutdown_requested() {
        let capi = net::accept(api_fd, 50);
        if capi > 0 {
            var dh: u8[>..] = []; dh.append(dst_host[..]);
            let _ = thread_spawn(agent_tcp_fwd_thread, capi, dh[..], dst_port);
        }
    }
}

// Dedicated OS thread running pod lifecycle reconciliation (image pulls, initContainers,
// postStart/preStop exec hooks) so blocking CRI operations never stall the main thread's
// overlay/ClusterIP accept loop or Node lease heartbeats.
thread_fn agent_sync_thread(cfg: AgentConfig, rt: cri_runtime::RuntimeClient, sync_uid: u8[]) {
    let interval = if cfg.tick_ms >= 100 { cfg.tick_ms } else { 500 };
    while !tls_pki::shutdown_requested() {
        let _ = sync_agent_once(cfg, rt, sync_uid[..]);
        sleep_ms(interval);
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
    if cfg.api_proxy_fd > 0 {
        var api_dh: u8[>..] = []; api_dh.append(cfg.server_host[..]);
        let _ = thread_spawn(agent_api_proxy_thread, cfg.api_proxy_fd, api_dh[..], cfg.server_port);
    }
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
                    var suid: u8[>..] = []; suid.append(node_uid[..]);
                    let _ = thread_spawn(agent_sync_thread, cfg, rt, suid[..]);
                }
                sync_agent_overlay(cfg, overlay, last_manifest, lb_active);
            }
            next_hb = now + interval;
        }
        if ing80_fd > 0 {
            let c80 = net::accept(ing80_fd, 0);
            if c80 > 0 {
                var dh: u8[>..] = []; dh.append(cfg.server_host[..]);
                let _ = thread_spawn(agent_tcp_fwd_thread, c80, dh[..], 80);
            }
        }
        if ing80_fd6 > 0 {
            let c80_6 = net::accept(ing80_fd6, 0);
            if c80_6 > 0 {
                var dh: u8[>..] = []; dh.append(cfg.server_host[..]);
                let _ = thread_spawn(agent_tcp_fwd_thread, c80_6, dh[..], 80);
            }
        }
        if ing443_fd > 0 {
            let c443 = net::accept(ing443_fd, 0);
            if c443 > 0 {
                var dh: u8[>..] = []; dh.append(cfg.server_host[..]);
                let _ = thread_spawn(agent_tcp_fwd_thread, c443, dh[..], 443);
            }
        }
        if ing443_fd6 > 0 {
            let c443_6 = net::accept(ing443_fd6, 0);
            if c443_6 > 0 {
                var dh: u8[>..] = []; dh.append(cfg.server_host[..]);
                let _ = thread_spawn(agent_tcp_fwd_thread, c443_6, dh[..], 443);
            }
        }
        for i in overlay.len {
            if overlay[i].is_udp {
                var upkt: u8[>..] = []; var upeer: u8[>..] = []; var uport: i32 = 0;
                if net::recvfrom(overlay[i].fd, upkt, 4096, upeer, uport, 0) > 0 {
                    agent_rr += 1;
                    let tgt = overlay[i];
                    let bcnt = if tgt.backend_count > 0 { tgt.backend_count } else { 1 };
                    let start_idx = ((agent_rr % bcnt) + bcnt) % bcnt;
                    var ureply: u8[>..] = [];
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
                        if b.node_name[..] == cfg.node_name[..] {
                            ok_u = cri_runtime::udp_pod_roundtrip(rt, b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], udp_p, upkt[..], ureply, b.node_uid[..]);
                        } else if b.kubelet_port > 0 && cfg.relay_secret.len > 0 {
                            ok_u = node_relay::remote_udp_pod_roundtrip(b.node_ip[..], b.kubelet_port, cfg.relay_secret[..], b.cid[..], b.pod_uid[..], b.node_name[..], b.pod_ip[..], udp_p, b.node_uid[..], upkt[..], ureply);
                        }
                        if ok_u { break; }
                    }
                    if ok_u { let _ = net::sendto_some(overlay[i].fd, ureply[..], upeer[..], uport); }
                }
                continue;
            }
            let cfd = net::accept(overlay[i].fd, 0);
            if cfd > 0 {
                agent_rr += 1;
                let _ = thread_spawn(agent_overlay_conn_thread, cfd, rt, cfg, overlay[i], agent_rr);
            }
        }
        for i in lb_active.len {
            if lb_active[i].fd > 0 {
                let lcfd = net::accept(lb_active[i].fd, 0);
                if lcfd > 0 {
                    agent_rr += 1;
                    var ln: u8[>..] = []; ln.append(cfg.node_name[..]);
                    var rs: u8[>..] = []; rs.append(cfg.relay_secret[..]);
                    let _ = thread_spawn(agent_lb_conn_thread, lcfd, rt, ln[..], rs[..], lb_active[i], agent_rr);
                }
            }
            if lb_active[i].fd6 > 0 {
                let lcfd6 = net::accept(lb_active[i].fd6, 0);
                if lcfd6 > 0 {
                    agent_rr += 1;
                    var ln: u8[>..] = []; ln.append(cfg.node_name[..]);
                    var rs: u8[>..] = []; rs.append(cfg.relay_secret[..]);
                    let _ = thread_spawn(agent_lb_conn_thread, lcfd6, rt, ln[..], rs[..], lb_active[i], agent_rr);
                }
            }
        }
        sleep_ms(if overlay.len > 0 || lb_active.len > 0 || ing80_fd > 0 || ing443_fd > 0 { 10 } else { 50 });
    }
    write_stderr("k3s agent shutting down gracefully\n");
    return 0;
}
