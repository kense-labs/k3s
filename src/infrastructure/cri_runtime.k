namespace cri_runtime;

import std;
import os;
import json;
import src.infrastructure.pod_wire;
import krun_client;
import krun_client.wire;
import kboot_ddd;
import kboot_auth;
import kboot_orm;
import src.domain.cluster_ctx;
import src.domain.runtime_ctx;
import src.domain.workload_ctx;

struct RuntimeClient {
    private_kubelet: bool = false,
    standard_cri: bool = false,
    receipt_dir: u8[..1023] = "",
    socket_path: u8[..255] = "",
    cluster_dns: u8[..15] = "10.43.0.10",
    ca_cert_path: u8[..255] = "",
    jwt_secret: u8[..127] = "",
    timeout_ms: i32 = 10000,
    background_pull: bool = false,
}

fn connect(configured: const u8[:], timeout_ms: i32, standard_cri: bool = false) -> RuntimeClient, kboot_ddd::DomainError {
    var path: const u8[:] = configured;
    if starts_with(path, "unix://") { path = path[7..]; }
    if path.len == 0 || path[0] != '/' || path.len > 103 || contains(path, 0) {
        return RuntimeClient { .. }, kboot_ddd::err_validation("endpoint", "absolute CRI socket path required");
    }
    let rt = RuntimeClient { standard_cri: standard_cri, socket_path: kboot_ddd::clip(path,255), timeout_ms: timeout_ms, .. };
    var ver: u8[>..] = [];
    let err = version(rt, ver);
    // An absent daemon may recover. A responding incompatible endpoint
    // must never be treated as a usable offline client.
    if kboot_ddd::is_err(err) && err.code[..] != "cri_offline" {
        return RuntimeClient { .. }, err;
    }
    return rt, err;
}

fn rpc(rt: const RuntimeClient&, method: const u8[:], req: const u8[:], resp: u8[>..]&, err: u8[>..]&) -> i32 {
    let service = if method == "PullImage" || method == "ImageStatus" || method == "ListImages" || method == "RemoveImage" { "ImageService" } else { "RuntimeService" };
    return krun_client::call(rt.socket_path[..], str("/runtime.v1.", service, "/", method), req, resp, err,
                             if method == "PullImage" { 25000 } else { rt.timeout_ms }, true);
}

fn value(msg: const u8[:], wanted: u32, out: u8[>..]&, unique: bool = false) -> bool {
    out.clear();
    var p: i64 = 0; var tag: u32 = 0; var n: u64 = 0;
    var data: u8[>..] = [];
    while p < msg.len {
        if !krun_client::field(msg,p,tag,n,data) { return false; }
        if tag == wanted {
            if unique && (out.len > 0 || data.len == 0) { return false; }
            out.append(data[..]);
            if !unique { return true; }
        }
    }
    return out.len > 0;
}

fn version(rt: const RuntimeClient&, out: u8[>..]&) -> kboot_ddd::DomainError {
    var resp: u8[>..] = []; var err: u8[>..] = [];
    var ver: u8[>..] = [];
    let rc = krun_client::call(rt.socket_path[..],"/runtime.v1.RuntimeService/Version","",resp,err,rt.timeout_ms);
    if rc != 0 {
        return kboot_ddd::err_infra(if rc == krun_client::CONNECTION_FAILED { "cri_offline" } else { "cri_version" },err[..]);
    }
    if !rt.standard_cri {
        let is_krun = krun_client::krun_version(resp[..],ver);
        if !cluster_ctx::cri_mode_accepts(false, is_krun, is_krun, is_krun) {
            return kboot_ddd::err_infra("cri_version", "krun CRI v1 required");
        }
        out.clear(); format(out,"krun://",ver[..]);
        return kboot_ddd::ok_err();
    }
    var rname: u8[>..] = []; var rver: u8[>..] = []; var rapi: u8[>..] = [];
    let has_name = value(resp[..], 2, rname, true);
    let _ = value(resp[..], 3, rver, true);
    let has_api = value(resp[..], 4, rapi, true);
    let api_v1 = has_api && rapi[..] == "v1";
    let is_krun = has_name && rname[..] == "krun";
    if !cluster_ctx::cri_mode_accepts(true, is_krun, api_v1, has_name) {
        return kboot_ddd::err_infra("cri_version", "standard CRI v1 runtime required");
    }
    out.clear();
    format(out, rname[..], "://", if rver.len > 0 { rver[..] } else { "v1" });
    return kboot_ddd::ok_err();
}

fn conditions(rt: const RuntimeClient&, runtime: bool&, network: bool&, err: u8[>..]&) -> bool {
    return krun_client::status(rt.socket_path[..],runtime,network,err,!rt.standard_cri);
}

fn pb_u64(msg: const u8[:], wanted: u32) -> i64 {
    var p: i64 = 0; var tag: u32 = 0; var n: u64 = 0;
    var data: u8[>..] = [];
    var res: i64 = 0;
    while p < msg.len && krun_client::field(msg,p,tag,n,data) {
        if tag == wanted { res = n as! i64; break; }
    }
    return res;
}

// Query real container CPU (usage_core_nano_seconds) and working-set memory bytes via krun CRI v1 ContainerStats.
fn container_stats(rt: const RuntimeClient&, cid: const u8[:], cpu_ns_out: i64&, mem_bytes_out: i64&) -> bool {
    cpu_ns_out = 0; mem_bytes_out = 0;
    if rt.socket_path.len == 0 || cid.len == 0 { return false; }
    var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
    krun_cri::pb_write_string_field(req, 1, cid);
    if rpc(rt, "ContainerStats", req[..], resp, err) != 0 { return false; }
    var cs: u8[>..] = [];
    if !value(resp[..], 1, cs) { return false; }
    var cpu_m: u8[>..] = []; var u_cpu: u8[>..] = [];
    if value(cs[..], 2, cpu_m) && value(cpu_m[..], 2, u_cpu) {
        cpu_ns_out = pb_u64(u_cpu[..], 1);
    }
    var mem_m: u8[>..] = []; var u_mem: u8[>..] = [];
    if value(cs[..], 3, mem_m) && value(mem_m[..], 2, u_mem) {
        mem_bytes_out = pb_u64(u_mem[..], 1);
    }
    return true;
}

fn ready(rt: const RuntimeClient&) -> bool {
    // Older krun releases close or ignore a second stream on a connection
    // after Version. Keep the strict version check, then issue Status on a
    // fresh connection instead of multiplexing both RPCs together.
    var ver: u8[>..] = [];
    if kboot_ddd::is_err(version(rt, ver)) { return false; }
    var runtime = false; var network = false; var err: u8[>..] = [];
    return conditions(rt,runtime,network,err) && runtime && network;
}

fn label(msg: const u8[:], field: u32, key: const u8[:], out: u8[>..]&) -> bool {
    var pos: i64 = 0; var tag: u32 = 0; var n: u64 = 0;
    var item: u8[>..] = []; var k: u8[>..] = [];
    while pos < msg.len {
        if !krun_client::field(msg,pos,tag,n,item) { return false; }
        if tag == field && value(item[..],1,k) && k[..] == key { return value(item[..],2,out); }
    }
    return false;
}

fn labels(msg: u8[>..]&, tag: u32, pod: const workload_ctx::PodAggregate&) {
    krun_cri::pb_write_kv_entry(msg,tag,runtime_ctx::MANAGED_BY_KEY,runtime_ctx::MANAGED_BY_VAL);
    krun_cri::pb_write_kv_entry(msg,tag,"k3s.io/uid",pod.meta.id[..]);
    krun_cri::pb_write_kv_entry(msg,tag,"k3s.io/node",pod.node_name[..]);
    krun_cri::pb_write_kv_entry(msg,tag,"k3s.io/node-uid",pod.node_uid[..]);
    krun_cri::pb_write_kv_entry(msg,tag,"k3s.io/namespace",pod.ns[..]);
    krun_cri::pb_write_kv_entry(msg,tag,"k3s.io/pod",pod.name[..]);
}

fn expand_env_str(s: const u8[:], pod: const workload_ctx::PodAggregate&, node_ip: const u8[:],
                  env: json::Node?, config: json::Node?, secrets: json::Node?, out: u8[>..]&,
                  resolved_k: const u8[..127][:] = [], resolved_v: const u8[..255][:] = []) {
    var i: i64 = 0;
    while i < s.len {
        if i + 2 < s.len && s[i] == '$' && s[i + 1] == '$' && s[i + 2] == '(' {
            out.append("$(");
            i += 3;
            continue;
        }
        if i + 2 < s.len && s[i] == '$' && s[i + 1] == '(' {
            var e = i + 2;
            while e < s.len && s[e] != ')' { e += 1; }
            if e < s.len {
                let vn = s[i + 2..e];
                var found_res = false;
                for ri in resolved_k.len {
                    if resolved_k[ri][..] == vn {
                        out.append(resolved_v[ri][..]);
                        found_res = true;
                        break;
                    }
                }
                if found_res { i = e + 1; continue; }
                if vn == "NODE_IP" || vn == "HOST_IP" { out.append(node_ip); i = e + 1; continue; }
                if vn == "POD_NAMESPACE" { out.append(pod.ns[..]); i = e + 1; continue; }
                if vn == "POD_NAME" { out.append(pod.name[..]); i = e + 1; continue; }
                if vn == "POD_IP" { out.append(pod.pod_ip[..]); i = e + 1; continue; }
                if vn == "NODE_NAME" { out.append(pod.node_name[..]); i = e + 1; continue; }
                let ev_n = if env { json::member(env, vn) } else { null };
                if ev_n {
                    let ev_s, eok = json::as_string(ev_n);
                    if eok { out.append(ev_s); i = e + 1; continue; }
                }
                let cv_n = if config { json::member(config, vn) } else { null };
                if cv_n {
                    let cv_s, cok = json::as_string(cv_n);
                    if cok { out.append(cv_s); i = e + 1; continue; }
                }
                let sv_n = if secrets { json::member(secrets, vn) } else { null };
                if sv_n {
                    let sv_s, sok = json::as_string(sv_n);
                    if sok { out.append(sv_s); i = e + 1; continue; }
                }
            }
        }
        out.push(s[i]);
        i += 1;
    }
}

fn argv(msg: u8[>..]&, field: u32, raw: const u8[:], pod: const workload_ctx::PodAggregate&, node_ip: const u8[:],
        env: json::Node? = null, config: json::Node? = null, secrets: json::Node? = null) -> bool {
    if raw.len == 0 { return true; }
    if raw[0] != '[' { return false; }
    var reader = json::reader(raw); var tmp: u8[>..] = [];
    json::each_element(reader) {
        tmp.clear();
        let s = json::read_string(reader,tmp);
        if contains(s,0) { return false; }
        var exp: u8[>..] = [];
        expand_env_str(s, pod, node_ip, env, config, secrets, exp);
        krun_cri::pb_write_submsg_always(msg,field,exp[..]);
    }
    return json::finish(reader);
}

fn lookup_json_str(raw: const u8[:], key: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if raw.len < 2 || key.len == 0 { return false; }
    var ns: json::Node[>..] = []; var bs: u8[>..] = [];
    let root, err = json::parse(raw, ns, bs);
    if err.len > 0 || !root { return false; }
    let v, ok = json::as_string(json::member(root, key));
    if !ok { return false; }
    out.append(v);
    return true;
}

fn parse_qty_millis(raw: const u8[:], is_cpu: bool) -> i64 {
    return pod_wire::quantity(raw, is_cpu);
}

fn resolve_resource_field(pod: const workload_ctx::PodAggregate&, res_name: const u8[:], div_str: const u8[:], out: u8[>..]&) {
    out.clear();
    let is_cpu = res_name == "limits.cpu" || res_name == "requests.cpu";
    let is_lim = starts_with(res_name, "limits.");
    let key: const u8[:] = if is_cpu { "cpu" } else if ends_with(res_name, "memory") { "memory" } else { "ephemeral-storage" };
    var raw_val: u8[>..] = [];
    if pod.extra.len >= 2 {
        var ns: json::Node[>..] = []; var bs: u8[>..] = [];
        let ex, err = json::parse(pod.extra[..], ns, bs);
        if err.len == 0 && ex {
            let res = json::member(ex, "resources");
            let sec = json::member(res, if is_lim { "limits" } else { "requests" });
            let rv = pod_wire::field(sec, key);
            if rv.len > 0 { raw_val.append(rv); }
            else if !is_lim {
                let lrv = pod_wire::field(json::member(res, "limits"), key);
                if lrv.len > 0 { raw_val.append(lrv); }
            }
        }
    }
    if is_cpu {
        let millis = if raw_val.len > 0 { parse_qty_millis(raw_val[..], true) } else { 1000 };
        let div_m = if div_str.len > 0 { parse_qty_millis(div_str, true) } else { 1000 };
        let d = if div_m > 0 { div_m } else { 1000 };
        let q = (millis + d - 1) / d;
        format(out, q);
        return;
    }
    let bytes = if raw_val.len > 0 { parse_qty_millis(raw_val[..], false) } else { 1073741824 };
    let div_b = if div_str.len > 0 { parse_qty_millis(div_str, false) } else { 1 };
    let d = if div_b > 0 { div_b } else { 1 };
    let q = (bytes + d - 1) / d;
    format(out, q);
}

fn environment(msg: u8[>..]&, root: json::Node?, pod: const workload_ctx::PodAggregate&,
               downward: bool, node_ip: const u8[:], overrides: json::Node?, explicit: json::Node?) -> bool {
    if !root { return false; }
    match root.val { Obj => {}, _ => { return false; }, }
    var rk: u8[..127][>..] = [];
    var rv: u8[..255][>..] = [];
    var item .= root.first;
    while item {
        let key = item.key;
        if !downward && (json::member(overrides,key) || json::member(explicit,key)) { item .= item.next; continue; }
        let value, literal = json::as_string(item);
        if key.len == 0 || contains(key,0) || contains(key,'=') || contains(value,0) { return false; }
        if literal {
            var exp_v: u8[>..] = [];
            expand_env_str(value, pod, node_ip, root, if downward { overrides } else { null }, if downward { explicit } else { null }, exp_v, rk[..], rv[..]);
            krun_cri::pb_write_kv_entry(msg,6,key,exp_v[..]);
            if rk.len < 64 { rk.push(kboot_ddd::clip(key, 127)); rv.push(kboot_ddd::clip(exp_v[..], 255)); }
        } else {
            if !downward { return false; }
            let path = pod_wire::field(item,"fieldPath");
            let rref = json::member(item,"resourceFieldRef");
            let cmref = json::member(item,"configMapKeyRef");
            let secref = json::member(item,"secretKeyRef");
            if path.len > 0 {
                var dyn: u8[>..] = [];
                if path == "metadata.name" { dyn.append(pod.name[..]); }
                else if path == "metadata.namespace" { dyn.append(pod.ns[..]); }
                else if path == "metadata.uid" { dyn.append(pod.meta.id[..]); }
                else if path == "status.hostIP" || path == "status.hostIPs" { dyn.append(node_ip); }
                else if path == "status.podIP" || path == "status.podIPs" { dyn.append(pod.pod_ip[..]); }
                else if path == "spec.nodeName" { dyn.append(pod.node_name[..]); }
                else if path == "spec.serviceAccountName" {
                    if !lookup_json_str(pod.extra[..], "serviceAccountName", dyn) || dyn.len == 0 {
                        dyn.clear(); dyn.append("default");
                    }
                } else if starts_with(path, "metadata.labels['") && ends_with(path, "']") && path.len > 19 {
                    let _ = lookup_json_str(pod.labels_json[..], path[17..path.len - 2], dyn);
                } else if starts_with(path, "metadata.annotations['") && ends_with(path, "']") && path.len > 24 {
                    let _ = lookup_json_str(pod.annotations_json[..], path[22..path.len - 2], dyn);
                } else {
                    return false;
                }
                krun_cri::pb_write_kv_entry(msg,6,key,dyn[..]);
                if rk.len < 64 { rk.push(kboot_ddd::clip(key, 127)); rv.push(kboot_ddd::clip(dyn[..], 255)); }
            } else if rref {
                var rval: u8[>..] = [];
                resolve_resource_field(pod, pod_wire::field(rref, "resource"), pod_wire::field(rref, "divisor"), rval);
                krun_cri::pb_write_kv_entry(msg,6,key,rval[..]);
                if rk.len < 64 { rk.push(kboot_ddd::clip(key, 127)); rv.push(kboot_ddd::clip(rval[..], 255)); }
            } else if cmref || secref {
                // When downward==true, `overrides` carries resolved configMap map and `explicit` carries resolved secret map.
                let src_map = if cmref { overrides } else { explicit };
                let cv, cok = json::as_string(json::member(src_map, key));
                if cok {
                    krun_cri::pb_write_kv_entry(msg,6,key,cv);
                    if rk.len < 64 { rk.push(kboot_ddd::clip(key, 127)); rv.push(kboot_ddd::clip(cv, 255)); }
                }
            } else {
                return false;
            }
        }
        item .= item.next;
    }
    return true;
}

fn container_config(pod: const workload_ctx::PodAggregate&, cm: const u8[:], secret: const u8[:],
                    bind: const u8[:], node_ip: const u8[:], msg: u8[>..]&, readonly: bool = false,
                    sa_dir: const u8[:] = "") -> bool {
    if !workload_ctx::image_ref_valid(pod.image[..]) { return false; }
    var meta: u8[>..] = []; var image: u8[>..] = [];
    krun_cri::pb_write_string_field(meta,1,pod.name[..]);
    krun_cri::pb_write_string_field(image,1,pod.image[..]);
    krun_cri::pb_write_submsg_always(msg,1,meta[..]);
    krun_cri::pb_write_submsg_always(msg,2,image[..]);
    // Send a single value per key. Guest libc implementations differ on duplicate keys.
    var cn: json::Node[>..] = []; var cb: u8[>..] = [];
    var sn: json::Node[>..] = []; var sb: u8[>..] = [];
    var en: json::Node[>..] = []; var eb: u8[>..] = [];
    let config, ce = json::parse(if cm.len > 0 { cm } else { "{}" },cn,cb);
    let secrets, se = json::parse(if secret.len > 0 { secret } else { "{}" },sn,sb);
    let env, ee = json::parse(if pod.env_json.len > 0 { pod.env_json[..] } else { "{}" },en,eb);
    if ce.len > 0 || se.len > 0 || ee.len > 0 ||
       !argv(msg,3,pod.command[..],pod,node_ip,env,config,secrets) || !argv(msg,4,pod.args[..],pod,node_ip,env,config,secrets) ||
       !environment(msg,config,pod,false,node_ip,secrets,env) ||
       !environment(msg,secrets,pod,false,node_ip,null,env) ||
       !environment(msg,env,pod,true,node_ip,config,secrets) { return false; }
    if !json::member(config,"KUBERNETES_SERVICE_HOST") && !json::member(secrets,"KUBERNETES_SERVICE_HOST") && !json::member(env,"KUBERNETES_SERVICE_HOST") {
        krun_cri::pb_write_kv_entry(msg,6,"KUBERNETES_SERVICE_HOST","10.43.0.1");
    }
    if !json::member(config,"KUBERNETES_SERVICE_PORT") && !json::member(secrets,"KUBERNETES_SERVICE_PORT") && !json::member(env,"KUBERNETES_SERVICE_PORT") {
        krun_cri::pb_write_kv_entry(msg,6,"KUBERNETES_SERVICE_PORT","443");
    }
    if !json::member(config,"KUBERNETES_SERVICE_PORT_HTTPS") && !json::member(secrets,"KUBERNETES_SERVICE_PORT_HTTPS") && !json::member(env,"KUBERNETES_SERVICE_PORT_HTTPS") {
        krun_cri::pb_write_kv_entry(msg,6,"KUBERNETES_SERVICE_PORT_HTTPS","443");
    }
    if !json::member(config,"KUBERNETES_PORT") && !json::member(secrets,"KUBERNETES_PORT") && !json::member(env,"KUBERNETES_PORT") {
        krun_cri::pb_write_kv_entry(msg,6,"KUBERNETES_PORT","tcp://10.43.0.1:443");
    }
    if starts_with(bind, "multi:") {
        var mp: i64 = 6;
        while mp < bind.len {
            var me = mp;
            while me < bind.len && bind[me] != '\n' { me += 1; }
            let line = bind[mp..me];
            mp = me + 1;
            if line.len == 0 { continue; }
            var t1: i64 = -1; var t2: i64 = -1; var t3: i64 = -1; var extra_tab = false;
            for ti in line.len {
                if line[ti] == '\t' {
                    if t1 < 0 { t1 = ti; }
                    else if t2 < 0 { t2 = ti; }
                    else if t3 < 0 { t3 = ti; }
                    else { extra_tab = true; break; }
                }
            }
            if extra_tab || t1 <= 0 || t2 <= t1 + 1 || t3 <= t2 + 1 || t3 + 2 != line.len { return false; }
            let target_c = line[..t1];
            let dst_p = line[t1 + 1..t2];
            let src_p = line[t2 + 1..t3];
            let ro_c = line[t3 + 1];
            if (ro_c != '0' && ro_c != '1') ||
               !workload_ctx::mount_field_safe(target_c) ||
               !workload_ctx::mount_field_safe(dst_p) ||
               !workload_ctx::mount_field_safe(src_p) {
                return false;
            }
            if target_c == "*" || target_c == pod.container_name[..] {
                var mount: u8[>..] = [];
                krun_cri::pb_write_string_field(mount, 1, dst_p);
                krun_cri::pb_write_string_field(mount, 2, src_p);
                if readonly || ro_c == '1' {
                    krun_cri::pb_write_bool_field(mount, 3, true);
                }
                krun_cri::pb_write_submsg_always(msg, 7, mount[..]);
            }
        }
    } else if bind.len > 0 && pod.mount_path.len > 0 {
        var mount: u8[>..] = [];
        krun_cri::pb_write_string_field(mount,1,pod.mount_path[..]);
        krun_cri::pb_write_string_field(mount,2,bind);
        if readonly || (pod.extra.len > 0 && pod.pvc_name.len == 0 && find(pod.extra[..], "\"emptyDir\"") < 0 && find(pod.extra[..], "\"hostPath\"") < 0) {
            krun_cri::pb_write_bool_field(mount,3,true);
        }
        krun_cri::pb_write_submsg_always(msg,7,mount[..]);
    }
    if sa_dir.len > 0 {
        var sa_mount: u8[>..] = [];
        krun_cri::pb_write_string_field(sa_mount,1,"/var/run/secrets/kubernetes.io/serviceaccount");
        krun_cri::pb_write_string_field(sa_mount,2,sa_dir);
        krun_cri::pb_write_bool_field(sa_mount,3,true);
        krun_cri::pb_write_submsg_always(msg,7,sa_mount[..]);
    }
    let security = pod.security;
    if !workload_ctx::spec_pod_security("privileged",security).satisfied { return false; }
    var sc: u8[>..] = []; var linux_config: u8[>..] = [];
    let memory = pod_wire::memory_limit(pod.extra[..]);
    if memory < 0 { return false; }
    var cpu_lim_m: i64 = 0;
    var cpu_req_m: i64 = 0;
    if pod.extra.len > 2 && find(pod.extra[..], "\"resources\"") >= 0 {
        var rn_c: json::Node[>..] = []; var rb_c: u8[>..] = [];
        let rr_c, re_c = json::parse(pod.extra[..], rn_c, rb_c);
        if re_c.len == 0 && rr_c {
            let res_c = json::member(rr_c, "resources");
            let lcpu = pod_wire::field(json::member(res_c, "limits"), "cpu");
            let rcpu = pod_wire::field(json::member(res_c, "requests"), "cpu");
            if lcpu.len > 0 { cpu_lim_m = parse_qty_millis(lcpu, true); }
            if rcpu.len > 0 { cpu_req_m = parse_qty_millis(rcpu, true); }
        }
    }
    if memory > 0 || cpu_lim_m > 0 || cpu_req_m > 0 {
        var resources: u8[>..] = [];
        if cpu_lim_m > 0 {
            krun_cri::pb_write_int64_field(resources, 1, 100000);
            krun_cri::pb_write_int64_field(resources, 2, cpu_lim_m * 100);
        }
        let eff_req_m: i64 = if cpu_req_m > 0 { cpu_req_m } else if cpu_lim_m > 0 { cpu_lim_m } else { 0 };
        if eff_req_m > 0 {
            let shares: i64 = (eff_req_m * 1024) / 1000;
            krun_cri::pb_write_int64_field(resources, 3, if shares < 2 { 2 } else { shares });
        }
        if memory > 0 {
            krun_cri::pb_write_int64_field(resources, 4, memory);
        }
        krun_cri::pb_write_submsg_always(linux_config, 1, resources[..]);
    }
    if security.uid >= 0 {
        var uid: u8[>..] = [];
        krun_cri::pb_write_int64_field(uid,1,security.uid);
        krun_cri::pb_write_submsg_always(sc,5,uid[..]);
    }
    if security.gid >= 0 {
        var gid: u8[>..] = [];
        krun_cri::pb_write_int64_field(gid,1,security.gid);
        krun_cri::pb_write_submsg_always(sc,12,gid[..]);
    }
    krun_cri::pb_write_bool_field(sc,7,security.read_only_root_fs);
    krun_cri::pb_write_bool_field(sc,11,true);
    krun_cri::pb_write_submsg_always(linux_config,2,sc[..]);
    krun_cri::pb_write_submsg_always(msg,15,linux_config[..]);
    labels(msg,9,pod);
    krun_cri::pb_write_kv_entry(msg,9,"k3s.io/container",if pod.container_name.len > 0 { pod.container_name[..] } else { "main" });
    var eh: u8[>..] = [];
    if pod.extra.len > 2 {
        var hn: json::Node[>..] = []; var hb: u8[>..] = [];
        let hr, he = json::parse(pod.extra[..], hn, hb);
        if he.len == 0 && hr {
            let ha = json::member(hr, "hostAliases");
            if ha && ha.first {
                var it .= ha.first;
                while it {
                    let ip = pod_wire::field(it, "ip");
                    let hns = json::member(it, "hostnames");
                    if ip.len > 0 && hns && hns.first {
                        var hs: u8[>..] = [];
                        var hn_i .= hns.first;
                        while hn_i {
                            let hs_s, hok = json::as_string(hn_i);
                            if hok && hs_s.len > 0 {
                                if hs.len > 0 { hs.push(' '); }
                                hs.append(hs_s);
                            }
                            hn_i .= hn_i.next;
                        }
                        if hs.len > 0 {
                            if eh.len > 0 { eh.push(';'); }
                            eh.append(hs[..]); eh.push(':'); eh.append(ip);
                        }
                    }
                    it .= it.next;
                }
            }
            let h_s = pod_wire::field(hr, "hostname");
            let sub_s = pod_wire::field(hr, "subdomain");
            if (sub_s.len > 0 || h_s.len > 0) && pod.pod_ip.len > 0 {
                let eff_h: const u8[:] = if h_s.len > 0 { h_s } else { pod.name[..] };
                if eh.len > 0 { eh.push(';'); }
                if sub_s.len > 0 {
                    format(eh, eff_h, ".", sub_s, ".", pod.ns[..], ".svc.cluster.local ", eff_h, ":", pod.pod_ip[..]);
                } else {
                    format(eh, eff_h, ":", pod.pod_ip[..]);
                }
            }
        }
    }
    if eh.len > 0 {
        krun_cri::pb_write_kv_entry(msg, 10, "krun.io/extra-hosts", eh[..]);
    }
    if pod.extra.len > 2 && find(pod.extra[..], "\"hostNetwork\":true") >= 0 {
        krun_cri::pb_write_kv_entry(msg, 10, "krun.io/host-network", "true");
    }
    if pod.extra.len > 2 && find(pod.extra[..], "\"terminationMessagePath\"") >= 0 {
        var tn: json::Node[>..] = []; var tb: u8[>..] = [];
        let tr, te = json::parse(pod.extra[..], tn, tb);
        if te.len == 0 && tr {
            let tmp = pod_wire::field(tr, "terminationMessagePath");
            if tmp.len > 1 && tmp[0] == '/' && find(tmp, "..") < 0 {
                krun_cri::pb_write_kv_entry(msg, 10, "krun.io/termination-message-path", tmp);
            }
        }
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
    if !read_file(str(cdir[..], "/upper", tmpath)[..], tmb) || tmb.len == 0 {
        tmb.clear();
        let _ = read_file(str(cdir[..], "/rootfs", tmpath)[..], tmb);
    }
    if tmb.len > 0 {
        let tmax = if tmb.len > 250 { 250 } else { tmb.len };
        out.append(tmb[..tmax]);
    }
}

fn host_ipv4_ok(s: const u8[:]) -> bool {
    if s.len < 7 || s.len > 15 { return false; }
    var dots: i64 = 0; var val: i64 = 0; var digs: i64 = 0;
    for i in s.len {
        let c = s[i];
        if c == '.' {
            if digs == 0 || val > 255 { return false; }
            dots += 1; val = 0; digs = 0;
        } else if c >= '0' && c <= '9' {
            val = val * 10 + (c - '0'); digs += 1;
            if digs > 3 || val > 255 { return false; }
        } else { return false; }
    }
    return dots == 3 && digs > 0 && val <= 255;
}

// Default delegates upstream resolver selection to host /etc/resolv.conf.
// Injecting ClusterFirst here would make a DNS server forward queries back to itself.
fn sandbox_dns(pod: const workload_ctx::PodAggregate&, msg: u8[>..]&, cluster_dns: const u8[:] = "10.43.0.10") {
    if pod.extra.len > 0 {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let spec, err = json::parse(pod.extra[..],nodes,buf);
        if err.len == 0 && spec {
            let pol = pod_wire::field(spec, "dnsPolicy");
            let dcfg = json::member(spec, "dnsConfig");
            if pol == "None" || dcfg {
                var dns: u8[>..] = [];
                if pol != "None" {
                    krun_cri::pb_write_string_field(dns,1,if cluster_dns.len > 0 { cluster_dns } else { "10.43.0.10" });
                    krun_cri::pb_write_string_field(dns,2,str(pod.ns[..],".svc.cluster.local"));
                    krun_cri::pb_write_string_field(dns,2,"svc.cluster.local");
                    krun_cri::pb_write_string_field(dns,2,"cluster.local");
                }
                if dcfg {
                    let nss = json::member(dcfg, "nameservers");
                    if nss {
                        var ns_it .= nss.first;
                        while ns_it {
                            let s, ok = json::as_string(ns_it);
                            if ok && s.len > 0 { krun_cri::pb_write_string_field(dns, 1, s); }
                            ns_it .= ns_it.next;
                        }
                    }
                    let srs = json::member(dcfg, "searches");
                    if srs {
                        var sr_it .= srs.first;
                        while sr_it {
                            let s, ok = json::as_string(sr_it);
                            if ok && s.len > 0 { krun_cri::pb_write_string_field(dns, 2, s); }
                            sr_it .= sr_it.next;
                        }
                    }
                    let opts = json::member(dcfg, "options");
                    if opts {
                        var op_it .= opts.first;
                        while op_it {
                            let onm = pod_wire::field(op_it, "name");
                            let oval = pod_wire::field(op_it, "value");
                            if onm.len > 0 {
                                if oval.len > 0 { krun_cri::pb_write_string_field(dns, 3, str(onm, ":", oval)[..]); }
                                else { krun_cri::pb_write_string_field(dns, 3, onm); }
                            }
                            op_it .= op_it.next;
                        }
                    }
                }
                krun_cri::pb_write_submsg_always(msg,4,dns[..]);
                return;
            }
        }
        if err.len == 0 && pod_wire::field(spec,"dnsPolicy") == "Default" {
            var dns: u8[>..] = [];
            var added: i64 = 0;
            var raw: u8[>..] = [];
            if os::read_file("/etc/resolv.conf", raw) {
                var pos: i64 = 0;
                while pos < raw.len && added < 3 {
                    var end = pos;
                    while end < raw.len && raw[end] != '\n' { end += 1; }
                    let line = trim(raw[pos..end]);
                    if starts_with(line, "nameserver ") || starts_with(line, "nameserver\t") {
                        let ns = trim(line[10..]);
                        var sp: i64 = 0;
                        while sp < ns.len && ns[sp] != ' ' && ns[sp] != '\t' && ns[sp] != '#' { sp += 1; }
                        let ip = ns[..sp];
                        if host_ipv4_ok(ip) && !starts_with(ip, "127.") {
                            krun_cri::pb_write_string_field(dns, 1, ip);
                            added += 1;
                        }
                    }
                    pos = end + 1;
                }
            }
            if added == 0 { krun_cri::pb_write_string_field(dns, 1, "1.1.1.1"); }
            krun_cri::pb_write_submsg_always(msg, 4, dns[..]);
            return;
        }
    }
    var dns: u8[>..] = [];
    krun_cri::pb_write_string_field(dns,1,if cluster_dns.len > 0 { cluster_dns } else { "10.43.0.10" });
    krun_cri::pb_write_string_field(dns,2,str(pod.ns[..],".svc.cluster.local"));
    krun_cri::pb_write_string_field(dns,2,"svc.cluster.local");
    krun_cri::pb_write_string_field(dns,2,"cluster.local");
    krun_cri::pb_write_string_field(dns,3,"ndots:5");
    krun_cri::pb_write_submsg_always(msg,4,dns[..]);
}

fn sandbox_config(pod: const workload_ctx::PodAggregate&, msg: u8[>..]&, cluster_dns: const u8[:] = "10.43.0.10") {
    var meta: u8[>..] = [];
    krun_cri::pb_write_string_field(meta,1,pod.name[..]);
    krun_cri::pb_write_string_field(meta,2,pod.meta.id[..]);
    krun_cri::pb_write_string_field(meta,3,pod.ns[..]);
    krun_cri::pb_write_submsg_always(msg,1,meta[..]);
    var custom_hn: u8[>..] = [];
    if pod.extra.len > 2 && find(pod.extra[..], "\"hostname\"") >= 0 {
        let _ = lookup_json_str(pod.extra[..], "hostname", custom_hn);
    }
    let hn_src: const u8[:] = if custom_hn.len > 0 { custom_hn[..] } else { pod.name[..] };
    var hlen: i64 = if hn_src.len > 63 { 63 } else { hn_src.len };
    while hlen > 1 && (hn_src[hlen - 1] == '-' || hn_src[hlen - 1] == '.') { hlen -= 1; }
    krun_cri::pb_write_string_field(msg,2,hn_src[..hlen]);
    sandbox_dns(pod,msg,cluster_dns);
    var emitted_port = false;
    if pod.extra.len > 2 && find(pod.extra[..], "\"ports\"") >= 0 {
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let pr, pe = json::parse(pod.extra[..], pn, pb);
        if pe.len == 0 && pr {
            let ports_n = json::member(pr, "ports");
            if ports_n && ports_n.first {
                var pi .= ports_n.first;
                while pi {
                    let cp_v, cpok = json::as_i64(json::member(pi, "containerPort"));
                    let hp_v, hpok = json::as_i64(json::member(pi, "hostPort"));
                    if cpok && cp_v > 0 && hpok && hp_v > 0 {
                        let proto_s = pod_wire::field(pi, "protocol");
                        let hip_s = pod_wire::field(pi, "hostIP");
                        let proto_i: i64 = if proto_s == "UDP" { 1 } else if proto_s == "SCTP" { 2 } else { 0 };
                        var port: u8[>..] = [];
                        if proto_i > 0 { krun_cri::pb_write_int64_field(port, 1, proto_i); }
                        krun_cri::pb_write_int64_field(port, 2, cp_v);
                        krun_cri::pb_write_int64_field(port, 3, hp_v);
                        if hip_s.len > 0 { krun_cri::pb_write_string_field(port, 4, hip_s); }
                        krun_cri::pb_write_submsg_always(msg, 5, port[..]);
                        emitted_port = true;
                    }
                    pi .= pi.next;
                }
            }
            // Emit hostPorts declared on sidecars and initContainers (native sidecars) as well.
            let sub_lists = ["sidecars", "initContainers"];
            for lk in sub_lists {
                let slist = json::member(pr, lk);
                if !slist { continue; }
                var sci .= slist.first;
                while sci {
                    let spn = json::member(sci, "ports");
                    if spn && spn.first {
                        var pi .= spn.first;
                        while pi {
                            let cp_v, cpok = json::as_i64(json::member(pi, "containerPort"));
                            let hp_v, hpok = json::as_i64(json::member(pi, "hostPort"));
                            if cpok && cp_v > 0 && hpok && hp_v > 0 {
                                let proto_s = pod_wire::field(pi, "protocol");
                                let hip_s = pod_wire::field(pi, "hostIP");
                                let proto_i: i64 = if proto_s == "UDP" { 1 } else if proto_s == "SCTP" { 2 } else { 0 };
                                var port: u8[>..] = [];
                                if proto_i > 0 { krun_cri::pb_write_int64_field(port, 1, proto_i); }
                                krun_cri::pb_write_int64_field(port, 2, cp_v);
                                krun_cri::pb_write_int64_field(port, 3, hp_v);
                                if hip_s.len > 0 { krun_cri::pb_write_string_field(port, 4, hip_s); }
                                krun_cri::pb_write_submsg_always(msg, 5, port[..]);
                                emitted_port = true;
                            }
                            pi .= pi.next;
                        }
                    }
                    sci .= sci.next;
                }
            }
        }
    }
    if !emitted_port && pod.host_port > 0 && pod.container_port > 0 {
        var port: u8[>..] = [];
        krun_cri::pb_write_int64_field(port,2,pod.container_port);
        krun_cri::pb_write_int64_field(port,3,pod.host_port);
        krun_cri::pb_write_submsg_always(msg,5,port[..]);
    }
    labels(msg,6,pod);
}

// Only a managed krun has the private publication extension. The same
// acknowledgement can be replayed if the caller lost the response.
fn publish_host_ports(rt: const RuntimeClient&, pod: const workload_ctx::PodAggregate&,
                      st: const runtime_ctx::ContainerState&) -> bool {
    let assigned = pod.meta.id.len > 0 && pod.meta.id[..] == st.uid[..] &&
        pod.runtime_container_id.len > 0 && pod.runtime_container_id[..] == st.id[..] &&
        pod.node_uid.len > 0 && pod.pod_ip.len > 0 && pod.pod_ip[..] == st.ip_address[..];
    if !workload_ctx::allow_host_ports(rt.private_kubelet,assigned,
        pod.phase[..] == "Running" && st.running,pod.deletion_timestamp_ms,st.sandbox_id.len) { return false; }
    var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
    krun_cri::pb_write_string_field(req,1,st.sandbox_id[..]);
    krun_cri::pb_write_string_field(req,2,st.id[..]);
    krun_cri::pb_write_string_field(req,3,pod.meta.id[..]);
    return krun_client::call(rt.socket_path[..],"/krun.v1.PortService/Publish",req[..],
                             resp,err,rt.timeout_ms,true) == 0;
}

fn stop_container(rt: const RuntimeClient&, cid: const u8[:], grace_sec: i64) -> bool {
    if cid.len == 0 { return true; }
    let eff_grace = workload_ctx::effective_grace_period_sec(grace_sec, -1);
    var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
    krun_cri::pb_write_string_field(req, 1, cid);
    if eff_grace > 0 {
        krun_cri::pb_write_int64_field(req, 2, eff_grace);
    }
    let rpc_to: i32 = if eff_grace > 0 {
        let ms = (eff_grace + 5) * 1000;
        if ms > 3610000 { 3610000 } else { ms as! i32 }
    } else {
        rt.timeout_ms
    };
    let code = krun_client::call(rt.socket_path[..], "/runtime.v1.RuntimeService/StopContainer",
                                 req[..], resp, err, rpc_to, true);
    return code == 0 || code == 5;
}

fn remove_sandbox(rt: const RuntimeClient&, sid: const u8[:]) -> bool {
    if sid.len == 0 { return false; }
    var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
    krun_cri::pb_write_string_field(req,1,sid);
    let methods = ["StopPodSandbox","RemovePodSandbox"];
    for method in methods {
        let code = rpc(rt,method,req[..],resp,err);
        if code != 0 && code != 5 { return false; }
    }
    return rpc(rt,"PodSandboxStatus",req[..],resp,err) == 5;
}

// Verify the runtime-reported image ID before admitting a pinned batch.
fn local_image_matches(rt: const RuntimeClient&, digest: const u8[:]) -> bool {
    var spec: u8[>..]=[];
    var req: u8[>..]=[];
    var resp: u8[>..]=[];
    var err: u8[>..]=[];
    var image: u8[>..]=[];
    var id: u8[>..]=[];
    krun_cri::pb_write_string_field(spec,1,digest);
    krun_cri::pb_write_submsg_always(req,1,spec[..]);
    return rpc(rt,"ImageStatus",req[..],resp,err)==0 && value(resp[..],1,image,true) &&
           value(image[..],1,id,true) && id[..]==digest;
}

// Persist an attempt before sending RunPodSandbox. After a crash, a
// matching container takes precedence over reclaiming its sandbox.
fn receipt_path(rt: const RuntimeClient&, node_uid: const u8[:], uid: const u8[:], path: u8[>..]&) {
    if rt.receipt_dir.len == 0 { return; }
    let key = str(node_uid.len,"-",node_uid,uid);
    let digest = kboot_auth::sha256(key[..]);
    var name: u8[>..] = [];
    kboot_auth::hex_encode(digest[..],name);
    format(path,rt.receipt_dir[..],"/.k3s-sandbox-",name[..]);
}

// Bind the receipt to its path so a damaged or misplaced UUID cannot look
// like a successful empty inventory.
fn encode_receipt(path: const u8[:], attempt: const u8[:], out: u8[>..]&) {
    let key = str(path,attempt);
    let digest = kboot_auth::sha256(key[..]);
    out.append(attempt);
    out.append(digest[..]);
}

fn recover_sandbox(rt: const RuntimeClient&, pod: const workload_ctx::PodAggregate&, path: const u8[:]) -> bool {
    if path.len == 0 || stat_kind(path,false) == 0 { return true; }
    var saved: u8[>..] = []; var expected: u8[>..] = [];
    if stat_kind(path,false) != 1 || stat_size(path,false) != 68 ||
       !read_file(path,saved) || saved.len != 68 { return false; }
    let attempt = saved[..36];
    encode_receipt(path,attempt,expected);
    if expected[..] != saved[..] { return false; }
    var ids: u8[..127][>..] = []; var uids: u8[..127][>..] = [];
    if !list_owned(rt,pod.node_name[..],pod.node_uid[..],ids,uids,attempt[..]) ||
       ids.len > 1 || (ids.len == 1 && (uids[0][..] != pod.meta.id[..] || !remove_sandbox(rt,ids[0][..]))) {
        return false;
    }
    return delete_file(path);
}

// Coordinate creation and cleanup across processes sharing a data directory.
// Closing this separate database (including process exit) releases the lock.
// No control-plane transaction spans a CRI call.
fn lock_receipts(rt: const RuntimeClient&, start_lock: kboot_orm::Db&) -> bool {
    if !make_dir_all(rt.receipt_dir[..]) { return false; }
    let db, failure = kboot_orm::db_open_sqlite(str(rt.receipt_dir[..],"/.k3s-start.db"));
    start_lock = db;
    return !kboot_ddd::is_err(failure) &&
        !kboot_ddd::is_err(kboot_orm::db_exec(start_lock,"PRAGMA busy_timeout=0; BEGIN IMMEDIATE"));
}

fn ensure_image_local(rt: const RuntimeClient&, img_ref: const u8[:],
                      policy: const u8[:] = "IfNotPresent", refresh: bool = false,
                      pull_auth: const u8[:] = "") -> bool {
    if img_ref.len == 0 || (policy.len > 0 && policy != "Always" && policy != "Never" &&
                           policy != "IfNotPresent") { return false; }
    let always = policy == "Always";
    let never = policy == "Never";
    var image: u8[>..] = []; var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
    var present = false;
    if !refresh {
        krun_cri::pb_write_string_field(image, 1, img_ref);
        krun_cri::pb_write_submsg_always(req, 1, image[..]);
        if !always {
            if rpc(rt,"ImageStatus",req[..],resp,err) != 0 { return false; }
            present = value(resp[..],1,image,true);
            if !present && resp.len > 0 { return false; }
        }
    }
    if !workload_ctx::pull_volume_image(refresh,always,never,present) { return refresh || present; }
    var pull_req: u8[>..] = [];
    if req.len == 0 {
        krun_cri::pb_write_string_field(image, 1, img_ref);
        krun_cri::pb_write_submsg_always(req, 1, image[..]);
    }
    pull_req.append(req[..]);
    if pull_auth.len > 0 { krun_cri::pb_write_submsg_always(pull_req, 2, pull_auth); }
    resp.clear(); err.clear();
    if rpc(rt,"PullImage",pull_req[..],resp,err) != 0 || !value(resp[..],1,image,true) { return false; }
    resp.clear(); err.clear();
    return rpc(rt,"ImageStatus",req[..],resp,err) == 0 && value(resp[..],1,image,true);
}

fn eval_sub_startup_probe(rt: const RuntimeClient&, cid: const u8[:], pod: const workload_ctx::PodAggregate&,
                          sc: json::Node?, probe: json::Node?) -> bool {
    guard probe else { return true; }
    let ex_p = json::member(probe, "exec");
    if ex_p {
        let cmd_n = json::member(ex_p, "command");
        if !cmd_n || !cmd_n.first { return false; }
        var cmd_j: u8[>..] = [];
        pod_wire::append_raw_json(cmd_n, cmd_j, 0);
        if cmd_j.len < 2 || cmd_j[0] != '[' { return false; }
        var ob: u8[>..] = []; var eb: u8[>..] = []; var ec: i64 = 1;
        let lerr = exec_container_argv(rt, cid, pod.meta.id[..], pod.node_name[..], cmd_j[..], ob, eb, ec, pod.node_uid[..]);
        return !kboot_ddd::is_err(lerr) && ec == 0;
    }
    let ts = json::member(probe, "tcpSocket");
    let hg = json::member(probe, "httpGet");
    let pnode = if ts { json::member(ts, "port") } else if hg { json::member(hg, "port") } else { null };
    var port: i64 = 0;
    if pnode {
        let pv, pok = json::as_i64(pnode);
        if pok && pv >= 1 && pv <= 65535 { port = pv; }
        else {
            let pnm, sok = json::as_string(pnode);
            let cports = if sok && pnm.len > 0 && sc { json::member(sc, "ports") } else { null };
            if cports {
                var pi .= cports.first;
                while pi {
                    if pod_wire::field(pi, "name") == pnm {
                        let cp, cpok = json::as_i64(json::member(pi, "containerPort"));
                        if cpok && cp >= 1 && cp <= 65535 { port = cp; break; }
                    }
                    pi .= pi.next;
                }
            }
        }
    }
    if port < 1 || port > 65535 { return false; }
    let fd = dial_pod_tcp(rt, cid, pod.meta.id[..], pod.node_name[..], pod.pod_ip[..], port as! i32, pod.node_uid[..]);
    if fd <= 0 { return false; }
    defer net::close(fd);
    if ts { return true; }
    if hg {
        let raw_path = pod_wire::field(hg, "path");
        let path: const u8[:] = if raw_path.len > 0 { raw_path } else { "/" };
        let to_s, to_ok = json::as_i64(json::member(probe, "timeoutSeconds"));
        let to_ms: i32 = if to_ok && to_s > 0 && to_s <= 60 { (to_s * 1000) as! i32 } else { 1500 };
        let _ = net::set_timeout(fd, to_ms, to_ms);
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

fn run_sub_container(rt: const RuntimeClient&, sid: const u8[:], sandbox: const u8[:],
                     base_pod: const workload_ctx::PodAggregate&, sc: json::Node?,
                     cm: const u8[:], secret: const u8[:], bind: const u8[:], node_ip: const u8[:],
                     readonly: bool, sa_dir: const u8[:], wait_exit: bool, exit_code_out: i64&,
                     pull_auth: const u8[:] = "") -> bool {
    exit_code_out = -1;
    guard sc else { return false; }
    let img = pod_wire::field(sc, "image");
    let nm = pod_wire::field(sc, "name");
    let ipp_raw = pod_wire::field(sc, "imagePullPolicy");
    let ipp: const u8[:] = if ipp_raw.len > 0 { ipp_raw } else { "IfNotPresent" };
    if img.len == 0 || !ensure_image_local(rt, img, ipp, false, pull_auth) { return false; }
    var cmd: u8[>..] = []; var args: u8[>..] = []; var env: u8[>..] = [];
    if !pod_wire::serialize_str_array(json::member(sc, "command"), cmd) { return false; }
    if !pod_wire::serialize_str_array(json::member(sc, "args"), args) { return false; }
    if !pod_wire::extract_env_array(json::member(sc, "env"), env) { return false; }
    var sub = base_pod;
    sub.container_name = kboot_ddd::clip(if nm.len > 0 { nm } else { "sidecar" }, 63);
    sub.image = kboot_ddd::clip(img, 255);
    sub.command = kboot_ddd::clip(cmd[..], 4095);
    sub.args = kboot_ddd::clip(args[..], 4095);
    sub.env_json = kboot_ddd::clip(env[..], 1023);
    // Apply per-container securityContext (overlays Pod-level securityContext without leaking primary container settings).
    let sc_sec = json::member(sc, "securityContext");
    if sc_sec {
        if !pod_wire::read_context(sc_sec, false, sub.security) { return false; }
    }
    // Scope `sub.extra` resources + terminationMessagePath to THIS sub-container so cgroup limits match the container spec.
    {
        var sex: u8[>..] = [];
        sex.push('{');
        var sf = true;
        if base_pod.extra.len > 2 && base_pod.extra[0] == '{' {
            var bxn: json::Node[>..] = []; var bxb: u8[>..] = [];
            let bxr, bxe = json::parse(base_pod.extra[..], bxn, bxb);
            if bxe.len == 0 && bxr {
                var bf .= bxr.first;
                while bf {
                    if bf.key == "hostAliases" || bf.key == "hostname" || bf.key == "subdomain" ||
                       bf.key == "hostNetwork" || bf.key == "serviceAccountName" || bf.key == "dnsPolicy" {
                        if !sf { sex.push(','); } sf = false;
                        json::format_string(sex, bf.key); sex.push(':');
                        pod_wire::append_raw_json(bf, sex, 0);
                    }
                    bf .= bf.next;
                }
            }
        }
        let sc_res = json::member(sc, "resources");
        if sc_res && sc_res.first {
            if !sf { sex.push(','); } sf = false;
            sex.append("\"resources\":");
            pod_wire::append_raw_json(sc_res, sex, 0);
        }
        let sc_tm = pod_wire::field(sc, "terminationMessagePath");
        if sc_tm.len > 0 {
            if !sf { sex.push(','); } sf = false;
            sex.append("\"terminationMessagePath\":");
            json::format_string(sex, sc_tm);
        }
        sex.push('}');
        sub.extra = kboot_ddd::clip(sex[..], 65535);
    }
    if !wait_exit {
        let stdin_v, stdin_ok = json::as_bool(json::member(sc, "stdin"));
        if stdin_ok && stdin_v && sub.args.len == 0 &&
           (sub.command.len == 0 || sub.command[..] == "[\"sh\"]" || sub.command[..] == "[\"/bin/sh\"]" ||
            sub.command[..] == "[\"bash\"]" || sub.command[..] == "[\"/bin/bash\"]") {
            // Keep interactive stdin-backed sidecar/ephemeral shell alive instead of immediate /dev/null EOF.
            sub.command = "[\"/bin/sh\"]";
            sub.args = "[\"-c\",\"while true; do sleep 3600; done\"]";
        }
    }
    let vms = json::member(sc, "volumeMounts");
    if vms && vms.first {
        let mp = pod_wire::field(vms.first, "mountPath");
        let already_covered = sub.mount_path.len > 0 && starts_with(mp, sub.mount_path[..]) &&
                              (mp.len == sub.mount_path.len || mp[sub.mount_path.len] == '/');
        if mp.len > 0 && !already_covered { sub.mount_path = kboot_ddd::clip(mp, 127); }
    }
    var cfg: u8[>..] = [];
    if !container_config(sub, cm, secret, bind, node_ip, cfg, readonly, sa_dir) { return false; }
    krun_cri::pb_write_kv_entry(cfg, 9, "k3s.io/sandbox", sid);
    var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
    krun_cri::pb_write_string_field(req, 1, sid);
    krun_cri::pb_write_submsg_always(req, 2, cfg[..]);
    krun_cri::pb_write_submsg_always(req, 3, sandbox);
    if rpc(rt, "CreateContainer", req[..], resp, err) != 0 { return false; }
    var sc_cid: u8[>..] = [];
    if !value(resp[..], 1, sc_cid) || sc_cid.len == 0 { return false; }
    req.clear(); resp.clear(); err.clear();
    krun_cri::pb_write_string_field(req, 1, sc_cid[..]);
    if rpc(rt, "StartContainer", req[..], resp, err) != 0 { return false; }
    if !wait_exit {
        // Native sidecar (`initContainers[].restartPolicy: Always`) startupProbe gate:
        // block subsequent initContainers and main containers until startupProbe succeeds.
        let sp = json::member(sc, "startupProbe");
        if pod_wire::field(sc, "restartPolicy") == "Always" && sp {
            let id_s, id_ok = json::as_i64(json::member(sp, "initialDelaySeconds"));
            let delay_ms: i64 = if id_ok && id_s > 0 { id_s * 1000 } else { 0 };
            let ps_v, ps_ok = json::as_i64(json::member(sp, "periodSeconds"));
            let period_ms: i64 = if ps_ok && ps_v >= 1 { ps_v * 1000 } else { 500 };
            let ft_v, ft_ok = json::as_i64(json::member(sp, "failureThreshold"));
            let ft: i64 = if ft_ok && ft_v >= 1 { ft_v } else { 30 };
            let t0 = kboot_ddd::now_ms();
            if delay_ms > 0 { sleep_ms(if delay_ms > 60000 { 60000 } else { delay_ms }); }
            var fails: i64 = 0;
            while fails < ft {
                var st = runtime_ctx::ContainerState { .. };
                let ex, ierr = inspect_container(rt, sc_cid[..], base_pod.meta.id[..], base_pod.node_name[..], st, base_pod.node_uid[..]);
                if kboot_ddd::is_err(ierr) || !ex || (!st.running && st.status[..] == "exited") {
                    exit_code_out = if ex { st.exit_code } else { 1 };
                    return false;
                }
                if eval_sub_startup_probe(rt, sc_cid[..], sub, sc, sp) { return true; }
                fails += 1;
                if fails >= ft { break; }
                let _ = t0;
                sleep_ms(if period_ms > 10000 { 10000 } else { period_ms });
            }
            let _ = stop_container(rt, sc_cid[..], 1);
            return false;
        }
        return true;
    }
    // Wait for initContainer completion without an arbitrary 30s timeout; honor Pod activeDeadlineSeconds if configured.
    var deadline_ms: i64 = 0;
    if base_pod.extra.len > 2 && find(base_pod.extra[..], "\"activeDeadlineSeconds\"") >= 0 {
        var dn: json::Node[>..] = []; var dbuf: u8[>..] = [];
        let dr, de = json::parse(base_pod.extra[..], dn, dbuf);
        if de.len == 0 && dr {
            let ad, aok = json::as_i64(json::member(dr, "activeDeadlineSeconds"));
            if aok && ad > 0 { deadline_ms = kboot_ddd::now_ms() + ad * 1000; }
        }
    }
    var init_ok = false;
    loop {
        var st = runtime_ctx::ContainerState { .. };
        let ex, ierr = inspect_container(rt, sc_cid[..], base_pod.meta.id[..], base_pod.node_name[..], st, base_pod.node_uid[..]);
        if kboot_ddd::is_err(ierr) || !ex { break; }
        if !st.running && st.status[..] == "exited" {
            exit_code_out = st.exit_code;
            init_ok = st.exit_code == 0;
            break;
        }
        if deadline_ms > 0 && kboot_ddd::now_ms() >= deadline_ms {
            let _ = stop_container(rt, sc_cid[..], 1);
            exit_code_out = 137;
            break;
        }
        sleep_ms(50);
    }
    return init_ok;
}

fn create_pod_container(rt: const RuntimeClient&, pod: const workload_ctx::PodAggregate&, cm: const u8[:],
                        secret: const u8[:], bind: const u8[:], node_ip: const u8[:], readonly: bool,
                        sid: u8[>..]&, cid: u8[>..]&, sa_dir: const u8[:] = "", batch_locked: bool = false,
                        pull_auth: const u8[:] = "") -> i64 {
    var config: u8[>..] = []; var sandbox: u8[>..] = [];
    var receipt: u8[>..] = [];
    receipt_path(rt,pod.node_uid[..],pod.meta.id[..],receipt);
    var start_lock = kboot_orm::Db { .. };
    defer kboot_orm::db_close(start_lock);
    if receipt.len > 0 {
        if batch_locked {
            if !recover_sandbox(rt,pod,receipt[..]) { return -1; }
        } else {
            if !lock_receipts(rt,start_lock) { return -1; }
            // Another reconciler may have committed after our batch inventory.
            var current: WorkerContainer[>..] = [];
            if !worker_inventory(rt,pod.node_name[..],pod.node_uid[..],current,pod.meta.id[..]) ||
               current.len != 0 || !recover_sandbox(rt,pod,receipt[..]) { return -1; }
        }
    }
    sandbox_config(pod,sandbox,rt.cluster_dns[..]);
    if rt.private_kubelet && pod.host_port > 0 {
        krun_cri::pb_write_kv_entry(sandbox,7,"krun.io/host-port-mode","after-commit");
    }
    // A transport failure may hide a committed sandbox. Scope recovery to
    // this attempt, even if a different worker is starting the same Pod.
    var attempt: u8[>..] = [];
    kboot_ddd::uuid_v4(attempt);
    krun_cri::pb_write_kv_entry(sandbox,6,"k3s.io/start-attempt",attempt[..]);
    var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
    krun_cri::pb_write_submsg_always(req,1,sandbox[..]);
    if receipt.len > 0 {
        var saved: u8[>..] = [];
        encode_receipt(receipt[..],attempt[..],saved);
        if !write_file_atomic(receipt[..],saved[..]) { return -1; }
    }
    let result = rpc(rt,"RunPodSandbox",req[..],resp,err);
    if result > 0 { print("k3s cri: RunPodSandbox err=", result, " msg=", err[..], "\n"); return -1; }
    if result < 0 || !value(resp[..],1,sid,true) || !is_safe_container_id(sid[..]) {
        sid.clear();
        var ids: u8[..127][>..] = []; var uids: u8[..127][>..] = [];
        if !list_owned(rt,pod.node_name[..],pod.node_uid[..],ids,uids,attempt[..]) ||
           ids.len != 1 || uids[0][..] != pod.meta.id[..] {
            print("k3s cri: RunPodSandbox recovery failed rc=", result, " msg=", err[..], "\n");
            return -1;
        }
        sid.append(ids[0][..]);
    }
    // The runtime allocates the address during RunPodSandbox. Never reuse the
    // previous sandbox's address when expanding a restarted Pod's environment.
    var assigned = pod;
    if find(pod.env_json[..],"status.podIP") >= 0 ||
       find(pod.command[..],"$(POD_IP)") >= 0 || find(pod.args[..],"$(POD_IP)") >= 0 ||
       find(pod.extra[..],"\"subdomain\"") >= 0 || find(pod.extra[..],"\"hostname\"") >= 0 {
        var network = runtime_ctx::ContainerState { .. };
        var unused: u8[>..] = [];
        let ok, failure = inspect_sandbox(rt,sid[..],pod.meta.id[..],pod.node_name[..],network,false,unused,pod.node_uid[..]);
        if !ok || kboot_ddd::is_err(failure) || network.ip_address.len == 0 { return -1; }
        assigned.pod_ip = network.ip_address;
    }
    // Release .k3s-start.db lock once RunPodSandbox has committed + receipt is on disk,
    // so long-running initContainers never block concurrent Pod launches or cleanup on this node.
    if start_lock.handle != 0 {
        kboot_orm::db_close(start_lock);
        start_lock = kboot_orm::Db { .. };
    }
    // Execute `initContainers` sequentially to exit 0 inside the Pod sandbox before creating main container.
    if !readonly && assigned.extra.len > 2 && find(assigned.extra[..], "\"initContainers\"") >= 0 {
        var inodes: json::Node[>..] = []; var ibuf: u8[>..] = [];
        let exroot, iperr = json::parse(assigned.extra[..], inodes, ibuf);
        if iperr.len == 0 && exroot {
            let inits = json::member(exroot, "initContainers");
            if inits {
                var ic .= inits.first;
                var ic_idx: i64 = 0;
                while ic {
                    var init_ec: i64 = -1;
                    let is_sidecar_init = pod_wire::field(ic, "restartPolicy") == "Always";
                    if !run_sub_container(rt, sid[..], sandbox[..], assigned, ic, cm, secret, bind, node_ip, readonly, sa_dir, !is_sidecar_init, init_ec, pull_auth) {
                        if init_ec > 0 {
                            if receipt.len > 0 { let _ = delete_file(receipt[..]); }
                            let clamped_ec = if init_ec > 999 { 999 } else { init_ec };
                            return -1000 - (ic_idx * 1000) - clamped_ec;
                        }
                        return -1;
                    }
                    ic_idx += 1;
                    ic .= ic.next;
                }
            }
        }
    }
    if !container_config(assigned,cm,secret,bind,node_ip,config,readonly,sa_dir) {
        print("k3s cri: container_config failed for ", pod.ns[..], "/", pod.name[..], "\n");
        return -1;
    }
    krun_cri::pb_write_kv_entry(config,9,"k3s.io/sandbox",sid[..]);
    req.clear(); krun_cri::pb_write_string_field(req,1,sid[..]);
    krun_cri::pb_write_submsg_always(req,2,config[..]);
    krun_cri::pb_write_submsg_always(req,3,sandbox[..]);
    let created = rpc(rt,"CreateContainer",req[..],resp,err);
    if created != 0 { print("k3s cri: CreateContainer err=", created, " msg=", err[..], "\n"); return created; }
    if !value(resp[..],1,cid) || cid.len == 0 { return -1; }
    // A Created container is now recoverable by its own UID-bound inventory.
    if receipt.len > 0 { let _ = delete_file(receipt[..]); }
    return 0;
}

fn launch_container(rt: const RuntimeClient&, pod: const workload_ctx::PodAggregate&,
                    sid: const u8[:], cid: const u8[:], st: runtime_ctx::ContainerState&, cleanup: bool&) -> i64 {
    var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
    krun_cri::pb_write_string_field(req,1,cid);
    let started = rpc(rt,"StartContainer",req[..],resp,err);
    if started == 5 || started == 15 { return started; }
    // A failed ACK may follow a successful spawn. Use one observation for
    // both binding and compensation; never delete on an uncertain read.
    let exists, failure = inspect_container(rt,cid,pod.meta.id[..],pod.node_name[..],st,pod.node_uid[..]);
    cleanup = !kboot_ddd::is_err(failure) && (!exists ||
        (st.sandbox_id[..] == sid && st.status[..] == "created"));
    if started != 0 { return started; }
    if kboot_ddd::is_err(failure) { return -1; }
    if !exists { return 5; }
    if (!st.running && st.status[..] != "exited") || st.sandbox_id[..] != sid { return -1; }
    return 0;
}

// One outstanding pull per server. The worker owns no DB or Pod state;
// only a fresh reconciliation can create a sandbox after ImageStatus succeeds.
struct PullSlot { available: bool }
struct PullRequest { image: u8[..255] = "", pull_auth: u8[..2047] = "" }

thread_fn pull_worker(path: u8[]) {
    let client = RuntimeClient { socket_path: kboot_ddd::clip(path[..],255), .. };
    loop {
        qput(PullSlot { available: true });
        let job = qget<PullRequest>();
        if job.image.len == 0 { return; }
        var image: u8[>..] = []; var req: u8[>..] = [];
        var resp: u8[>..] = []; var err: u8[>..] = [];
        krun_cri::pb_write_string_field(image,1,job.image[..]);
        krun_cri::pb_write_submsg_always(req,1,image[..]);
        if job.pull_auth.len > 0 { krun_cri::pb_write_submsg_always(req, 2, job.pull_auth[..]); }
        let _ = rpc(client,"PullImage",req[..],resp,err);
        let _ = trim_memory();
    }
}

fn normalize_registry_host(raw: const u8[:]) -> const u8[:] {
    var s = raw;
    if starts_with(s, "https://") { s = s[8..]; }
    else if starts_with(s, "http://") { s = s[7..]; }
    let sl = find(s, "/");
    if sl >= 0 { s = s[..sl]; }
    return s;
}

fn is_dockerhub_host(h: const u8[:]) -> bool {
    return h == "docker.io" || h == "index.docker.io" || h == "registry-1.docker.io";
}

// Parse `.dockerconfigjson` ("auths": {"<reg>": {"username","password","auth"}}) into CRI AuthConfig protobuf.
// Exact registry host match only — never leaks credentials across registries.
fn encode_dockerconfig_auth(docker_json: const u8[:], image_ref: const u8[:], auth_pb: u8[>..]&) -> bool {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(docker_json, nodes, buf);
    let auths = json::member(root, "auths");
    if perr.len > 0 || !auths || !auths.first { return false; }
    let slash = find(image_ref, "/");
    let has_reg = slash > 0 && (find(image_ref[..slash], ".") >= 0 || find(image_ref[..slash], ":") >= 0 || image_ref[..slash] == "localhost");
    let want_reg: const u8[:] = if has_reg { image_ref[..slash] } else { "index.docker.io" };
    var chosen: json::Node? = null;
    var cur .= auths.first;
    while cur {
        let host = normalize_registry_host(cur.key);
        if host.len > 0 && (host == want_reg || (is_dockerhub_host(want_reg) && is_dockerhub_host(host))) {
            chosen .= cur;
            break;
        }
        cur .= cur.next;
    }
    if !chosen { return false; }
    let user = pod_wire::field(chosen, "username");
    let pass = pod_wire::field(chosen, "password");
    let auth_tok = pod_wire::field(chosen, "auth");
    if user.len == 0 && pass.len == 0 && auth_tok.len == 0 { return false; }
    if user.len > 0 { krun_cri::pb_write_string_field(auth_pb, 1, user); }
    if pass.len > 0 { krun_cri::pb_write_string_field(auth_pb, 2, pass); }
    if auth_tok.len > 0 { krun_cri::pb_write_string_field(auth_pb, 3, auth_tok); }
    return true;
}

// Phase 1 of Pod start: ensure image and create PodSandbox + primary container under start_lock.
// Returns 0 when (sid, cid) are created and ready for finish_pod_launch, 1 when initContainer exited non-zero
// (state populated), or -1 on failure (any orphan sandbox cleaned up).
fn prepare_pod_container(rt: const RuntimeClient&, pod: const workload_ctx::PodAggregate&, cm: const u8[:],
                         secret: const u8[:], bind: const u8[:], node_ip: const u8[:],
                         sid: u8[>..]&, cid: u8[>..]&, st: runtime_ctx::ContainerState&,
                         sa_dir: const u8[:] = "", pull_auth: const u8[:] = "",
                         batch_locked: bool = false, verified_image: const u8[:] = "") -> i64 {
    sid.clear(); cid.clear();
    if pod.meta.id.len == 0 || pod.node_name.len == 0 { return -1; }
    var pull_policy: u8[..15] = "IfNotPresent";
    if pod.extra.len > 2 && find(pod.extra[..], "\"imagePullPolicy\"") >= 0 {
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let ex, perr = json::parse(pod.extra[..], pn, pb);
        if perr.len == 0 && ex {
            let pp = pod_wire::field(ex, "imagePullPolicy");
            if pp.len > 0 { pull_policy = kboot_ddd::clip(pp, 15); }
        }
    }
    let image_prechecked = pull_policy[..] != "Always" && verified_image.len > 0 && verified_image == pod.image[..];
    if !image_prechecked {
        var image: u8[>..] = []; var req: u8[>..] = []; var pull_req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
        krun_cri::pb_write_string_field(image,1,pod.image[..]);
        krun_cri::pb_write_submsg_always(req,1,image[..]);
        pull_req.append(req[..]);
        if pull_auth.len > 0 { krun_cri::pb_write_submsg_always(pull_req, 2, pull_auth); }
        if pull_policy[..] == "Always" {
            if rt.background_pull {
                let _, available = qpoll<PullSlot>();
                if available { qput(PullRequest { image: pod.image, pull_auth: kboot_ddd::clip(pull_auth, 2047) }); }
                resp.clear(); err.clear();
                if rpc(rt,"ImageStatus",req[..],resp,err) != 0 || !value(resp[..],1,image) { return -1; }
            } else {
                if rpc(rt,"PullImage",pull_req[..],resp,err) != 0 { st.image_rejected = true; return -1; }
            }
        }
        resp.clear(); err.clear();
        if rpc(rt,"ImageStatus",req[..],resp,err) != 0 { return -1; }
        if !value(resp[..],1,image) {
            if pull_policy[..] == "Never" { st.image_rejected = true; return -1; }
            if rt.background_pull {
                let _, available = qpoll<PullSlot>();
                if available { qput(PullRequest { image: pod.image, pull_auth: kboot_ddd::clip(pull_auth, 2047) }); }
                return -1;
            }
            if rpc(rt,"PullImage",pull_req[..],resp,err) != 0 { st.image_rejected = true; return -1; }
        }
    }
    var cleanup = true;
    defer { if cleanup && sid.len > 0 { let _ = remove_sandbox(rt,sid[..]); } }
    let crc = create_pod_container(rt,pod,cm,secret,bind,node_ip,false,sid,cid,sa_dir,batch_locked,pull_auth);
    if crc <= -1000 {
        let raw_if = -(crc + 1000);
        let f_idx = raw_if / 1000;
        let f_ec = raw_if % 1000;
        st.id = kboot_ddd::clip(str("init-failed-", f_idx)[..], 127);
        st.sandbox_id = kboot_ddd::clip(sid[..], 127);
        st.status = "exited";
        st.running = false;
        st.exit_code = f_ec;
        return 1;
    }
    if crc != 0 {
        print("k3s cri: create_pod_container failed for ", pod.ns[..], "/", pod.name[..], "\n");
        return -1;
    }
    cleanup = false;
    return 0;
}

// Phase 2 of Pod start (lock-free, safe for parallel workers): StartContainer, inspect, and launch sidecars.
fn finish_pod_launch(rt: const RuntimeClient&, pod: const workload_ctx::PodAggregate&,
                     sid: const u8[:], cid: const u8[:], cm: const u8[:],
                     secret: const u8[:], bind: const u8[:], node_ip: const u8[:],
                     st: runtime_ctx::ContainerState&, sa_dir: const u8[:] = "",
                     pull_auth: const u8[:] = "") -> bool {
    var cleanup = true;
    defer { if cleanup && sid.len > 0 { let _ = remove_sandbox(rt,sid); } }
    if launch_container(rt,pod,sid[..],cid[..],st,cleanup) != 0 {
        print("k3s cri: launch_container failed for ", pod.ns[..], "/", pod.name[..], "\n");
        return false;
    }
    // Launch any multi-container sidecars inside the same Pod sandbox (shared netns + emptyDir).
    if pod.extra.len > 2 && find(pod.extra[..], "\"sidecars\"") >= 0 {
        var snodes: json::Node[>..] = []; var sbuf: u8[>..] = [];
        let exroot, sperr = json::parse(pod.extra[..], snodes, sbuf);
        if sperr.len == 0 && exroot {
            let sidecars = json::member(exroot, "sidecars");
            if sidecars && sidecars.first {
                var sbox: u8[>..] = [];
                sandbox_config(pod, sbox, rt.cluster_dns[..]);
                var sc_pod = pod;
                if sc_pod.pod_ip.len == 0 && st.ip_address.len > 0 { sc_pod.pod_ip = st.ip_address; }
                var sc .= sidecars.first;
                while sc {
                    var sc_ec: i64 = 0;
                    if !run_sub_container(rt, sid, sbox[..], sc_pod, sc, cm, secret, bind, node_ip, false, sa_dir, false, sc_ec, pull_auth) {
                        print("k3s cri: sidecar failed for ", pod.ns[..], "/", pod.name[..], "\n");
                        cleanup = true;
                        return false;
                    }
                    sc .= sc.next;
                }
            }
        }
    }
    return true;
}

fn start_pod(rt: const RuntimeClient&, pod: const workload_ctx::PodAggregate&, cm: const u8[:],
             secret: const u8[:], bind: const u8[:], node_ip: const u8[:], cid: u8[>..]&, st: runtime_ctx::ContainerState&,
             sa_dir: const u8[:] = "", pull_auth: const u8[:] = "") -> bool {
    var sid: u8[>..] = [];
    let rc = prepare_pod_container(rt, pod, cm, secret, bind, node_ip, sid, cid, st, sa_dir, pull_auth);
    if rc == 1 { return true; }
    if rc != 0 { return false; }
    return finish_pod_launch(rt, pod, sid[..], cid[..], cm, secret, bind, node_ip, st, sa_dir, pull_auth);
}

fn start_ephemeral_container(rt: const RuntimeClient&, pod: const workload_ctx::PodAggregate&,
                             primary_cid: const u8[:], ec: json::Node?, node_ip: const u8[:]) -> bool {
    guard ec else { return false; }
    var st = runtime_ctx::ContainerState { .. };
    let found, err = inspect_container(rt, primary_cid, pod.meta.id[..], pod.node_name[..], st, pod.node_uid[..]);
    if kboot_ddd::is_err(err) || !found || st.sandbox_id.len == 0 { return false; }
    var sbox: u8[>..] = [];
    sandbox_config(pod, sbox, rt.cluster_dns[..]);
    var ec_code: i64 = 0;
    return run_sub_container(rt, st.sandbox_id[..], sbox[..], pod, ec, "", "", "", node_ip, false, "", false, ec_code);
}

// Library entrypoint for pinned digest-only read-only mounts (e.g. KStack managed).
fn start_pinned_pod(rt: const RuntimeClient&, pod: const workload_ctx::PodAggregate&, cm: const u8[:],
                    secret: const u8[:], bind: const u8[:], node_ip: const u8[:], cid: u8[>..]&, st: runtime_ctx::ContainerState&) -> bool {
    if pod.meta.id.len == 0 || pod.node_name.len == 0 { return false; }
    if !local_image_matches(rt,pod.image[..]) { return false; }
    var sid: u8[>..] = [];
    var cleanup = true;
    defer { if cleanup && sid.len > 0 && !remove_sandbox(rt,sid[..]) { st.image_rejected = false; } }
    let created = create_pod_container(rt,pod,cm,secret,bind,node_ip,true,sid,cid);
    if created == 15 { st.image_rejected = true; return false; }
    if created != 0 { return false; }
    var pending = runtime_ctx::ContainerState { .. };
    let found, fault = inspect_container(rt,cid[..],pod.meta.id[..],pod.node_name[..],pending,pod.node_uid[..]);
    if !found || kboot_ddd::is_err(fault) || pending.status[..] != "created" ||
       pending.sandbox_id[..] != sid[..] { return false; }
    if !runtime_ctx::pinned_image(pending,pod.image[..]) { st.image_rejected = true; return false; }
    let started = launch_container(rt,pod,sid[..],cid[..],st,cleanup);
    if started != 0 { st.image_rejected = started == 15; return false; }
    if !runtime_ctx::pinned_image(st,pod.image[..]) { cleanup = true; st.image_rejected = true; return false; }
    return true;
}

fn is_safe_container_id(id: const u8[:]) -> bool {
    if id.len != 32 { return false; }
    for ch in id { if !(ch >= 48 && ch <= 57 || ch >= 97 && ch <= 102) { return false; } }
    return true;
}

fn update_container_resources(rt: const RuntimeClient&, cid: const u8[:],
                              mem_bytes: i64, cpu_quota: i64, cpu_period: i64, cpu_shares: i64) -> bool {
    if !is_safe_container_id(cid) { return false; }
    var req: u8[>..] = [];
    krun_cri::pb_write_string_field(req, 1, cid);
    var res: u8[>..] = [];
    if cpu_period > 0 { krun_cri::pb_write_int64_field(res, 1, cpu_period); }
    if cpu_quota > 0 { krun_cri::pb_write_int64_field(res, 2, cpu_quota); }
    if cpu_shares > 0 { krun_cri::pb_write_int64_field(res, 3, cpu_shares); }
    if mem_bytes > 0 { krun_cri::pb_write_int64_field(res, 4, mem_bytes); }
    krun_cri::pb_write_submsg_always(req, 2, res[..]);
    var resp: u8[>..] = []; var err: u8[>..] = [];
    return rpc(rt, "UpdateContainerResources", req[..], resp, err) == 0;
}

fn inspect_container(rt: const RuntimeClient&, cid: const u8[:], expected_uid: const u8[:], node: const u8[:], st: runtime_ctx::ContainerState&, node_uid: const u8[:] = "") -> bool, kboot_ddd::DomainError {
    var info: u8[>..] = [];
    return inspect_with_info(rt,cid,expected_uid,node,st,false,info,node_uid);
}

fn dial_pod_via_src_sock(sock_path: const u8[:], info: const u8[:], sid: const u8[:], port: i32, src_ip: const u8[:]) -> i64 {
    if sid.len != 32 || port < 1 || port > 65535 || src_ip.len == 0 { return -1; }
    var r = json::reader(info);
    var scratch: u8[>..] = [];
    let dir = json::read_string(r, scratch);
    if !json::finish(r) || dir.len != 79 || dir[..14] != "/tmp/knix-pod-" ||
       dir[38] != 47 || dir[47..] != sid { return -1; }
    var sl: i64 = sock_path.len - 1;
    while sl > 0 && sock_path[sl] != '/' { sl -= 1; }
    if sl <= 0 { return -1; }
    let dial_sock = str(sock_path[..sl], "/pod-dial.sock");
    let fd = net::connect_unix(dial_sock[..]);
    if fd <= 0 { return -1; }
    let _ = net::set_timeout(fd, 5000, 5000);
    var cmd: u8[>..] = [];
    format(cmd, "DIAL ", dir, " ", port, " ", src_ip, "\n");
    if !net::write_all(fd, cmd[..]) { net::close(fd); return -1; }
    var ack: u8[>..] = [];
    var ch: u8[>..] = [];
    while ack.len < 32 {
        ch.clear();
        let n = net::read(fd, ch, 1);
        if n <= 0 { net::close(fd); return -1; }
        if ch[0] == '\n' { break; }
        ack.push(ch[0]);
    }
    if ack[..] != "OK" { net::close(fd); return -1; }
    return fd;
}

fn udp_pod_roundtrip(rt: const RuntimeClient&, cid: const u8[:], uid: const u8[:], node: const u8[:],
                     ip: const u8[:], port: i32, payload: const u8[:], reply_out: u8[>..]&,
                     node_uid: const u8[:], src_ip: const u8[:] = "127.0.0.1") -> bool {
    reply_out.clear();
    if port < 1 || port > 65535 || payload.len > 4096 || rt.socket_path.len == 0 { return false; }
    // UDP relay callers have a bounded datagram deadline. Keep the ownership
    // proof fail-closed while preventing a stalled CRI ContainerStatus from
    // occupying every relay worker for the general 10 second RPC timeout.
    let status_rt = RuntimeClient { timeout_ms: if rt.timeout_ms > 1000 { 1000 } else { rt.timeout_ms }, ..rt };
    var st = runtime_ctx::ContainerState { .. };
    var info: u8[>..] = [];
    let found, err = inspect_with_info(status_rt, cid, uid, node, st, true, info, node_uid);
    if !found || kboot_ddd::is_err(err) || !st.running || ip.len == 0 || st.ip_address[..] != ip || st.sandbox_id.len != 32 {
        return false;
    }
    var r = json::reader(info[..]);
    var scratch: u8[>..] = [];
    let dir = json::read_string(r, scratch);
    if !json::finish(r) || dir.len != 79 || dir[..14] != "/tmp/knix-pod-" || dir[38] != 47 || dir[47..] != st.sandbox_id[..] {
        return false;
    }
    let sock_path = rt.socket_path[..];
    var sl: i64 = sock_path.len - 1;
    while sl > 0 && sock_path[sl] != '/' { sl -= 1; }
    if sl <= 0 { return false; }
    let dial_sock = str(sock_path[..sl], "/pod-dial.sock");
    let fd = net::connect_unix(dial_sock[..]);
    if fd <= 0 { return false; }
    defer net::close(fd);
    let _ = net::set_timeout(fd, 3000, 3000);
    let eff_src: const u8[:] = if src_ip.len > 0 && src_ip != "127.0.0.1" { src_ip } else { "10.254.254.254" };
    var cmd: u8[>..] = [];
    format(cmd, "UDP_DIAL ", dir, " ", port, " ", eff_src, " ", payload.len, "\n");
    if !net::write_all(fd, cmd[..]) { return false; }
    if payload.len > 0 && !net::write_all(fd, payload) { return false; }
    var hdr: u8[>..] = [];
    var ch: u8[>..] = [];
    while hdr.len < 64 {
        ch.clear();
        if net::read(fd, ch, 1) <= 0 { return false; }
        if ch[0] == '\n' { break; }
        hdr.push(ch[0]);
    }
    if !starts_with(hdr[..], "OK ") { return false; }
    let rlen, rok = parse_int(hdr[3..]);
    if !rok || rlen < 0 || rlen > 4096 { return false; }
    while reply_out.len < rlen {
        let n = net::read(fd, reply_out, rlen - reply_out.len);
        if n <= 0 { return false; }
    }
    return true;
}

fn dial_pod_tcp(rt: const RuntimeClient&, cid: const u8[:], uid: const u8[:], node: const u8[:],
                ip: const u8[:], port: i32, node_uid: const u8[:], src_ip: const u8[:] = "") -> i64 {
    var st = runtime_ctx::ContainerState { .. };
    var info: u8[>..] = [];
    let found,err = inspect_with_info(rt,cid,uid,node,st,true,info,node_uid);
    if !found || kboot_ddd::is_err(err) || !st.running || ip.len == 0 || st.ip_address[..] != ip { return -1; }
    if src_ip.len > 0 && src_ip != "127.0.0.1" && rt.socket_path.len > 0 {
        let sfd = dial_pod_via_src_sock(rt.socket_path[..], info[..], st.sandbox_id[..], port, src_ip);
        if sfd > 0 { return sfd; }
    }
    return krun_client::dial_pod_tcp(info[..],st.sandbox_id[..],port);
}

fn inspect_with_info(rt: const RuntimeClient&, cid: const u8[:], expected_uid: const u8[:], node: const u8[:], st: runtime_ctx::ContainerState&, verbose: bool, info: u8[>..]&, node_uid: const u8[:] = "") -> bool, kboot_ddd::DomainError {
    var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = []; var msg: u8[>..] = [];
    if !is_safe_container_id(cid) { return false,kboot_ddd::err_validation("container","invalid full ID"); }
    krun_cri::pb_write_string_field(req,1,cid);
    let code = rpc(rt,"ContainerStatus",req[..],resp,err);
    if code == 5 { return false,kboot_ddd::ok_err(); }
    if code != 0 || !value(resp[..],1,msg) { return false,kboot_ddd::err_infra("cri_status",err[..]); }
    var owner: u8[>..] = []; var uid: u8[>..] = []; var sid: u8[>..] = []; var id: u8[>..] = [];
    if !value(msg[..],1,id) || id[..] != cid ||
       !label(msg[..],12,runtime_ctx::MANAGED_BY_KEY,owner) || owner[..] != runtime_ctx::MANAGED_BY_VAL ||
       expected_uid.len == 0 || node.len == 0 ||
       (node_uid.len > 0 && (!label(msg[..],12,"k3s.io/node-uid",owner) || owner[..] != node_uid)) ||
       !label(msg[..],12,"k3s.io/node",owner) || owner[..] != node ||
       !label(msg[..],12,"k3s.io/uid",uid) || uid[..] != expected_uid ||
       !label(msg[..],12,"k3s.io/sandbox",sid) || !is_safe_container_id(sid[..]) {
        return false,kboot_ddd::err_forbidden("unowned runtime container");
    }
    st = runtime_ctx::ContainerState { id: kboot_ddd::clip(cid,127), uid: kboot_ddd::clip(uid[..],127),
        sandbox_id: kboot_ddd::clip(sid[..],127), status: "created", .. };
    var spec: u8[>..] = []; var requested: u8[>..] = []; var resolved: u8[>..] = [];
    if value(msg[..],8,spec,true) && value(spec[..],1,requested,true) && requested.len <= 255 &&
       value(msg[..],9,resolved,true) && resolved.len <= 255 {
        st.image_ref = requested[..];
        st.image_id = resolved[..];
    }
    var p: i64 = 0; var tag: u32 = 0; var num: u64 = 0; var val: u8[>..] = [];
    while p < msg.len {
        if !krun_client::field(msg[..],p,tag,num,val) { return false,kboot_ddd::err_infra("cri_status","invalid status"); }
        if tag == 3 {
            st.running = num == 1;
            st.status = if num == 0 { "created" } else if num == 1 { "running" } else if num == 2 { "exited" } else { "unknown" };
        } else if tag == 7 { st.exit_code = num as i64; }
        else if tag == 10 { st.reason = kboot_ddd::clip(val[..], 63); }
        else if tag == 15 { st.log_path = kboot_ddd::clip(val[..],1023); }
    }
    return inspect_sandbox(rt,sid[..],expected_uid,node,st,verbose,info,node_uid);
}

fn inspect_sandbox(rt: const RuntimeClient&, sid: const u8[:], uid: const u8[:], node: const u8[:],
                   st: runtime_ctx::ContainerState&, verbose: bool, info: u8[>..]&, node_uid: const u8[:] = "") -> bool, kboot_ddd::DomainError {
    var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = []; var msg: u8[>..] = [];
    var owner: u8[>..] = []; var id: u8[>..] = []; var val: u8[>..] = [];
    krun_cri::pb_write_string_field(req,1,sid[..]);
    if verbose { krun_cri::pb_write_bool_field(req,2,true); }
    if rpc(rt,"PodSandboxStatus",req[..],resp,err) != 0 || !value(resp[..],1,msg) ||
       !value(msg[..],1,id) || id[..] != sid[..] ||
       !label(msg[..],7,runtime_ctx::MANAGED_BY_KEY,owner) || owner[..] != runtime_ctx::MANAGED_BY_VAL ||
       (node_uid.len > 0 && (!label(msg[..],7,"k3s.io/node-uid",owner) || owner[..] != node_uid)) ||
       !label(msg[..],7,"k3s.io/node",owner) || owner[..] != node ||
       !label(msg[..],7,"k3s.io/uid",owner) || owner[..] != uid[..] {
        return false,kboot_ddd::err_infra("cri_sandbox","sandbox status unavailable or UID mismatch");
    }
    if verbose { let _ = label(resp[..],2,"krun.podSocketDir",info); }
    if value(msg[..],5,val) && value(val[..],1,id) { st.ip_address = kboot_ddd::clip(id[..],63); }
    return true,kboot_ddd::ok_err();
}

// One complete inventory per worker reconciliation. A failed read must never
// authorize another launch. Only ContainerStatus and PodSandboxStatus confirm
// that an inventory candidate belongs to this assignment.
struct WorkerContainer {
    uid: u8[..63] = "",
    cid: u8[..127] = "",
    sid: u8[..127] = "",
    cname: u8[..63] = "",
}

fn worker_inventory(rt: const RuntimeClient&, node: const u8[:], node_uid: const u8[:],
                    entries: WorkerContainer[>..]&, pod_uid: const u8[:] = "") -> bool {
    if node.len == 0 || node_uid.len == 0 { return false; }
    var filter: u8[>..] = []; var req: u8[>..] = [];
    krun_cri::pb_write_kv_entry(filter,4,runtime_ctx::MANAGED_BY_KEY,runtime_ctx::MANAGED_BY_VAL);
    krun_cri::pb_write_kv_entry(filter,4,"k3s.io/node",node);
    krun_cri::pb_write_kv_entry(filter,4,"k3s.io/node-uid",node_uid);
    if pod_uid.len > 0 { krun_cri::pb_write_kv_entry(filter,4,"k3s.io/uid",pod_uid); }
    krun_cri::pb_write_submsg_always(req,1,filter[..]);
    var data: u8[>..] = []; var err: u8[>..] = [];
    if rpc(rt,"ListContainers",req[..],data,err) != 0 { return false; }
    var pos: i64 = 0; var tag: u32 = 0; var number: u64 = 0;
    var item: u8[>..] = []; var sid: u8[>..] = []; var cid: u8[>..] = [];
    var uid: u8[>..] = []; var v: u8[>..] = []; var cname: u8[>..] = [];
    while pos < data.len {
        if !krun_client::field(data[..],pos,tag,number,item) || tag != 1 ||
           !value(item[..],1,cid,true) || !is_safe_container_id(cid[..]) ||
           !value(item[..],2,sid,true) || !is_safe_container_id(sid[..]) ||
           !label(item[..],8,runtime_ctx::MANAGED_BY_KEY,v) || v[..] != runtime_ctx::MANAGED_BY_VAL ||
           !label(item[..],8,"k3s.io/node",v) || v[..] != node ||
           !label(item[..],8,"k3s.io/node-uid",v) || v[..] != node_uid ||
           !label(item[..],8,"k3s.io/uid",uid) || uid.len == 0 || uid.len > 63 { return false; }
        cname.clear();
        let _ = label(item[..], 8, "k3s.io/container", cname);
        entries.push(WorkerContainer { uid: uid[..], cid: cid[..], sid: sid[..], cname: kboot_ddd::clip(cname[..], 63) });
    }
    return true;
}

fn recover_start(rt: const RuntimeClient&, entries: const WorkerContainer[:],
                 pod: const workload_ctx::PodAggregate&, st: runtime_ctx::ContainerState&) -> bool {
    let want_cname: const u8[:] = if pod.container_name.len > 0 { pod.container_name[..] } else { "main" };
    var candidate: i64 = -1;
    var exact_matched = false;
    for i in entries.len {
        if entries[i].uid[..] != pod.meta.id[..] { continue; }
        if entries[i].cname.len > 0 {
            if entries[i].cname[..] != want_cname { continue; }
            if exact_matched { return false; }
            candidate = i;
            exact_matched = true;
        } else if !exact_matched {
            if candidate >= 0 { return false; }
            candidate = i;
        }
    }
    if candidate < 0 { return true; }
    let record = entries[candidate];
    var info: u8[>..] = [];
    let exists, err = inspect_with_info(rt,record.cid[..],pod.meta.id[..],pod.node_name[..],
                                        st,false,info,pod.node_uid[..]);
    if !exists || kboot_ddd::is_err(err) || st.image_ref[..] != pod.image[..] ||
       st.sandbox_id[..] != record.sid[..] { return false; }
    if st.status[..] == "created" {
        var req: u8[>..] = []; var resp: u8[>..] = []; var fault: u8[>..] = [];
        krun_cri::pb_write_string_field(req,1,record.cid[..]);
        if rpc(rt,"StartContainer",req[..],resp,fault) != 0 { return false; }
        let started, failure = inspect_with_info(rt,record.cid[..],pod.meta.id[..],pod.node_name[..],
                                                st,false,info,pod.node_uid[..]);
        if !started || kboot_ddd::is_err(failure) || st.sandbox_id[..] != record.sid[..] { return false; }
    }
    return st.running || st.status[..] == "exited";
}

fn find_pod_container_id(rt: const RuntimeClient&, pod_uid: const u8[:], node: const u8[:],
                         node_uid: const u8[:], cname: const u8[:], cid_out: u8[>..]&) -> bool {
    cid_out.clear();
    if pod_uid.len == 0 || cname.len == 0 { return false; }
    var filter: u8[>..] = []; var req: u8[>..] = [];
    krun_cri::pb_write_kv_entry(filter, 4, runtime_ctx::MANAGED_BY_KEY, runtime_ctx::MANAGED_BY_VAL);
    krun_cri::pb_write_kv_entry(filter, 4, "k3s.io/node", node);
    krun_cri::pb_write_kv_entry(filter, 4, "k3s.io/node-uid", node_uid);
    krun_cri::pb_write_kv_entry(filter, 4, "k3s.io/uid", pod_uid);
    krun_cri::pb_write_submsg_always(req, 1, filter[..]);
    var data: u8[>..] = []; var err: u8[>..] = [];
    if rpc(rt, "ListContainers", req[..], data, err) != 0 { return false; }
    var pos: i64 = 0; var tag: u32 = 0; var number: u64 = 0;
    var item: u8[>..] = []; var cid: u8[>..] = []; var nm: u8[>..] = [];
    while pos < data.len {
        if !krun_client::field(data[..], pos, tag, number, item) { return false; }
        if tag == 1 && value(item[..], 1, cid, true) && label(item[..], 8, "k3s.io/container", nm) && nm[..] == cname {
            cid_out.append(cid[..]);
            return true;
        }
    }
    return false;
}

fn gc_unused_images(rt: const RuntimeClient&, active_images_csv: const u8[:], removed_out: i64&) -> kboot_ddd::DomainError {
    removed_out = 0;
    var data: u8[>..] = []; var err: u8[>..] = [];
    if rpc(rt, "ListImages", "", data, err) != 0 {
        return kboot_ddd::err_infra("cri_gc", "ListImages RPC failed");
    }
    var pos: i64 = 0; var tag: u32 = 0; var number: u64 = 0;
    var item: u8[>..] = []; var img_id: u8[>..] = []; var repo_tag: u8[>..] = [];
    while pos < data.len {
        if !krun_client::field(data[..], pos, tag, number, item) { break; }
        if tag != 1 || !value(item[..], 1, img_id) || img_id.len == 0 { continue; }
        let has_tag = value(item[..], 2, repo_tag);
        let in_use = find(active_images_csv, str("|", img_id[..], "|")[..]) >= 0 ||
                     (has_tag && repo_tag.len > 0 && find(active_images_csv, str("|", repo_tag[..], "|")[..]) >= 0);
        if in_use { continue; }
        var spec: u8[>..] = []; var rreq: u8[>..] = []; var rresp: u8[>..] = []; var rerr: u8[>..] = [];
        krun_cri::pb_write_string_field(spec, 1, img_id[..]);
        krun_cri::pb_write_submsg_always(rreq, 1, spec[..]);
        if rpc(rt, "RemoveImage", rreq[..], rresp, rerr) == 0 { removed_out += 1; }
    }
    return kboot_ddd::ok_err();
}

fn list_owned(rt: const RuntimeClient&, node: const u8[:], node_uid: const u8[:], ids: u8[..127][>..]&, uids: u8[..127][>..]&,
              attempt: const u8[:] = "") -> bool {
    if node.len == 0 || node_uid.len == 0 { return false; }
    var data: u8[>..] = []; var err: u8[>..] = [];
    if rpc(rt,"ListPodSandbox","",data,err) != 0 { return false; }
    var pos: i64 = 0; var tag: u32 = 0; var number: u64 = 0;
    var item: u8[>..] = []; var sid: u8[>..] = []; var uid: u8[>..] = []; var v: u8[>..] = [];
    while pos < data.len {
        if !krun_client::field(data[..],pos,tag,number,item) { return false; }
        if tag != 1 || !label(item[..],5,runtime_ctx::MANAGED_BY_KEY,v) || v[..] != runtime_ctx::MANAGED_BY_VAL ||
           !label(item[..],5,"k3s.io/node",v) || v[..] != node ||
           !label(item[..],5,"k3s.io/node-uid",v) || v[..] != node_uid { continue; }
        if attempt.len > 0 && (!label(item[..],5,"k3s.io/start-attempt",v) || v[..] != attempt) { continue; }
        if !value(item[..],1,sid) || !is_safe_container_id(sid[..]) ||
           !label(item[..],5,"k3s.io/uid",uid) || uid.len == 0 || uid.len > 127 ||
           !value(item[..],2,v) { return false; }
        var actual: u8[>..] = [];
        if !value(v[..],2,actual) || actual[..] != uid[..] { return false; }
        ids.push(kboot_ddd::clip(sid[..],127)); uids.push(kboot_ddd::clip(uid[..],127));
    }
    return true;
}

thread_fn stop_container_worker(rt: RuntimeClient, cid: u8[..127], grace_sec: i64) {
    let _ = stop_container(rt, cid[..], grace_sec);
}

fn cleanup_pod(rt: const RuntimeClient&, node: const u8[:], node_uid: const u8[:], uid: const u8[:], grace_sec: i64 = 0) -> bool {
    if uid.len == 0 { return false; }
    // Run graceful StopContainer BEFORE acquiring .k3s-start.db lock so a 30s grace period
    // never blocks concurrent Pod starts on the same node. Stop multi-containers concurrently!
    if grace_sec > 0 {
        var ctrs: WorkerContainer[>..] = [];
        let inventory_ok = worker_inventory(rt, node, node_uid, ctrs, uid);
        if !workload_ctx::graceful_cleanup_allowed(grace_sec, inventory_ok) {
            return false;
        }
        if ctrs.len == 1 {
            let _ = stop_container(rt, ctrs[0].cid[..], grace_sec);
        } else if ctrs.len > 1 {
            var ci: i64 = 0;
            while ci < ctrs.len {
                var tids: i64[8] = [-1; 8];
                var spawned: i64 = 0;
                while ci < ctrs.len && spawned < 8 {
                    let cid_c = ctrs[ci].cid;
                    let tid = thread_spawn(stop_container_worker, rt, cid_c, grace_sec);
                    if tid >= 0 { tids[spawned] = tid; spawned += 1; }
                    else { let _ = stop_container(rt, cid_c[..], grace_sec); }
                    ci += 1;
                }
                for w in spawned { let _ = thread_wait(tids[w]); }
            }
        }
    }
    var start_lock = kboot_orm::Db { .. };
    defer kboot_orm::db_close(start_lock);
    if rt.receipt_dir.len > 0 && !lock_receipts(rt,start_lock) { return false; }
    var ids: u8[..127][>..] = []; var uids: u8[..127][>..] = [];
    if !list_owned(rt,node,node_uid,ids,uids) { return false; }
    for i in ids.len {
        if uids[i][..] == uid && !remove_sandbox(rt,ids[i][..]) { return false; }
    }
    var receipt: u8[>..] = [];
    receipt_path(rt,node_uid,uid,receipt);
    return receipt.len == 0 || stat_kind(receipt[..],false) == 0 || delete_file(receipt[..]);
}

fn read_container_log(st: const runtime_ctx::ContainerState&, out: u8[>..]&) -> kboot_ddd::DomainError {
    var raw: u8[>..] = [];
    if st.log_path.len == 0 {
        return kboot_ddd::err_infra("cri_logs","container log unavailable on this node");
    }
    let fsize = stat_size(st.log_path[..], false);
    if fsize < 0 || !os::read_file(st.log_path[..],raw) {
        return kboot_ddd::err_infra("cri_logs","container log unavailable on this node");
    }
    // Bound in-memory tail to 4 MiB and rotate oversized >16 MiB container logs to prevent soak OOM/disk exhaustion.
    let max_raw_tail: i64 = 4194304;
    var p: i64 = if raw.len > max_raw_tail { raw.len - max_raw_tail } else { 0 };
    if p > 0 {
        while p < raw.len && raw[p] != 10 { p += 1; }
        if p < raw.len { p += 1; }
    }
    if raw.len > 16777216 {
        let keep_off = if raw.len > 1048576 { raw.len - 1048576 } else { 0 };
        var kstart = keep_off;
        while kstart < raw.len && raw[kstart] != 10 { kstart += 1; }
        if kstart < raw.len { kstart += 1; }
        let _ = write_file_atomic(st.log_path[..], raw[kstart..]);
    }
    out.clear();
    while p < raw.len {
        var e = p;
        while e < raw.len && raw[e] != 10 { e += 1; }
        let line = raw[p..e]; p = e+1;
        var spaces: i64 = 0;
        for i in line.len {
            if line[i] == 32 {
                spaces += 1;
                if spaces == 3 {
                    out.append(line[i+1..]);
                    if i > 0 && line[i-1] == 'F' { out.push(10); }
                    break;
                }
            }
        }
    }
    return kboot_ddd::ok_err();
}

fn container_logs(rt: const RuntimeClient&, cid: const u8[:], expected_uid: const u8[:], node: const u8[:], out: u8[>..]&, node_uid: const u8[:] = "") -> kboot_ddd::DomainError {
    var st = runtime_ctx::ContainerState { .. };
    let exists, err = inspect_container(rt,cid,expected_uid,node,st,node_uid);
    if kboot_ddd::is_err(err) { return err; }
    if !exists { return kboot_ddd::err_not_found("container",cid); }
    return read_container_log(st,out);
}

fn container_logs(rt: const RuntimeClient&, cid: const u8[:], expected_uid: const u8[:], node: const u8[:], out: u8[>..]&, expected_image: const u8[:], node_uid: const u8[:]) -> kboot_ddd::DomainError {
    var st = runtime_ctx::ContainerState { .. };
    let exists, err = inspect_container(rt,cid,expected_uid,node,st,node_uid);
    if kboot_ddd::is_err(err) { return err; }
    if !exists { return kboot_ddd::err_not_found("container",cid); }
    if expected_image.len > 0 && !runtime_ctx::pinned_image(st,expected_image) {
        return kboot_ddd::err_forbidden("container image mismatch");
    }
    return read_container_log(st,out);
}

fn exec_container_argv(rt: const RuntimeClient&, cid: const u8[:], expected_uid: const u8[:], node: const u8[:], cmd: const u8[:],
                       stdout_out: u8[>..]&, stderr_out: u8[>..]&, exit_code: i64&, node_uid: const u8[:] = "") -> kboot_ddd::DomainError {
    var st = runtime_ctx::ContainerState { .. };
    var exists = false;
    var err = kboot_ddd::ok_err();
    for _ in 20 {
        exists, err = inspect_container(rt,cid,expected_uid,node,st,node_uid);
        if kboot_ddd::is_err(err) { return err; }
        if exists && st.running { break; }
        if !exists || st.status[..] != "created" { break; }
        sleep_ms(100);
    }
    if !exists || !st.running { return kboot_ddd::err_not_found("running container",cid); }
    var req: u8[>..] = []; var resp: u8[>..] = []; var failure: u8[>..] = [];
    krun_cri::pb_write_string_field(req,1,cid);
    var reader = json::reader(cmd); var scratch: u8[>..] = [];
    var count: i64 = 0;
    json::each_element(reader) {
        scratch.clear(); let s = json::read_string(reader,scratch);
        if contains(s,0) { return kboot_ddd::err_validation("argv","embedded NUL"); }
        krun_cri::pb_write_submsg_always(req,2,s); count += 1;
    }
    if count == 0 || !json::finish(reader) { return kboot_ddd::err_validation("argv","command array required"); }
    krun_cri::pb_write_int64_field(req,3,30);
    if krun_client::call(rt.socket_path[..],"/runtime.v1.RuntimeService/ExecSync",req[..],resp,failure,35000,true) != 0 {
        return kboot_ddd::err_infra("cri_exec",failure[..]);
    }
    stdout_out.clear(); stderr_out.clear(); exit_code = 0;
    var p: i64 = 0; var tag: u32 = 0; var n: u64 = 0;
    while p < resp.len {
        if !krun_client::field(resp[..],p,tag,n,scratch) { return kboot_ddd::err_infra("cri_exec","invalid response"); }
        if tag == 1 { stdout_out.append(scratch[..]); }
        else if tag == 2 { stderr_out.append(scratch[..]); }
        else if tag == 3 { exit_code = n as i64; }
    }
    return kboot_ddd::ok_err();
}
