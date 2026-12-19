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
import src.domain.runtime_ctx;
import src.domain.workload_ctx;

struct RuntimeClient {
    receipt_dir: u8[..1023] = "",
    socket_path: u8[..255] = "",
    cluster_dns: u8[..15] = "10.43.0.10",
    ca_cert_path: u8[..255] = "",
    jwt_secret: u8[..127] = "",
    timeout_ms: i32 = 10000,
    background_pull: bool = false,
}

fn connect(configured: const u8[:], timeout_ms: i32) -> RuntimeClient, kboot_ddd::DomainError {
    var path: const u8[:] = configured;
    if starts_with(path, "unix://") { path = path[7..]; }
    if path.len == 0 || path[0] != '/' || path.len > 103 || contains(path, 0) {
        return RuntimeClient { .. }, kboot_ddd::err_validation("endpoint", "absolute CRI socket path required");
    }
    let rt = RuntimeClient { socket_path: kboot_ddd::clip(path,255), timeout_ms: timeout_ms, .. };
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
                             if method == "PullImage" { 120000 } else { rt.timeout_ms }, true);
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
    if !krun_client::krun_version(resp[..],ver) {
        return kboot_ddd::err_infra("cri_version", "krun CRI v1 required");
    }
    out.clear(); format(out,"krun://",ver[..]);
    return kboot_ddd::ok_err();
}

fn conditions(rt: const RuntimeClient&, runtime: bool&, network: bool&, err: u8[>..]&) -> bool {
    return krun_client::status(rt.socket_path[..],runtime,network,err,true);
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

fn argv(msg: u8[>..]&, field: u32, raw: const u8[:], pod: const workload_ctx::PodAggregate&, node_ip: const u8[:]) -> bool {
    if raw.len == 0 { return true; }
    if raw[0] != '[' { return false; }
    var reader = json::reader(raw); var tmp: u8[>..] = [];
    json::each_element(reader) {
        tmp.clear();
        let s = json::read_string(reader,tmp);
        if contains(s,0) { return false; }
        var exp: u8[>..] = [];
        runtime_ctx::expand_k8s_var_refs(s,pod,node_ip,exp);
        krun_cri::pb_write_submsg_always(msg,field,exp[..]);
    }
    return json::finish(reader);
}

fn environment(msg: u8[>..]&, root: json::Node?, pod: const workload_ctx::PodAggregate&,
               downward: bool, node_ip: const u8[:], overrides: json::Node?, explicit: json::Node?) -> bool {
    if !root { return false; }
    match root.val { Obj => {}, _ => { return false; }, }
    var item .= root.first;
    while item {
        let key = item.key;
        if json::member(overrides,key) || json::member(explicit,key) { item .= item.next; continue; }
        let value, literal = json::as_string(item);
        if key.len == 0 || contains(key,0) || contains(key,'=') || contains(value,0) { return false; }
        if literal { krun_cri::pb_write_kv_entry(msg,6,key,value); }
        else {
            if !downward { return false; }
            let path = pod_wire::field(item,"fieldPath");
            let resolved: const u8[:] = if path == "metadata.name" { pod.name[..] }
                else if path == "metadata.namespace" { pod.ns[..] }
                else if path == "status.hostIP" { node_ip }
                else if path == "status.podIP" { pod.pod_ip[..] }
                else if path == "spec.nodeName" { pod.node_name[..] }
                else { return false; };
            krun_cri::pb_write_kv_entry(msg,6,key,resolved);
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
       !argv(msg,3,pod.command[..],pod,node_ip) || !argv(msg,4,pod.args[..],pod,node_ip) ||
       !environment(msg,config,pod,false,node_ip,secrets,env) ||
       !environment(msg,secrets,pod,false,node_ip,null,env) ||
       !environment(msg,env,pod,true,node_ip,null,null) { return false; }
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
    if bind.len > 0 && pod.mount_path.len > 0 {
        var mount: u8[>..] = [];
        krun_cri::pb_write_string_field(mount,1,pod.mount_path[..]);
        krun_cri::pb_write_string_field(mount,2,bind);
        if readonly || (pod.extra.len > 0 && pod.pvc_name.len == 0 && find(pod.extra[..], "\"emptyDir\"") < 0) {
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
    if !workload_ctx::spec_pod_security("baseline",security).satisfied { return false; }
    var sc: u8[>..] = []; var linux_config: u8[>..] = [];
    let memory = pod_wire::memory_limit(pod.extra[..]);
    if memory < 0 { return false; }
    if memory > 0 {
        var resources: u8[>..] = [];
        krun_cri::pb_write_int64_field(resources,4,memory);
        krun_cri::pb_write_submsg_always(linux_config,1,resources[..]);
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
    return true;
}

// Default delegates resolver selection to the runtime. Injecting ClusterFirst
// here would make a DNS server forward upstream queries back to itself.
fn sandbox_dns(pod: const workload_ctx::PodAggregate&, msg: u8[>..]&, cluster_dns: const u8[:] = "10.43.0.10") {
    if pod.extra.len > 0 {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let spec, err = json::parse(pod.extra[..],nodes,buf);
        if err.len == 0 && pod_wire::field(spec,"dnsPolicy") == "Default" { return; }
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
    krun_cri::pb_write_string_field(msg,2,pod.name[..]);
    sandbox_dns(pod,msg,cluster_dns);
    if pod.host_port > 0 && pod.container_port > 0 {
        var port: u8[>..] = [];
        krun_cri::pb_write_int64_field(port,2,pod.container_port);
        krun_cri::pb_write_int64_field(port,3,pod.host_port);
        krun_cri::pb_write_submsg_always(msg,5,port[..]);
    }
    labels(msg,6,pod);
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

fn ensure_image_local(rt: const RuntimeClient&, img_ref: const u8[:]) -> bool {
    if img_ref.len == 0 { return false; }
    var image: u8[>..] = []; var req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
    krun_cri::pb_write_string_field(image, 1, img_ref);
    krun_cri::pb_write_submsg_always(req, 1, image[..]);
    if rpc(rt, "ImageStatus", req[..], resp, err) != 0 { return false; }
    if value(resp[..], 1, image) { return true; }
    return rpc(rt, "PullImage", req[..], resp, err) == 0;
}

fn run_sub_container(rt: const RuntimeClient&, sid: const u8[:], sandbox: const u8[:],
                     base_pod: const workload_ctx::PodAggregate&, sc: json::Node?,
                     cm: const u8[:], secret: const u8[:], bind: const u8[:], node_ip: const u8[:],
                     readonly: bool, sa_dir: const u8[:], wait_exit: bool) -> bool {
    guard sc else { return false; }
    let img = pod_wire::field(sc, "image");
    let nm = pod_wire::field(sc, "name");
    if img.len == 0 || !ensure_image_local(rt, img) { return false; }
    var cmd: u8[>..] = []; var args: u8[>..] = []; var env: u8[>..] = [];
    if !pod_wire::serialize_str_array(json::member(sc, "command"), cmd) { return false; }
    if !pod_wire::serialize_str_array(json::member(sc, "args"), args) { return false; }
    if !pod_wire::extract_env_array(json::member(sc, "env"), env) { return false; }
    var sub = base_pod;
    sub.container_name = kboot_ddd::clip(if nm.len > 0 { nm } else { "sidecar" }, 63);
    sub.image = kboot_ddd::clip(img, 255);
    sub.command = kboot_ddd::clip(cmd[..], 255);
    sub.args = kboot_ddd::clip(args[..], 511);
    sub.env_json = kboot_ddd::clip(env[..], 1023);
    let vms = json::member(sc, "volumeMounts");
    if vms && vms.first {
        let mp = pod_wire::field(vms.first, "mountPath");
        if mp.len > 0 { sub.mount_path = kboot_ddd::clip(mp, 127); }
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
    if !wait_exit { return true; }
    var init_ok = false;
    for _ in 600 {
        var st = runtime_ctx::ContainerState { .. };
        let ex, ierr = inspect_container(rt, sc_cid[..], base_pod.meta.id[..], base_pod.node_name[..], st, base_pod.node_uid[..]);
        if !kboot_ddd::is_err(ierr) && ex && !st.running && st.status[..] == "exited" {
            init_ok = st.exit_code == 0;
            break;
        }
        sleep_ms(50);
    }
    return init_ok;
}

fn create_pod_container(rt: const RuntimeClient&, pod: const workload_ctx::PodAggregate&, cm: const u8[:],
                        secret: const u8[:], bind: const u8[:], node_ip: const u8[:], readonly: bool,
                        sid: u8[>..]&, cid: u8[>..]&, sa_dir: const u8[:] = "") -> i64 {
    var config: u8[>..] = []; var sandbox: u8[>..] = [];
    var receipt: u8[>..] = [];
    receipt_path(rt,pod.node_uid[..],pod.meta.id[..],receipt);
    var start_lock = kboot_orm::Db { .. };
    defer kboot_orm::db_close(start_lock);
    if receipt.len > 0 {
        if !lock_receipts(rt,start_lock) { return -1; }
        // Another reconciler may have committed after our batch inventory.
        var current: WorkerContainer[>..] = [];
        if !worker_inventory(rt,pod.node_name[..],pod.node_uid[..],current,pod.meta.id[..]) ||
           current.len != 0 || !recover_sandbox(rt,pod,receipt[..]) { return -1; }
    }
    sandbox_config(pod,sandbox,rt.cluster_dns[..]);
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
    if result > 0 { return -1; }
    if result < 0 || !value(resp[..],1,sid,true) || !is_safe_container_id(sid[..]) {
        sid.clear();
        var ids: u8[..127][>..] = []; var uids: u8[..127][>..] = [];
        if !list_owned(rt,pod.node_name[..],pod.node_uid[..],ids,uids,attempt[..]) ||
           ids.len != 1 || uids[0][..] != pod.meta.id[..] { return -1; }
        sid.append(ids[0][..]);
    }
    // The runtime allocates the address during RunPodSandbox. Never reuse the
    // previous sandbox's address when expanding a restarted Pod's environment.
    var assigned = pod;
    if find(pod.env_json[..],"status.podIP") >= 0 ||
       find(pod.command[..],"$(POD_IP)") >= 0 || find(pod.args[..],"$(POD_IP)") >= 0 {
        var network = runtime_ctx::ContainerState { .. };
        var unused: u8[>..] = [];
        let ok, failure = inspect_sandbox(rt,sid[..],pod.meta.id[..],pod.node_name[..],network,false,unused,pod.node_uid[..]);
        if !ok || kboot_ddd::is_err(failure) || network.ip_address.len == 0 { return -1; }
        assigned.pod_ip = network.ip_address;
    }
    // Execute `initContainers` sequentially to exit 0 inside the Pod sandbox before creating main container.
    if !readonly && assigned.extra.len > 2 && find(assigned.extra[..], "\"initContainers\"") >= 0 {
        var inodes: json::Node[>..] = []; var ibuf: u8[>..] = [];
        let exroot, iperr = json::parse(assigned.extra[..], inodes, ibuf);
        if iperr.len == 0 && exroot {
            let inits = json::member(exroot, "initContainers");
            if inits {
                var ic .= inits.first;
                while ic {
                    if !run_sub_container(rt, sid[..], sandbox[..], assigned, ic, cm, secret, bind, node_ip, readonly, sa_dir, true) {
                        return -1;
                    }
                    ic .= ic.next;
                }
            }
        }
    }
    if !container_config(assigned,cm,secret,bind,node_ip,config,readonly,sa_dir) { return -1; }
    krun_cri::pb_write_kv_entry(config,9,"k3s.io/sandbox",sid[..]);
    req.clear(); krun_cri::pb_write_string_field(req,1,sid[..]);
    krun_cri::pb_write_submsg_always(req,2,config[..]);
    krun_cri::pb_write_submsg_always(req,3,sandbox[..]);
    let created = rpc(rt,"CreateContainer",req[..],resp,err);
    if created != 0 { return created; }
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
struct PullRequest { image: u8[..255] = "" }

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
        let _ = rpc(client,"PullImage",req[..],resp,err);
    }
}

// Parse `.dockerconfigjson` ("auths": {"<reg>": {"username","password","auth"}}) into CRI AuthConfig protobuf.
fn encode_dockerconfig_auth(docker_json: const u8[:], image_ref: const u8[:], auth_pb: u8[>..]&) -> bool {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, perr = json::parse(docker_json, nodes, buf);
    let auths = json::member(root, "auths");
    if perr.len > 0 || !auths || !auths.first { return false; }
    let slash = find(image_ref, "/");
    let has_reg = slash > 0 && (find(image_ref[..slash], ".") >= 0 || find(image_ref[..slash], ":") >= 0);
    let want_reg: const u8[:] = if has_reg { image_ref[..slash] } else { "" };
    var chosen .= auths.first;
    var cur .= auths.first;
    while cur {
        if want_reg.len > 0 && (cur.key == want_reg || find(cur.key, want_reg) >= 0) { chosen .= cur; break; }
        cur .= cur.next;
    }
    let user = pod_wire::field(chosen, "username");
    let pass = pod_wire::field(chosen, "password");
    let auth_tok = pod_wire::field(chosen, "auth");
    if user.len == 0 && pass.len == 0 && auth_tok.len == 0 { return false; }
    if user.len > 0 { krun_cri::pb_write_string_field(auth_pb, 1, user); }
    if pass.len > 0 { krun_cri::pb_write_string_field(auth_pb, 2, pass); }
    if auth_tok.len > 0 { krun_cri::pb_write_string_field(auth_pb, 3, auth_tok); }
    return true;
}

fn start_pod(rt: const RuntimeClient&, pod: const workload_ctx::PodAggregate&, cm: const u8[:],
             secret: const u8[:], bind: const u8[:], node_ip: const u8[:], cid: u8[>..]&, st: runtime_ctx::ContainerState&,
             sa_dir: const u8[:] = "", pull_auth: const u8[:] = "") -> bool {
    if pod.meta.id.len == 0 || pod.node_name.len == 0 { return false; }
    var pull_policy: u8[..15] = "IfNotPresent";
    if pod.extra.len > 2 && find(pod.extra[..], "\"imagePullPolicy\"") >= 0 {
        var pn: json::Node[>..] = []; var pb: u8[>..] = [];
        let ex, perr = json::parse(pod.extra[..], pn, pb);
        if perr.len == 0 && ex {
            let pp = pod_wire::field(ex, "imagePullPolicy");
            if pp.len > 0 { pull_policy = kboot_ddd::clip(pp, 15); }
        }
    }
    var image: u8[>..] = []; var req: u8[>..] = []; var pull_req: u8[>..] = []; var resp: u8[>..] = []; var err: u8[>..] = [];
    krun_cri::pb_write_string_field(image,1,pod.image[..]);
    krun_cri::pb_write_submsg_always(req,1,image[..]);
    pull_req.append(req[..]);
    if pull_auth.len > 0 { krun_cri::pb_write_submsg_always(pull_req, 2, pull_auth); }
    if pull_policy[..] == "Always" {
        let _ = rpc(rt,"PullImage",pull_req[..],resp,err);
    }
    resp.clear(); err.clear();
    if rpc(rt,"ImageStatus",req[..],resp,err) != 0 { return false; }
    if !value(resp[..],1,image) {
        if pull_policy[..] == "Never" { return false; }
        if rt.background_pull {
            let _, available = qpoll<PullSlot>();
            if available { qput(PullRequest { image: pod.image }); }
            return false;
        }
        if rpc(rt,"PullImage",pull_req[..],resp,err) != 0 { return false; }
    }
    var sid: u8[>..] = [];
    var cleanup = true;
    defer { if cleanup && sid.len > 0 { let _ = remove_sandbox(rt,sid[..]); } }
    if create_pod_container(rt,pod,cm,secret,bind,node_ip,false,sid,cid,sa_dir) != 0 { return false; }
    if launch_container(rt,pod,sid[..],cid[..],st,cleanup) != 0 { return false; }
    // Launch any multi-container sidecars inside the same Pod sandbox (shared netns + emptyDir).
    if pod.extra.len > 2 && find(pod.extra[..], "\"sidecars\"") >= 0 {
        var snodes: json::Node[>..] = []; var sbuf: u8[>..] = [];
        let exroot, sperr = json::parse(pod.extra[..], snodes, sbuf);
        if sperr.len == 0 && exroot {
            let sidecars = json::member(exroot, "sidecars");
            if sidecars && sidecars.first {
                var sbox: u8[>..] = [];
                sandbox_config(pod, sbox, rt.cluster_dns[..]);
                var sc .= sidecars.first;
                while sc {
                    if !run_sub_container(rt, sid[..], sbox[..], pod, sc, cm, secret, bind, node_ip, false, sa_dir, false) {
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

fn inspect_container(rt: const RuntimeClient&, cid: const u8[:], expected_uid: const u8[:], node: const u8[:], st: runtime_ctx::ContainerState&, node_uid: const u8[:] = "") -> bool, kboot_ddd::DomainError {
    var info: u8[>..] = [];
    return inspect_with_info(rt,cid,expected_uid,node,st,false,info,node_uid);
}

fn dial_pod_tcp(rt: const RuntimeClient&, cid: const u8[:], uid: const u8[:], node: const u8[:],
                ip: const u8[:], port: i32, node_uid: const u8[:]) -> i64 {
    var st = runtime_ctx::ContainerState { .. };
    var info: u8[>..] = [];
    let found,err = inspect_with_info(rt,cid,uid,node,st,true,info,node_uid);
    if !found || kboot_ddd::is_err(err) || !st.running || ip.len == 0 || st.ip_address[..] != ip { return -1; }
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
    var uid: u8[>..] = []; var v: u8[>..] = [];
    while pos < data.len {
        if !krun_client::field(data[..],pos,tag,number,item) || tag != 1 ||
           !value(item[..],1,cid,true) || !is_safe_container_id(cid[..]) ||
           !value(item[..],2,sid,true) || !is_safe_container_id(sid[..]) ||
           !label(item[..],8,runtime_ctx::MANAGED_BY_KEY,v) || v[..] != runtime_ctx::MANAGED_BY_VAL ||
           !label(item[..],8,"k3s.io/node",v) || v[..] != node ||
           !label(item[..],8,"k3s.io/node-uid",v) || v[..] != node_uid ||
           !label(item[..],8,"k3s.io/uid",uid) || uid.len == 0 || uid.len > 63 { return false; }
        entries.push(WorkerContainer { uid: uid[..], cid: cid[..], sid: sid[..] });
    }
    return true;
}

fn recover_start(rt: const RuntimeClient&, entries: const WorkerContainer[:],
                 pod: const workload_ctx::PodAggregate&, st: runtime_ctx::ContainerState&) -> bool {
    var candidate: i64 = -1;
    for i in entries.len {
        if entries[i].uid[..] != pod.meta.id[..] { continue; }
        if candidate >= 0 { return false; }
        candidate = i;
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

fn cleanup_pod(rt: const RuntimeClient&, node: const u8[:], node_uid: const u8[:], uid: const u8[:]) -> bool {
    if uid.len == 0 { return false; }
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
    if st.log_path.len == 0 || !os::read_file(st.log_path[..],raw) {
        return kboot_ddd::err_infra("cri_logs","container log unavailable on this node");
    }
    out.clear();
    var p: i64 = 0;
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
    let exists, err = inspect_container(rt,cid,expected_uid,node,st,node_uid);
    if kboot_ddd::is_err(err) { return err; }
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
