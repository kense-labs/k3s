// Bounded Context: Runtime ACL (Kiri Container Runtime Anti-Corruption Layer)
// Strict DDD Domain Layer: pure naming, ownership, spec translation, and state mapping.
// Zero Unix socket or HTTP I/O here — infrastructure/kiri_runtime.k executes the wire calls.

namespace runtime_ctx;

import std;
import json;
import kboot_ddd;
import src.domain.workload_ctx;

@kboot_ddd::BoundedContext("runtime", "1.0")
struct RuntimeContext {}

let MANAGED_BY_KEY: const u8[:] = "k3s.io/managed-by";
let MANAGED_BY_VAL: const u8[:] = "k3s";

// ---------------------------------------------------------------------------
// Deterministic Kiri Container Naming & Ownership Isolation
// ---------------------------------------------------------------------------

// Format: k3s_<namespace>_<podname>_<uid_suffix8>
// Guarantees uniqueness and zero collision with Kiri user or plugin containers.
@kboot_ddd::Invariant("kiri_container_isolation")
fn kiri_container_name(pod: const workload_ctx::PodAggregate&, out: u8[>..]&) -> bool {
    if pod.ns.len == 0 || pod.name.len == 0 || pod.meta.id.len < 8 { return false; }
    let uid = pod.meta.id[..];
    let tail = uid[uid.len - 8..];
    out.clear();
    format(out, "k3s_", pod.ns[..], "_", pod.name[..], "_", tail);
    return true;
}

// Guard: K3s may ONLY manage/stop/delete containers whose name starts with `k3s_`
// and are NOT Kiri internal plugin containers (`kiri-plugin-*`).
fn is_k3s_owned_container(container_name: const u8[:]) -> bool {
    var clean = container_name;
    if clean.len > 0 && clean[0] == '/' { clean = clean[1..]; }
    if starts_with(clean, "kiri-plugin-") { return false; }
    return starts_with(clean, "k3s_");
}

// ---------------------------------------------------------------------------
// Kiri Container Create JSON Translation (Docker Engine API v1.44+)
// ---------------------------------------------------------------------------

fn append_env_object(env_json: const u8[:], out: u8[>..]&, count: i64&) {
    if env_json.len < 2 || env_json[0] != '{' { return; }
    var r = json::reader(env_json);
    var scratch: u8[>..] = [];
    json::each_member(r) { key =>
        scratch.clear();
        let val = json::read_string(r, scratch);
        if key.len > 0 && !contains(key, '=') {
            if count > 0 { out.push(','); }
            var kv: u8[>..] = [];
            kv.append(key);
            kv.push('=');
            kv.append(val);
            json::format_string(out, kv[..]);
            count += 1;
        }
    }
}

fn append_env_object_downward(env_json: const u8[:], pod: const workload_ctx::PodAggregate&, out: u8[>..]&, count: i64&) {
    if env_json.len < 2 || env_json[0] != '{' { return; }
    var r = json::reader(env_json);
    var scratch: u8[>..] = [];
    json::each_member(r) { key =>
        scratch.clear();
        let val = json::read_string(r, scratch);
        if key.len > 0 && !contains(key, '=') {
            if count > 0 { out.push(','); }
            var kv: u8[>..] = [];
            kv.append(key);
            kv.push('=');
            if val == "__fieldRef:metadata.name" { kv.append(pod.name[..]); }
            else if val == "__fieldRef:metadata.namespace" { kv.append(pod.ns[..]); }
            else if val == "__fieldRef:status.hostIP" { kv.append("127.0.0.1"); }
            else if val == "__fieldRef:status.podIP" { kv.append(if pod.pod_ip.len > 0 { pod.pod_ip[..] } else { "127.0.0.1" }); }
            else if val == "__fieldRef:spec.nodeName" { kv.append(pod.node_name[..]); }
            else { kv.append(val); }
            json::format_string(out, kv[..]);
            count += 1;
        }
    }
}

fn expand_k8s_var_refs(s: const u8[:], pod: const workload_ctx::PodAggregate&, out: u8[>..]&) {
    var i: i64 = 0;
    while i < s.len {
        if i + 2 < s.len && s[i] == '$' && s[i + 1] == '(' {
            var e = i + 2;
            while e < s.len && s[e] != ')' { e += 1; }
            if e < s.len {
                let vn = s[i + 2..e];
                if vn == "NODE_IP" || vn == "HOST_IP" { out.append("127.0.0.1"); i = e + 1; continue; }
                if vn == "POD_NAMESPACE" { out.append(pod.ns[..]); i = e + 1; continue; }
                if vn == "POD_NAME" { out.append(pod.name[..]); i = e + 1; continue; }
                if vn == "POD_IP" { out.append(if pod.pod_ip.len > 0 { pod.pod_ip[..] } else { "127.0.0.1" }); i = e + 1; continue; }
                if vn == "NODE_NAME" { out.append(if pod.node_name.len > 0 { pod.node_name[..] } else { "k3s-node-1" }); i = e + 1; continue; }
            }
        }
        out.push(s[i]);
        i += 1;
    }
}

fn append_json_str_array(arr_json: const u8[:], pod: const workload_ctx::PodAggregate&, out: u8[>..]&, argc: i64&) -> bool {
    var nodes: json::Node[>..] = [];
    var buf: u8[>..] = [];
    let root, err = json::parse(arr_json, nodes, buf);
    if err.len > 0 || !root { return false; }
    var cur .= root.first;
    while cur {
        let s, ok = json::as_string(cur);
        if ok {
            if argc > 0 { out.push(','); }
            var exp: u8[>..] = [];
            expand_k8s_var_refs(s, pod, exp);
            json::format_string(out, exp[..]);
            argc += 1;
        }
        cur .= cur.next;
    }
    return true;
}

fn build_kiri_create_body_with_bind(pod: const workload_ctx::PodAggregate&,
                                    cm_env_json: const u8[:],
                                    sec_env_json: const u8[:],
                                    host_bind_path: const u8[:],
                                    out: u8[>..]&) -> kboot_ddd::DomainError {
    if !workload_ctx::image_ref_valid(pod.image[..]) {
        return kboot_ddd::err_validation("image", "invalid image for Kiri create");
    }
    var tmp: u8[>..] = [];
    tmp.append("{\"Image\":");
    json::format_string(tmp, pod.image[..]);
    if pod.name.len > 0 {
        tmp.append(",\"Hostname\":");
        json::format_string(tmp, pod.name[..]);
    }

    // Command + Args -> Docker Cmd array (supports both full JSON string arrays `[...]` and legacy flat strings)
    if pod.command.len > 0 || pod.args.len > 0 {
        tmp.append(",\"Cmd\":[");
        var argc: i64 = 0;
        let cmd_is_arr = pod.command.len >= 2 && pod.command[0] == '[';
        let args_is_arr = pod.args.len >= 2 && pod.args[0] == '[';
        if pod.command.len > 0 {
            if cmd_is_arr {
                let _ = append_json_str_array(pod.command[..], pod, tmp, argc);
            } else {
                json::format_string(tmp, pod.command[..]);
                argc += 1;
            }
        }
        if pod.args.len > 0 {
            if args_is_arr {
                // Legacy K3s/kact compat: `command: ["/bin/sh"]` + single-element `args: ["echo ..."]` (without `-c`)
                let is_bare_sh = pod.command[..] == "[\"/bin/sh\"]" || pod.command[..] == "[\"sh\"]" || pod.command[..] == "/bin/sh" || pod.command[..] == "sh";
                if is_bare_sh && !starts_with(pod.args[..], "[\"-c\"") && !starts_with(pod.args[..], "[\"sh\"") && !starts_with(pod.args[..], "[\"/bin/sh\"") {
                    if argc > 0 { tmp.push(','); }
                    json::format_string(tmp, "-c");
                    argc += 1;
                }
                let _ = append_json_str_array(pod.args[..], pod, tmp, argc);
            } else if !cmd_is_arr && (pod.command[..] == "/bin/sh" || pod.command[..] == "sh") {
                if argc > 0 { tmp.push(','); }
                json::format_string(tmp, "-c");
                tmp.push(',');
                json::format_string(tmp, pod.args[..]);
                argc += 2;
            } else {
                let s = pod.args[..];
                var pos: i64 = 0;
                while pos < s.len {
                    while pos < s.len && s[pos] == ' ' { pos += 1; }
                    let start = pos;
                    while pos < s.len && s[pos] != ' ' { pos += 1; }
                    if pos > start {
                        if argc > 0 { tmp.push(','); }
                        json::format_string(tmp, s[start..pos]);
                        argc += 1;
                    }
                }
            }
        }
        tmp.push(']');
    }

    // Env array merging ConfigMap + Secret + Pod explicit env (with Downward API fieldRef expansion)
    tmp.append(",\"Env\":[");
    var env_count: i64 = 0;
    append_env_object(cm_env_json, tmp, env_count);
    append_env_object(sec_env_json, tmp, env_count);
    append_env_object_downward(pod.env_json[..], pod, tmp, env_count);
    tmp.push(']');

    // Labels for Kiri/K3s ownership isolation
    tmp.append(",\"Labels\":{");
    tmp.append("\"k3s.io/managed-by\":\"k3s\",\"k3s.io/namespace\":");
    json::format_string(tmp, pod.ns[..]);
    tmp.append(",\"k3s.io/pod\":");
    json::format_string(tmp, pod.name[..]);
    tmp.append(",\"k3s.io/uid\":");
    json::format_string(tmp, pod.meta.id[..]);
    if pod.node_name.len > 0 {
        tmp.append(",\"k3s.io/node\":");
        json::format_string(tmp, pod.node_name[..]);
    }
    tmp.push('}');

    if pod.container_port > 0 {
        format(tmp, ",\"ExposedPorts\":{\"", pod.container_port, "/tcp\":{}}");
    }
    tmp.append(",\"HostConfig\":{\"SecurityOpt\":[\"no-new-privileges:true\"],\"ExtraHosts\":[\"kubernetes:10.43.0.1\",\"kubernetes.default:10.43.0.1\",\"kubernetes.default.svc:10.43.0.1\",\"kubernetes.default.svc.cluster.local:10.43.0.1\"]");
    if pod.container_port > 0 && pod.host_port > 0 {
        format(tmp, ",\"PortBindings\":{\"", pod.container_port, "/tcp\":[{\"HostIp\":\"127.0.0.1\",\"HostPort\":\"", pod.host_port, "\"}]}");
    }
    if host_bind_path.len > 0 && pod.mount_path.len > 0 {
        var bind_spec: u8[>..] = [];
        format(bind_spec, host_bind_path, ":", pod.mount_path[..]);
        tmp.append(",\"Binds\":[");
        json::format_string(tmp, bind_spec[..]);
        tmp.push(']');
    }
    tmp.append("}}");

    out.clear();
    out.append(tmp[..]);
    return kboot_ddd::ok_err();
}

fn build_kiri_create_body(pod: const workload_ctx::PodAggregate&,
                          cm_env_json: const u8[:],
                          sec_env_json: const u8[:],
                          out: u8[>..]&) -> kboot_ddd::DomainError {
    return build_kiri_create_body_with_bind(pod, cm_env_json, sec_env_json, "", out);
}

// ---------------------------------------------------------------------------
// Kiri Container Status -> Kubernetes Pod Phase Mapping
// ---------------------------------------------------------------------------

struct KiriContainerState {
    id: u8[..127] = "",
    name: u8[..127] = "",
    status: u8[..31] = "",
    running: bool = false,
    exit_code: i64 = 0,
    ip_address: u8[..63] = "",
}

fn map_kiri_phase(st: const KiriContainerState&) -> const u8[:] {
    if st.running || st.status[..] == "running" { return "Running"; }
    if st.status[..] == "created" || st.status[..] == "restarting" { return "ContainerCreating"; }
    if st.status[..] == "exited" || st.status[..] == "dead" {
        return if st.exit_code == 0 { "Succeeded" } else { "Failed" };
    }
    return "Pending";
}
