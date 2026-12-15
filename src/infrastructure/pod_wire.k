namespace pod_wire;

import std;
import json;
import src.domain.workload_ctx;

fn serialize_str_array(arr: json::Node?, out: u8[>..]&) -> bool {
    if !arr { return true; }
    match arr.val { Arr => {}, _ => { return false; }, }
    out.push('[');
    var cur .= arr.first;
    while cur {
        let s, ok = json::as_string(cur);
        if !ok || contains(s,0) { return false; }
        json::format_string(out,s);
        cur .= cur.next;
        if cur { out.push(','); }
    }
    out.push(']');
    return true;
}

fn field(node: json::Node?, key: const u8[:]) -> const u8[:] {
    let s, ok = json::as_string(json::member(node,key));
    return if ok { s } else { "" };
}

// Keep field references typed. A literal value must never become a reference.
fn extract_env_array(arr: json::Node?, out: u8[>..]&) -> bool {
    out.push('{');
    if arr {
        match arr.val { Arr => {}, _ => { return false; }, }
        var item = arr.first;
        while item {
            let key = field(item,"name");
            if key.len == 0 || contains(key,0) || contains(key,'=') { return false; }
            var prev = arr.first;
            while prev && prev != item {
                if field(prev,"name") == key { return false; }
                prev .= prev.next;
            }
            json::format_string(out,key);
            out.push(':');
            let source = json::member(item,"valueFrom");
            let literal = json::member(item,"value");
            if source {
                if literal { return false; }
                let path = field(json::member(source,"fieldRef"),"fieldPath");
                if path != "metadata.name" && path != "metadata.namespace" && path != "status.hostIP" &&
                   path != "status.podIP" && path != "spec.nodeName" { return false; }
                out.append("{\"fieldPath\":");
                json::format_string(out,path);
                out.push('}');
            } else {
                let v, ok = json::as_string(literal);
                if (literal && !ok) || contains(v,0) { return false; }
                json::format_string(out,v);
            }
            if out.len >= 1023 { return false; }
            item .= item.next;
            if item { out.push(','); }
        }
    }
    out.push('}');
    return true;
}

fn append_env(raw: const u8[:], out: u8[>..]&) {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(raw,nodes,buf);
    if err.len > 0 || !root || !root.first { return; }
    var item .= root.first;
    out.append(",\"env\":[");
    while item {
        out.append("{\"name\":");
        json::format_string(out,item.key);
        let v, literal = json::as_string(item);
        if literal {
            out.append(",\"value\":");
            json::format_string(out,v);
        } else {
            out.append(",\"valueFrom\":{\"fieldRef\":{\"fieldPath\":");
            json::format_string(out,field(item,"fieldPath"));
            out.append("}}");
        }
        out.push('}');
        item .= item.next;
        if item { out.push(','); }
    }
    out.push(']');
}

fn read_context(node: json::Node?, pod: bool, security: workload_ctx::PodSecurityPosture&) -> bool {
    if !node { return true; }
    match node.val { Obj => {}, _ => { return false; }, }
    var item = node.first;
    while item {
        let key = item.key;
        if key == "runAsUser" || key == "runAsGroup" {
            let n, ok = json::as_i64(item);
            if !ok || n < 0 || n > 2147483647 { return false; }
            if key == "runAsUser" { security.uid = n; } else { security.gid = n; }
        } else {
            let flag, ok = json::as_bool(item);
            if !ok { return false; }
            if key == "runAsNonRoot" { security.run_as_non_root = flag; }
            else if pod { return false; }
            else if key == "privileged" { security.privileged = flag; }
            else if key == "readOnlyRootFilesystem" { security.read_only_root_fs = flag; }
            else if key == "allowPrivilegeEscalation" && !flag { security.deny_escalation = true; }
            else { return false; }
        }
        item .= item.next;
    }
    return true;
}

struct Container {
    security: workload_ctx::PodSecurityPosture = workload_ctx::PodSecurityPosture { .. },
    image: u8[..255] = "",
    command: u8[..255] = "",
    args: u8[..511] = "",
    env: u8[..1023] = "{}",
    cm: u8[..63] = "",
    secret: u8[..63] = "",
    port: i64 = 0,
    host: i64 = 0,
}

// The storage model has one container and one port. Reject ambiguous requests
// before persisting a subset of their execution semantics.
fn container(spec: json::Node?, result: Container&) -> bool {
    let runtime_class = json::member(spec,"runtimeClassName");
    if runtime_class && field(spec,"runtimeClassName") != "krun" { return false; }
    let list = json::member(spec,"containers");
    if !list { return false; }
    match list.val { Arr => {}, _ => { return false; }, }
    var c = list.first;
    if !c || c.next { return false; }
    // Do not acknowledge lifecycle or resource guarantees we cannot enforce.
    for key in ["initContainers","ephemeralContainers"] {
        let extra = json::member(spec,key);
        if extra {
            match extra.val { Arr => {}, _ => { return false; }, }
            if extra.first { return false; }
        }
    }
    if json::member(c,"restartPolicy") || json::member(spec,"resources") { return false; }
    let resources = json::member(c,"resources");
    if resources {
        match resources.val { Obj => {}, _ => { return false; }, }
        if resources.first { return false; }
    }
    let image = field(c,"image");
    var cmd: u8[>..] = []; var args: u8[>..] = []; var env: u8[>..] = [];
    var cm: u8[>..] = []; var sec: u8[>..] = [];
    if image.len > 255 ||
       !serialize_str_array(json::member(c,"command"),cmd) || cmd.len > 255 ||
       !serialize_str_array(json::member(c,"args"),args) || args.len > 511 ||
       !extract_env_array(json::member(c,"env"),env) ||
       !extract_sources(c,cm,sec) { return false; }
    var port: i64 = 0; var host: i64 = 0;
    let ports = json::member(c,"ports");
    if ports {
        match ports.val { Arr => {}, _ => { return false; }, }
        var first = ports.first;
        if first {
            let n, ok = json::as_i64(json::member(first,"containerPort"));
            if first.next || !ok || n < 1 || n > 65535 { return false; }
            port = n;
            let hp = json::member(first,"hostPort");
            if hp {
                let h, valid = json::as_i64(hp);
                if !valid || h < 0 || h > 65535 { return false; }
                host = h;
            }
        }
    }
    var security = workload_ctx::PodSecurityPosture { .. };
    for key in ["hostNetwork","hostPID","hostIPC"] {
        let field_node = json::member(spec,key);
        if field_node {
            let flag, ok = json::as_bool(field_node);
            if !ok || flag { return false; }
        }
    }
    if !read_context(json::member(spec,"securityContext"),true,security) ||
       !read_context(json::member(c,"securityContext"),false,security) { return false; }
    result = Container { security: security, image: image, command: cmd[..], args: args[..], env: env[..],
                         cm: cm[..], secret: sec[..], port: port, host: host };
    return true;
}

fn append_argv(raw: const u8[:], out: u8[>..]&) {
    var reader = json::reader(raw); var tmp: u8[>..] = [];
    out.push('[');
    var first = true;
    json::each_element(reader) {
        tmp.clear();
        let arg = json::read_string(reader,tmp);
        if !first { out.push(','); }
        first = false;
        json::format_string(out,arg);
    }
    out.push(']');
}

fn append_execution(command: const u8[:], args: const u8[:], env: const u8[:],
                    port: i64, host: i64, security: const workload_ctx::PodSecurityPosture&, out: u8[>..]&) {
    if security.uid >= 0 || security.deny_escalation || security.read_only_root_fs {
        format(out,",\"securityContext\":{\"runAsNonRoot\":",security.run_as_non_root);
        if security.uid >= 0 { format(out,",\"runAsUser\":",security.uid); }
        if security.gid >= 0 { format(out,",\"runAsGroup\":",security.gid); }
        if security.deny_escalation { out.append(",\"allowPrivilegeEscalation\":false"); }
        if security.read_only_root_fs { out.append(",\"readOnlyRootFilesystem\":true"); }
        out.push('}');
    }
    if command.len > 0 { out.append(",\"command\":"); append_argv(command,out); }
    if args.len > 0 { out.append(",\"args\":"); append_argv(args,out); }
    if env.len > 2 { append_env(env,out); }
    if port > 0 {
        format(out,",\"ports\":[{\"containerPort\":",port);
        if host > 0 { format(out,",\"hostPort\":",host); }
        out.append("}]");
    }
}

// The persisted projection has one slot per source, in ConfigMap then Secret order.
fn extract_sources(container: json::Node?, cm: u8[>..]&, sec: u8[>..]&) -> bool {
    let sources = json::member(container,"envFrom");
    if !sources { return true; }
    match sources.val { Arr => {}, _ => { return false; }, }
    var item = sources.first;
    while item {
        var source = item.first;
        if !source || source.next { return false; }
        var ref = source.first;
        if !ref || ref.next || ref.key != "name" { return false; }
        let name, ok = json::as_string(ref);
        if !ok || name.len == 0 || name.len > 63 || contains(name,0) { return false; }
        if source.key == "configMapRef" && cm.len == 0 && sec.len == 0 { cm.append(name); }
        else if source.key == "secretRef" && sec.len == 0 { sec.append(name); }
        else { return false; }
        item .= item.next;
    }
    return true;
}

fn append_sources(cm: const u8[:], sec: const u8[:], out: u8[>..]&) {
    if cm.len == 0 && sec.len == 0 { return; }
    out.append(",\"envFrom\":[");
    if cm.len > 0 {
        out.append("{\"configMapRef\":{\"name\":");
        json::format_string(out,cm);
        out.append("}}");
    }
    if sec.len > 0 {
        if cm.len > 0 { out.push(','); }
        out.append("{\"secretRef\":{\"name\":");
        json::format_string(out,sec);
        out.append("}}");
    }
    out.push(']');
}
