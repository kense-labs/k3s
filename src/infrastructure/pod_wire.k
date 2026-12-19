namespace pod_wire;

import std;
import json;
import src.domain.workload_ctx;
import src.domain.cluster_ctx;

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

fn read_context(node: json::Node?, pod: bool, security: workload_ctx::PodSecurityPosture&, deployment: bool = false) -> bool {
    if !node { return true; }
    match node.val { Obj => {}, _ => { return false; }, }
    var item = node.first;
    while item {
        let key = item.key;
        if deployment && !pod && key == "capabilities" {
            if !valid_capabilities(item) { return false; }
        } else if key == "runAsUser" || key == "runAsGroup" {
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

// Closed schemas: never retain unknown fields or duplicate object members.
fn only(node: json::Node?, a: const u8[:], b: const u8[:] = "", c: const u8[:] = "", d: const u8[:] = "") -> bool {
    guard node else { return false; }
    match node.val { Obj => {}, _ => { return false; }, }
    var f = node.first;
    while f {
        let member = json::member(node,f.key);
        if !member || f.key.len == 0 || (f.key != a && f.key != b && f.key != c && f.key != d) || member != f { return false; }
        f .= f.next;
    }
    return true;
}

fn array(node: json::Node?) -> bool {
    guard node else { return false; }
    match node.val { Arr => { return true; }, _ => { return false; }, }
}

fn valid_capabilities(node: json::Node?) -> bool {
    if !only(node,"add","drop") { return false; }
    for key in ["add","drop"] {
        let list = json::member(node,key);
        if !list || !array(list) { return false; }
        let entry = list.first;
        if !entry || entry.next { return false; }
        let value, ok = json::as_string(entry);
        if !ok { return false; }
        if key == "add" && value != "NET_BIND_SERVICE" { return false; }
        if key == "drop" && value != "all" && value != "ALL" { return false; }
    }
    return true;
}

// Positive integral quantities only. CPU is measured in millicores; memory in bytes.
fn quantity(s: const u8[:], cpu: bool) -> i64 {
    if s.len == 0 || s.len > 21 { return 0; }
    var n: i64 = 0;
    var i = 0;
    while i < s.len && s[i] >= '0' && s[i] <= '9' {
        let digit = (s[i] - '0') as i64;
        if n > (9223372036854775807 - digit) / 10 { return 0; }
        n = n * 10 + digit;
        i += 1;
    }
    let unit = s[i..];
    var scale: i64 = 1;
    if cpu {
        if unit == "" { scale = 1000; }
        else if unit != "m" { return 0; }
    } else if unit == "Ki" { scale = 1024; }
    else if unit == "Mi" { scale = 1048576; }
    else if unit == "Gi" { scale = 1073741824; }
    else if unit != "" { return 0; }
    if n > 9223372036854775807 / scale { return 0; }
    return n * scale;
}

fn valid_resources(node: json::Node?) -> bool {
    if !only(node,"requests","limits") { return false; }
    let requests = json::member(node,"requests");
    let limits = json::member(node,"limits");
    if requests && !only(requests,"cpu","memory") { return false; }
    if limits && !only(limits,"memory") { return false; }
    if json::member(requests,"cpu") && quantity(field(requests,"cpu"),true) == 0 { return false; }
    let requested = quantity(field(requests,"memory"),false);
    let limit = quantity(field(limits,"memory"),false);
    if json::member(requests,"memory") && requested == 0 { return false; }
    if json::member(limits,"memory") && (limit == 0 || requested > limit) { return false; }
    return true;
}

fn memory_limit(raw: const u8[:]) -> i64 {
    if raw.len == 0 { return 0; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(raw,nodes,buf);
    if err.len > 0 { return 0; }
    let resources = json::member(root,"resources");
    return quantity(field(json::member(resources,"limits"),"memory"),false);
}

fn container_name(raw: const u8[:]) -> u8[..63] {
    var name: u8[..63] = "main";
    if raw.len > 0 {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, err = json::parse(raw,nodes,buf);
        let value = field(root,"name");
        if err.len == 0 && cluster_ctx::dns_label_valid(value) { name = value; }
    }
    return name;
}

fn protocol(port: json::Node?) -> const u8[:] {
    return if json::member(port,"protocol") { field(port,"protocol") } else { "TCP" };
}

fn valid_ports(list: json::Node?) -> bool {
    if !list || !array(list) { return false; }
    var p .= list.first;
    var count = 0;
    while p {
        count += 1;
        if count > 128 || !only(p,"name","containerPort","protocol") { return false; }
        let number, ok = json::as_i64(json::member(p,"containerPort"));
        let proto = protocol(p);
        if !ok || number < 1 || number > 65535 || (proto != "UDP" && proto != "TCP") { return false; }
        let name = field(p,"name");
        if json::member(p,"name") {
            if name.len > 15 || !cluster_ctx::dns_label_valid(name) { return false; }
            var letter = false; var dash = false;
            for ch in name {
                if ch >= 'a' && ch <= 'z' { letter = true; }
                if dash && ch == '-' { return false; }
                dash = ch == '-';
            }
            if !letter { return false; }
        }
        var prev = list.first;
        while prev && prev != p {
            let old, valid = json::as_i64(json::member(prev,"containerPort"));
            if !valid || (number == old && proto == protocol(prev)) ||
               (name.len > 0 && name == field(prev,"name")) { return false; }
            prev .= prev.next;
        }
        p .= p.next;
    }
    return true;
}

fn safe_component(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 253 || s == "." || starts_with(s,"..") { return false; }
    for ch in s {
        if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
           (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' { continue; }
        return false;
    }
    return true;
}

fn mount_path(s: const u8[:]) -> bool {
    if s.len < 2 || s.len > 127 || s[0] != '/' { return false; }
    var start = 1;
    var i = 1;
    while i <= s.len {
        if i == s.len || s[i] == '/' {
            if !safe_component(s[start..i]) { return false; }
            start = i + 1;
        }
        i += 1;
    }
    return true;
}

fn unique_before(list: json::Node?, item: json::Node?, key: const u8[:]) -> bool {
    guard list else { return false; }
    guard item else { return false; }
    let value = field(item,key);
    var prev = list.first;
    while prev && prev != item {
        if field(prev,key) == value { return false; }
        prev .= prev.next;
    }
    return true;
}

fn valid_config_map(cm: json::Node?) -> bool {
    if !only(cm,"name","optional","items","defaultMode") || !cluster_ctx::dns_label_valid(field(cm,"name")) { return false; }
    let dmode = json::member(cm,"defaultMode");
    if dmode {
        let mv, mok = json::as_i64(dmode);
        if !mok || mv != 420 { return false; }
    }
    let optional = json::member(cm,"optional");
    if optional {
        let flag, ok = json::as_bool(optional);
        if !ok { return false; }
    }
    let items = json::member(cm,"items");
    if !items { return true; }
    if !array(items) || !items.first { return false; }
    var item .= items.first;
    var count = 0;
    while item {
        count += 1;
        if count > 128 || !only(item,"key","path") || !safe_component(field(item,"key")) ||
           !safe_component(field(item,"path")) || !unique_before(items,item,"path") { return false; }
        item .= item.next;
    }
    return true;
}

fn valid_secret_vol(sec: json::Node?) -> bool {
    if !only(sec, "secretName", "optional", "items", "defaultMode") || !cluster_ctx::dns_label_valid(field(sec, "secretName")) { return false; }
    let dmode = json::member(sec, "defaultMode");
    if dmode { let mv, mok = json::as_i64(dmode); if !mok || mv < 0 || mv > 511 { return false; } }
    let optional = json::member(sec, "optional");
    if optional { let _, ok = json::as_bool(optional); if !ok { return false; } }
    let items = json::member(sec, "items");
    if !items { return true; }
    if !array(items) || !items.first { return false; }
    var item .= items.first;
    var count = 0;
    while item {
        count += 1;
        if count > 128 || !only(item, "key", "path") || !safe_component(field(item, "key")) ||
           !safe_component(field(item, "path")) || !unique_before(items, item, "path") { return false; }
        item .= item.next;
    }
    return true;
}

fn valid_projected_vol(proj: json::Node?) -> bool {
    if !only(proj, "sources", "defaultMode") { return false; }
    let dmode = json::member(proj, "defaultMode");
    if dmode { let mv, mok = json::as_i64(dmode); if !mok || mv < 0 || mv > 511 { return false; } }
    let srcs = json::member(proj, "sources");
    if !srcs || !array(srcs) || !srcs.first { return false; }
    var s .= srcs.first;
    var count = 0;
    while s {
        count += 1;
        if count > 32 { return false; }
        let cm = json::member(s, "configMap");
        let sec = json::member(s, "secret");
        let dapi = json::member(s, "downwardAPI");
        if cm {
            if !valid_config_map(cm) { return false; }
        } else if sec {
            if !only(sec, "name", "optional", "items") || !cluster_ctx::dns_label_valid(field(sec, "name")) { return false; }
        } else if dapi {
            let items = json::member(dapi, "items");
            if !items || !array(items) || !items.first { return false; }
            var di .= items.first;
            while di {
                if !safe_component(field(di, "path")) || field(json::member(di, "fieldRef"), "fieldPath").len == 0 { return false; }
                di .= di.next;
            }
        } else {
            return false;
        }
        s .= s.next;
    }
    return true;
}

fn valid_empty_dir(ed: json::Node?) -> bool {
    guard ed else { return false; }
    match ed.val { Obj => {}, _ => { return false; }, }
    return true;
}

fn valid_volumes(volumes: json::Node?, mounts: json::Node?, allow_empty_dir: bool = true) -> bool {
    if !volumes && !mounts { return true; }
    if !volumes || !mounts || !array(volumes) || !array(mounts) { return false; }
    var count = 0;
    var v .= volumes.first;
    while v {
        count += 1;
        if count > 64 || !cluster_ctx::dns_label_valid(field(v,"name")) || !unique_before(volumes,v,"name") { return false; }
        let has_cm = json::member(v,"configMap");
        let has_ed = json::member(v,"emptyDir");
        let has_sec = json::member(v,"secret");
        let has_proj = json::member(v,"projected");
        if has_cm && !has_ed && !has_sec && !has_proj {
            if !only(v,"name","configMap") || !valid_config_map(has_cm) { return false; }
        } else if allow_empty_dir && has_ed && !has_cm && !has_sec && !has_proj {
            if !only(v,"name","emptyDir") || !valid_empty_dir(has_ed) { return false; }
        } else if has_sec && !has_cm && !has_ed && !has_proj {
            if !only(v,"name","secret") || !valid_secret_vol(has_sec) { return false; }
        } else if has_proj && !has_cm && !has_ed && !has_sec {
            if !only(v,"name","projected") || !valid_projected_vol(has_proj) { return false; }
        } else {
            return false;
        }
        v .= v.next;
    }
    var matched_vols = 0;
    var m .= mounts.first;
    while m {
        if !only(m,"name","readOnly","mountPath","subPath") || !mount_path(field(m,"mountPath")) ||
           !unique_before(mounts,m,"name") || !unique_before(mounts,m,"mountPath") { return false; }
        let sp = json::member(m, "subPath");
        if sp && !safe_component(field(m, "subPath")) { return false; }
        var source .= volumes.first;
        while source && field(source,"name") != field(m,"name") { source .= source.next; }
        if !source { return false; }
        let ro_n = json::member(m,"readOnly");
        if json::member(source,"configMap") {
            let ro, ok = json::as_bool(ro_n);
            if !ok || !ro { return false; }
        } else if ro_n {
            let _, ok = json::as_bool(ro_n);
            if !ok { return false; }
        }
        matched_vols += 1;
        m .= m.next;
    }
    return matched_vols == count;
}

fn valid_node_selector(ns: json::Node?) -> bool {
    guard ns else { return false; }
    match ns.val { Obj => {}, _ => { return false; }, }
    var f .= ns.first;
    while f {
        let _, ok = json::as_string(f);
        if !ok || f.key.len == 0 || f.key.len > 253 { return false; }
        f .= f.next;
    }
    return true;
}

fn valid_tolerations(tols: json::Node?) -> bool {
    guard tols else { return false; }
    match tols.val { Arr => {}, _ => { return false; }, }
    var item .= tols.first;
    while item {
        match item.val { Obj => {}, _ => { return false; }, }
        let op = field(item, "operator");
        if op.len > 0 && op != "Equal" && op != "Exists" { return false; }
        let eff = field(item, "effect");
        if eff.len > 0 && eff != "NoSchedule" && eff != "PreferNoSchedule" && eff != "NoExecute" { return false; }
        item .= item.next;
    }
    return true;
}

fn valid_probe(pr: json::Node?) -> bool {
    guard pr else { return false; }
    match pr.val { Obj => {}, _ => { return false; }, }
    let hg = json::member(pr, "httpGet");
    let ts = json::member(pr, "tcpSocket");
    if !hg && !ts { return false; }
    if hg {
        let p, ok = json::as_i64(json::member(hg, "port"));
        if !ok || p < 1 || p > 65535 { return false; }
    }
    if ts {
        let p, ok = json::as_i64(json::member(ts, "port"));
        if !ok || p < 1 || p > 65535 { return false; }
    }
    return true;
}

fn valid_sub_container(sc: json::Node?) -> bool {
    guard sc else { return false; }
    match sc.val { Obj => {}, _ => { return false; }, }
    let nm = field(sc, "name");
    let img = field(sc, "image");
    if !cluster_ctx::dns_label_valid(nm) || img.len == 0 || img.len > 255 { return false; }
    var cmd: u8[>..] = []; var args: u8[>..] = [];
    if !serialize_str_array(json::member(sc, "command"), cmd) || cmd.len > 255 { return false; }
    if !serialize_str_array(json::member(sc, "args"), args) || args.len > 511 { return false; }
    return true;
}

// Generic JSON serializer for dynamic objects (nodeSelector, tolerations, affinity, probes, initContainers, sidecars)
recursive fn append_raw_json(node: json::Node?, out: u8[>..]&, depth: i32) {
    guard node else { out.append("null"); return; }
    if depth > 20 { out.append("null"); return; }
    match node.val {
        Str s => { json::format_string(out, s.s); },
        Int n => { format(out, n.v); },
        Bool b => { format(out, b.v); },
        Arr => {
            out.push('[');
            var item .= node.first;
            while item {
                append_raw_json(item, out, depth + 1);
                item .= item.next;
                if item { out.push(','); }
            }
            out.push(']');
        },
        Obj => {
            out.push('{');
            var f .= node.first;
            while f {
                json::format_string(out, f.key);
                out.push(':');
                append_raw_json(f, out, depth + 1);
                f .= f.next;
                if f { out.push(','); }
            }
            out.push('}');
        },
        _ => { out.append("null"); },
    }
}

fn append_raw_member(node: json::Node?, key: const u8[:], out: u8[>..]&) {
    let value = json::member(node, key);
    if !value { return; }
    if out.len > 1 { out.push(','); }
    json::format_string(out, key); out.push(':');
    append_raw_json(value, out, 0);
}

// Emit validated values in a fixed member order, preserving array order.
recursive fn append_value(node: json::Node?, out: u8[>..]&) {
    guard node else { return; }
    match node.val {
        Str s => { json::format_string(out,s.s); },
        Int n => { format(out,n.v); },
        Bool b => { format(out,b.v); },
        Arr => {
            out.push('[');
            var item .= node.first;
            while item {
                append_value(item,out);
                item .= item.next;
                if item { out.push(','); }
            }
            out.push(']');
        },
        Obj => {
            out.push('{');
            var first = true;
            for key in ["name","containerPort","protocol","requests","limits","cpu","memory","configMap","emptyDir",
                        "secret","secretName","projected","sources","downwardAPI","fieldRef","fieldPath","subPath",
                        "optional","defaultMode","items","key","path","mountPath","readOnly","add","drop"] {
                let value = json::member(node,key);
                if value {
                    if !first { out.push(','); }
                    first = false;
                    json::format_string(out,key); out.push(':');
                    append_value(value,out);
                }
            }
            out.push('}');
        },
        _ => {},
    }
}

fn append_member(node: json::Node?, key: const u8[:], out: u8[>..]&) {
    let value = json::member(node,key);
    if !value { return; }
    if out.len > 1 { out.push(','); }
    json::format_string(out,key); out.push(':');
    append_value(value,out);
}

fn deployment_extra(spec: json::Node?, c: json::Node?, out: u8[>..]&) -> bool {
    let ports = json::member(c,"ports");
    let resources = json::member(c,"resources");
    if ports && !valid_ports(ports) { return false; }
    if resources && !valid_resources(resources) { return false; }
    if json::member(c,"name") && !cluster_ctx::dns_label_valid(field(c,"name")) { return false; }
    if !valid_volumes(json::member(spec,"volumes"),json::member(c,"volumeMounts")) { return false; }
    out.push('{');
    append_member(c,"ports",out);
    append_member(c,"resources",out);
    append_member(spec,"volumes",out);
    append_member(spec,"dnsPolicy",out);
    append_member(spec,"serviceAccountName",out);
    append_member(spec,"automountServiceAccountToken",out);
    append_member(c,"volumeMounts",out);
    append_member(c,"name",out);
    append_member(json::member(c,"securityContext"),"capabilities",out);
    out.push('}');
    return out.len <= 4095;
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
    extra: u8[..4095] = "",
}

// The scalar port remains the primary port for legacy callers.
fn container(spec: json::Node?, result: Container&, deployment: bool = false) -> bool {
    let runtime_class = json::member(spec,"runtimeClassName");
    if runtime_class && field(spec,"runtimeClassName") != "krun" { return false; }
    let list = json::member(spec,"containers");
    if !list { return false; }
    match list.val { Arr => {}, _ => { return false; }, }
    var c = list.first;
    if !c { return false; }
    // Validate optional sidecar containers (`containers[1..]`, max 7 sidecars, unique names per K8s spec)
    let c0_nm_raw = field(c, "name");
    let c0_nm: const u8[:] = if c0_nm_raw.len > 0 { c0_nm_raw } else { "main" };
    var has_sidecars = false;
    var sc_cur .= c.next;
    var sc_cnt = 0;
    while sc_cur {
        sc_cnt += 1;
        if sc_cnt > 7 || !valid_sub_container(sc_cur) { return false; }
        let sc_nm = field(sc_cur, "name");
        if sc_nm == c0_nm || !unique_before(list, sc_cur, "name") { return false; }
        has_sidecars = true;
        sc_cur .= sc_cur.next;
    }
    // `ephemeralContainers` remains unsupported; `initContainers` is validated & executed in krun.
    let eph = json::member(spec,"ephemeralContainers");
    if eph {
        match eph.val { Arr => {}, _ => { return false; }, }
        if eph.first { return false; }
    }
    let init_c = json::member(spec,"initContainers");
    var has_init = false;
    if init_c {
        match init_c.val { Arr => {}, _ => { return false; }, }
        var ic .= init_c.first;
        var ic_cnt = 0;
        while ic {
            ic_cnt += 1;
            if ic_cnt > 8 || !valid_sub_container(ic) { return false; }
            has_init = true;
            ic .= ic.next;
        }
    }
    if json::member(c,"restartPolicy") || json::member(spec,"resources") { return false; }
    let resources = json::member(c,"resources");
    if resources && !deployment && !valid_resources(resources) { return false; }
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
            if (!deployment && first.next) || !ok || n < 1 || n > 65535 { return false; }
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
    let context = json::member(c,"securityContext");
    if !read_context(json::member(spec,"securityContext"),true,security) ||
       !read_context(context,false,security,deployment) { return false; }
    var retained: u8[>..] = [];
    let policy = field(spec,"dnsPolicy");
    if json::member(spec,"dnsConfig") || (json::member(spec,"dnsPolicy") && policy != "Default" && policy != "ClusterFirst") { return false; }
    let sa_node = json::member(spec,"serviceAccountName");
    if sa_node {
        let sa_s, sa_ok = json::as_string(sa_node);
        if !sa_ok || (sa_s.len > 0 && !cluster_ctx::dns_label_valid(sa_s)) { return false; }
    }
    let auto_node = json::member(spec,"automountServiceAccountToken");
    if auto_node {
        let _, auto_ok = json::as_bool(auto_node);
        if !auto_ok { return false; }
    }
    let ns_node = json::member(spec, "nodeSelector");
    if ns_node && !valid_node_selector(ns_node) { return false; }
    let tols_node = json::member(spec, "tolerations");
    if tols_node && !valid_tolerations(tols_node) { return false; }
    let aff_node = json::member(spec, "affinity");
    if aff_node { match aff_node.val { Obj => {}, _ => { return false; }, } }
    let tsc_node = json::member(spec, "topologySpreadConstraints");
    if tsc_node && !array(tsc_node) { return false; }
    let pc_name = field(spec, "priorityClassName");
    if json::member(spec, "priorityClassName") && pc_name.len > 0 && !cluster_ctx::dns_label_valid(pc_name) { return false; }
    let rprobe = json::member(c, "readinessProbe");
    if rprobe && !valid_probe(rprobe) { return false; }
    let lprobe = json::member(c, "livenessProbe");
    if lprobe && !valid_probe(lprobe) { return false; }
    let ipp = field(c, "imagePullPolicy");
    if json::member(c, "imagePullPolicy") && ipp != "Always" && ipp != "IfNotPresent" && ipp != "Never" { return false; }
    let ips_node = json::member(spec, "imagePullSecrets");
    if ips_node {
        if !array(ips_node) { return false; }
        var is_cur .= ips_node.first;
        var is_cnt = 0;
        while is_cur {
            is_cnt += 1;
            if is_cnt > 16 || !only(is_cur, "name") || !cluster_ctx::dns_label_valid(field(is_cur, "name")) { return false; }
            is_cur .= is_cur.next;
        }
    }

    // Check if Pod volumes are non-PVC (`emptyDir` / `configMap`) so we retain them in `extra`
    let spec_vols = json::member(spec, "volumes");
    let c_mounts = json::member(c, "volumeMounts");
    var pod_non_pvc_vols = false;
    if !deployment && spec_vols {
        match spec_vols.val { Arr => {}, _ => { return false; }, }
        if spec_vols.first && !json::member(spec_vols.first, "persistentVolumeClaim") {
            if !valid_volumes(spec_vols, c_mounts, true) { return false; }
            pod_non_pvc_vols = true;
        }
    }

    if deployment {
        if !deployment_extra(spec,c,retained) { return false; }
        if ns_node || tols_node || aff_node || tsc_node || pc_name.len > 0 || rprobe || lprobe || has_init || has_sidecars || ipp.len > 0 || ips_node {
            if retained.len > 1 && retained[retained.len - 1] == '}' { retained.pop(); }
            append_raw_member(spec, "nodeSelector", retained);
            append_raw_member(spec, "tolerations", retained);
            append_raw_member(spec, "affinity", retained);
            append_raw_member(spec, "topologySpreadConstraints", retained);
            if pc_name.len > 0 { append_member(spec, "priorityClassName", retained); }
            append_raw_member(c, "readinessProbe", retained);
            append_raw_member(c, "livenessProbe", retained);
            if ipp.len > 0 { append_member(c, "imagePullPolicy", retained); }
            if ips_node { append_member(spec, "imagePullSecrets", retained); }
            if has_init { append_raw_member(spec, "initContainers", retained); }
            if has_sidecars {
                if retained.len > 1 { retained.push(','); }
                retained.append("\"sidecars\":[");
                var sc .= c.next;
                while sc {
                    append_raw_json(sc, retained, 0);
                    sc .= sc.next;
                    if sc { retained.push(','); }
                }
                retained.push(']');
            }
            retained.push('}');
            if retained.len > 4095 { return false; }
        }
    } else if policy.len > 0 || sa_node || auto_node || ns_node || tols_node || aff_node || tsc_node || pc_name.len > 0 ||
              resources || rprobe || lprobe || has_init || has_sidecars || pod_non_pvc_vols || ipp.len > 0 || ips_node {
        retained.push('{');
        append_member(spec,"dnsPolicy",retained);
        append_member(spec,"serviceAccountName",retained);
        append_member(spec,"automountServiceAccountToken",retained);
        if ipp.len > 0 { append_member(c, "imagePullPolicy", retained); }
        if ips_node { append_member(spec, "imagePullSecrets", retained); }
        if resources { append_member(c, "resources", retained); }
        if pc_name.len > 0 { append_member(spec, "priorityClassName", retained); }
        if pod_non_pvc_vols {
            append_member(spec, "volumes", retained);
            append_member(c, "volumeMounts", retained);
        }
        append_raw_member(spec, "nodeSelector", retained);
        append_raw_member(spec, "tolerations", retained);
        append_raw_member(spec, "affinity", retained);
        append_raw_member(spec, "topologySpreadConstraints", retained);
        append_raw_member(c, "readinessProbe", retained);
        append_raw_member(c, "livenessProbe", retained);
        if has_init { append_raw_member(spec, "initContainers", retained); }
        if has_sidecars {
            if retained.len > 1 { retained.push(','); }
            retained.append("\"sidecars\":[");
            var sc .= c.next;
            while sc {
                append_raw_json(sc, retained, 0);
                sc .= sc.next;
                if sc { retained.push(','); }
            }
            retained.push(']');
        }
        retained.push('}');
        if retained.len > 4095 { return false; }
    }
    result = Container { security: security, image: image, command: cmd[..], args: args[..], env: env[..],
                         cm: cm[..], secret: sec[..], port: port, host: host, extra: retained[..] };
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
                    port: i64, host: i64, security: const workload_ctx::PodSecurityPosture&, out: u8[>..]&, extra: json::Node? = null) {
    if security.uid >= 0 || security.deny_escalation || security.read_only_root_fs || json::member(extra,"capabilities") {
        format(out,",\"securityContext\":{\"runAsNonRoot\":",security.run_as_non_root);
        if security.uid >= 0 { format(out,",\"runAsUser\":",security.uid); }
        if security.gid >= 0 { format(out,",\"runAsGroup\":",security.gid); }
        if security.deny_escalation { out.append(",\"allowPrivilegeEscalation\":false"); }
        if security.read_only_root_fs { out.append(",\"readOnlyRootFilesystem\":true"); }
        append_member(extra,"capabilities",out);
        out.push('}');
    }
    if command.len > 0 { out.append(",\"command\":"); append_argv(command,out); }
    if args.len > 0 { out.append(",\"args\":"); append_argv(args,out); }
    if env.len > 2 { append_env(env,out); }
    append_member(extra,"resources",out);
    append_member(extra,"volumeMounts",out);
    append_member(extra,"ports",out);
    append_raw_member(extra,"readinessProbe",out);
    append_raw_member(extra,"livenessProbe",out);
    if port > 0 && !json::member(extra,"ports") {
        format(out,",\"ports\":[{\"containerPort\":",port);
        if host > 0 { format(out,",\"hostPort\":",host); }
        out.append("}]");
    }
}

// Finish the primary container (+ optional sidecars) and put volumes/scheduling fields on its enclosing PodSpec.
fn append_spec_tail(command: const u8[:], args: const u8[:], env: const u8[:], port: i64, host: i64,
                    security: const workload_ctx::PodSecurityPosture&, raw: const u8[:], out: u8[>..]&) {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let extra, err = json::parse(raw,nodes,buf);
    if raw.len == 0 || err.len > 0 {
        append_execution(command,args,env,port,host,security,out);
        out.append("}]");
        return;
    }
    append_execution(command,args,env,port,host,security,out,extra);
    out.push('}');
    let sidecars = json::member(extra, "sidecars");
    if sidecars && array(sidecars) {
        var sc .= sidecars.first;
        while sc {
            out.push(',');
            append_raw_json(sc, out, 0);
            sc .= sc.next;
        }
    }
    out.push(']');
    append_raw_member(extra,"initContainers",out);
    append_member(extra,"volumes",out);
    append_member(extra,"dnsPolicy",out);
    append_member(extra,"serviceAccountName",out);
    append_member(extra,"automountServiceAccountToken",out);
    append_raw_member(extra,"nodeSelector",out);
    append_raw_member(extra,"tolerations",out);
    append_raw_member(extra,"affinity",out);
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
