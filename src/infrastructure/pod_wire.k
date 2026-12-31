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

fn valid_cap_name(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 32 { return false; }
    for ch in s {
        if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' { continue; }
        return false;
    }
    return true;
}

fn valid_seccomp_profile(node: json::Node?) -> bool {
    if !only(node, "type", "localhostProfile") { return false; }
    let t = field(node, "type");
    if t != "RuntimeDefault" && t != "Unconfined" && t != "Localhost" { return false; }
    if t == "Localhost" && field(node, "localhostProfile").len == 0 { return false; }
    return true;
}

fn valid_rel_path(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 253 || s[0] == '/' { return false; }
    var start = 0;
    var i = 0;
    while i <= s.len {
        if i == s.len || s[i] == '/' {
            if !safe_component(s[start..i]) { return false; }
            start = i + 1;
        }
        i += 1;
    }
    return true;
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
                let fref = json::member(source,"fieldRef");
                let cmref = json::member(source,"configMapKeyRef");
                let secref = json::member(source,"secretKeyRef");
                let rref = json::member(source,"resourceFieldRef");
                if fref {
                    let path = field(fref,"fieldPath");
                    if path != "metadata.name" && path != "metadata.namespace" && path != "metadata.uid" &&
                       path != "status.hostIP" && path != "status.podIP" && path != "status.podIPs" &&
                       path != "status.hostIPs" && path != "spec.nodeName" && path != "spec.serviceAccountName" &&
                       !starts_with(path,"metadata.labels[") && !starts_with(path,"metadata.annotations[") {
                        return false;
                    }
                    out.append("{\"fieldPath\":");
                    json::format_string(out,path);
                    out.push('}');
                } else if cmref {
                    let cname = field(cmref,"name");
                    let ckey = field(cmref,"key");
                    if cname.len == 0 || ckey.len == 0 { return false; }
                    out.append("{\"configMapKeyRef\":{\"name\":");
                    json::format_string(out,cname);
                    out.append(",\"key\":");
                    json::format_string(out,ckey);
                    let opt = json::member(cmref,"optional");
                    if opt {
                        let ov, ook = json::as_bool(opt);
                        if !ook { return false; }
                        if ov { out.append(",\"optional\":true"); }
                    }
                    out.append("}}");
                } else if secref {
                    let sname = field(secref,"name");
                    let skey = field(secref,"key");
                    if sname.len == 0 || skey.len == 0 { return false; }
                    out.append("{\"secretKeyRef\":{\"name\":");
                    json::format_string(out,sname);
                    out.append(",\"key\":");
                    json::format_string(out,skey);
                    let opt = json::member(secref,"optional");
                    if opt {
                        let ov, ook = json::as_bool(opt);
                        if !ook { return false; }
                        if ov { out.append(",\"optional\":true"); }
                    }
                    out.append("}}");
                } else if rref {
                    let rname = field(rref,"resource");
                    if rname.len == 0 { return false; }
                    out.append("{\"resourceFieldRef\":{\"resource\":");
                    json::format_string(out,rname);
                    let div = field(rref,"divisor");
                    if div.len > 0 { out.append(",\"divisor\":"); json::format_string(out,div); }
                    let cname = field(rref,"containerName");
                    if cname.len > 0 { out.append(",\"containerName\":"); json::format_string(out,cname); }
                    out.append("}}");
                } else {
                    return false;
                }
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
        } else if json::member(item,"configMapKeyRef") || json::member(item,"secretKeyRef") || json::member(item,"resourceFieldRef") {
            out.append(",\"valueFrom\":");
            append_raw_json(item,out,0);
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

fn baseline_cap_allowed(cap: const u8[:]) -> bool {
    return cap == "AUDIT_WRITE" || cap == "CHOWN" || cap == "DAC_OVERRIDE" || cap == "FOWNER" ||
           cap == "FSETID" || cap == "KILL" || cap == "MKNOD" || cap == "NET_BIND_SERVICE" ||
           cap == "SETFCAP" || cap == "SETGID" || cap == "SETPCAP" || cap == "SETUID" || cap == "SYS_CHROOT";
}

fn baseline_sysctl_allowed(name: const u8[:]) -> bool {
    return name == "kernel.shm_rmid_forced" || name == "net.ipv4.ip_local_port_range" ||
           name == "net.ipv4.tcp_syncookies" || name == "net.ipv4.ping_group_range" ||
           name == "net.ipv4.ip_unprivileged_port_start" || name == "net.ipv4.ip_local_reserved_ports" ||
           name == "net.ipv4.tcp_keepalive_time" || name == "net.ipv4.tcp_fin_timeout" ||
           name == "net.ipv4.tcp_keepalive_intvl" || name == "net.ipv4.tcp_keepalive_probes";
}

fn read_context(node: json::Node?, pod: bool, security: workload_ctx::PodSecurityPosture&, deployment: bool = false) -> bool {
    if !node { return true; }
    match node.val { Obj => {}, _ => { return false; }, }
    var item = node.first;
    while item {
        let key = item.key;
        if !pod && key == "capabilities" {
            if !valid_capabilities(item) { return false; }
            let adds = json::member(item, "add");
            if adds {
                var ac .= adds.first;
                while ac {
                    let cs, cok = json::as_string(ac);
                    if cok && !baseline_cap_allowed(cs) { security.unsafe_caps = true; }
                    if cok && cs != "NET_BIND_SERVICE" { security.restricted_unsafe_caps = true; }
                    ac .= ac.next;
                }
            }
            let drops = json::member(item, "drop");
            var drops_all = false;
            if drops {
                var dc .= drops.first;
                while dc {
                    let ds, dok = json::as_string(dc);
                    if dok && ds == "ALL" { drops_all = true; break; }
                    dc .= dc.next;
                }
            }
            if !drops_all { security.restricted_unsafe_caps = true; }
        } else if key == "seccompProfile" {
            if !valid_seccomp_profile(item) { return false; }
            if field(item, "type") == "Unconfined" { security.unconfined_seccomp = true; }
        } else if key == "seLinuxOptions" || key == "windowsOptions" {
            match item.val { Obj => {}, _ => { return false; }, }
        } else if pod && key == "fsGroup" {
            let n, ok = json::as_i64(item);
            if !ok || n < 0 || n > 2147483647 { return false; }
        } else if pod && key == "supplementalGroups" {
            if !array(item) { return false; }
            var g .= item.first;
            while g {
                let gn, gok = json::as_i64(g);
                if !gok || gn < 0 || gn > 2147483647 { return false; }
                g .= g.next;
            }
        } else if pod && key == "fsGroupChangePolicy" {
            let s, ok = json::as_string(item);
            if !ok || (s != "OnRootMismatch" && s != "Always") { return false; }
        } else if pod && key == "sysctls" {
            if !array(item) { return false; }
            var sc_it .= item.first;
            while sc_it {
                let sn = field(sc_it, "name");
                if sn.len > 0 && !baseline_sysctl_allowed(sn) { security.unsafe_sysctls = true; }
                sc_it .= sc_it.next;
            }
        } else if !pod && key == "procMount" {
            let s, ok = json::as_string(item);
            if !ok || (s != "Default" && s != "Unmasked") { return false; }
            if s == "Unmasked" { security.unmasked_proc = true; }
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
            else if key == "allowPrivilegeEscalation" { if !flag { security.deny_escalation = true; } }
            else { return false; }
        }
        item .= item.next;
    }
    return true;
}

// Closed schemas: never retain unknown fields or duplicate object members.
fn only(node: json::Node?, a: const u8[:], b: const u8[:] = "", c: const u8[:] = "", d: const u8[:] = "", e: const u8[:] = "") -> bool {
    guard node else { return false; }
    match node.val { Obj => {}, _ => { return false; }, }
    var f = node.first;
    while f {
        let member = json::member(node,f.key);
        if !member || f.key.len == 0 || (f.key != a && f.key != b && f.key != c && f.key != d && f.key != e) || member != f { return false; }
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
    let add_list = json::member(node,"add");
    let drop_list = json::member(node,"drop");
    if !add_list && !drop_list { return false; }
    for key in ["add","drop"] {
        let list = json::member(node,key);
        if !list { continue; }
        if !array(list) { return false; }
        var entry .= list.first;
        var count = 0;
        while entry {
            count += 1;
            if count > 32 { return false; }
            let value, ok = json::as_string(entry);
            if !ok || !valid_cap_name(value) { return false; }
            entry .= entry.next;
        }
        if count == 0 { return false; }
    }
    return true;
}

// Positive integral (and decimal CPU) quantities. CPU is measured in millicores; memory in bytes.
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
    if cpu && i < s.len && s[i] == '.' {
        i += 1;
        var frac: i64 = 0;
        var fmul: i64 = 100;
        var fdigits = 0;
        while i < s.len && s[i] >= '0' && s[i] <= '9' {
            if fmul > 0 { frac += (s[i] - '0') * fmul; fmul /= 10; }
            fdigits += 1;
            i += 1;
        }
        if fdigits == 0 || i != s.len { return 0; }
        if n > (9223372036854775807 - frac) / 1000 { return 0; }
        return n * 1000 + frac;
    }
    let unit = s[i..];
    var scale: i64 = 1;
    if cpu {
        if unit == "" { scale = 1000; }
        else if unit != "m" { return 0; }
    } else if unit == "Ki" { scale = 1024; }
    else if unit == "Mi" { scale = 1048576; }
    else if unit == "Gi" { scale = 1073741824; }
    else if unit == "Ti" { scale = 1099511627776; }
    else if unit == "k" { scale = 1000; }
    else if unit == "M" { scale = 1000000; }
    else if unit == "G" { scale = 1000000000; }
    else if unit != "" { return 0; }
    if n > 9223372036854775807 / scale { return 0; }
    return n * scale;
}

fn is_zero_quantity(s: const u8[:]) -> bool {
    return s == "0" || s == "0m" || s == "0Ki" || s == "0Mi" || s == "0Gi" || s == "0k" || s == "0M" || s == "0G";
}

fn valid_resource_map(m: json::Node?) -> bool {
    guard m else { return true; }
    match m.val { Obj => {}, _ => { return false; }, }
    var f .= m.first;
    while f {
        let k = f.key;
        if k == "cpu" {
            let s = field(m, "cpu");
            if !is_zero_quantity(s) && quantity(s, true) == 0 { return false; }
        } else if k == "memory" || k == "ephemeral-storage" {
            let s = field(m, k);
            if !is_zero_quantity(s) && quantity(s, false) == 0 { return false; }
        } else if find(k, "/") > 0 || starts_with(k, "hugepages-") || k == "storage" {
            let s, sok = json::as_string(f);
            let n, nok = json::as_i64(f);
            if (!sok || s.len == 0) && (!nok || n < 0) { return false; }
        } else {
            return false;
        }
        f .= f.next;
    }
    return true;
}

// Use one decoder at creation, after patch merge, and on admission reads.
fn valid_limit_range(root: json::Node?) -> bool {
    let limits = json::member(json::member(root,"spec"),"limits");
    if !limits || !limits.first { return false; }
    match limits.val { Arr => {}, _ => { return false; }, }
    var item .= limits.first;
    while item {
        let scope = field(item,"type");
        if scope != "Container" && scope != "Pod" && scope != "PersistentVolumeClaim" { return false; }
        if !valid_resource_map(json::member(item,"min")) ||
           !valid_resource_map(json::member(item,"max")) ||
           !valid_resource_map(json::member(item,"default")) ||
           !valid_resource_map(json::member(item,"defaultRequest")) { return false; }
        item .= item.next;
    }
    return true;
}

fn valid_resources(node: json::Node?) -> bool {
    if !only(node,"requests","limits","claims") { return false; }
    let requests = json::member(node,"requests");
    let limits = json::member(node,"limits");
    if !valid_resource_map(requests) || !valid_resource_map(limits) { return false; }
    let requested = quantity(field(requests,"memory"),false);
    let limit = quantity(field(limits,"memory"),false);
    if json::member(limits,"memory") && !is_zero_quantity(field(limits,"memory")) && requested > limit { return false; }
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
        if count > 128 || !only(p,"name","containerPort","protocol","hostPort","hostIP") { return false; }
        let number, ok = json::as_i64(json::member(p,"containerPort"));
        let proto = protocol(p);
        if !ok || number < 1 || number > 65535 || (proto != "UDP" && proto != "TCP") { return false; }
        let hpn = json::member(p,"hostPort");
        if hpn {
            let hpv, hpok = json::as_i64(hpn);
            if !hpok || hpv < 0 || hpv > 65535 { return false; }
        }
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
    let trimmed = if s.len > 2 && s[s.len - 1] == '/' { s[..s.len - 1] } else { s };
    var start = 1;
    var i = 1;
    while i <= trimmed.len {
        if i == trimmed.len || trimmed[i] == '/' {
            if !safe_component(trimmed[start..i]) { return false; }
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
    if !only(cm,"name","optional","items","defaultMode") || !cluster_ctx::dns_subdomain_valid(field(cm,"name")) { return false; }
    let dmode = json::member(cm,"defaultMode");
    if dmode {
        let mv, mok = json::as_i64(dmode);
        if !mok || mv < 0 || mv > 511 { return false; }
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
        if count > 128 || !only(item,"key","path","mode") || !safe_component(field(item,"key")) ||
           !valid_rel_path(field(item,"path")) || !unique_before(items,item,"path") { return false; }
        let imode = json::member(item,"mode");
        if imode { let mv, mok = json::as_i64(imode); if !mok || mv < 0 || mv > 511 { return false; } }
        item .= item.next;
    }
    return true;
}

fn valid_secret_vol(sec: json::Node?) -> bool {
    if !only(sec, "secretName", "optional", "items", "defaultMode") || !cluster_ctx::dns_subdomain_valid(field(sec, "secretName")) { return false; }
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
        if count > 128 || !only(item, "key", "path", "mode") || !safe_component(field(item, "key")) ||
           !valid_rel_path(field(item, "path")) || !unique_before(items, item, "path") { return false; }
        let imode = json::member(item, "mode");
        if imode { let mv, mok = json::as_i64(imode); if !mok || mv < 0 || mv > 511 { return false; } }
        item .= item.next;
    }
    return true;
}

fn valid_downward_api_vol(dapi: json::Node?) -> bool {
    if !only(dapi, "items", "defaultMode") { return false; }
    let dmode = json::member(dapi, "defaultMode");
    if dmode { let mv, mok = json::as_i64(dmode); if !mok || mv < 0 || mv > 511 { return false; } }
    let items = json::member(dapi, "items");
    if !items || !array(items) || !items.first { return false; }
    var di .= items.first;
    while di {
        if !valid_rel_path(field(di, "path")) { return false; }
        let fr = json::member(di, "fieldRef");
        let rfr = json::member(di, "resourceFieldRef");
        if !fr && !rfr { return false; }
        if fr && field(fr, "fieldPath").len == 0 { return false; }
        if rfr && field(rfr, "resource").len == 0 { return false; }
        di .= di.next;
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
        if count > 512 { return false; }
        let cm = json::member(s, "configMap");
        let sec = json::member(s, "secret");
        let dapi = json::member(s, "downwardAPI");
        let sat = json::member(s, "serviceAccountToken");
        let ctb = json::member(s, "clusterTrustBundle");
        let pcert = json::member(s, "podCertificate");
        if cm {
            if !valid_config_map(cm) { return false; }
        } else if sec {
            if !only(sec, "name", "optional", "items") || !cluster_ctx::dns_subdomain_valid(field(sec, "name")) { return false; }
        } else if dapi {
            if !valid_downward_api_vol(dapi) { return false; }
        } else if sat {
            match sat.val { Obj => {}, _ => { return false; }, }
            if !valid_rel_path(field(sat, "path")) { return false; }
        } else if ctb {
            match ctb.val { Obj => {}, _ => { return false; }, }
            if !valid_rel_path(field(ctb, "path")) { return false; }
        } else if pcert {
            match pcert.val { Obj => {}, _ => { return false; }, }
            if field(pcert, "signerName").len == 0 { return false; }
            let mexp = json::member(pcert, "maxExpirationSeconds");
            if mexp {
                let mv, mok = json::as_i64(mexp);
                if !mok || mv < 3600 || mv > 7862400 { return false; }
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
    let med = field(ed, "medium");
    if med.len > 0 && med != "Memory" && med != "HugePages" && !starts_with(med, "HugePages-") { return false; }
    let sl = json::member(ed, "sizeLimit");
    if sl {
        let sls, ok = json::as_string(sl);
        if !ok || quantity(sls, false) <= 0 { return false; }
    }
    return true;
}

// The scheduler and PVC store index claims by a nonempty 63-byte key.
// Reject an oversized reference before it can alias a truncated claim.
fn claim_length_valid(size: i64) -> bool
    ensures nonempty: !result || size > 0
    ensures fits: !result || size <= 63
    ensures complete: size < 1 || size > 63 || result
{
    return size > 0 && size <= 63;
}

fn valid_volumes(volumes: json::Node?, mounts: json::Node?, allow_empty_dir: bool = true) -> bool {
    if !volumes && !mounts { return true; }
    if !volumes || !array(volumes) { return false; }
    if mounts && !array(mounts) { return false; }
    var count = 0;
    var v .= volumes.first;
    while v {
        count += 1;
        if count > 256 || !cluster_ctx::dns_label_valid(field(v,"name")) || !unique_before(volumes,v,"name") { return false; }
        let has_cm = json::member(v,"configMap");
        let has_ed = json::member(v,"emptyDir");
        let has_sec = json::member(v,"secret");
        let has_proj = json::member(v,"projected");
        let has_dapi = json::member(v,"downwardAPI");
        let has_pvc = json::member(v,"persistentVolumeClaim");
        let has_csi = json::member(v,"csi");
        let has_hp = json::member(v,"hostPath");
        let has_img = json::member(v,"image");
        var kind_cnt = 0;
        if has_cm { kind_cnt += 1; }
        if has_ed { kind_cnt += 1; }
        if has_sec { kind_cnt += 1; }
        if has_proj { kind_cnt += 1; }
        if has_dapi { kind_cnt += 1; }
        if has_pvc { kind_cnt += 1; }
        if has_csi { kind_cnt += 1; }
        if has_hp { kind_cnt += 1; }
        if has_img { kind_cnt += 1; }
        if kind_cnt > 1 { return false; }
        if kind_cnt == 0 {
            if !only(v,"name") { return false; }
        } else if has_cm {
            if !only(v,"name","configMap") || !valid_config_map(has_cm) { return false; }
        } else if allow_empty_dir && has_ed {
            if !only(v,"name","emptyDir") || !valid_empty_dir(has_ed) { return false; }
        } else if has_sec {
            if !only(v,"name","secret") || !valid_secret_vol(has_sec) { return false; }
        } else if has_proj {
            if !only(v,"name","projected") || !valid_projected_vol(has_proj) { return false; }
        } else if has_dapi {
            if !only(v,"name","downwardAPI") || !valid_downward_api_vol(has_dapi) { return false; }
        } else if has_pvc {
            if !only(v,"name","persistentVolumeClaim") || !claim_length_valid(field(has_pvc,"claimName").len) { return false; }
        } else if has_csi {
            if !only(v,"name","csi") || field(has_csi,"driver").len == 0 { return false; }
        } else if has_hp {
            let hp_p = field(has_hp,"path");
            if !only(v,"name","hostPath") || !workload_ctx::mount_field_safe(hp_p) { return false; }
        } else if has_img {
            let iref = field(has_img,"reference");
            if !only(v,"name","image") || !workload_ctx::image_ref_valid(iref) || !workload_ctx::mount_field_safe(iref) { return false; }
        } else {
            return false;
        }
        v .= v.next;
    }
    if !mounts { return true; }
    var m .= mounts.first;
    while m {
        let mp = field(m,"mountPath");
        if !workload_ctx::mount_field_safe(mp) || !mount_path(mp) || !unique_before(mounts,m,"mountPath") { return false; }
        let sp = json::member(m, "subPath");
        let spe = json::member(m, "subPathExpr");
        if sp && (!workload_ctx::mount_field_safe(field(m, "subPath")) || !valid_rel_path(field(m, "subPath"))) { return false; }
        if spe && !workload_ctx::mount_field_safe(field(m, "subPathExpr")) { return false; }
        var source .= volumes.first;
        while source && field(source,"name") != field(m,"name") { source .= source.next; }
        if !source { return false; }
        let ro_n = json::member(m,"readOnly");
        if ro_n {
            let _, ok = json::as_bool(ro_n);
            if !ok { return false; }
        }
        m .= m.next;
    }
    return true;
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

fn valid_probe_port(pnode: json::Node?) -> bool {
    guard pnode else { return false; }
    let p, ok = json::as_i64(pnode);
    if ok { return p >= 1 && p <= 65535; }
    let s, sok = json::as_string(pnode);
    return sok && s.len > 0 && s.len <= 15 && cluster_ctx::dns_label_valid(s);
}

fn valid_probe(pr: json::Node?) -> bool {
    guard pr else { return false; }
    match pr.val { Obj => {}, _ => { return false; }, }
    let hg = json::member(pr, "httpGet");
    let ts = json::member(pr, "tcpSocket");
    let ex = json::member(pr, "exec");
    let gp = json::member(pr, "grpc");
    if !hg && !ts && !ex && !gp { return false; }
    if hg && !valid_probe_port(json::member(hg, "port")) { return false; }
    if ts && !valid_probe_port(json::member(ts, "port")) { return false; }
    return true;
}

fn valid_sub_container(sc: json::Node?) -> bool {
    if json::member(sc,"hostPort") { return false; }
    guard sc else { return false; }
    match sc.val { Obj => {}, _ => { return false; }, }
    let nm = field(sc, "name");
    let img = field(sc, "image");
    if !cluster_ctx::dns_label_valid(nm) || img.len == 0 || img.len > 255 { return false; }
    var cmd: u8[>..] = []; var args: u8[>..] = [];
    if !serialize_str_array(json::member(sc, "command"), cmd) || cmd.len > 4095 { return false; }
    if !serialize_str_array(json::member(sc, "args"), args) || args.len > 8191 { return false; }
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
            for key in ["name","containerPort","hostPort","hostIP","protocol","requests","limits","cpu","memory","ephemeral-storage","configMap","emptyDir",
                        "persistentVolumeClaim","claimName","secret","secretName","projected","sources","downwardAPI","fieldRef","fieldPath","resourceFieldRef","resource","divisor","containerName",
                        "serviceAccountToken","audience","expirationSeconds","clusterTrustBundle","signerName","labelSelector","matchLabels","matchExpressions","operator","values","podCertificate",
                        "keyType","credentialBundlePath","keyPath","certificateChainPath","maxExpirationSeconds","userAnnotations","subPath","subPathExpr","hostPath","type","image","reference","pullPolicy",
                        "optional","defaultMode","mode","items","key","path","mountPath","readOnly","add","drop"] {
                let value = json::member(node,key);
                if value {
                    if !first { out.push(','); }
                    first = false;
                    json::format_string(out,key); out.push(':');
                    if key == "labelSelector" || key == "matchLabels" || key == "userAnnotations" {
                        append_raw_json(value, out, 0);
                    } else {
                        append_value(value,out);
                    }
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
    append_raw_member(c,"resources",out);
    append_member(spec,"volumes",out);
    append_member(spec,"dnsPolicy",out);
    append_raw_member(spec,"dnsConfig",out);
    append_member(spec,"serviceAccountName",out);
    append_member(spec,"automountServiceAccountToken",out);
    append_member(c,"volumeMounts",out);
    append_member(c,"name",out);
    append_raw_member(c,"envFrom",out);
    append_member(json::member(c,"securityContext"),"capabilities",out);
    out.push('}');
    return out.len <= 65535;
}

struct Container {
    security: workload_ctx::PodSecurityPosture = workload_ctx::PodSecurityPosture { .. },
    image: u8[..255] = "",
    command: u8[..4095] = "",
    args: u8[..8191] = "",
    env: u8[..1023] = "{}",
    cm: u8[..63] = "",
    secret: u8[..63] = "",
    port: i64 = 0,
    host: i64 = 0,
    extra: u8[..65535] = "",
}

// The scalar port remains the primary port for legacy callers.
fn container(spec: json::Node?, result: Container&, deployment: bool = false) -> bool {
    let runtime_class = json::member(spec,"runtimeClassName");
    if runtime_class {
        let rc_s, rc_ok = json::as_string(runtime_class);
        if !rc_ok || rc_s.len == 0 || !cluster_ctx::dns_subdomain_valid(rc_s) { return false; }
    }
    let list = json::member(spec,"containers");
    if !list { return false; }
    match list.val { Arr => {}, _ => { return false; }, }
    var c = list.first;
    if !c { return false; }
    if json::member(c,"hostPort") { return false; }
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
       !serialize_str_array(json::member(c,"command"),cmd) || cmd.len > 4095 ||
       !serialize_str_array(json::member(c,"args"),args) || args.len > 8191 ||
       !extract_env_array(json::member(c,"env"),env) ||
       !extract_sources(c,cm,sec) { return false; }
    var port: i64 = 0; var host: i64 = 0;
    var any_host_port = false;
    let ports = json::member(c,"ports");
    if ports {
        if !valid_ports(ports) { return false; }
        var first = ports.first;
        if first {
            let n, ok = json::as_i64(json::member(first,"containerPort"));
            if !ok || n < 1 || n > 65535 { return false; }
            port = n;
            let hp = json::member(first,"hostPort");
            if hp {
                let h, valid = json::as_i64(hp);
                if !valid || h < 0 || h > 65535 { return false; }
                host = h;
            }
        }
        var pscan .= ports.first;
        while pscan {
            let hpi, hpi_ok = json::as_i64(json::member(pscan, "hostPort"));
            if hpi_ok && hpi > 0 { any_host_port = true; }
            pscan .= pscan.next;
        }
    }
    var security = workload_ctx::PodSecurityPosture { .. };
    var host_net = false;
    let hn_node = json::member(spec, "hostNetwork");
    if hn_node {
        let hnf, hnok = json::as_bool(hn_node);
        if !hnok { return false; }
        host_net = hnf;
        security.host_network = hnf;
    }
    for key in ["hostPID","hostIPC"] {
        let field_node = json::member(spec,key);
        if field_node {
            let flag, ok = json::as_bool(field_node);
            if !ok || flag { return false; }
        }
    }
    let pod_sc = json::member(spec,"securityContext");
    let sctls_node = if pod_sc { json::member(pod_sc, "sysctls") } else { null };
    let context = json::member(c,"securityContext");
    if host > 0 || any_host_port { security.has_host_port = true; }
    if !read_context(pod_sc,true,security) ||
       !read_context(context,false,security,deployment) { return false; }
    // Validate securityContext & hostPort across all sidecar containers and initContainers (prevent PSA bypass).
    var sc_psa .= c.next;
    while sc_psa {
        var sub_sec = workload_ctx::PodSecurityPosture { .. };
        if !read_context(pod_sc, true, sub_sec) ||
           !read_context(json::member(sc_psa, "securityContext"), false, sub_sec, deployment) { return false; }
        if sub_sec.privileged { security.privileged = true; }
        if sub_sec.unsafe_caps { security.unsafe_caps = true; }
        if sub_sec.restricted_unsafe_caps { security.restricted_unsafe_caps = true; }
        if sub_sec.unconfined_seccomp { security.unconfined_seccomp = true; }
        if sub_sec.unmasked_proc { security.unmasked_proc = true; }
        if !sub_sec.run_as_non_root || !sub_sec.deny_escalation || sub_sec.uid <= 0 {
            security.sub_restricted_violation = true;
        }
        let sp_ports = json::member(sc_psa, "ports");
        if sp_ports {
            var pi .= sp_ports.first;
            while pi {
                let hpv, hpok = json::as_i64(json::member(pi, "hostPort"));
                if hpok && hpv > 0 { security.has_host_port = true; }
                pi .= pi.next;
            }
        }
        sc_psa .= sc_psa.next;
    }
    if init_c {
        var ic_psa .= init_c.first;
        while ic_psa {
            var sub_sec = workload_ctx::PodSecurityPosture { .. };
            if !read_context(pod_sc, true, sub_sec) ||
               !read_context(json::member(ic_psa, "securityContext"), false, sub_sec, deployment) { return false; }
            if sub_sec.privileged { security.privileged = true; }
            if sub_sec.unsafe_caps { security.unsafe_caps = true; }
            if sub_sec.restricted_unsafe_caps { security.restricted_unsafe_caps = true; }
            if sub_sec.unconfined_seccomp { security.unconfined_seccomp = true; }
            if sub_sec.unmasked_proc { security.unmasked_proc = true; }
            if !sub_sec.run_as_non_root || !sub_sec.deny_escalation || sub_sec.uid <= 0 {
                security.sub_restricted_violation = true;
            }
            let ic_ports = json::member(ic_psa, "ports");
            if ic_ports {
                var pi .= ic_ports.first;
                while pi {
                    let hpv, hpok = json::as_i64(json::member(pi, "hostPort"));
                    if hpok && hpv > 0 { security.has_host_port = true; }
                    pi .= pi.next;
                }
            }
            ic_psa .= ic_psa.next;
        }
    }
    var retained: u8[>..] = [];
    let policy = field(spec,"dnsPolicy");
    let dns_cfg = json::member(spec,"dnsConfig");
    if dns_cfg {
        if !only(dns_cfg,"nameservers","searches","options") || !dns_cfg.first { return false; }
    }
    if json::member(spec,"dnsPolicy") && policy != "Default" && policy != "ClusterFirst" && policy != "ClusterFirstWithHostNet" && policy != "None" { return false; }
    let sa_node = json::member(spec,"serviceAccountName");
    if sa_node {
        let sa_s, sa_ok = json::as_string(sa_node);
        if !sa_ok || (sa_s.len > 0 && !cluster_ctx::dns_subdomain_valid(sa_s)) { return false; }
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
    if json::member(spec, "priorityClassName") && pc_name.len > 0 && !cluster_ctx::dns_subdomain_valid(pc_name) { return false; }
    let pp_name = field(spec, "preemptionPolicy");
    let rprobe = json::member(c, "readinessProbe");
    if rprobe && !valid_probe(rprobe) { return false; }
    let lprobe = json::member(c, "livenessProbe");
    if lprobe && !valid_probe(lprobe) { return false; }
    let sprobe = json::member(c, "startupProbe");
    if sprobe && !valid_probe(sprobe) { return false; }
    let ipp = field(c, "imagePullPolicy");
    let tmpol = field(c, "terminationMessagePolicy");
    let tmpath = field(c, "terminationMessagePath");
    if tmpath.len > 0 && (tmpath[0] != '/' || tmpath.len > 255 || find(tmpath, "..") >= 0) { return false; }
    if json::member(c, "imagePullPolicy") && ipp != "Always" && ipp != "IfNotPresent" && ipp != "Never" { return false; }
    let ips_node = json::member(spec, "imagePullSecrets");
    if ips_node {
        if !array(ips_node) { return false; }
        var is_cur .= ips_node.first;
        var is_cnt = 0;
        while is_cur {
            is_cnt += 1;
            if is_cnt > 16 || !only(is_cur, "name") || !cluster_ctx::dns_subdomain_valid(field(is_cur, "name")) { return false; }
            is_cur .= is_cur.next;
        }
    }

    // Check if Pod volumes are non-PVC (`emptyDir` / `configMap`) so we retain them in `extra`
    let spec_vols = json::member(spec, "volumes");
    let c_mounts = json::member(c, "volumeMounts");
    var pod_non_pvc_vols = false;
    if spec_vols {
        match spec_vols.val { Arr => {}, _ => { return false; }, }
        var vchk .= spec_vols.first;
        while vchk {
            if json::member(vchk, "hostPath") { security.has_host_path = true; }
            vchk .= vchk.next;
        }
        let sv0 .= spec_vols.first;
        if !deployment && sv0 {
            // Retain volumes/volumeMounts in extra for multi-PVC, mixed PVC+ConfigMap/Secret/emptyDir,
            // subPath/subPathExpr, sidecars, initContainers, or any non-PVC volume.
            var has_sp = false;
            if c_mounts {
                var cm_i .= c_mounts.first;
                while cm_i {
                    if json::member(cm_i, "subPath") || json::member(cm_i, "subPathExpr") { has_sp = true; break; }
                    cm_i .= cm_i.next;
                }
            }
            let single_pvc_only = json::member(sv0, "persistentVolumeClaim") != null &&
                                  !sv0.next && !c.next && !init_c && !has_sp;
            if !single_pvc_only {
                if !valid_volumes(spec_vols, c_mounts, true) { return false; }
                pod_non_pvc_vols = true;
            }
        }
        // Validate volumeMounts on sidecars and initContainers as well.
        var sc_vm .= c.next;
        while sc_vm {
            let sm = json::member(sc_vm, "volumeMounts");
            if !deployment && sm && sm.first && !valid_volumes(spec_vols, sm, true) { return false; }
            sc_vm .= sc_vm.next;
        }
        if init_c {
            var ic_vm .= init_c.first;
            while ic_vm {
                let im = json::member(ic_vm, "volumeMounts");
                if !deployment && im && im.first && !valid_volumes(spec_vols, im, true) { return false; }
                ic_vm .= ic_vm.next;
            }
        }
    }

    var keep_ports = false;
    if ports {
        let pfirst .= ports.first;
        if pfirst {
            if pfirst.next || json::member(pfirst, "name") || json::member(pfirst, "hostPort") || json::member(pfirst, "hostIP") || json::member(pfirst, "protocol") { keep_ports = true; }
        }
    }

    let ads_node = json::member(spec, "activeDeadlineSeconds");
    if ads_node {
        let adsv, adsok = json::as_i64(ads_node);
        if !adsok || adsv < 0 { return false; }
    }
    let tgp_node = json::member(spec, "terminationGracePeriodSeconds");
    if tgp_node {
        let tgpv, tgpok = json::as_i64(tgp_node);
        if !tgpok || tgpv < 0 { return false; }
    }
    let ha_node = json::member(spec, "hostAliases");
    let hn_s = field(spec, "hostname");
    let sub_s = field(spec, "subdomain");
    let lc_node = json::member(c, "lifecycle");
    let env_from_n = json::member(c, "envFrom");
    let has_env_from_extra = env_from_n && env_from_n.first;

    if deployment {
        if !deployment_extra(spec,c,retained) { return false; }
        if ns_node || tols_node || aff_node || tsc_node || pc_name.len > 0 || rprobe || lprobe || sprobe || lc_node || has_init || has_sidecars || ipp.len > 0 || tmpol.len > 0 || tmpath.len > 0 || ips_node || ha_node || host_net || sctls_node || ads_node || tgp_node || hn_s.len > 0 || sub_s.len > 0 {
            if retained.len > 1 && retained[retained.len - 1] == '}' { retained.pop(); }
            append_raw_member(spec, "nodeSelector", retained);
            append_raw_member(spec, "tolerations", retained);
            append_raw_member(spec, "affinity", retained);
            append_raw_member(spec, "topologySpreadConstraints", retained);
            if pc_name.len > 0 { append_member(spec, "priorityClassName", retained); }
        if pp_name.len > 0 { append_member(spec, "preemptionPolicy", retained); }
            if host_net { append_raw_member(spec, "hostNetwork", retained); }
            if ha_node { append_raw_member(spec, "hostAliases", retained); }
            if hn_s.len > 0 { append_member(spec, "hostname", retained); }
            if sub_s.len > 0 { append_member(spec, "subdomain", retained); }
            if sctls_node { append_raw_member(pod_sc, "sysctls", retained); }
            if ads_node { append_member(spec, "activeDeadlineSeconds", retained); }
            if tgp_node { append_member(spec, "terminationGracePeriodSeconds", retained); }
            append_raw_member(c, "readinessProbe", retained);
            append_raw_member(c, "livenessProbe", retained);
            append_raw_member(c, "startupProbe", retained);
            if lc_node { append_raw_member(c, "lifecycle", retained); }
            if ipp.len > 0 { append_member(c, "imagePullPolicy", retained); }
            if tmpol.len > 0 { append_member(c, "terminationMessagePolicy", retained); }
        if tmpath.len > 0 { append_member(c, "terminationMessagePath", retained); }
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
            if retained.len > 65535 { return false; }
        }
    } else if policy.len > 0 || dns_cfg || sa_node || auto_node || ns_node || tols_node || aff_node || tsc_node || pc_name.len > 0 ||
              resources || rprobe || lprobe || sprobe || lc_node || has_init || has_sidecars || pod_non_pvc_vols || ipp.len > 0 || tmpol.len > 0 || tmpath.len > 0 || ips_node ||
              json::member(context, "capabilities") || keep_ports || runtime_class || has_env_from_extra || ads_node || tgp_node || host_net || ha_node || sctls_node || hn_s.len > 0 || sub_s.len > 0 {
        retained.push('{');
        append_member(spec,"dnsPolicy",retained);
        if host_net { append_raw_member(spec,"hostNetwork",retained); }
        if ha_node { append_raw_member(spec,"hostAliases",retained); }
        if hn_s.len > 0 { append_member(spec,"hostname",retained); }
        if sub_s.len > 0 { append_member(spec,"subdomain",retained); }
        if sctls_node { append_raw_member(pod_sc,"sysctls",retained); }
        if dns_cfg { append_raw_member(spec,"dnsConfig",retained); }
        append_member(spec,"serviceAccountName",retained);
        append_member(spec,"automountServiceAccountToken",retained);
        if runtime_class { append_member(spec,"runtimeClassName",retained); }
        if ads_node { append_member(spec,"activeDeadlineSeconds",retained); }
        if tgp_node { append_member(spec,"terminationGracePeriodSeconds",retained); }
        if has_env_from_extra { append_raw_member(c,"envFrom",retained); }
        if ipp.len > 0 { append_member(c, "imagePullPolicy", retained); }
        if tmpol.len > 0 { append_member(c, "terminationMessagePolicy", retained); }
        if tmpath.len > 0 { append_member(c, "terminationMessagePath", retained); }
        if ips_node { append_member(spec, "imagePullSecrets", retained); }
        if resources && resources.first { append_raw_member(c, "resources", retained); }
        if keep_ports { append_member(c, "ports", retained); }
        if json::member(context, "capabilities") { append_member(context, "capabilities", retained); }
        if pc_name.len > 0 { append_member(spec, "priorityClassName", retained); }
        if pp_name.len > 0 { append_member(spec, "preemptionPolicy", retained); }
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
        append_raw_member(c, "startupProbe", retained);
        if lc_node { append_raw_member(c, "lifecycle", retained); }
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
        if retained.len > 65535 { return false; }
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
    append_raw_member(extra,"envFrom",out);
    append_raw_member(extra,"resources",out);
    append_member(extra,"volumeMounts",out);
    append_member(extra,"ports",out);
    append_raw_member(extra,"readinessProbe",out);
    append_raw_member(extra,"livenessProbe",out);
    append_raw_member(extra,"startupProbe",out);
    append_raw_member(extra,"lifecycle",out);
    append_member(extra,"terminationMessagePolicy",out);
    append_member(extra,"terminationMessagePath",out);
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
    let inits = json::member(extra, "initContainers");
    if inits && array(inits) && inits.first {
        out.append(",\"initContainers\":[");
        var ic .= inits.first;
        var first_ic = true;
        while ic {
            if !first_ic { out.push(','); }
            first_ic = false;
            var ic_buf: u8[>..] = [];
            append_raw_json(ic, ic_buf, 0);
            if ic_buf.len >= 2 && ic_buf[ic_buf.len - 1] == '}' {
                if !json::member(ic, "terminationMessagePolicy") {
                    ic_buf.pop();
                    if ic_buf.len > 1 { ic_buf.push(','); }
                    ic_buf.append("\"terminationMessagePolicy\":\"File\"}");
                }
                if !json::member(ic, "terminationMessagePath") {
                    ic_buf.pop();
                    if ic_buf.len > 1 { ic_buf.push(','); }
                    ic_buf.append("\"terminationMessagePath\":\"/dev/termination-log\"}");
                }
            }
            out.append(ic_buf[..]);
            ic .= ic.next;
        }
        out.push(']');
    }
    append_raw_member(extra,"ephemeralContainers",out);
    append_member(extra,"volumes",out);
    append_member(extra,"dnsPolicy",out);
    append_raw_member(extra,"hostNetwork",out);
    append_raw_member(extra,"hostAliases",out);
    append_raw_member(extra,"dnsConfig",out);
    append_member(extra,"serviceAccountName",out);
    append_member(extra,"automountServiceAccountToken",out);
    append_member(extra,"runtimeClassName",out);
    append_raw_member(extra,"overhead",out);
    append_member(extra,"hostname",out);
    append_member(extra,"subdomain",out);
    append_member(extra,"priorityClassName",out);
    append_member(extra,"preemptionPolicy",out);
    append_member(extra,"activeDeadlineSeconds",out);
    append_raw_member(extra,"nodeSelector",out);
    append_raw_member(extra,"tolerations",out);
    append_raw_member(extra,"affinity",out);
    let sctls_ex = json::member(extra, "sysctls");
    if sctls_ex {
        out.append(",\"securityContext\":{\"sysctls\":");
        append_raw_json(sctls_ex, out, 0);
        out.push('}');
    }
}

// The persisted projection has one slot per source, in ConfigMap then Secret order.
fn extract_sources(container: json::Node?, cm: u8[>..]&, sec: u8[>..]&) -> bool {
    let sources = json::member(container,"envFrom");
    if !sources { return true; }
    match sources.val { Arr => {}, _ => { return false; }, }
    var item = sources.first;
    while item {
        let cm_ref = json::member(item, "configMapRef");
        let sec_ref = json::member(item, "secretRef");
        if cm_ref && sec_ref { return false; }
        if !cm_ref && !sec_ref { return false; }
        let ref_obj = if cm_ref { cm_ref } else { sec_ref };
        let name = field(ref_obj, "name");
        if name.len == 0 || name.len > 253 || contains(name,0) { return false; }
        let pfx = field(item, "prefix");
        let opt_n = json::member(ref_obj, "optional");
        var is_opt = false;
        if opt_n { let ov, _ = json::as_bool(opt_n); is_opt = ov; }
        if pfx.len == 0 && !is_opt {
            if cm_ref && cm.len == 0 && sec.len == 0 && name.len <= 63 { cm.append(name); }
            else if sec_ref && sec.len == 0 && name.len <= 63 { sec.append(name); }
        }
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

fn pod_grace_period_sec(extra: const u8[:]) -> i64 {
    var spec_g: i64 = -1;
    var del_g: i64 = -1;
    if extra.len > 2 && (find(extra, "\"terminationGracePeriodSeconds\"") >= 0 || find(extra, "\"_deleteGracePeriodSeconds\"") >= 0) {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let root, err = json::parse(extra, nodes, buf);
        if err.len == 0 && root {
            let sg, sok = json::as_i64(json::member(root, "terminationGracePeriodSeconds"));
            if sok && sg >= 0 { spec_g = sg; }
            let dg, dok = json::as_i64(json::member(root, "_deleteGracePeriodSeconds"));
            if dok && dg >= 0 { del_g = dg; }
        }
    }
    return workload_ctx::effective_grace_period_sec(spec_g, del_g);
}
