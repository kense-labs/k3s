// Bounded Context: Configuration & Networking (ConfigMaps, Secrets, Services, ClusterIP IPAM)
// Strict DDD Domain Layer: zero HTTP, SQL, or runtime I/O dependencies.

namespace config_ctx;

import std;
import json;
import kboot_ddd;
import src.domain.cluster_ctx;

@kboot_ddd::BoundedContext("configuration", "1.0")
struct ConfigurationContext {}

// ---------------------------------------------------------------------------
// Domain Event Metadata
// ---------------------------------------------------------------------------

@kboot_ddd::DomainEventMeta("config.configmap.upserted", 1)
struct ConfigMapUpsertedEvent { ns: u8[..63] = "", name: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("config.secret.upserted", 1)
struct SecretUpsertedEvent { ns: u8[..63] = "", name: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("config.service.created", 1)
struct ServiceCreatedEvent { ns: u8[..63] = "", name: u8[..63] = "", cluster_ip: u8[..31] = "" }

// ---------------------------------------------------------------------------
// ConfigMap Aggregate
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("ConfigMap", "configuration")
struct ConfigMapAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..253] = "",
    immutable: bool = false,
    rv: i64 = 0,
    data_json: u8[>..] = [],
}

// Kubernetes accounts for the decoded values, excluding keys and JSON escaping.
fn configmap_value_fits(used: i64, size: i64) -> bool
    ensures bounded: result == (used >= 0 && used <= 1048576 && size >= 0 && size <= 1048576 - used)
{
    if used < 0 || used > 1048576 || size < 0 { return false; }
    return size <= 1048576 - used;
}

fn valid_configmap_data(body: const u8[:]) -> bool {
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(body,nodes,buf);
    if err.len != 0 { return false; }
    guard root else { return false; }
    match root.val { Obj => {}, _ => { return false; }, }
    var used: i64 = 0;
    var f .= root.first;
    while f {
        let value, ok = json::as_string(f);
        if !ok || !configmap_value_fits(used,value.len) { return false; }
        used += value.len;
        f .= f.next;
    }
    return true;
}

fn configmap_bytes(body: const u8[:]) -> u8[>..] {
    var owned: u8[>..] = [];
    owned.append(body);
    return owned;
}

fn configmap_create(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:],
                    data_json: const u8[:], immutable: bool,
                    events: kboot_ddd::EventCollector&,
                    corr: const kboot_ddd::CorrelationContext&) -> ConfigMapAggregate, kboot_ddd::DomainError {
    let ns_spec = cluster_ctx::spec_namespace_active(ns);
    if !ns_spec.satisfied {
        return ConfigMapAggregate { .. }, kboot_ddd::err_invariant("namespace_not_active", ns_spec.reason[..]);
    }
    let lbl, err = cluster_ctx::dns_subdomain_parse(name);
    if kboot_ddd::is_err(err) { return ConfigMapAggregate { .. }, err; }
    let body = if data_json.len > 0 { data_json } else { "{}" };
    if !valid_configmap_data(body) {
        return ConfigMapAggregate { .. }, kboot_ddd::err_validation("data", "ConfigMap data must be a string map with at most 1 MiB of values");
    }
    let cm = ConfigMapAggregate {
        meta: kboot_ddd::aggregate_create("cm"),
        ns: ns.name,
        name: lbl.raw,
        immutable: immutable,
        data_json: configmap_bytes(body),
    };
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":"); json::format_string(payload, cm.ns[..]);
    payload.append(",\"name\":"); json::format_string(payload, cm.name[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "config.configmap.upserted", "ConfigMap", cm.meta, corr, payload[..]);
    return cm, kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("immutable_configmap_readonly")
fn configmap_update(cm: ConfigMapAggregate&, data_json: const u8[:], immutable: bool,
                    events: kboot_ddd::EventCollector&,
                    corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    let body = if data_json.len > 0 { data_json } else { "{}" };
    if cm.immutable && (!immutable || body != cm.data_json[..]) {
        return kboot_ddd::err_invariant("configmap_immutable", "cannot modify an immutable ConfigMap");
    }
    if !valid_configmap_data(body) {
        return kboot_ddd::err_validation("data", "ConfigMap data must be a string map with at most 1 MiB of values");
    }
    cm.data_json = configmap_bytes(body);
    cm.immutable = immutable;
    kboot_ddd::aggregate_touch(cm.meta);
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":"); json::format_string(payload, cm.ns[..]);
    payload.append(",\"name\":"); json::format_string(payload, cm.name[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "config.configmap.upserted", "ConfigMap", cm.meta, corr, payload[..]);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Secret Aggregate (always stored encrypted at rest; never logged in plaintext)
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("Secret", "configuration")
struct SecretAggregate {
    labels_json: u8[..511] = "{}",
    annotations_json: u8[..4095] = "{}",
    finalizers_json: u8[..511] = "[]",
    owner_refs_json: u8[..2047] = "[]",
    managed_fields_json: u8[..4095] = "[]",
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..253] = "",
    secret_type: u8[..127] = "Opaque",
    encrypted_blob: u8[..255] = "",
    key_id: u8[..31] = "k1",
    rv: i64 = 0,
    immutable: bool = false,
}

// Accept any valid Kubernetes Secret type (Opaque, helm.sh/release.v1, kubernetes.io/*, custom vendor types).
fn secret_type_valid(t: const u8[:]) -> bool {
    if t.len == 0 || t.len > 127 { return false; }
    for ch in t {
        if ch <= 32 || ch >= 127 || ch == '"' || ch == '\\' { return false; }
    }
    return true;
}

fn secret_write(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:],
                secret_type: const u8[:], envelope: const u8[:], key_id: const u8[:], encrypted: bool,
                events: kboot_ddd::EventCollector&, corr: const kboot_ddd::CorrelationContext&,
                sec: SecretAggregate&, immutable: bool = false, data_changed: bool = true) -> kboot_ddd::DomainError {
    let active = cluster_ctx::spec_namespace_active(ns);
    if !active.satisfied { return kboot_ddd::err_invariant("namespace_not_active",active.reason[..]); }
    let lbl, err = cluster_ctx::dns_subdomain_parse(name);
    if kboot_ddd::is_err(err) { return err; }
    let kind = if secret_type.len > 0 { secret_type } else { "Opaque" };
    if !secret_type_valid(kind) { return kboot_ddd::err_validation("type","unsupported Secret type"); }
    let valid_prefix = if encrypted {
        starts_with(envelope, "k3s:enc:v1:") || starts_with(envelope, "k3s:enc:v2:")
    } else {
        starts_with(envelope, "k3s:plain:v1:")
    };
    let limit: i64 = 2162688;
    if !valid_prefix || envelope.len > limit {
        return kboot_ddd::err_invariant("secret_envelope","invalid Secret envelope");
    }
    if sec.meta.id.len > 0 {
        if sec.ns[..] != ns.name[..] || sec.name[..] != name || sec.secret_type[..] != kind {
            return kboot_ddd::err_validation("type","Secret identity and type are immutable");
        }
        if sec.immutable && (!immutable || data_changed) {
            return kboot_ddd::err_validation("immutable","field is immutable when `immutable` is set");
        }
        kboot_ddd::aggregate_touch(sec.meta);
    } else {
        sec.meta = kboot_ddd::aggregate_create("sec");
        sec.ns = ns.name;
        sec.name = lbl.raw;
        sec.secret_type = kboot_ddd::clip(kind,127);
    }
    sec.encrypted_blob = kboot_ddd::clip(envelope,255);
    sec.key_id = kboot_ddd::clip(key_id,31);
    sec.immutable = immutable;
    // Domain event intentionally omits secret data (zero secret leakage in outbox!)
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":"); json::format_string(payload, sec.ns[..]);
    payload.append(",\"name\":"); json::format_string(payload, sec.name[..]);
    payload.append(",\"type\":"); json::format_string(payload, sec.secret_type[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "config.secret.upserted", "Secret", sec.meta, corr, payload[..]);
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Service Aggregate & Deterministic ClusterIP IPAM (10.43.0.0/16)
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("Service", "configuration")
struct ServiceAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    labels_json: u8[..511] = "{}",
    annotations_json: u8[..4095] = "{}",
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    service_type: u8[..31] = "ClusterIP",
    cluster_ip: u8[..31] = "",
    port: i64 = 80,
    target_port: i64 = 80,
    node_port: i64 = 0,
    port_name: u8[..31] = "",
    ports_json: u8[..2047] = "",
    selector_key: u8[..63] = "app",
    selector_val: u8[..63] = "",
    external_traffic_policy: u8[..15] = "Cluster",
    external_ips: u8[..255] = "",
    internal_traffic_policy: u8[..15] = "Cluster",
    lb_source_ranges_json: u8[..511] = "[]",
    ip_family_policy: u8[..31] = "SingleStack",
    ip_families_json: u8[..63] = "[\"IPv4\"]",
    cluster_ip6: u8[..63] = "",
}

// Extended ClusterIP ports use numeric targets. Keep the original scalar
// representation for legacy single TCP Services and host listeners.
fn normalize_ports(arr: json::Node?, out: u8[>..]&, allow_node_port: bool = false) -> bool {
    if !arr || !arr.first { return false; }
    match arr.val { Arr => {}, _ => { return false; }, }
    var cur .= arr.first;
    guard cur else { return false; }
    let multi = if cur.next { true } else { false };
    out.push('[');
    while cur {
        let name, named = json::as_string(json::member(cur,"name"));
        if multi && (!named || name.len == 0 || name.len > 31 || !cluster_ctx::dns_label_valid(name)) { return false; }
        if !multi && named && name.len > 0 && (name.len > 31 || !cluster_ctx::dns_label_valid(name)) { return false; }
        let np_node = json::member(cur,"nodePort");
        var np_val: i64 = 0;
        if np_node {
            let npv, npok = json::as_i64(np_node);
            if !npok || npv < 0 || npv > 65535 { return false; }
            if npv > 0 && !allow_node_port { return false; }
            np_val = npv;
        }
        let port, ok = json::as_i64(json::member(cur,"port"));
        if !ok || port < 1 || port > 65535 { return false; }
        let target = json::member(cur,"targetPort");
        var tp: i64 = port;
        var tp_str: u8[..31] = "";
        if target {
            let tpv, valid = json::as_i64(target);
            if valid {
                if tpv < 0 || tpv > 65535 { return false; }
                if tpv > 0 { tp = tpv; }
            } else {
                let tps, sok = json::as_string(target);
                if !sok || tps.len == 0 || tps.len > 31 { return false; }
                tp_str = kboot_ddd::clip(tps, 31);
            }
        }
        let proto, _ = json::as_string(json::member(cur,"protocol"));
        if json::member(cur,"protocol") && proto != "TCP" && proto != "UDP" && proto != "SCTP" { return false; }
        let eff_proto: const u8[:] = if proto == "UDP" { "UDP" } else if proto == "SCTP" { "SCTP" } else { "TCP" };
        var prev = arr.first;
        while prev && prev != cur {
            let other, _ = json::as_string(json::member(prev,"name"));
            let number, _ = json::as_i64(json::member(prev,"port"));
            let protocol, _ = json::as_string(json::member(prev,"protocol"));
            let p_eff: const u8[:] = if protocol == "UDP" { "UDP" } else if protocol == "SCTP" { "SCTP" } else { "TCP" };
            if (name.len > 0 && other == name) || (number == port && p_eff == eff_proto) { return false; }
            prev .= prev.next;
        }
        out.push('{');
        if name.len > 0 { format(out,"\"name\":\"",name,"\","); }
        format(out,"\"protocol\":\"",eff_proto,"\",\"port\":",port,",\"targetPort\":");
        if tp_str.len > 0 { json::format_string(out, tp_str[..]); } else { format(out, tp); }
        if np_val > 0 { format(out,",\"nodePort\":",np_val); }
        out.push('}');
        if out.len >= 2047 { return false; }
        cur .= cur.next;
        if cur { out.push(','); }
    }
    out.push(']');
    return true;
}

// Allocate deterministic ClusterIP inside K3s default service CIDR 10.43.0.0/16.
// Slot 0 = 10.43.0.1 (kubernetes), slots >= 1 start at 10.43.0.10.
let LAST_SERVICE_SLOT: i64 = 256*254 - 9;

fn cluster_address(slot: i64, out: u8[:]) -> bool {
    if out.len != 4 || slot < 0 || slot > LAST_SERVICE_SLOT { return false; }
    let idx = if slot == 0 { 0 } else { slot + 8 };
    out[0] = 10; out[1] = 43;
    out[2] = (idx / 254) as u8;
    out[3] = ((idx % 254)+1) as u8;
    return true;
}

// A missing namespace, a conflict or a failed write must not trigger creation.
fn should_create_slice(not_found: bool, missing_slice: bool) -> bool
    ensures only_missing_slice: result == (not_found && missing_slice)
{
    return not_found && missing_slice;
}

// Invert cluster_address only for user-allocatable, canonical IPv4 addresses.
fn service_slot(ip: const u8[:], octets: const u8[:]) -> i64 {
    if octets.len != 4 { return -1; }
    let slot = (octets[2] as i64)*254 + octets[3] - 9;
    var canonical: u8[>..] = [];
    if slot <= 0 || !cluster_ip_for_slot(slot,canonical) || canonical[..] != ip { return -1; }
    return slot;
}

fn cluster_ip_for_slot(slot: i64, out: u8[>..]&) -> bool {
    var ip: u8[4] = [0; 4];
    if !cluster_address(slot,ip) { return false; }
    out.clear();
    format(out,ip[0] as i64,".",ip[1] as i64,".",ip[2] as i64,".",ip[3] as i64);
    return true;
}

fn service_create(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:],
                  service_type: const u8[:], slot: i64,
                  port: i64, target_port: i64,
                  selector_key: const u8[:], selector_val: const u8[:],
                  events: kboot_ddd::EventCollector&,
                  corr: const kboot_ddd::CorrelationContext&) -> ServiceAggregate, kboot_ddd::DomainError {
    let ns_spec = cluster_ctx::spec_namespace_active(ns);
    if !ns_spec.satisfied {
        return ServiceAggregate { .. }, kboot_ddd::err_invariant("namespace_not_active", ns_spec.reason[..]);
    }
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return ServiceAggregate { .. }, err; }
    let st = if service_type.len > 0 { service_type } else { "ClusterIP" };
    if st != "ClusterIP" && st != "NodePort" && st != "LoadBalancer" && st != "ExternalName" {
        return ServiceAggregate { .. }, kboot_ddd::err_validation("type", "must be ClusterIP, NodePort, LoadBalancer, or ExternalName");
    }
    let headless = slot == -1;
    let allow_zero_ports = st == "ExternalName" || headless;
    let eff_tp = if target_port == 0 && port > 0 { port } else { target_port };
    if allow_zero_ports && port == 0 && eff_tp == 0 {
        // Headless and ExternalName services may omit ports.
    } else if port < 1 || port > 65535 || eff_tp < 1 || eff_tp > 65535 {
        return ServiceAggregate { .. }, kboot_ddd::err_validation("port", "port and targetPort must be 1..65535");
    }
    var cluster_ip: u8[>..] = [];
    if st == "ExternalName" {
        cluster_ip.append("");
    } else if headless {
        cluster_ip.append("None");
    } else if slot <= 0 || !cluster_ip_for_slot(slot,cluster_ip) {
        return ServiceAggregate { .. }, kboot_ddd::err_infra("ipam_exhausted","no available Service address");
    }
    let svc = ServiceAggregate {
        meta: kboot_ddd::aggregate_create("svc"),
        ns: ns.name,
        name: lbl.raw,
        service_type: kboot_ddd::clip(st, 31),
        cluster_ip: cluster_ip[..],
        port: port,
        target_port: eff_tp,
        selector_key: kboot_ddd::clip(if selector_key.len > 0 { selector_key } else { "app" }, 63),
        selector_val: kboot_ddd::clip(if selector_val.len > 0 { selector_val } else { name }, 63),
    };
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":"); json::format_string(payload, svc.ns[..]);
    payload.append(",\"name\":"); json::format_string(payload, svc.name[..]);
    payload.append(",\"cluster_ip\":"); json::format_string(payload, svc.cluster_ip[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "config.service.created", "Service", svc.meta, corr, payload[..]);
    return svc, kboot_ddd::ok_err();
}

// A missing label is distinct from one whose value is the empty string.
fn secret_term_matches(present: bool, equal: bool, negative: bool) -> bool
    ensures positive: negative || result == (present && equal)
    ensures inverted: !negative || result == (!present || !equal)
{
    return (present && equal) != negative;
}

fn secret_delete_allowed(selected: bool, identity: bool, dry_run: bool) -> bool
    ensures scoped: !result || (selected && identity)
    ensures preview: !result || !dry_run
    ensures eligible: result || !selected || !identity || dry_run
{
    return selected && identity && !dry_run;
}

fn label_component(value: const u8[:]) -> bool {
    if value.len > 63 { return false; }
    for i in value.len {
        let c = value[i];
        if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') { continue; }
        if i == 0 || i == value.len-1 || (c != '-' && c != '_' && c != '.') { return false; }
    }
    return true;
}

fn secret_label_key(key: const u8[:]) -> bool {
    let slash = find(key,"/");
    if slash < 0 { return key.len > 0 && label_component(key); }
    if slash == 0 || slash > 253 || slash+1 >= key.len || !label_component(key[slash+1..]) { return false; }
    var start: i64 = 0;
    for i in slash {
        if key[i] != '.' { continue; }
        if !cluster_ctx::dns_label_valid(key[start..i]) { return false; }
        start = i+1;
    }
    return cluster_ctx::dns_label_valid(key[start..slash]);
}

fn secret_labels_valid(raw: const u8[:]) -> bool {
    if raw.len < 2 || raw.len > 511 { return false; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let root, err = json::parse(raw,nodes,buf);
    if err.len > 0 { return false; }
    guard root else { return false; }
    match root.val { Obj => {}, _ => { return false; }, }
    var field .= root.first;
    while field {
        let v, ok = json::as_string(field);
        if !ok || !secret_label_key(field.key) || !label_component(v) { return false; }
        var other .= field.next;
        while other {
            if other.key == field.key { return false; }
            other .= other.next;
        }
        field .= field.next;
    }
    return true;
}

// Return validity separately from selection. Always validate every term,
// including terms following a mismatch and queries against an empty list.
fn secret_selector(sel: const u8[:], fields: bool, sec: const SecretAggregate&) -> bool, bool {
    if sel.len == 0 { return true,true; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let labels, err = json::parse(sec.labels_json[..],nodes,buf);
    if err.len != 0 || !labels { return false,false; }
    var start: i64 = 0;
    var selected = true;
    while start < sel.len {
        var end = start;
        var in_set = false;
        while end < sel.len {
            let c = sel[end];
            if c == '(' {
                if fields || in_set { return false,false; }
                in_set = true;
            } else if c == ')' {
                if !in_set { return false,false; }
                in_set = false;
            } else if c == ',' && !in_set { break; }
            end += 1;
        }
        if in_set || end == sel.len-1 { return false,false; }
        let part = trim(sel[start..end]);
        start = end+1;
        if part.len == 0 { return false,false; }
        let absence = part[0] == '!';
        let expr = if absence { trim(part[1..]) } else { part };
        var n: i64 = 0;
        while n < expr.len && expr[n] != '!' && expr[n] != '=' && expr[n] != ' ' && expr[n] != 9 { n += 1; }
        let key = expr[..n];
        let op = trim(expr[n..]);
        if fields {
            if absence || (key != "metadata.name" && key != "metadata.namespace" && key != "type") { return false,false; }
        } else if !secret_label_key(key) { return false,false; }
        let value, found = json::as_string(json::member(labels,key));
        let actual: const u8[:] = if !fields { value } else if key == "type" { sec.secret_type[..] }
            else if key == "metadata.name" { sec.name[..] } else { sec.ns[..] };
        if op.len == 0 {
            if fields { return false,false; }
            if found == absence { selected = false; }
            continue;
        }
        if absence { return false,false; }
        var negative = false;
        var matched = false;
        if starts_with(op,"!=") || op[0] == '=' {
            negative = op[0] == '!';
            let off: i64 = if negative || starts_with(op,"==") { 2 } else { 1 };
            let rhs = trim(op[off..]);
            if fields {
                if rhs.len == 0 || find(rhs,"=") >= 0 || find(rhs,"!") >= 0 { return false,false; }
            } else if !label_component(rhs) { return false,false; }
            matched = actual == rhs;
        } else {
            let left = find(op,"(");
            if fields || left < 1 || op[op.len-1] != ')' { return false,false; }
            let kind = trim(op[..left]);
            if kind != "in" && kind != "notin" { return false,false; }
            negative = kind == "notin";
            var i = left+1;
            while i < op.len {
                var j = i;
                while j < op.len-1 && op[j] != ',' { j += 1; }
                let candidate = trim(op[i..j]);
                if !label_component(candidate) { return false,false; }
                if candidate == actual { matched = true; }
                i = j+1;
            }
        }
        if !secret_term_matches(fields || found,matched,negative) { selected = false; }
    }
    return true,selected;
}

// Secret AEAD+AAD identity binding gate: v2 ChaCha20-Poly1305 requires exact (namespace, name, type) match.
fn secret_aad_matches(is_v2: bool, ns_match: bool, name_match: bool, type_match: bool) -> bool
    ensures v2_requires_all: !is_v2 || result == (ns_match && name_match && type_match)
    ensures v1_legacy_compat: is_v2 || result
    ensures exact_aad: result == (!is_v2 || (ns_match && name_match && type_match))
{
    if !is_v2 { return true; }
    return ns_match && name_match && type_match;
}

fn pool_frontend(lb: bool, port: i64, chosen: i64) -> i64
    ensures frontend: !lb || port < 30000 || port > 32767 || result == port
    ensures fallback: (lb && port >= 30000 && port <= 32767) || result == chosen
{
    if lb && port >= 30000 && port <= 32767 { return port; }
    return chosen;
}

fn stream_body_started(declared: i64, received: i64) -> bool
    ensures bounded: !result || (received > 0 && received <= declared)
    ensures progress: received <= 0 || received > declared || result
{
    return received > 0 && received <= declared;
}
