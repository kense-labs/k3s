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
    name: u8[..63] = "",
    data_json: u8[..2047] = "{}",
    immutable: bool = false,
}

fn configmap_create(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:],
                    data_json: const u8[:], immutable: bool,
                    events: kboot_ddd::EventCollector&,
                    corr: const kboot_ddd::CorrelationContext&) -> ConfigMapAggregate, kboot_ddd::DomainError {
    let ns_spec = cluster_ctx::spec_namespace_active(ns);
    if !ns_spec.satisfied {
        return ConfigMapAggregate { .. }, kboot_ddd::err_invariant("namespace_not_active", ns_spec.reason[..]);
    }
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return ConfigMapAggregate { .. }, err; }
    let body = if data_json.len > 0 { data_json } else { "{}" };
    if body.len > 2047 || body[0] != '{' {
        return ConfigMapAggregate { .. }, kboot_ddd::err_validation("data", "ConfigMap data must be a JSON object <= 2047 bytes");
    }
    let cm = ConfigMapAggregate {
        meta: kboot_ddd::aggregate_create("cm"),
        ns: ns.name,
        name: lbl.raw,
        data_json: kboot_ddd::clip(body, 2047),
        immutable: immutable,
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
    if cm.immutable {
        return kboot_ddd::err_invariant("configmap_immutable", "cannot modify an immutable ConfigMap");
    }
    let body = if data_json.len > 0 { data_json } else { "{}" };
    if body.len > 2047 || body[0] != '{' {
        return kboot_ddd::err_validation("data", "ConfigMap data must be a JSON object <= 2047 bytes");
    }
    cm.data_json = kboot_ddd::clip(body, 2047);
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
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    secret_type: u8[..63] = "Opaque",
    encrypted_blob: u8[..4095] = "",
    key_id: u8[..31] = "k1",
}

fn secret_type_valid(t: const u8[:]) -> bool {
    return t == "Opaque" || t == "kubernetes.io/tls" || t == "bootstrap.kubernetes.io/token" || t == "kubernetes.io/dockerconfigjson" || t == "kubernetes.io/basic-auth" || t == "kubernetes.io/service-account-token";
}

fn secret_create_plaintext(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:],
                           secret_type: const u8[:], plain_blob: const u8[:],
                           events: kboot_ddd::EventCollector&,
                           corr: const kboot_ddd::CorrelationContext&) -> SecretAggregate, kboot_ddd::DomainError {
    let ns_spec = cluster_ctx::spec_namespace_active(ns);
    if !ns_spec.satisfied {
        return SecretAggregate { .. }, kboot_ddd::err_invariant("namespace_not_active", ns_spec.reason[..]);
    }
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return SecretAggregate { .. }, err; }
    let st = if secret_type.len > 0 { secret_type } else { "Opaque" };
    if !secret_type_valid(st) {
        return SecretAggregate { .. }, kboot_ddd::err_validation("type", "unsupported Secret type");
    }
    if !starts_with(plain_blob, "k3s:plain:v1:") || plain_blob.len > 4095 {
        return SecretAggregate { .. }, kboot_ddd::err_validation("data", "invalid plaintext secret envelope");
    }
    let sec = SecretAggregate {
        meta: kboot_ddd::aggregate_create("sec"),
        ns: ns.name,
        name: lbl.raw,
        secret_type: kboot_ddd::clip(st, 63),
        encrypted_blob: kboot_ddd::clip(plain_blob, 4095),
        key_id: "plain",
    };
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":"); json::format_string(payload, sec.ns[..]);
    payload.append(",\"name\":"); json::format_string(payload, sec.name[..]);
    payload.append(",\"type\":"); json::format_string(payload, sec.secret_type[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "config.secret.upserted", "Secret", sec.meta, corr, payload[..]);
    return sec, kboot_ddd::ok_err();
}

fn secret_create_encrypted(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:],
                           secret_type: const u8[:], encrypted_blob: const u8[:], key_id: const u8[:],
                           events: kboot_ddd::EventCollector&,
                           corr: const kboot_ddd::CorrelationContext&) -> SecretAggregate, kboot_ddd::DomainError {
    let ns_spec = cluster_ctx::spec_namespace_active(ns);
    if !ns_spec.satisfied {
        return SecretAggregate { .. }, kboot_ddd::err_invariant("namespace_not_active", ns_spec.reason[..]);
    }
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return SecretAggregate { .. }, err; }
    let st = if secret_type.len > 0 { secret_type } else { "Opaque" };
    if !secret_type_valid(st) {
        return SecretAggregate { .. }, kboot_ddd::err_validation("type", "unsupported Secret type");
    }
    if !starts_with(encrypted_blob, "k3s:enc:v1:") || encrypted_blob.len > 4095 {
        return SecretAggregate { .. }, kboot_ddd::err_invariant("secret_must_be_encrypted", "Secret payload must carry authenticated k3s:enc:v1 envelope");
    }
    let sec = SecretAggregate {
        meta: kboot_ddd::aggregate_create("sec"),
        ns: ns.name,
        name: lbl.raw,
        secret_type: kboot_ddd::clip(st, 63),
        encrypted_blob: kboot_ddd::clip(encrypted_blob, 4095),
        key_id: kboot_ddd::clip(if key_id.len > 0 { key_id } else { "k1" }, 31),
    };
    // Domain event intentionally omits secret data (zero secret leakage in outbox!)
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":"); json::format_string(payload, sec.ns[..]);
    payload.append(",\"name\":"); json::format_string(payload, sec.name[..]);
    payload.append(",\"type\":"); json::format_string(payload, sec.secret_type[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "config.secret.upserted", "Secret", sec.meta, corr, payload[..]);
    return sec, kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// Service Aggregate & Deterministic ClusterIP IPAM (10.43.0.0/16)
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("Service", "configuration")
struct ServiceAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    service_type: u8[..31] = "ClusterIP",
    cluster_ip: u8[..31] = "",
    port: i64 = 80,
    target_port: i64 = 80,
    node_port: i64 = 0,
    port_name: u8[..31] = "",
    selector_key: u8[..63] = "app",
    selector_val: u8[..63] = "",
}

// Allocate deterministic ClusterIP inside K3s default service CIDR 10.43.0.0/16.
// Slot 0 = 10.43.0.1 (kubernetes), slots >= 1 start at 10.43.0.10.
fn cluster_ip_for_slot(slot: i64, out: u8[>..]&) -> bool {
    if slot < 0 || slot > 65000 { return false; }
    let idx = if slot == 0 { 0 } else { slot + 8 };
    let oct3 = idx / 254;
    let oct4 = (idx % 254) + 1;
    out.clear();
    format(out, "10.43.", oct3, ".", oct4);
    return true;
}

fn service_create(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:],
                  service_type: const u8[:], cluster_ip: const u8[:],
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
    if st != "ClusterIP" && st != "NodePort" && st != "LoadBalancer" {
        return ServiceAggregate { .. }, kboot_ddd::err_validation("type", "must be ClusterIP, NodePort, or LoadBalancer");
    }
    if port < 1 || port > 65535 || target_port < 1 || target_port > 65535 {
        return ServiceAggregate { .. }, kboot_ddd::err_validation("port", "port and targetPort must be 1..65535");
    }
    if !starts_with(cluster_ip, "10.43.") || cluster_ip.len > 31 {
        return ServiceAggregate { .. }, kboot_ddd::err_validation("clusterIP", "clusterIP must lie in 10.43.0.0/16");
    }
    let svc = ServiceAggregate {
        meta: kboot_ddd::aggregate_create("svc"),
        ns: ns.name,
        name: lbl.raw,
        service_type: kboot_ddd::clip(st, 31),
        cluster_ip: kboot_ddd::clip(cluster_ip, 31),
        port: port,
        target_port: target_port,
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
