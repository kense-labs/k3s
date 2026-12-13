// Bounded Context: Workload (Pods, Deployments, Finalizers, PodSecurity Admission)
// Strict DDD Domain Layer: zero HTTP, SQL, or runtime I/O dependencies.

namespace workload_ctx;

import std;
import json;
import kboot_ddd;
import src.domain.cluster_ctx;

@kboot_ddd::BoundedContext("workload", "1.0")
struct WorkloadContext {}

let FINALIZER_KIRI: const u8[:] = "k3s.io/kiri-cleanup";

// ---------------------------------------------------------------------------
// Value Objects & PodSecurity Admission Policy
// ---------------------------------------------------------------------------

@kboot_ddd::ValueObject("PodSecurityPosture")
struct PodSecurityPosture {
    host_network: bool = false,
    host_pid: bool = false,
    privileged: bool = false,
    run_as_non_root: bool = false,
    allow_priv_esc: bool = false,
    read_only_root_fs: bool = false,
}

@kboot_ddd::Policy("pod", "pod_security_admission")
fn spec_pod_security(ns_level: const u8[:], posture: const PodSecurityPosture&) -> kboot_ddd::SpecResult {
    if ns_level == "privileged" {
        return kboot_ddd::spec_ok();
    }
    if ns_level == "baseline" {
        if posture.host_network || posture.host_pid || posture.privileged {
            return kboot_ddd::spec_fail("violates PodSecurity baseline policy (privileged/hostNetwork/hostPID forbidden)");
        }
        return kboot_ddd::spec_ok();
    }
    if ns_level == "restricted" {
        if posture.host_network || posture.host_pid || posture.privileged {
            return kboot_ddd::spec_fail("violates PodSecurity restricted policy (privileged/host namespaces forbidden)");
        }
        if !posture.run_as_non_root || posture.allow_priv_esc {
            return kboot_ddd::spec_fail("violates PodSecurity restricted policy (requires runAsNonRoot=true and allowPrivilegeEscalation=false)");
        }
        return kboot_ddd::spec_ok();
    }
    return kboot_ddd::spec_fail("unknown PodSecurity level (fail-closed)");
}

fn image_ref_valid(img: const u8[:]) -> bool {
    if img.len == 0 || img.len > 255 { return false; }
    for c in img {
        if c <= 32 || c >= 127 || c == '"' || c == '\\' { return false; }
    }
    return true;
}

fn restart_policy_valid(rp: const u8[:]) -> bool {
    return rp == "Always" || rp == "OnFailure" || rp == "Never";
}

// ---------------------------------------------------------------------------
// Domain Event Metadata
// ---------------------------------------------------------------------------

@kboot_ddd::DomainEventMeta("workload.pod.created", 1)
struct PodCreatedEvent { ns: u8[..63] = "", name: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("workload.pod.scheduled", 1)
struct PodScheduledEvent { ns: u8[..63] = "", name: u8[..63] = "", node: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("workload.pod.running", 1)
struct PodRunningEvent { ns: u8[..63] = "", name: u8[..63] = "", container_id: u8[..127] = "" }

@kboot_ddd::DomainEventMeta("workload.pod.terminating", 1)
struct PodTerminatingEvent { ns: u8[..63] = "", name: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("workload.pod.deleted", 1)
struct PodDeletedEvent { ns: u8[..63] = "", name: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("workload.deployment.created", 1)
struct DeploymentCreatedEvent { ns: u8[..63] = "", name: u8[..63] = "", replicas: i64 = 1 }

@kboot_ddd::DomainEventMeta("workload.deployment.scaled", 1)
struct DeploymentScaledEvent { ns: u8[..63] = "", name: u8[..63] = "", replicas: i64 = 1 }

// ---------------------------------------------------------------------------
// Pod Aggregate
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("Pod", "workload")
struct PodAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    image: u8[..255] = "",
    command: u8[..255] = "",
    args: u8[..511] = "",
    env_json: u8[..1023] = "{}",
    labels_json: u8[..511] = "{}",
    configmap_ref: u8[..63] = "",
    secret_ref: u8[..63] = "",
    container_port: i64 = 0,
    host_port: i64 = 0,
    restart_policy: u8[..15] = "Always",
    phase: u8[..31] = "Pending",
    node_name: u8[..63] = "",
    kiri_container_id: u8[..127] = "",
    pod_ip: u8[..63] = "",
    owner_uid: u8[..63] = "",
    finalizer: u8[..63] = "k3s.io/kiri-cleanup",
    deletion_timestamp_ms: i64 = 0,
    restart_count: i64 = 0,
    exit_code: i64 = 0,
    message: u8[..255] = "",
    pvc_name: u8[..63] = "",
    mount_path: u8[..127] = "",
    template_hash: u8[..31] = "",
    liveness_cmd: u8[..255] = "",
    backoff_until_ms: i64 = 0,
}

fn pod_create(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:],
              image: const u8[:], command: const u8[:], args: const u8[:],
              env_json: const u8[:], labels_json: const u8[:],
              configmap_ref: const u8[:], secret_ref: const u8[:],
              container_port: i64, host_port: i64, restart_policy: const u8[:],
              owner_uid: const u8[:], posture: const PodSecurityPosture&,
              events: kboot_ddd::EventCollector&,
              corr: const kboot_ddd::CorrelationContext&) -> PodAggregate, kboot_ddd::DomainError {
    let ns_spec = cluster_ctx::spec_namespace_active(ns);
    if !ns_spec.satisfied {
        return PodAggregate { .. }, kboot_ddd::err_invariant("namespace_not_active", ns_spec.reason[..]);
    }
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return PodAggregate { .. }, err; }
    if !image_ref_valid(image) {
        return PodAggregate { .. }, kboot_ddd::err_validation("image", "invalid container image reference");
    }
    let rp = if restart_policy.len == 0 { "Always" } else { restart_policy };
    if !restart_policy_valid(rp) {
        return PodAggregate { .. }, kboot_ddd::err_validation("restartPolicy", "must be Always, OnFailure, or Never");
    }
    if container_port < 0 || container_port > 65535 || host_port < 0 || host_port > 65535 {
        return PodAggregate { .. }, kboot_ddd::err_validation("ports", "port must be in 0..65535");
    }
    let psa = spec_pod_security(ns.psa_enforce[..], posture);
    if !psa.satisfied {
        return PodAggregate { .. }, kboot_ddd::err_forbidden(psa.reason[..]);
    }
    let meta = kboot_ddd::aggregate_create("pod");
    let pod = PodAggregate {
        meta: meta,
        ns: ns.name,
        name: lbl.raw,
        image: kboot_ddd::clip(image, 255),
        command: kboot_ddd::clip(command, 255),
        args: kboot_ddd::clip(args, 511),
        env_json: kboot_ddd::clip(if env_json.len > 0 { env_json } else { "{}" }, 1023),
        labels_json: kboot_ddd::clip(if labels_json.len > 0 { labels_json } else { "{}" }, 511),
        configmap_ref: kboot_ddd::clip(configmap_ref, 63),
        secret_ref: kboot_ddd::clip(secret_ref, 63),
        container_port: container_port,
        host_port: host_port,
        restart_policy: kboot_ddd::clip(rp, 15),
        phase: "Pending",
        node_name: "",
        kiri_container_id: "",
        pod_ip: "",
        owner_uid: kboot_ddd::clip(owner_uid, 63),
        finalizer: FINALIZER_KIRI,
        deletion_timestamp_ms: 0,
        restart_count: 0,
        exit_code: 0,
        message: "waiting for scheduler",
    };
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":");
    json::format_string(payload, pod.ns[..]);
    payload.append(",\"name\":");
    json::format_string(payload, pod.name[..]);
    payload.append(",\"image\":");
    json::format_string(payload, pod.image[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "workload.pod.created", "Pod", pod.meta, corr, payload[..]);
    return pod, kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("pod_single_node_binding")
fn pod_schedule(pod: PodAggregate&, node: const cluster_ctx::NodeAggregate&,
                active_pods_on_node: i64, now_ms: i64,
                events: kboot_ddd::EventCollector&,
                corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if pod.deletion_timestamp_ms > 0 || pod.phase[..] == "Terminating" {
        return kboot_ddd::err_invariant("pod_terminating", "cannot schedule a terminating pod");
    }
    if pod.phase[..] != "Pending" || pod.node_name.len > 0 {
        return kboot_ddd::err_conflict("already_scheduled", "pod is already bound to a node");
    }
    let ns_ok = cluster_ctx::spec_node_schedulable(node, active_pods_on_node, now_ms);
    if !ns_ok.satisfied {
        return kboot_ddd::err_invariant("node_unschedulable", ns_ok.reason[..]);
    }
    pod.node_name = node.name;
    pod.phase = "Scheduled";
    pod.message = "bound to node";
    kboot_ddd::aggregate_touch(pod.meta);
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":");
    json::format_string(payload, pod.ns[..]);
    payload.append(",\"name\":");
    json::format_string(payload, pod.name[..]);
    payload.append(",\"node\":");
    json::format_string(payload, node.name[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "workload.pod.scheduled", "Pod", pod.meta, corr, payload[..]);
    return kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("no_zombie_container_start")
fn pod_mark_running(pod: PodAggregate&, container_id: const u8[:], pod_ip: const u8[:],
                    events: kboot_ddd::EventCollector&,
                    corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if pod.deletion_timestamp_ms > 0 || pod.phase[..] == "Terminating" {
        return kboot_ddd::err_invariant("pod_terminating", "refusing to transition terminating pod to Running");
    }
    if pod.node_name.len == 0 {
        return kboot_ddd::err_invariant("pod_unscheduled", "cannot start container before node binding");
    }
    if container_id.len == 0 || container_id.len > 127 {
        return kboot_ddd::err_validation("kiri_container_id", "container ID required");
    }
    pod.kiri_container_id = kboot_ddd::clip(container_id, 127);
    pod.pod_ip = kboot_ddd::clip(if pod_ip.len > 0 { pod_ip } else { "127.0.0.1" }, 63);
    pod.phase = "Running";
    pod.message = "container started in kiri";
    kboot_ddd::aggregate_touch(pod.meta);
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":");
    json::format_string(payload, pod.ns[..]);
    payload.append(",\"name\":");
    json::format_string(payload, pod.name[..]);
    payload.append(",\"container_id\":");
    json::format_string(payload, pod.kiri_container_id[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "workload.pod.running", "Pod", pod.meta, corr, payload[..]);
    return kboot_ddd::ok_err();
}

fn pod_mark_exited(pod: PodAggregate&, exit_code: i64, msg: const u8[:]) -> kboot_ddd::DomainError {
    if pod.deletion_timestamp_ms > 0 || pod.phase[..] == "Terminating" {
        return kboot_ddd::ok_err();
    }
    pod.exit_code = exit_code;
    pod.phase = if exit_code == 0 { "Succeeded" } else { "Failed" };
    pod.message = kboot_ddd::clip(msg, 255);
    kboot_ddd::aggregate_touch(pod.meta);
    return kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("finalizer_blocks_immediate_purge")
fn pod_request_delete(pod: PodAggregate&, now_ms: i64,
                      events: kboot_ddd::EventCollector&,
                      corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if pod.deletion_timestamp_ms > 0 {
        return kboot_ddd::ok_err();
    }
    pod.deletion_timestamp_ms = now_ms;
    pod.phase = "Terminating";
    pod.message = "waiting for kiri container cleanup";
    kboot_ddd::aggregate_touch(pod.meta);
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":");
    json::format_string(payload, pod.ns[..]);
    payload.append(",\"name\":");
    json::format_string(payload, pod.name[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "workload.pod.terminating", "Pod", pod.meta, corr, payload[..]);
    return kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("finalizer_release_requires_runtime_cleanup")
fn pod_complete_cleanup(pod: PodAggregate&, runtime_cleaned: bool,
                        events: kboot_ddd::EventCollector&,
                        corr: const kboot_ddd::CorrelationContext&) -> bool, kboot_ddd::DomainError {
    if pod.deletion_timestamp_ms <= 0 {
        return false, kboot_ddd::err_invariant("not_deleting", "cannot release cleanup finalizer on non-deleting pod");
    }
    if !runtime_cleaned {
        return false, kboot_ddd::err_invariant("runtime_still_alive", "cannot remove finalizer before kiri container removal succeeds");
    }
    pod.kiri_container_id = "";
    pod.finalizer = "";
    kboot_ddd::aggregate_touch(pod.meta);
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":");
    json::format_string(payload, pod.ns[..]);
    payload.append(",\"name\":");
    json::format_string(payload, pod.name[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "workload.pod.deleted", "Pod", pod.meta, corr, payload[..]);
    return true, kboot_ddd::ok_err();
}

fn pod_can_purge(pod: const PodAggregate&) -> bool {
    return pod.deletion_timestamp_ms > 0 && pod.finalizer.len == 0 && pod.kiri_container_id.len == 0;
}

// ---------------------------------------------------------------------------
// Deployment Aggregate
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("Deployment", "workload")
struct DeploymentAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    replicas: i64 = 1,
    image: u8[..255] = "",
    command: u8[..255] = "",
    args: u8[..511] = "",
    env_json: u8[..1023] = "{}",
    configmap_ref: u8[..63] = "",
    secret_ref: u8[..63] = "",
    container_port: i64 = 0,
    selector_key: u8[..63] = "app",
    selector_val: u8[..63] = "",
    generation: i64 = 1,
    observed_generation: i64 = 0,
    ready_replicas: i64 = 0,
    template_hash: u8[..31] = "v1",
}

fn deployment_create(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:],
                     replicas: i64, image: const u8[:], command: const u8[:], args: const u8[:],
                     env_json: const u8[:], configmap_ref: const u8[:], secret_ref: const u8[:],
                     container_port: i64, selector_key: const u8[:], selector_val: const u8[:],
                     events: kboot_ddd::EventCollector&,
                     corr: const kboot_ddd::CorrelationContext&) -> DeploymentAggregate, kboot_ddd::DomainError {
    let ns_spec = cluster_ctx::spec_namespace_active(ns);
    if !ns_spec.satisfied {
        return DeploymentAggregate { .. }, kboot_ddd::err_invariant("namespace_not_active", ns_spec.reason[..]);
    }
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return DeploymentAggregate { .. }, err; }
    if replicas < 0 || replicas > 1024 {
        return DeploymentAggregate { .. }, kboot_ddd::err_validation("replicas", "replicas must be in 0..1024");
    }
    if !image_ref_valid(image) {
        return DeploymentAggregate { .. }, kboot_ddd::err_validation("image", "invalid container image reference");
    }
    if container_port < 0 || container_port > 65535 {
        return DeploymentAggregate { .. }, kboot_ddd::err_validation("container_port", "port must be in 0..65535");
    }
    let sk = if selector_key.len > 0 { selector_key } else { "app" };
    let sv = if selector_val.len > 0 { selector_val } else { name };
    let meta = kboot_ddd::aggregate_create("dep");
    let dep = DeploymentAggregate {
        meta: meta,
        ns: ns.name,
        name: lbl.raw,
        replicas: replicas,
        image: kboot_ddd::clip(image, 255),
        command: kboot_ddd::clip(command, 255),
        args: kboot_ddd::clip(args, 511),
        env_json: kboot_ddd::clip(if env_json.len > 0 { env_json } else { "{}" }, 1023),
        configmap_ref: kboot_ddd::clip(configmap_ref, 63),
        secret_ref: kboot_ddd::clip(secret_ref, 63),
        container_port: container_port,
        selector_key: kboot_ddd::clip(sk, 63),
        selector_val: kboot_ddd::clip(sv, 63),
        generation: 1,
        observed_generation: 0,
        ready_replicas: 0,
    };
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":");
    json::format_string(payload, dep.ns[..]);
    payload.append(",\"name\":");
    json::format_string(payload, dep.name[..]);
    payload.append(",\"replicas\":");
    json::format_int(payload, dep.replicas);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "workload.deployment.created", "Deployment", dep.meta, corr, payload[..]);
    return dep, kboot_ddd::ok_err();
}

fn deployment_scale(dep: DeploymentAggregate&, new_replicas: i64,
                    events: kboot_ddd::EventCollector&,
                    corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if new_replicas < 0 || new_replicas > 1024 {
        return kboot_ddd::err_validation("replicas", "replicas must be in 0..1024");
    }
    dep.replicas = new_replicas;
    dep.generation += 1;
    kboot_ddd::aggregate_touch(dep.meta);
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":");
    json::format_string(payload, dep.ns[..]);
    payload.append(",\"name\":");
    json::format_string(payload, dep.name[..]);
    payload.append(",\"replicas\":");
    json::format_int(payload, dep.replicas);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "workload.deployment.scaled", "Deployment", dep.meta, corr, payload[..]);
    return kboot_ddd::ok_err();
}

fn deployment_update_image(dep: DeploymentAggregate&, new_image: const u8[:],
                           new_args: const u8[:],
                           events: kboot_ddd::EventCollector&,
                           corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if !image_ref_valid(new_image) {
        return kboot_ddd::err_validation("image", "invalid container image reference");
    }
    dep.image = kboot_ddd::clip(new_image, 255);
    if new_args.len > 0 { dep.args = kboot_ddd::clip(new_args, 511); }
    dep.generation += 1;
    var th: u8[>..] = [];
    format(th, "gen-", dep.generation);
    dep.template_hash = kboot_ddd::clip(th[..], 31);
    kboot_ddd::aggregate_touch(dep.meta);
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":"); json::format_string(payload, dep.ns[..]);
    payload.append(",\"name\":"); json::format_string(payload, dep.name[..]);
    payload.append(",\"image\":"); json::format_string(payload, dep.image[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "workload.deployment.rolled", "Deployment", dep.meta, corr, payload[..]);
    return kboot_ddd::ok_err();
}

// Compute exact replica delta: >0 means create N pods, <0 means terminate |N| pods, 0 means converged.
fn deployment_reconcile_delta(desired: i64, active_non_terminating: i64) -> i64 {
    if desired < 0 { return -active_non_terminating; }
    return desired - active_non_terminating;
}
