// Bounded Context: Workload (Pods, Deployments, Finalizers, PodSecurity Admission)
// Strict DDD Domain Layer: zero HTTP, SQL, or runtime I/O dependencies.

namespace workload_ctx;

import std;
import json;
import kboot_ddd;
import src.domain.cluster_ctx;

@kboot_ddd::BoundedContext("workload", "1.0")
struct WorkloadContext {}

let FINALIZER_RUNTIME: const u8[:] = "k3s.io/runtime-cleanup";

// ---------------------------------------------------------------------------
// Value Objects & PodSecurity Admission Policy
// ---------------------------------------------------------------------------

@kboot_ddd::ValueObject("PodSecurityPosture")
struct PodSecurityPosture {
    privileged: bool = false,
    run_as_non_root: bool = false,
    uid: i64 = -1,
    gid: i64 = -1,
    deny_escalation: bool = false,
    read_only_root_fs: bool = false,
    host_network: bool = false,
    has_host_path: bool = false,
    has_host_port: bool = false,
    unsafe_caps: bool = false,
    unconfined_seccomp: bool = false,
    unmasked_proc: bool = false,
    unsafe_sysctls: bool = false,
    restricted_unsafe_caps: bool = false,
    sub_restricted_violation: bool = false,
}

@kboot_ddd::Policy("pod", "pod_security_admission")
fn spec_pod_security(ns_level: const u8[:], posture: const PodSecurityPosture&) -> kboot_ddd::SpecResult {
    if posture.privileged && ns_level != "privileged" {
        return kboot_ddd::spec_fail("knix does not support privileged containers");
    }
    if posture.host_network && ns_level != "privileged" {
        return kboot_ddd::spec_fail("hostNetwork is forbidden in baseline and restricted namespaces");
    }
    if ns_level != "privileged" {
        if posture.has_host_path {
            return kboot_ddd::spec_fail("hostPath volumes are forbidden in baseline and restricted namespaces");
        }
        if posture.unsafe_caps {
            return kboot_ddd::spec_fail("non-baseline Linux capabilities are forbidden in baseline and restricted namespaces");
        }
        if posture.unconfined_seccomp {
            return kboot_ddd::spec_fail("Unconfined seccompProfile is forbidden in baseline and restricted namespaces");
        }
        if posture.unmasked_proc {
            return kboot_ddd::spec_fail("procMount=Unmasked is forbidden in baseline and restricted namespaces");
        }
        if posture.unsafe_sysctls {
            return kboot_ddd::spec_fail("unsafe sysctls are forbidden in baseline and restricted namespaces");
        }
    }
    if ns_level == "restricted" {
        if posture.has_host_port {
            return kboot_ddd::spec_fail("hostPort is forbidden in restricted namespaces");
        }
        if posture.restricted_unsafe_caps {
            return kboot_ddd::spec_fail("restricted namespaces only allow NET_BIND_SERVICE and require dropping ALL capabilities when configured");
        }
        if posture.sub_restricted_violation {
            return kboot_ddd::spec_fail("sidecar and init containers must satisfy restricted PodSecurity policy");
        }
    }
    if posture.uid < -1 || posture.uid > 2147483647 || posture.gid < -1 || posture.gid > 2147483647 ||
       (posture.gid >= 0 && posture.uid < 0) || (posture.run_as_non_root && posture.uid <= 0) {
        return kboot_ddd::spec_fail("runAsGroup requires runAsUser and runAsNonRoot requires a positive runAsUser");
    }
    if ns_level == "restricted" {
        if !posture.run_as_non_root || !posture.deny_escalation {
            return kboot_ddd::spec_fail("restricted requires runAsNonRoot=true and allowPrivilegeEscalation=false");
        }
    } else if ns_level != "baseline" && ns_level != "privileged" {
        return kboot_ddd::spec_fail("unknown PodSecurity level");
    }
    return kboot_ddd::spec_ok();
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
    container_name: u8[..63] = "main",
    security: PodSecurityPosture = PodSecurityPosture { .. },
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    annotations_json: u8[..4095] = "{}",
    ns: u8[..63] = "default",
    name: u8[..253] = "",
    image: u8[..255] = "",
    command: u8[..4095] = "",
    args: u8[..8191] = "",
    env_json: u8[..1023] = "{}",
    labels_json: u8[..511] = "{}",
    configmap_ref: u8[..63] = "",
    secret_ref: u8[..63] = "",
    container_port: i64 = 0,
    host_port: i64 = 0,
    restart_policy: u8[..15] = "Always",
    phase: u8[..31] = "Pending",
    node_name: u8[..63] = "",
    node_uid: u8[..63] = "",
    runtime_container_id: u8[..127] = "",
    pod_ip: u8[..63] = "",
    owner_uid: u8[..63] = "",
    finalizer: u8[..63] = "k3s.io/runtime-cleanup",
    deletion_timestamp_ms: i64 = 0,
    restart_count: i64 = 0,
    exit_code: i64 = 0,
    message: u8[..255] = "",
    pvc_name: u8[..63] = "",
    mount_path: u8[..127] = "",
    template_hash: u8[..31] = "",
    liveness_cmd: u8[..255] = "",
    backoff_until_ms: i64 = 0,
    extra: u8[..65535] = "",
    pod_ip6: u8[..63] = "",
    owner_name: u8[..63] = "",
    ready: i64 = 1,
    rv: i64 = 0,
    managed_fields_json: u8[..4095] = "[]",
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
    let lbl, err = cluster_ctx::dns_subdomain_parse(name);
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
    var meta = kboot_ddd::aggregate_create("pod");
    var raw_u: u8[>..] = [];
    kboot_ddd::uuid_v4(raw_u);
    meta.id = kboot_ddd::clip(raw_u[..], 63);
    let pod = PodAggregate {
        security: posture,
        meta: meta,
        ns: ns.name,
        name: lbl.raw,
        image: kboot_ddd::clip(image, 255),
        command: kboot_ddd::clip(command, 4095),
        args: kboot_ddd::clip(args, 8191),
        env_json: kboot_ddd::clip(if env_json.len > 0 { env_json } else { "{}" }, 1023),
        labels_json: kboot_ddd::clip(if labels_json.len > 0 { labels_json } else { "{}" }, 511),
        configmap_ref: kboot_ddd::clip(configmap_ref, 63),
        secret_ref: kboot_ddd::clip(secret_ref, 63),
        container_port: container_port,
        host_port: host_port,
        restart_policy: kboot_ddd::clip(rp, 15),
        phase: "Pending",
        node_name: "",
        runtime_container_id: "",
        pod_ip: "",
        owner_uid: kboot_ddd::clip(owner_uid, 63),
        finalizer: FINALIZER_RUNTIME,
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
                corr: const kboot_ddd::CorrelationContext&,
                allow_unschedulable: bool = false) -> kboot_ddd::DomainError {
    if pod.deletion_timestamp_ms > 0 || pod.phase[..] == "Terminating" {
        return kboot_ddd::err_invariant("pod_terminating", "cannot schedule a terminating pod");
    }
    if pod.phase[..] != "Pending" || pod.node_name.len > 0 {
        return kboot_ddd::err_conflict("already_scheduled", "pod is already bound to a node");
    }
    if allow_unschedulable {
        if !node.ready || now_ms > node.lease_expires_at_ms {
            return kboot_ddd::err_invariant("node_unschedulable", "node is NotReady or lease expired");
        }
        if active_pods_on_node >= node.capacity_pods {
            return kboot_ddd::err_invariant("node_unschedulable", "node pod capacity exhausted");
        }
    } else {
        let ns_ok = cluster_ctx::spec_node_schedulable(node, active_pods_on_node, now_ms);
        if !ns_ok.satisfied {
            return kboot_ddd::err_invariant("node_unschedulable", ns_ok.reason[..]);
        }
    }
    pod.node_name = node.name;
    pod.node_uid = node.meta.id;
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
fn pod_bind_container(pod: PodAggregate&, container_id: const u8[:], pod_ip: const u8[:]) -> kboot_ddd::DomainError {
    if pod.deletion_timestamp_ms > 0 || pod.node_name.len == 0 || pod.phase[..] != "Scheduled" {
        return kboot_ddd::err_invariant("pod_not_scheduled", "only non-terminating scheduled Pods can start");
    }
    if pod.runtime_container_id.len > 0 { return kboot_ddd::err_concurrency("container already bound"); }
    if container_id.len == 0 || container_id.len > 127 {
        return kboot_ddd::err_validation("runtime_container_id", "container ID required");
    }
    pod.runtime_container_id = kboot_ddd::clip(container_id, 127);
    pod.pod_ip = kboot_ddd::clip(pod_ip, 63);
    return kboot_ddd::ok_err();
}

fn pod_mark_running(pod: PodAggregate&, container_id: const u8[:], pod_ip: const u8[:],
                    events: kboot_ddd::EventCollector&,
                    corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    let err = pod_bind_container(pod,container_id,pod_ip);
    if kboot_ddd::is_err(err) { return err; }
    pod.phase = "Running";
    pod.message = "container started in krun";
    kboot_ddd::aggregate_touch(pod.meta);
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":");
    json::format_string(payload, pod.ns[..]);
    payload.append(",\"name\":");
    json::format_string(payload, pod.name[..]);
    payload.append(",\"container_id\":");
    json::format_string(payload, pod.runtime_container_id[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "workload.pod.running", "Pod", pod.meta, corr, payload[..]);
    return kboot_ddd::ok_err();
}

fn pod_observe(pod: PodAggregate&, phase: const u8[:], cid: const u8[:], ip: const u8[:],
               code: i64, msg: const u8[:], events: kboot_ddd::EventCollector&,
               corr: const kboot_ddd::CorrelationContext&, now_ms: i64 = 0) -> kboot_ddd::DomainError {
    if code < 0 || code > 255 || msg.len > 255 {
        return kboot_ddd::err_validation("status","invalid exit code or message");
    }
    if phase == "Running" && code == 0 && pod.phase[..] != "Running" {
        return pod_mark_running(pod,cid,ip,events,corr);
    }
    let terminal = ip.len == 0 && ((code == 0 && phase == "Succeeded") || (code > 0 && phase == "Failed"));
    // A short task can exit before the first CRI read. Bind it without emitting Running.
    if pod.phase[..] == "Scheduled" && terminal {
        let err = pod_bind_container(pod,cid,ip);
        if kboot_ddd::is_err(err) { return err; }
    } else if pod.phase[..] != "Running" || pod.deletion_timestamp_ms > 0 {
        return kboot_ddd::err_validation("phase","expected a running Pod");
    } else if cid.len == 0 || cid != pod.runtime_container_id[..] {
        return kboot_ddd::err_concurrency("different container instance");
    }
    let address = phase == "Running" && code == 0 && ip.len > 0 && pod.pod_ip.len == 0;
    var restarted = false;
    let prev_updated = pod.meta.updated_at_ms;
    if address {
        pod.pod_ip = kboot_ddd::clip(ip,63);
        pod.backoff_until_ms = 0;
    } else if terminal {
        pod.exit_code = code;
        pod.message = kboot_ddd::clip(msg,255);
        let should_restart = pod.restart_policy[..] == "Always" || (pod.restart_policy[..] == "OnFailure" && code != 0);
        if should_restart {
            let ran_stable = now_ms > 0 && prev_updated > 0 && now_ms - prev_updated >= 600000;
            pod.restart_count += 1;
            pod.phase = "Scheduled";
            pod.runtime_container_id = "";
            pod.pod_ip = "";
            if ran_stable || pod.restart_count <= 1 || now_ms <= 0 {
                pod.backoff_until_ms = 0;
            } else {
                pod.backoff_until_ms = now_ms + crash_loop_backoff_ms(pod.restart_count - 1);
            }
            restarted = true;
        } else {
            pod.phase = kboot_ddd::clip(phase,31);
        }
    } else {
        return kboot_ddd::err_validation("phase","inconsistent Pod observation");
    }
    kboot_ddd::aggregate_touch(pod.meta);
    var payload: u8[>..] = [];
    payload.append("{\"container_id\":");
    json::format_string(payload,cid);
    payload.append(",\"phase\":");
    json::format_string(payload,pod.phase[..]);
    payload.append(",\"podIP\":");
    json::format_string(payload,pod.pod_ip[..]);
    format(payload,",\"exitCode\":",code,"}");
    let _ = kboot_ddd::collector_record(events,if address { "workload.pod.address" } else if restarted { "workload.pod.restarted" } else { "workload.pod.exited" },
        "Pod",pod.meta,corr,payload[..]);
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
    pod.message = "waiting for krun container cleanup";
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
        return false, kboot_ddd::err_invariant("runtime_still_alive", "cannot remove finalizer before krun container removal succeeds");
    }
    pod.runtime_container_id = "";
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
    return pod.deletion_timestamp_ms > 0 && pod.finalizer.len == 0 && pod.runtime_container_id.len == 0;
}

// ---------------------------------------------------------------------------
// Deployment Aggregate
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("Deployment", "workload")
struct DeploymentAggregate {
    security: PodSecurityPosture = PodSecurityPosture { .. },
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..253] = "",
    replicas: i64 = 1,
    image: u8[..255] = "",
    command: u8[..4095] = "",
    args: u8[..8191] = "",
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
    extra: u8[..65535] = "",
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
    let lbl, err = cluster_ctx::dns_subdomain_parse(name);
    if kboot_ddd::is_err(err) { return DeploymentAggregate { .. }, err; }
    if replicas < 0 || replicas > 10000 {
        return DeploymentAggregate { .. }, kboot_ddd::err_validation("replicas", "replicas must be in 0..10000");
    }
    if !image_ref_valid(image) {
        return DeploymentAggregate { .. }, kboot_ddd::err_validation("image", "invalid container image reference");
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
        command: kboot_ddd::clip(command, 4095),
        args: kboot_ddd::clip(args, 8191),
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

fn deployment_change(dep: DeploymentAggregate&, replicas: i64, image: const u8[:], args: const u8[:],
                     events: kboot_ddd::EventCollector&, corr: const kboot_ddd::CorrelationContext&,
                     force_rollout: bool = false) -> kboot_ddd::DomainError {
    if replicas < 0 || replicas > 10000 {
        return kboot_ddd::err_validation("replicas","replicas must be in 0..10000");
    }
    if (image.len > 0 && !image_ref_valid(image)) || args.len > 4095 {
        return kboot_ddd::err_validation("template","invalid image or arguments");
    }
    let rollout = force_rollout || (image.len > 0 && image != dep.image[..]) || (args.len > 0 && args != dep.args[..]);
    dep.replicas = replicas;
    dep.generation += 1;
    if rollout {
        if image.len > 0 { dep.image = image; }
        if args.len > 0 { dep.args = args; }
        dep.template_hash = kboot_ddd::clip(str("gen-",dep.generation)[..],31);
    }
    kboot_ddd::aggregate_touch(dep.meta);
    var payload: u8[>..] = [];
    payload.append("{\"namespace\":"); json::format_string(payload,dep.ns[..]);
    payload.append(",\"name\":"); json::format_string(payload,dep.name[..]);
    payload.append(",\"image\":"); json::format_string(payload,dep.image[..]);
    format(payload,",\"replicas\":",dep.replicas,"}");
    let _ = kboot_ddd::collector_record(events,
        if rollout { "workload.deployment.rolled" } else { "workload.deployment.scaled" },
        "Deployment",dep.meta,corr,payload[..]);
    return kboot_ddd::ok_err();
}

// Compute exact replica delta: >0 means create N pods, <0 means terminate |N| pods, 0 means converged.
fn deployment_reconcile_delta(desired: i64, active_non_terminating: i64) -> i64
    requires active_non_terminating >= 0
    ensures delta: (desired < 0 && result == -active_non_terminating) ||
                   (desired >= 0 && result == desired - active_non_terminating)
    ensures bounded_cleanup: result >= -active_non_terminating
{
    if desired < 0 { return -active_non_terminating; }
    return desired - active_non_terminating;
}


// Compare distances only after an object cursor has been resolved to a
// global event revision. Invalid negative input cannot be a live cursor.
fn watch_history_expired(cursor: i64, current: i64) -> bool
    ensures expired: result == (cursor < 0 || (current > 10000 && cursor < current - 10000))
{
    if cursor < 0 { return true; }
    if current <= 10000 { return false; }
    return cursor < current - 10000;
}

// Missing samples cannot justify shrinking the workload. Scale-up counts only
// observed demand, so reconciling the same partial sample is idempotent.
fn hpa_sample_target(current: i64, measured: i64, requested: i64) -> i64
    ensures stable: (measured < current && requested < current && result == current) ||
                    ((measured >= current || requested >= current) && result == requested)
{
    if measured < current && requested < current { return current; }
    return requested;
}

// Compensation is only for the creator holding the private kubelet owner lease.
// Neither a stale CAS nor a failed recovery authorizes removing an unbound CID.
fn compensate_start(exclusive: bool, recovered: bool, rolled_back: bool,
                    same_assignment: bool, unbound: bool) -> bool
    ensures authorized: result == (exclusive && !recovered && rolled_back && same_assignment && unbound)
{
    if recovered || !exclusive || !rolled_back { return false; }
    return same_assignment && unbound;
}

// A status conflict or validation error does not establish Pod absence.
fn rollback_new_sandbox(status: i32, recovered: bool) -> bool
    ensures only_missing: result == (status == 404 && !recovered)
    ensures preserve_conflict: status != 409 || !result
{
    return !recovered && status == 404;
}

// A graceful cleanup may remove a sandbox only after its container inventory
// was read successfully. A transient inventory failure leaves the Pod
// terminating so the next reconciliation can retry without a forced kill.
fn graceful_cleanup_allowed(grace_sec: i64, inventory_ok: bool) -> bool
    requires non_negative_grace: grace_sec >= 0
    ensures exact: result == (grace_sec == 0 || inventory_ok)
{
    return grace_sec == 0 || inventory_ok;
}

// A refresh may read a mounted source only during a live node assignment.
fn may_project_volume(assigned: bool, active: bool, scheduled: bool, running: bool,
                      deleting: bool, mounted: bool) -> bool
    ensures authorized: result == (assigned && active && (scheduled || running) && !deleting && mounted)
{
    if !assigned || !active || deleting || !mounted { return false; }
    return scheduled || running;
}

// Project only the credential of a live assignment. The caller checks the
// scheduled resource version at issuance, and the bound identities at use.
fn allow_pod_identity(assigned: bool, namespace_active: bool, live_node: bool,
                      scheduled: bool, running: bool, deleting: bool, automount: bool) -> bool
    ensures bound: result == (assigned && namespace_active && live_node && (scheduled || running) && !deleting && automount)
{
    if !assigned || !namespace_active || !live_node || deleting { return false; }
    return automount && (scheduled || running);
}

// TokenRequest projections have a ten minute minimum and a one day local cap.
fn projection_lifetime(seconds: i64) -> i64
    ensures bounded: result == 0 || (result >= 600 && result <= 86400)
    ensures valid: (result != 0) == (seconds >= 600)
    ensures exact: seconds < 600 || seconds > 86400 || result == seconds
    ensures capped: seconds <= 86400 || result == 86400
{
    if seconds < 600 { return 0; }
    if seconds > 86400 { return 86400; }
    return seconds;
}

// Kubernetes PodCertificate sources default to one day. A supplied duration
// outside the API admission range must never be silently defaulted.
fn certificate_lifetime(present: bool, value: i64) -> i64
    ensures defaulted: present || result == 86400
    ensures exact: !present || value < 3600 || value > 7862400 || result == value
    ensures rejected: (result == 0) == (present && (value < 3600 || value > 7862400))
{
    if !present { return 86400; }
    if value < 3600 || value > 7862400 { return 0; }
    return value;
}

fn can_place_daemon(expected: i64, current_version: i64, occupied: bool) -> bool
    ensures current: !result || (expected > 0 && expected == current_version && !occupied)
    ensures available: expected <= 0 || expected != current_version || occupied || result
{
    if occupied || expected < 1 { return false; }
    return expected == current_version;
}

// A mounted OCI volume is fixed for the life of its container. Refresh
// mutable sources without initiating another image pull.
fn pull_volume_image(refresh: bool, always: bool, never: bool, present: bool) -> bool
    ensures forbidden: !result || (!refresh && !never)
    ensures needed: result == (!refresh && !never && (always || !present))
{
    if refresh || never { return false; }
    return always || !present;
}

// A named projection and a signer-based projection are mutually exclusive.
fn valid_trust_projection(named: bool, signer: bool, selector: bool) -> bool
    ensures permitted: result == ((named && !signer && !selector) || (!named && signer))
{
    if named { return !signer && !selector; }
    return signer;
}

// Approval is scoped to an observed and committed Running assignment.
// Termination, ownership loss and invalid sandbox identities close the route.
fn allow_host_ports(exclusive: bool, assigned: bool, running: bool, deleting_ms: i64, sid_len: i64) -> bool
    ensures authorized: result == (exclusive && assigned && running && deleting_ms == 0 && sid_len == 32)
{
    if !exclusive || !assigned || deleting_ms != 0 { return false; }
    return running && sid_len == 32;
}

// Zero signals an invalid or exhausted persisted generation.
fn deletion_generation(current: i64) -> i64
    ensures rejected: (result == 0) == (current < 1 || current == 9223372036854775807)
    ensures successor: result == 0 || (result > 1 && result - 1 == current)
{
    if current < 1 || current == 9223372036854775807 { return 0; }
    return current + 1;
}

// Bind conflicts require the same transport and a shared address. Empty
// hostIP and the IPv4 wildcard are represented by the wildcard inputs.
fn host_port_conflict(a: i64, b: i64, same_protocol: bool, any_a: bool, any_b: bool, same_ip: bool) -> bool
    ensures overlaps: result == (a > 0 && b == a && same_protocol && (any_a || any_b || same_ip))
{
    if a <= 0 || b != a || !same_protocol { return false; }
    return same_ip || any_a || any_b;
}

// Bound parallel CRI start workers for a batch of independent Scheduled Pods.
// Single-pod starts run inline with zero thread overhead.
fn pod_start_worker_count(pending: i64, limit: i64) -> i64
    ensures serial: (pending <= 1 || limit <= 1) == (result == 0)
    ensures bounded: result == 0 || (result >= 2 && result <= limit && result <= pending)
{
    if pending <= 1 || limit <= 1 { return 0; }
    return if pending < limit { pending } else { limit };
}

// Pure hostPath containment decision: fail-closed on non-absolute, traversal, root, or sensitive paths.
fn host_path_policy_ok(is_absolute: bool, has_parent_ref: bool, is_root: bool, hits_sensitive: bool) -> bool
    ensures safe_only: result == (is_absolute && !has_parent_ref && !is_root && !hits_sensitive)
{
    if !is_absolute || has_parent_ref || is_root || hits_sensitive { return false; }
    return true;
}

fn host_path_matches_prefix(path: const u8[:], prefix: const u8[:]) -> bool {
    if path.len < prefix.len { return false; }
    if path[..prefix.len] != prefix { return false; }
    return path.len == prefix.len || path[prefix.len] == '/';
}

// Bidirectional containment gate: reject both paths inside a sensitive root AND ancestors of a sensitive root (e.g. /etc, /var).
fn host_path_overlap_gate(path_inside_sens: bool, sens_inside_path: bool) -> bool
    ensures symmetric: result == (path_inside_sens || sens_inside_path)
    ensures blocks_descendant: !path_inside_sens || result
    ensures blocks_ancestor: !sens_inside_path || result
{
    return path_inside_sens || sens_inside_path;
}

fn host_path_overlaps(path: const u8[:], sensitive: const u8[:]) -> bool {
    if path.len == 0 || sensitive.len == 0 { return false; }
    return host_path_overlap_gate(host_path_matches_prefix(path, sensitive), host_path_matches_prefix(sensitive, path));
}

// Pure single-byte containment gate for CRI mount descriptor fields (forbids NUL, control chars < 0x20 including \t/\n/\r, and DEL 0x7f).
fn mount_byte_safe(b: u8) -> bool
    ensures no_ctrl: b >= 32 || !result
    ensures no_del: b != 127 || !result
    ensures exact: result == (b >= 32 && b != 127)
{
    return b >= 32 && b != 127;
}

fn mount_field_safe(s: const u8[:]) -> bool {
    if s.len == 0 { return false; }
    for i in s.len {
        if !mount_byte_safe(s[i]) { return false; }
    }
    return true;
}

fn host_path_in_allow_list(path: const u8[:], allow_prefixes: const u8[:]) -> bool {
    if allow_prefixes.len == 0 { return true; }
    var pos: i64 = 0;
    while pos < allow_prefixes.len {
        var end = pos;
        while end < allow_prefixes.len && allow_prefixes[end] != ',' { end += 1; }
        let pfx = trim(allow_prefixes[pos..end]);
        if pfx.len > 1 && pfx[0] == '/' && host_path_matches_prefix(path, pfx) { return true; }
        pos = end + 1;
    }
    return false;
}

fn host_path_allowed(path: const u8[:], blocked_root: const u8[:] = "", allow_prefixes: const u8[:] = "") -> bool {
    if !mount_field_safe(path) { return false; }
    let is_abs = path[0] == '/';
    let has_dotdot = find(path, "/../") >= 0 || ends_with(path, "/..") || path == "..";
    let is_root = path == "/";
    let sens = host_path_overlaps(path, "/var/lib/rancher/k3s") ||
               host_path_overlaps(path, "/var/lib/kubelet") ||
               host_path_overlaps(path, "/var/spool/cron") ||
               host_path_overlaps(path, "/etc/rancher/k3s") ||
               host_path_overlaps(path, "/etc/kubernetes") ||
               host_path_overlaps(path, "/etc/ssh") ||
               host_path_overlaps(path, "/etc/passwd") ||
               host_path_overlaps(path, "/etc/shadow") ||
               host_path_overlaps(path, "/etc/gshadow") ||
               host_path_overlaps(path, "/etc/sudoers") ||
               host_path_overlaps(path, "/etc/sudoers.d") ||
               host_path_overlaps(path, "/etc/cron.d") ||
               host_path_overlaps(path, "/etc/ld.so.preload") ||
               host_path_overlaps(path, "/etc/systemd") ||
               host_path_overlaps(path, "/usr") ||
               host_path_overlaps(path, "/home") ||
               host_path_overlaps(path, "/proc") ||
               host_path_overlaps(path, "/sys") ||
               host_path_overlaps(path, "/dev") ||
               host_path_overlaps(path, "/root") ||
               host_path_overlaps(path, "/run") ||
               host_path_overlaps(path, "/var/run") ||
               host_path_overlaps(path, "/tmp/k3s-storage") ||
               starts_with(path, "/tmp/knix-pod-") ||
               (blocked_root.len > 0 && host_path_overlaps(path, blocked_root)) ||
               !host_path_in_allow_list(path, allow_prefixes);
    return host_path_policy_ok(is_abs, has_dotdot, is_root, sens);
}

// Compute effective Kubernetes graceful termination period (seconds), clamped to [0, 3600].
// Delete-request gracePeriodSeconds override (>= 0) takes precedence over spec.terminationGracePeriodSeconds,
// defaulting to 30 seconds when neither is specified (< 0).
fn effective_grace_period_sec(spec_grace: i64, delete_override: i64) -> i64
    ensures bounded: result >= 0 && result <= 3600
    ensures override_wins: delete_override < 0 || result == (if delete_override > 3600 { 3600 } else { delete_override })
    ensures spec_used: delete_override >= 0 || spec_grace < 0 || result == (if spec_grace > 3600 { 3600 } else { spec_grace })
    ensures default_30: delete_override >= 0 || spec_grace >= 0 || result == 30
{
    let raw = if delete_override >= 0 { delete_override } else if spec_grace >= 0 { spec_grace } else { 30 };
    if raw > 3600 { return 3600; }
    return raw;
}

// Exponential CrashLoopBackOff delay: 10s, 20s, 40s, 80s, 160s, capped at 300s (Kubernetes standard).
fn crash_loop_backoff_ms(step: i64) -> i64 {
    if step <= 0 { return 0; }
    var delay_s: i64 = 10;
    let shifts = if step - 1 > 5 { 5 } else { step - 1 };
    for _ in shifts { delay_s *= 2; }
    if delay_s > 300 { delay_s = 300; }
    return delay_s * 1000;
}

// Unified Deployment RollingUpdate/Recreate stale-Pod deletion budget for all replicas >= 1.
// Guarantees replicas==1 with maxUnavailable==0 never drops the sole ready old Pod before a new Pod is Ready.
fn deployment_rollout_budget(replicas: i64, ready_new: i64, ready_stale: i64, max_unavail: i64, is_recreate: bool, stale_count: i64) -> i64
    requires bounded_inputs: replicas >= 0 && replicas <= 100000 && ready_new >= 0 && ready_new <= 100000 && ready_stale >= 0 && ready_stale <= 100000 && max_unavail >= 0 && max_unavail <= 100000 && stale_count >= 0 && stale_count <= 100000
    ensures non_negative: result >= 0
    ensures bounded_stale: result <= stale_count
    ensures zero_unavail_single: is_recreate || replicas != 1 || max_unavail != 0 || ready_new != 0 || ready_stale > 1 || result == 0
    ensures recreate_full: !is_recreate || result == stale_count
{
    if is_recreate { return stale_count; }
    let min_avail = if replicas > max_unavail { replicas - max_unavail } else { 0 };
    let can_drop = ready_new + ready_stale - min_avail;
    if can_drop <= 0 { return 0; }
    if can_drop > stale_count { return stale_count; }
    return can_drop;
}

fn clamped_deployment_rollout_budget(replicas: i64, ready_new: i64, ready_stale: i64, max_unavail: i64, is_recreate: bool, stale_count: i64) -> i64 {
    let r = if replicas < 0 { 0 } else if replicas > 100000 { 100000 } else { replicas };
    let rn = if ready_new < 0 { 0 } else if ready_new > 100000 { 100000 } else { ready_new };
    let rs = if ready_stale < 0 { 0 } else if ready_stale > 100000 { 100000 } else { ready_stale };
    let mu = if max_unavail < 0 { 0 } else if max_unavail > 100000 { 100000 } else { max_unavail };
    let sc = if stale_count < 0 { 0 } else if stale_count > 100000 { 100000 } else { stale_count };
    return deployment_rollout_budget(r, rn, rs, mu, is_recreate, sc);
}

// StatefulSet scale-down readiness gate: returns true iff this Pod permits scale-down to proceed.
// Excess ordinals (>= replicas) that are not terminating NEVER deadlock scale-down even if unready/Pending.
fn statefulset_scaledown_unready_excess(ord: i64, replicas: i64, is_running: bool, is_ready: bool, is_terminating: bool) -> bool
    ensures terminating_blocks: !is_terminating || !result
    ensures excess_allowed: is_terminating || ord < replicas || result
    ensures lower_requires_ready: is_terminating || ord >= replicas || result == (is_running && is_ready)
{
    if is_terminating { return false; }
    if ord >= replicas { return true; }
    return is_running && is_ready;
}
