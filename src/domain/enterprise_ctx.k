// Bounded Context: Enterprise Workloads, Security (RBAC/SA/Quota), Storage (PVC), Ingress & CRD
// Strict DDD Domain Layer: ZERO SQL, HTTP, socket, or filesystem I/O.

namespace enterprise_ctx;

import std;
import json;
import kboot_ddd;
import src.domain.cluster_ctx;
import src.domain.workload_ctx;

@kboot_ddd::BoundedContext("enterprise", "1.0")
struct EnterpriseContext {}

// ---------------------------------------------------------------------------
// 1. Dynamic Kubernetes RBAC (Role / ClusterRole & RoleBinding / ClusterRoleBinding)
// ---------------------------------------------------------------------------

// RBAC identifiers are path segments, not DNS labels. Accept the bounded
// ASCII subset used by system add-ons. Never truncate role references.
fn rbac_name_valid(name: const u8[:]) -> bool {
    if name.len == 0 || name.len > 63 || name == "." || name == ".." { return false; }
    for c in name {
        let alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if !alnum && c != '-' && c != '_' && c != '.' && c != ':' { return false; }
    }
    return true;
}

@kboot_ddd::Aggregate("RbacRole", "enterprise")
struct RbacRoleAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    cluster_scoped: bool = false,
    ns: u8[..63] = "",
    name: u8[..63] = "",
    // Comma-separated allowed verbs (e.g. "get,list,watch,create,update,patch,delete" or "*")
    verbs_csv: u8[..127] = "get,list",
    // Comma-separated allowed resources (e.g. "pods,configmaps,services" or "*")
    resources_csv: u8[..255] = "pods",
}

@kboot_ddd::Aggregate("RbacBinding", "enterprise")
struct RbacBindingAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    cluster_scoped: bool = false,
    ns: u8[..63] = "",
    name: u8[..63] = "",
    role_name: u8[..63] = "",
    // Subject e.g. "system:serviceaccount:demo:reader" or "alice"
    subject_name: u8[..127] = "",
}

fn csv_contains_or_star(csv: const u8[:], token: const u8[:]) -> bool {
    if csv.len == 0 || token.len == 0 { return false; }
    var pos: i64 = 0;
    while pos <= csv.len {
        var end = pos;
        while end < csv.len && csv[end] != ',' { end += 1; }
        let part = trim(csv[pos..end]);
        if part == "*" || part == token { return true; }
        pos = end + 1;
    }
    return false;
}

fn http_method_to_verb(method: const u8[:], is_list: bool) -> const u8[:] {
    if method == "POST" { return "create"; }
    if method == "PUT" { return "update"; }
    if method == "PATCH" { return "patch"; }
    if method == "DELETE" { return "delete"; }
    return if is_list { "list" } else { "get" };
}

@kboot_ddd::Policy("rbac_dynamic_evaluation", "enterprise")
fn rbac_role_allows(role: const RbacRoleAggregate&, method: const u8[:],
                    resource: const u8[:], req_ns: const u8[:]) -> bool {
    if !role.cluster_scoped {
        if role.ns.len == 0 || req_ns.len == 0 || role.ns[..] != req_ns {
            return false;
        }
    }
    if !csv_contains_or_star(role.resources_csv[..], resource) { return false; }
    let v_get = http_method_to_verb(method, false);
    let v_list = http_method_to_verb(method, true);
    return csv_contains_or_star(role.verbs_csv[..], v_get) || csv_contains_or_star(role.verbs_csv[..], v_list);
}

// ---------------------------------------------------------------------------
// 2. ServiceAccount & ResourceQuota Aggregates
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("ServiceAccount", "enterprise")
struct ServiceAccountAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..63] = "default",
    automount_token: bool = true,
}

fn sa_subject(ns: const u8[:], name: const u8[:], out: u8[>..]&) {
    out.clear();
    format(out, "system:serviceaccount:", ns, ":", name);
}

@kboot_ddd::Aggregate("ResourceQuota", "enterprise")
struct ResourceQuotaAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    hard_pods: i64 = 0,       // 0 = unlimited
    hard_secrets: i64 = 0,
    hard_configmaps: i64 = 0,
    hard_pvcs: i64 = 0,
}

@kboot_ddd::Invariant("quota_allows")
fn spec_quota_allows(q: const ResourceQuotaAggregate&, resource: const u8[:], current_count: i64) -> kboot_ddd::SpecResult {
    var limit: i64 = 0;
    if resource == "pods" { limit = q.hard_pods; }
    else if resource == "secrets" { limit = q.hard_secrets; }
    else if resource == "configmaps" { limit = q.hard_configmaps; }
    else if resource == "persistentvolumeclaims" { limit = q.hard_pvcs; }
    if limit > 0 && current_count >= limit {
        return kboot_ddd::spec_fail("namespace ResourceQuota exceeded");
    }
    return kboot_ddd::spec_ok();
}

// ---------------------------------------------------------------------------
// 3. DaemonSet Aggregate (`apps/v1`)
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("DaemonSet", "enterprise")
struct DaemonSetAggregate {
    security: workload_ctx::PodSecurityPosture = workload_ctx::PodSecurityPosture { .. },
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    labels_json: u8[..511] = "{}",
    annotations_json: u8[..4095] = "{}",
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    image: u8[..255] = "",
    command: u8[..255] = "",
    args: u8[..511] = "",
    env_json: u8[..1023] = "{}",
    selector_key: u8[..63] = "app",
    selector_val: u8[..63] = "",
    container_port: i64 = 0,
    desired_scheduled: i64 = 0,
    ready_count: i64 = 0,
}

fn daemonset_create(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:],
                    image: const u8[:], command: const u8[:], args: const u8[:],
                    env_json: const u8[:], selector_key: const u8[:], selector_val: const u8[:],
                    container_port: i64, events: kboot_ddd::EventCollector&,
                    corr: const kboot_ddd::CorrelationContext&) -> DaemonSetAggregate, kboot_ddd::DomainError {
    if !cluster_ctx::spec_namespace_active(ns).satisfied {
        return DaemonSetAggregate { .. }, kboot_ddd::err_invariant("namespace_not_active", "namespace is not Active");
    }
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return DaemonSetAggregate { .. }, err; }
    if !workload_ctx::image_ref_valid(image) {
        return DaemonSetAggregate { .. }, kboot_ddd::err_validation("image", "invalid image reference");
    }
    let ds = DaemonSetAggregate {
        meta: kboot_ddd::aggregate_create("ds"),
        ns: ns.name,
        name: lbl.raw,
        image: kboot_ddd::clip(image, 255),
        command: kboot_ddd::clip(command, 255),
        args: kboot_ddd::clip(args, 511),
        env_json: kboot_ddd::clip(if env_json.len > 0 { env_json } else { "{}" }, 1023),
        selector_key: kboot_ddd::clip(if selector_key.len > 0 { selector_key } else { "app" }, 63),
        selector_val: kboot_ddd::clip(if selector_val.len > 0 { selector_val } else { name }, 63),
        container_port: container_port,
    };
    let _ = kboot_ddd::collector_record(events, "enterprise.daemonset.created", "DaemonSet", ds.meta, corr, "{}");
    return ds, kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 4. Job & CronJob Aggregates (`batch/v1`)
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("Job", "enterprise")
struct JobAggregate {
    security: workload_ctx::PodSecurityPosture = workload_ctx::PodSecurityPosture { .. },
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    image: u8[..255] = "",
    command: u8[..255] = "",
    args: u8[..511] = "",
    env_json: u8[..1023] = "{}",
    completions: i64 = 1,
    parallelism: i64 = 1,
    backoff_limit: i64 = 3,
    active: i64 = 0,
    succeeded: i64 = 0,
    failed: i64 = 0,
    status: u8[..31] = "Active", // Active | Complete | Failed
}

fn job_create(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:],
              image: const u8[:], command: const u8[:], args: const u8[:],
              env_json: const u8[:], completions: i64, parallelism: i64, backoff_limit: i64,
              events: kboot_ddd::EventCollector&,
              corr: const kboot_ddd::CorrelationContext&) -> JobAggregate, kboot_ddd::DomainError {
    if !cluster_ctx::spec_namespace_active(ns).satisfied {
        return JobAggregate { .. }, kboot_ddd::err_invariant("namespace_not_active", "namespace is not Active");
    }
    let lbl, err = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(err) { return JobAggregate { .. }, err; }
    if !workload_ctx::image_ref_valid(image) {
        return JobAggregate { .. }, kboot_ddd::err_validation("image", "invalid image reference");
    }
    let comp = if completions > 0 { completions } else { 1 };
    let para = if parallelism > 0 { parallelism } else { 1 };
    let bl = if backoff_limit >= 0 { backoff_limit } else { 3 };
    let job = JobAggregate {
        meta: kboot_ddd::aggregate_create("job"),
        ns: ns.name,
        name: lbl.raw,
        image: kboot_ddd::clip(image, 255),
        command: kboot_ddd::clip(command, 255),
        args: kboot_ddd::clip(args, 511),
        env_json: kboot_ddd::clip(if env_json.len > 0 { env_json } else { "{}" }, 1023),
        completions: comp,
        parallelism: para,
        backoff_limit: bl,
        status: "Active",
    };
    let _ = kboot_ddd::collector_record(events, "enterprise.job.created", "Job", job.meta, corr, "{}");
    return job, kboot_ddd::ok_err();
}

// Pure Job state machine transition: returns number of new pods to spawn (0 if terminal/saturated).
@kboot_ddd::Invariant("job_terminal_convergence")
fn job_reconcile_evaluate(job: JobAggregate&, active_cnt: i64, succeeded_cnt: i64, failed_cnt: i64) -> i64 {
    job.active = active_cnt;
    job.succeeded = succeeded_cnt;
    job.failed = failed_cnt;
    if job.status[..] == "Complete" || job.status[..] == "Failed" {
        return 0;
    }
    if succeeded_cnt >= job.completions {
        job.status = "Complete";
        kboot_ddd::aggregate_touch(job.meta);
        return 0;
    }
    if failed_cnt > job.backoff_limit {
        job.status = "Failed";
        kboot_ddd::aggregate_touch(job.meta);
        return 0;
    }
    let remaining = job.completions - succeeded_cnt - active_cnt;
    if remaining <= 0 { return 0; }
    let par_room = job.parallelism - active_cnt;
    if par_room <= 0 { return 0; }
    return if remaining < par_room { remaining } else { par_room };
}

@kboot_ddd::Aggregate("CronJob", "enterprise")
struct CronJobAggregate {
    security: workload_ctx::PodSecurityPosture = workload_ctx::PodSecurityPosture { .. },
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    schedule: u8[..63] = "*/1 * * * *",
    image: u8[..255] = "",
    command: u8[..255] = "",
    args: u8[..511] = "",
    concurrency_policy: u8[..31] = "Allow",
    suspend: bool = false,
    last_schedule_minute: i64 = 0,
}

fn cron_field_matches(field: const u8[:], value: i64) -> bool {
    if field == "*" { return true; }
    if starts_with(field, "*/") {
        let step, ok = parse_int(field[2..]);
        return ok && step > 0 && (value % step) == 0;
    }
    let dash = find(field, "-");
    if dash > 0 {
        let lo, ok1 = parse_int(field[..dash]);
        let hi, ok2 = parse_int(field[dash + 1..]);
        return ok1 && ok2 && value >= lo && value <= hi;
    }
    let exact, ok = parse_int(field);
    return ok && value == exact;
}

// Compute UTC calendar (year, month 1..12, day 1..31) from days since 1970-01-01 (Howard Hinnant algorithm).
fn civil_from_days(z_in: i64, y_out: i64&, m_out: i64&, d_out: i64&) {
    let z = z_in + 719468;
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + (if mp < 10 { 3 } else { -9 });
    y_out = y + (if m <= 2 { 1 } else { 0 });
    m_out = m;
    d_out = d;
}

// Evaluate 5-field cron expression ("min hour dom month dow") against epoch minute (UTC).
fn cron_matches_epoch_minute(expr: const u8[:], epoch_min: i64) -> bool {
    let min_val = epoch_min % 60;
    let hr_val = (epoch_min / 60) % 24;
    let day_num = epoch_min / 1440;
    let dow_val = (day_num + 4) % 7; // 1970-01-01 was Thursday (4)
    var yr_val: i64 = 1970; var mon_val: i64 = 1; var dom_val: i64 = 1;
    civil_from_days(day_num, yr_val, mon_val, dom_val);
    var parts: u8[..31][5] = ["*", "*", "*", "*", "*"];
    var p_idx: i64 = 0;
    var pos: i64 = 0;
    while pos < expr.len && p_idx < 5 {
        while pos < expr.len && expr[pos] == ' ' { pos += 1; }
        let s = pos;
        while pos < expr.len && expr[pos] != ' ' { pos += 1; }
        if pos > s {
            parts[p_idx] = kboot_ddd::clip(expr[s..pos], 31);
            p_idx += 1;
        }
    }
    if p_idx < 5 { return false; }
    if !cron_field_matches(parts[0][..], min_val) { return false; }
    if !cron_field_matches(parts[1][..], hr_val) { return false; }
    if !cron_field_matches(parts[2][..], dom_val) { return false; }
    if !cron_field_matches(parts[3][..], mon_val) { return false; }
    if !cron_field_matches(parts[4][..], dow_val) { return false; }
    return true;
}

// ---------------------------------------------------------------------------
// 5. PersistentVolumeClaim (`v1`) — 1-to-1 Local-Path Binding Invariant
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("PersistentVolumeClaim", "enterprise")
struct PvcAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    labels_json: u8[..511] = "{}",
    annotations_json: u8[..4095] = "{}",
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    storage_class: u8[..63] = "local-path",
    access_mode: u8[..31] = "ReadWriteOnce",
    capacity_mb: i64 = 1024,
    phase: u8[..31] = "Pending", // Pending | Bound | Lost
    volume_name: u8[..63] = "",
    host_path: u8[..255] = "",
}

@kboot_ddd::Invariant("pvc_exclusive_bind")
fn pvc_bind(pvc: PvcAggregate&, volume_name: const u8[:], host_path: const u8[:],
            events: kboot_ddd::EventCollector&,
            corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if pvc.phase[..] != "Pending" || pvc.volume_name.len > 0 || volume_name.len == 0 || host_path.len == 0 || host_path.len > 255 {
        return kboot_ddd::err_invariant("pvc_bind_invalid", "PVC must be Pending with non-empty volume_name and host_path");
    }
    pvc.volume_name = kboot_ddd::clip(volume_name, 63);
    pvc.host_path = kboot_ddd::clip(host_path, 255);
    pvc.phase = "Bound";
    kboot_ddd::aggregate_touch(pvc.meta);
    let _ = kboot_ddd::collector_record(events, "enterprise.pvc.bound", "PersistentVolumeClaim", pvc.meta, corr, "{}");
    return kboot_ddd::ok_err();
}

// ---------------------------------------------------------------------------
// 6. Ingress (`networking.k8s.io/v1`), CRD (`apiextensions.k8s.io/v1`), Event & JoinToken
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("Ingress", "enterprise")
struct IngressAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    labels_json: u8[..511] = "{}",
    annotations_json: u8[..4095] = "{}",
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    host: u8[..127] = "",
    path_prefix: u8[..127] = "/",
    service_name: u8[..63] = "",
    service_port: i64 = 80,
    ingress_class: u8[..63] = "k3s",
}

@kboot_ddd::Aggregate("CustomResourceDefinition", "enterprise")
struct CrdAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    name: u8[..127] = "", // <plural>.<group>
    group_name: u8[..63] = "",
    api_version: u8[..31] = "v1",
    plural: u8[..63] = "",
    kind: u8[..63] = "",
    scope: u8[..31] = "Namespaced",
}

@kboot_ddd::Aggregate("CustomObject", "enterprise")
struct CustomObjectAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    group_name: u8[..63] = "",
    api_version: u8[..31] = "v1",
    plural: u8[..63] = "",
    kind: u8[..63] = "",
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    spec_json: u8[..2047] = "{}",
}

struct K8sEventRecord {
    id: u8[..63] = "",
    ns: u8[..63] = "default",
    involved_kind: u8[..31] = "",
    involved_name: u8[..63] = "",
    reason: u8[..63] = "",
    message: u8[..255] = "",
    event_type: u8[..15] = "Normal",
    count: i64 = 1,
    created_at_ms: i64 = 0,
}

struct JoinTokenRecord {
    id: u8[..63] = "",
    token_hash: u8[..64] = "",
    role: u8[..63] = "system:nodes",
    expires_at_ms: i64 = 0,
    revoked: bool = false,
}
