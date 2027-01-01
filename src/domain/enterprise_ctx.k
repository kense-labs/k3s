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
    // Full multi-rule JSON array `[{"apiGroups":[...],"resources":[...],"verbs":[...]}]`
    rules_json: u8[..4095] = "",
    labels_json: u8[..511] = "{}",
    aggregation_json: u8[..511] = "",
}

@kboot_ddd::Aggregate("RbacBinding", "enterprise")
struct RbacBindingAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    cluster_scoped: bool = false,
    ns: u8[..63] = "",
    name: u8[..63] = "",
    role_name: u8[..63] = "",
    role_ref_kind: u8[..15] = "",
    // Primary subject e.g. "system:serviceaccount:demo:reader" or "alice"
    subject_name: u8[..127] = "",
    // Full multi-subject JSON array `[{"kind":"ServiceAccount","name":"...","namespace":"..."}]`
    subjects_json: u8[..2047] = "",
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
    if method == "WATCH" { return "watch"; }
    if method == "IMPERSONATE" { return "impersonate"; }
    if method == "ESCALATE" { return "escalate"; }
    if method == "BIND" { return "bind"; }
    if method == "POST" { return "create"; }
    if method == "PUT" { return "update"; }
    if method == "PATCH" { return "patch"; }
    if method == "DELETE" { return "delete"; }
    return if is_list { "list" } else { "get" };
}

fn json_array_matches_or_star(arr: json::Node?, token: const u8[:]) -> bool {
    if !arr || token.len == 0 { return false; }
    var item = arr.first;
    while item {
        let s, ok = json::as_string(item);
        if ok && (s == "*" || s == token) { return true; }
        item .= item.next;
    }
    return false;
}

// Match RBAC apiGroups including the core empty-string group "".
fn json_array_matches_group(arr: json::Node?, api_group: const u8[:]) -> bool {
    if !arr || !arr.first { return false; }
    var item = arr.first;
    while item {
        let s, ok = json::as_string(item);
        if ok && (s == "*" || s == api_group) { return true; }
        item .= item.next;
    }
    return false;
}

// Non-empty apiGroups must explicitly match the target group (including core "").
// Legacy rules that omit apiGroups entirely only match if explicitly absent.
fn rbac_group_allowed(has_groups: bool, matched_group: bool) -> bool
    ensures explicit_group: !has_groups || result == matched_group
    ensures closed_unmatched: !has_groups || matched_group || !result
{
    if !has_groups { return true; }
    return matched_group;
}

// Fail-closed impersonation decision: requires user header and authorization for both user and optional group.
fn impersonation_allowed(is_admin: bool, has_user: bool, user_allowed: bool,
                         has_group: bool, group_allowed: bool) -> bool
    ensures requires_user: has_user || !result
    ensures requires_user_auth: is_admin || user_allowed || !result
    ensures requires_group_auth: is_admin || !has_group || group_allowed || !result
    ensures exact_decision: result == (has_user && (is_admin || (user_allowed && (!has_group || group_allowed))))
{
    if !has_user { return false; }
    if is_admin { return true; }
    if !user_allowed { return false; }
    if has_group && !group_allowed { return false; }
    return true;
}

// Non-resource URL rules must NEVER authorize Kubernetes API resource endpoints.
fn rbac_non_resource_gate(has_resource: bool, has_path: bool, matched_nru: bool) -> bool
    ensures resource_never_nru: !has_resource || !result
    ensures exact: result == (!has_resource && has_path && matched_nru)
{
    if has_resource || !has_path { return false; }
    return matched_nru;
}

// Fail-closed CEL negation gate: error or budget exhaustion must NEVER flip to ALLOW.
fn cel_not_safe(sub_val: bool, sub_err: bool, budget_ok: bool) -> bool
    ensures fail_closed_err: !sub_err || !result
    ensures fail_closed_budget: budget_ok || !result
    ensures exact: result == (!sub_err && budget_ok && !sub_val)
{
    if sub_err || !budget_ok { return false; }
    return !sub_val;
}

// NetworkPolicy podSelector without namespaceSelector MUST match only the policy's own namespace.
fn netpol_pod_selector_same_ns(has_ns_sel: bool, has_pod_sel: bool, same_ns: bool) -> bool
    ensures same_ns_required: !has_pod_sel || has_ns_sel || result == same_ns
    ensures exact: result == (has_ns_sel || !has_pod_sel || same_ns)
{
    if has_pod_sel && !has_ns_sel { return same_ns; }
    return true;
}

@kboot_ddd::Policy("rbac_dynamic_evaluation", "enterprise")
fn rbac_role_allows(role: const RbacRoleAggregate&, method: const u8[:],
                    resource: const u8[:], req_ns: const u8[:],
                    req_name: const u8[:] = "", api_group: const u8[:] = "",
                    req_path: const u8[:] = "") -> bool {
    if !role.cluster_scoped {
        if role.ns.len == 0 || req_ns.len == 0 || role.ns[..] != req_ns {
            return false;
        }
    }
    let collection = req_name.len == 0 && req_path.len > 0 && resource.len > 0;
    let v_get = if method == "WATCH" { "watch" }
                else if collection && method == "DELETE" { "deletecollection" }
                else if collection && method == "GET" { "list" } else { http_method_to_verb(method, false) };
    let v_list = if method == "WATCH" || resource == "secrets" || req_name.len > 0 { v_get } else { http_method_to_verb(method, true) };
    if role.rules_json.len > 0 {
        var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
        let rules, err = json::parse(role.rules_json[..], nodes, buf);
        if err.len != 0 || !rules { return false; }
        var cur = rules.first;
        while cur {
            let verb_arr = json::member(cur, "verbs");
            let verb_ok = json_array_matches_or_star(verb_arr, v_get) ||
                          json_array_matches_or_star(verb_arr, v_list);
            let nru_arr = json::member(cur, "nonResourceURLs");
            if verb_ok && nru_arr && rbac_non_resource_gate(resource.len > 0, req_path.len > 0, json_array_matches_or_star(nru_arr, req_path)) {
                return true;
            }
            let res_arr = json::member(cur, "resources");
            let ag_arr = json::member(cur, "apiGroups");
            let rn_arr = json::member(cur, "resourceNames");
            let res_ok = json_array_matches_or_star(res_arr, resource);
            // Explicit empty `apiGroups: []` matches NOTHING (fail-closed); only omitted `apiGroups` falls back.
            let has_ag = ag_arr != null;
            let ag_ok = rbac_group_allowed(has_ag, json_array_matches_group(ag_arr, api_group));
            let rn_ok = !rn_arr || !rn_arr.first || (req_name.len > 0 && json_array_matches_or_star(rn_arr, req_name));
            if res_ok && ag_ok && rn_ok && verb_ok { return true; }
            cur .= cur.next;
        }
        return false;
    }
    if !csv_contains_or_star(role.resources_csv[..], resource) { return false; }
    return csv_contains_or_star(role.verbs_csv[..], v_get) || csv_contains_or_star(role.verbs_csv[..], v_list);
}

// Match ClusterRole labels against aggregationRule.clusterRoleSelectors[].matchLabels.
fn rbac_aggregation_matches(agg_json: const u8[:], role_labels_json: const u8[:]) -> bool {
    if agg_json.len < 4 || role_labels_json.len < 4 { return false; }
    var an: json::Node[>..] = []; var ab: u8[>..] = [];
    let aroot, aerr = json::parse(agg_json, an, ab);
    let sels = json::member(aroot, "clusterRoleSelectors");
    if aerr.len > 0 || !sels || !sels.first { return false; }
    var ln: json::Node[>..] = []; var lb: u8[>..] = [];
    let lroot, lerr = json::parse(role_labels_json, ln, lb);
    if lerr.len > 0 || !lroot { return false; }
    var cur .= sels.first;
    while cur {
        let ml = json::member(cur, "matchLabels");
        if ml && ml.first && netpol_labels_match(ml, lroot) { return true; }
        cur .= cur.next;
    }
    return false;
}

fn rbac_subject_matches(subjects_json: const u8[:], fallback: const u8[:], binding_ns: const u8[:],
                        subject: const u8[:], group: const u8[:] = "") -> bool {
    if subject.len == 0 { return false; }
    if subjects_json.len == 0 { return fallback == subject; }
    var nodes: json::Node[>..] = []; var buf: u8[>..] = [];
    let arr, err = json::parse(subjects_json, nodes, buf);
    if err.len > 0 || !arr { return fallback == subject; }
    var cur = arr.first;
    while cur {
        let kind, _ = json::as_string(json::member(cur, "kind"));
        let name, _ = json::as_string(json::member(cur, "name"));
        let sns, _ = json::as_string(json::member(cur, "namespace"));
        if kind == "ServiceAccount" {
            let eff_ns: const u8[:] = if sns.len > 0 { sns } else if binding_ns.len > 0 { binding_ns } else { "default" };
            var full: u8[>..] = [];
            format(full, "system:serviceaccount:", eff_ns, ":", name);
            if full[..] == subject { return true; }
        } else if kind == "Group" {
            if name == "system:authenticated" || (group.len > 0 && name == group) { return true; }
            if starts_with(subject, "system:serviceaccount:") {
                if name == "system:serviceaccounts" { return true; }
                let rest = subject["system:serviceaccount:".len..];
                var colon: i64 = 0;
                while colon < rest.len && rest[colon] != ':' { colon += 1; }
                if colon > 0 && name == str("system:serviceaccounts:", rest[..colon])[..] { return true; }
            }
        } else {
            if name == subject { return true; }
        }
        cur .= cur.next;
    }
    return false;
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
// Validate the same quota shape on admission and after reading persisted JSON.
fn valid_quota_hard(hard: json::Node?) -> bool {
    guard hard else { return false; }
    match hard.val { Obj => {}, _ => { return false; }, }
    var item .= hard.first;
    while item {
        match item.val {
            Str s => { if s.s.len == 0 { return false; } },
            Int n => { if n.v < 0 { return false; } },
            _ => { return false; },
        }
        item .= item.next;
    }
    return true;
}

// Compare with remaining capacity without adding two potentially large values.
fn quota_fits(used: i64, requested: i64, limit: i64) -> bool
    ensures bounded: result == (used >= 0 && requested >= 0 && limit >= used && requested <= limit - used)
{
    if used < 0 || requested < 0 || limit < used { return false; }
    return requested <= limit - used;
}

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

fn cron_atom_matches(field: const u8[:], value: i64) -> bool {
    if field == "*" || field == "?" { return true; }
    let sl = find(field, "/");
    if sl > 0 {
        let step, sok = parse_int(field[sl + 1..]);
        if !sok || step <= 0 { return false; }
        let base = field[..sl];
        if base == "*" || base == "?" { return (value % step) == 0; }
        let dash = find(base, "-");
        if dash > 0 {
            let lo, ok1 = parse_int(base[..dash]);
            let hi, ok2 = parse_int(base[dash + 1..]);
            return ok1 && ok2 && value >= lo && value <= hi && ((value - lo) % step) == 0;
        }
        let lo, ok1 = parse_int(base);
        return ok1 && value >= lo && ((value - lo) % step) == 0;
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

fn cron_field_matches(field: const u8[:], value: i64, is_dow: bool = false) -> bool {
    var p: i64 = 0;
    while p < field.len {
        var e = p;
        while e < field.len && field[e] != ',' { e += 1; }
        let tok = field[p..e];
        if cron_atom_matches(tok, value) || (is_dow && value == 0 && cron_atom_matches(tok, 7)) { return true; }
        p = e + 1;
    }
    return false;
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
    if !cron_field_matches(parts[3][..], mon_val) { return false; }
    let dom_wild = parts[2][..] == "*" || parts[2][..] == "?";
    let dow_wild = parts[4][..] == "*" || parts[4][..] == "?";
    let dom_ok = cron_field_matches(parts[2][..], dom_val);
    let dow_ok = cron_field_matches(parts[4][..], dow_val, true);
    if !dom_wild && !dow_wild {
        return dom_ok || dow_ok;
    }
    return dom_ok && dow_ok;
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
    name: u8[..253] = "",
    storage_class: u8[..63] = "local-path",
    access_mode: u8[..31] = "ReadWriteOnce",
    capacity_mb: i64 = 1024,
    phase: u8[..31] = "Pending", // Pending | Bound | Lost
    volume_name: u8[..63] = "",
    host_path: u8[..255] = "",
}

@kboot_ddd::Invariant("pvc_exclusive_bind")
fn pvc_path_fits(size: i64) -> bool
    ensures representable: result == (size > 0 && size <= 255)
{
    return size > 0 && size <= 255;
}

fn pvc_bind(pvc: PvcAggregate&, volume_name: const u8[:], host_path: const u8[:],
            events: kboot_ddd::EventCollector&,
            corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if pvc.phase[..] != "Pending" || pvc.volume_name.len > 0 || volume_name.len == 0 || !pvc_path_fits(host_path.len) {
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
    name: u8[..253] = "",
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
    required_csv: u8[..255] = "",
}

@kboot_ddd::Aggregate("CustomObject", "enterprise")
struct CustomObjectAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    group_name: u8[..63] = "",
    api_version: u8[..31] = "v1",
    plural: u8[..63] = "",
    kind: u8[..63] = "",
    ns: u8[..63] = "default",
    name: u8[..253] = "",
    spec_len: i64 = 0,
    raw_json: u8[>..] = [],
}

struct CustomObjectRow {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    group_name: u8[..63] = "",
    api_version: u8[..31] = "v1",
    plural: u8[..63] = "",
    kind: u8[..63] = "",
    ns: u8[..63] = "default",
    name: u8[..253] = "",
    spec_start: i64 = 0,
    spec_end: i64 = 0,
    status_start: i64 = 0,
    status_end: i64 = 0,
}

fn cr_from_row(r: const CustomObjectRow&, payload: const u8[:]) -> CustomObjectAggregate {
    let spec_s = payload[r.spec_start..r.spec_end];
    let stat_s = payload[r.status_start..r.status_end];
    return CustomObjectAggregate {
        meta: r.meta,
        group_name: r.group_name,
        api_version: r.api_version,
        plural: r.plural,
        kind: r.kind,
        ns: r.ns,
        name: r.name,
        spec_len: spec_s.len,
        raw_json: cr_pack_raw(spec_s, stat_s),
    };
}

fn cr_pack_raw(spec_j: const u8[:], status_j: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(spec_j);
    out.append(status_j);
    return out;
}

fn cr_spec(o: const CustomObjectAggregate&) -> const u8[:] {
    let n = if o.spec_len < 0 { 0 } else if o.spec_len > o.raw_json.len { o.raw_json.len } else { o.spec_len };
    return o.raw_json[..n];
}

fn cr_status(o: const CustomObjectAggregate&) -> const u8[:] {
    let n = if o.spec_len < 0 { 0 } else if o.spec_len > o.raw_json.len { o.raw_json.len } else { o.spec_len };
    return o.raw_json[n..];
}

// PDB desiredHealthy decision from resolved counts (linear, builtin SMT-verified).
fn pdb_desired_from_scaled(expected: i64, min_scaled: i64, has_min: bool,
                           max_scaled: i64, has_max: bool) -> i64
    requires valid_expected: expected >= 0 && expected <= 100000
    requires valid_min: min_scaled >= 0 && min_scaled <= 100000
    requires valid_max: max_scaled >= 0 && max_scaled <= 100000
    ensures non_negative: result >= 0
    ensures min_exact: !has_min || result == min_scaled
    ensures max_bounded: has_min || !has_max || (result <= expected && result + max_scaled >= expected)
    ensures unset_zero: has_min || has_max || result == 0
{
    if has_min { return min_scaled; }
    if has_max { return if expected > max_scaled { expected - max_scaled } else { 0 }; }
    return 0;
}

// PDB IntOrPercent encoding in SQLite:
//   -1         : unset
//   >= 0       : absolute pod count
//   -200..-100 : percentage p = -(val + 100) in 0..100
fn pdb_desired_healthy(expected: i64, min_val: i64, max_val: i64) -> i64 {
    let e = if expected < 0 { 0 } else if expected > 100000 { 100000 } else { expected };
    if min_val >= 0 {
        let m = if min_val > 100000 { 100000 } else { min_val };
        return pdb_desired_from_scaled(e, m, true, 0, false);
    }
    if min_val <= -100 && min_val >= -200 {
        let pct = -(min_val + 100);
        let scaled = (e * pct + 99) / 100;
        return pdb_desired_from_scaled(e, scaled, true, 0, false);
    }
    if max_val >= 0 {
        let u = if max_val > 100000 { 100000 } else { max_val };
        return pdb_desired_from_scaled(e, 0, false, u, true);
    }
    if max_val <= -100 && max_val >= -200 {
        let pct = -(max_val + 100);
        let max_u = (e * pct + 99) / 100;
        return pdb_desired_from_scaled(e, 0, false, max_u, true);
    }
    return pdb_desired_from_scaled(e, 0, false, 0, false);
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

// ---------------------------------------------------------------------------
// 7. Pure-K Kubernetes NetworkPolicy Ingress & Egress Evaluator (CIDR except + endPort + podSelector)
// ---------------------------------------------------------------------------

fn parse_ipv4_u32(ip: const u8[:], out: u32&) -> bool {
    out = 0;
    var parts: i64 = 0;
    var p: i64 = 0;
    while p <= ip.len && parts < 4 {
        var e = p;
        while e < ip.len && ip[e] != '.' { e += 1; }
        if e == p || e - p > 3 { return false; }
        var v: u32 = 0;
        for i in p..e {
            if ip[i] < '0' || ip[i] > '9' { return false; }
            v = v * 10 + (ip[i] - '0');
        }
        if v > 255 { return false; }
        out = (out << 8) | v;
        parts += 1;
        if parts < 4 && (e >= ip.len || ip[e] != '.') { return false; }
        if parts == 4 && e != ip.len { return false; }
        p = e + 1;
    }
    return parts == 4;
}

fn ip_in_cidr(ip: const u8[:], cidr: const u8[:]) -> bool {
    let sl = find(cidr, "/");
    if sl <= 0 || sl + 1 >= cidr.len { return false; }
    let pfx, ok = parse_int(cidr[sl + 1..]);
    if !ok || pfx < 0 || pfx > 32 { return false; }
    var ip_u: u32 = 0; var net_u: u32 = 0;
    if !parse_ipv4_u32(ip, ip_u) || !parse_ipv4_u32(cidr[..sl], net_u) { return false; }
    if pfx == 0 { return true; }
    let shift = (32 - pfx) as u32;
    let mask: u32 = (0xffffffff as u32) << shift;
    return (ip_u & mask) == (net_u & mask);
}

fn netpol_labels_match(match_labels: json::Node?, pod_labels: json::Node?, fallback_ns: const u8[:] = "") -> bool {
    if !match_labels { return true; }
    var cur .= match_labels.first;
    while cur {
        let want, ok_w = json::as_string(cur);
        if ok_w {
            let got, ok_g = json::as_string(json::member(pod_labels, cur.key));
            if ok_g {
                if got != want { return false; }
            } else if fallback_ns.len > 0 && (cur.key == "name" || cur.key == "kubernetes.io/metadata.name") {
                if fallback_ns != want { return false; }
            } else {
                return false;
            }
        }
        cur .= cur.next;
    }
    return true;
}

fn netpol_exprs_match(match_exprs: json::Node?, labels: json::Node?, fallback_ns: const u8[:] = "") -> bool {
    if !match_exprs { return true; }
    var cur .= match_exprs.first;
    while cur {
        let key, ok_k = json::as_string(json::member(cur, "key"));
        let op, ok_o = json::as_string(json::member(cur, "operator"));
        if !ok_k || !ok_o || key.len == 0 { return false; }
        var has_val = false;
        var val: u8[>..] = [];
        let got, ok_g = json::as_string(json::member(labels, key));
        if ok_g {
            has_val = true;
            val.append(got);
        } else if fallback_ns.len > 0 && (key == "name" || key == "kubernetes.io/metadata.name") {
            has_val = true;
            val.append(fallback_ns);
        }
        if op == "Exists" {
            if !has_val { return false; }
        } else if op == "DoesNotExist" {
            if has_val { return false; }
        } else if op == "In" {
            if !has_val { return false; }
            let vals = json::member(cur, "values");
            var matched = false;
            if vals {
                var vi .= vals.first;
                while vi {
                    let vs, ok_v = json::as_string(vi);
                    if ok_v && vs == val[..] { matched = true; break; }
                    vi .= vi.next;
                }
            }
            if !matched { return false; }
        } else if op == "NotIn" {
            if has_val {
                let vals = json::member(cur, "values");
                if vals {
                    var vi .= vals.first;
                    while vi {
                        let vs, ok_v = json::as_string(vi);
                        if ok_v && vs == val[..] { return false; }
                        vi .= vi.next;
                    }
                }
            }
        } else {
            // Fail closed on unknown selector operator.
            return false;
        }
        cur .= cur.next;
    }
    return true;
}

fn netpol_selector_matches(sel: json::Node?, labels: json::Node?, fallback_ns: const u8[:] = "") -> bool {
    if !sel { return true; }
    return netpol_labels_match(json::member(sel, "matchLabels"), labels, fallback_ns) &&
           netpol_exprs_match(json::member(sel, "matchExpressions"), labels, fallback_ns);
}

fn netpol_peer_allows(peer: json::Node?, peer_ns: const u8[:], peer_ip: const u8[:],
                      peer_labels: json::Node?, peer_ns_labels: json::Node? = null,
                      policy_ns: const u8[:] = "") -> bool {
    let ipb = json::member(peer, "ipBlock");
    if ipb {
        let cidr, ok = json::as_string(json::member(ipb, "cidr"));
        if ok && (cidr == "0.0.0.0/0" || (peer_ip.len > 0 && ip_in_cidr(peer_ip, cidr))) {
            var excluded = false;
            let exc = json::member(ipb, "except");
            if exc && exc.first {
                if peer_ip.len == 0 {
                    // Fail closed when ipBlock.except is specified but peer IP is unknown.
                    excluded = true;
                } else {
                    var ex .= exc.first;
                    while ex {
                        let ec, eok = json::as_string(ex);
                        if eok && ip_in_cidr(peer_ip, ec) { excluded = true; break; }
                        ex .= ex.next;
                    }
                }
            }
            if !excluded { return true; }
        }
    }
    let ns_sel = json::member(peer, "namespaceSelector");
    let pod_sel = json::member(peer, "podSelector");
    if !ns_sel && !pod_sel { return false; }
    // External (non-Pod) sources have empty peer_ns and never satisfy pod/namespace selectors.
    if peer_ns.len == 0 { return false; }
    let same_ns = policy_ns.len > 0 && peer_ns == policy_ns;
    if !netpol_pod_selector_same_ns(ns_sel != null, pod_sel != null, same_ns) { return false; }
    if ns_sel {
        if !netpol_selector_matches(ns_sel, peer_ns_labels, peer_ns) { return false; }
    }
    if pod_sel {
        if !netpol_selector_matches(pod_sel, peer_labels) { return false; }
    }
    return true;
}

fn policy_flow_allowed(ingress: bool, pod_source: bool, egress: bool) -> bool
    ensures destination: !result || ingress
    ensures source: !result || !pod_source || egress
    ensures permitted: result || !ingress || (pod_source && !egress)
{
    return ingress && (!pod_source || egress);
}

fn policy_port_protocol(udp: bool, specified: bool, tcp_rule: bool, udp_rule: bool) -> bool
    ensures default_tcp: specified || result == !udp
    ensures match_transport: !specified || result == ((udp && udp_rule) || (!udp && tcp_rule))
{
    if !specified { return !udp; }
    return if udp { udp_rule } else { tcp_rule };
}

fn policy_scan_allows(complete: bool, isolated: bool, allowed: bool) -> bool
    ensures decision: result == (complete && (!isolated || allowed))
{
    if !complete { return false; }
    return !isolated || allowed;
}

fn valid_policy_spec(spec: json::Node?) -> bool {
    let selector = json::member(spec,"podSelector");
    if !selector { return false; }
    match selector.val { Obj => {}, _ => { return false; }, }
    for field in ["policyTypes","ingress","egress"] {
        let group = json::member(spec,field);
        if group {
            match group.val { Arr => {}, _ => { return false; }, }
            var entry .= group.first;
            while entry {
                if field == "policyTypes" {
                    let kind, ok = json::as_string(entry);
                    if !ok || (kind != "Ingress" && kind != "Egress") { return false; }
                } else {
                    match entry.val { Obj => {}, _ => { return false; }, }
                }
                entry .= entry.next;
            }
        }
    }
    return true;
}

fn netpol_eval_spec(spec_json: const u8[:], pod_labels_json: const u8[:],
                    dst_port: i32, peer_ns: const u8[:], selected_out: bool&, valid_out: bool&,
                    is_egress: bool = false, peer_ip: const u8[:] = "",
                    peer_labels_json: const u8[:] = "{}", udp: bool = false,
                    peer_ns_doc_json: const u8[:] = "{}", policy_ns: const u8[:] = "") -> bool {
    selected_out = false;
    valid_out = false;
    if spec_json.len > 65535 { return false; }
    var sn: json::Node[>..] = []; var sb: u8[>..] = [];
    let spec, serr = json::parse(spec_json, sn, sb);
    if serr.len > 0 || !spec || !valid_policy_spec(spec) { return false; }
    valid_out = true;

    let want_type: const u8[:] = if is_egress { "Egress" } else { "Ingress" };
    let ptypes = json::member(spec, "policyTypes");
    if ptypes && ptypes.first {
        var has_t = false;
        var pt .= ptypes.first;
        while pt {
            let t, ok = json::as_string(pt);
            if ok && t == want_type { has_t = true; break; }
            pt .= pt.next;
        }
        if !has_t { return false; }
    } else if is_egress && !json::member(spec, "egress") {
        return false;
    }

    var pn: json::Node[>..] = []; var pb: u8[>..] = [];
    let plbls, label_err = json::parse(if pod_labels_json.len > 0 { pod_labels_json } else { "{}" }, pn, pb);
    if label_err.len > 0 || !plbls { valid_out = false; return false; }
    let psel = json::member(spec, "podSelector");
    if psel && !netpol_selector_matches(psel, plbls) {
        return false;
    }
    selected_out = true;

    var prn: json::Node[>..] = []; var prb: u8[>..] = [];
    let peer_lbls, peer_err = json::parse(if peer_labels_json.len > 0 { peer_labels_json } else { "{}" }, prn, prb);

    if peer_err.len > 0 || !peer_lbls { valid_out = false; return false; }
    var nsn: json::Node[>..] = []; var nsb: u8[>..] = [];
    let ns_parsed, ns_perr = json::parse(if peer_ns_doc_json.len > 0 { peer_ns_doc_json } else { "{}" }, nsn, nsb);
    let ns_meta_lbls = if ns_perr.len == 0 && ns_parsed { json::member(json::member(ns_parsed, "metadata"), "labels") } else { null };
    let peer_ns_lbls = if ns_meta_lbls { ns_meta_lbls } else if ns_perr.len == 0 { ns_parsed } else { null };
    let rules = json::member(spec, if is_egress { "egress" } else { "ingress" });
    if !rules || !rules.first { return false; }
    var rule .= rules.first;
    while rule {
        // 1. Check ports filter (empty/absent = all ports; supports `endPort` ranges)
        var port_ok = true;
        let ports = json::member(rule, "ports");
        if ports && ports.first {
            port_ok = false;
            var pr .= ports.first;
            while pr {
                let protocol = json::member(pr,"protocol");
                let proto, has_p = json::as_string(protocol);
                if protocol && !has_p { valid_out = false; return false; }
                if policy_port_protocol(udp,has_p,proto == "TCP",proto == "UDP") {
                    let pnode = json::member(pr, "port");
                    if !pnode { port_ok = true; break; }
                    let pnum, is_i = json::as_i64(pnode);
                    let end_p, has_ep = json::as_i64(json::member(pr, "endPort"));
                    let hi = if has_ep && end_p >= pnum { end_p } else { pnum };
                    if is_i && dst_port >= pnum && dst_port <= hi { port_ok = true; break; }
                }
                pr .= pr.next;
            }
        }
        if !port_ok { rule .= rule.next; continue; }

        // 2. Check from/to peer filter (empty/absent = allow any peer)
        let peers = json::member(rule, if is_egress { "to" } else { "from" });
        if !peers || !peers.first { return true; }
        var peer .= peers.first;
        while peer {
            if netpol_peer_allows(peer, peer_ns, peer_ip, peer_lbls, peer_ns_lbls, policy_ns) { return true; }
            peer .= peer.next;
        }
        rule .= rule.next;
    }
    return false;
}

// ---------------------------------------------------------------------------
// 8. StatefulSet Aggregate (`apps/v1`)
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("StatefulSet", "enterprise")
struct StatefulSetAggregate {
    security: workload_ctx::PodSecurityPosture = workload_ctx::PodSecurityPosture { .. },
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    ns: u8[..63] = "default",
    name: u8[..63] = "",
    service_name: u8[..63] = "",
    replicas: i64 = 1,
    ready_replicas: i64 = 0,
    current_replicas: i64 = 0,
    image: u8[..255] = "",
    command: u8[..255] = "",
    args: u8[..511] = "",
    env_json: u8[..1023] = "{}",
    selector_key: u8[..63] = "app",
    selector_val: u8[..63] = "",
    container_port: i64 = 0,
    vct_name: u8[..63] = "",
    vct_mount_path: u8[..127] = "",
    vct_storage_mb: i64 = 64,
    update_partition: i64 = 0,
}

fn statefulset_create(ns: const cluster_ctx::NamespaceAggregate&, name: const u8[:], service_name: const u8[:],
                      replicas: i64, image: const u8[:], command: const u8[:], args: const u8[:],
                      env_json: const u8[:], sel_key: const u8[:], sel_val: const u8[:],
                      container_port: i64, security: const workload_ctx::PodSecurityPosture&,
                      vct_name: const u8[:] = "", vct_mount_path: const u8[:] = "",
                      vct_storage_mb: i64 = 64, update_partition: i64 = 0) -> StatefulSetAggregate, kboot_ddd::DomainError {
    if !cluster_ctx::spec_namespace_active(ns).satisfied {
        return StatefulSetAggregate { .. }, kboot_ddd::err_invariant("ns_inactive", "namespace not active");
    }
    let lbl, lerr = cluster_ctx::dns_label_parse(name);
    if kboot_ddd::is_err(lerr) { return StatefulSetAggregate { .. }, lerr; }
    if replicas < 0 || replicas > 64 {
        return StatefulSetAggregate { .. }, kboot_ddd::err_validation("replicas", "StatefulSet replicas must be 0..64");
    }
    if !workload_ctx::image_ref_valid(image) {
        return StatefulSetAggregate { .. }, kboot_ddd::err_validation("image", "invalid container image reference");
    }
    let sec = workload_ctx::spec_pod_security(ns.psa_enforce[..], security);
    if !sec.satisfied { return StatefulSetAggregate { .. }, kboot_ddd::err_invariant("psa_violation", sec.reason[..]); }
    let sk: const u8[:] = if sel_key.len > 0 { sel_key } else { "app" };
    let sv: const u8[:] = if sel_val.len > 0 { sel_val } else { lbl.raw[..] };
    return StatefulSetAggregate {
        security: security,
        meta: kboot_ddd::aggregate_create("sts"),
        ns: ns.name, name: lbl.raw,
        service_name: kboot_ddd::clip(service_name, 63),
        replicas: replicas, ready_replicas: 0, current_replicas: 0,
        image: kboot_ddd::clip(image, 255), command: kboot_ddd::clip(command, 255),
        args: kboot_ddd::clip(args, 511),
        env_json: kboot_ddd::clip(if env_json.len > 0 { env_json } else { "{}" }, 1023),
        selector_key: kboot_ddd::clip(sk, 63), selector_val: kboot_ddd::clip(sv, 63),
        container_port: container_port,
        vct_name: kboot_ddd::clip(vct_name, 63),
        vct_mount_path: kboot_ddd::clip(vct_mount_path, 127),
        vct_storage_mb: if vct_storage_mb > 0 { vct_storage_mb } else { 64 },
        update_partition: if update_partition > 0 { update_partition } else { 0 },
    }, kboot_ddd::ok_err();
}

// Deterministic Kubernetes-style ControllerRevision hash from StatefulSet pod template fields so
// rolling back to an earlier template reuses its exact prior revision string.
fn statefulset_revision_hash(sts: const StatefulSetAggregate&, out: u8[>..]&, extra: const u8[:] = "") {
    out.clear();
    var h: u64 = 14695981039346656037;
    let parts: const u8[:][5] = [sts.image[..], sts.command[..], sts.args[..], sts.env_json[..], extra];
    for p in 5 {
        for i in parts[p].len {
            h = (h ^ parts[p][i]) * 1099511628211;
        }
        h = (h ^ 31) * 1099511628211;
    }
    let hex = "0123456789abcdef";
    out.append(sts.name[..]);
    out.push('-');
    var shift: i32 = 36;
    while shift >= 0 {
        let nib = ((h >> (shift as u64)) & 15) as i64;
        out.push(hex[nib]);
        shift -= 4;
    }
}

// Server-Side Apply field ownership conflict rule:
// A conflict occurs iff a field is already owned by a different manager, the value changes, and force is false.
fn ssa_field_conflict(has_owner: bool, same_manager: bool, value_changed: bool, force: bool) -> bool
    ensures forced_clears: !force || !result
    ensures same_owner_ok: !same_manager || !result
    ensures unchanged_ok: value_changed || !result
    ensures exact_conflict: result == (has_owner && !same_manager && value_changed && !force)
{
    if force || same_manager || !value_changed { return false; }
    return has_owner;
}

// Bounded CEL evaluation guard preventing stack/CPU DoS while preserving fail-closed semantics.
fn cel_eval_budget_ok(depth: i64, steps: i64) -> bool
    ensures bounded: result == (depth >= 0 && depth <= 16 && steps >= 0 && steps <= 256)
{
    return depth >= 0 && depth <= 16 && steps >= 0 && steps <= 256;
}

// Kubernetes Ingress PathType matching (Exact vs segment-boundary Prefix).
fn ingress_path_matches(is_exact: bool, rule_len: i64, req_len: i64,
                        prefix_eq: bool, rule_is_root: bool,
                        rule_ends_slash: bool, next_is_slash: bool) -> bool
    requires non_neg: rule_len >= 0 && req_len >= 0
    ensures exact_only_equal: !is_exact || result == (prefix_eq && req_len == rule_len)
    ensures prefix_requires_eq: !result || prefix_eq
    ensures prefix_boundary: is_exact || rule_len == 0 || rule_is_root || result == (prefix_eq && (req_len == rule_len || rule_ends_slash || next_is_slash))
{
    if !prefix_eq { return false; }
    if is_exact { return req_len == rule_len; }
    if rule_len == 0 || rule_is_root { return true; }
    return req_len == rule_len || rule_ends_slash || next_is_slash;
}

// RBAC roleRef.kind gate: reject empty/ambiguous kinds and forbid ClusterRoleBinding -> Role.
fn rbac_bind_kind_valid(is_cluster_binding: bool, is_cluster_role_kind: bool, is_role_kind: bool) -> bool
    ensures rejects_empty: (is_cluster_role_kind || is_role_kind) || !result
    ensures rejects_both: !(is_cluster_role_kind && is_role_kind) || !result
    ensures cluster_only_cluster_role: !is_cluster_binding || !is_role_kind || !result
    ensures exact: result == ((is_cluster_role_kind && !is_role_kind) || (!is_cluster_binding && is_role_kind && !is_cluster_role_kind))
{
    if is_cluster_role_kind && is_role_kind { return false; }
    if is_cluster_role_kind { return true; }
    return !is_cluster_binding && is_role_kind;
}

// Subresource write scoping gate: /status and /approval writes MUST NOT mutate spec or metadata labels/annotations.
fn subresource_write_scoped(is_status_sub: bool, is_approval_sub: bool, mutates_spec: bool, mutates_meta_labels: bool) -> bool
    ensures status_blocks_spec: !is_status_sub || !mutates_spec || !result
    ensures status_blocks_meta: !is_status_sub || !mutates_meta_labels || !result
    ensures approval_blocks_spec: !is_approval_sub || !mutates_spec || !result
    ensures approval_blocks_meta: !is_approval_sub || !mutates_meta_labels || !result
    ensures exact: result == (!(is_status_sub || is_approval_sub) || (!mutates_spec && !mutates_meta_labels))
{
    if is_status_sub || is_approval_sub {
        return !mutates_spec && !mutates_meta_labels;
    }
    return true;
}

// Explicit TokenReview audiences require a matching claim. An omitted
// or empty list requests the API audience, not an unrestricted review.
fn review_audience_allowed(explicit_list: bool, matched: bool, api_audience: bool) -> bool
    ensures requested: !explicit_list || (result == matched)
    ensures default_api: explicit_list || (result == api_audience)
{
    if explicit_list { return matched; }
    return api_audience;
}

// ServiceAccount JWT audience & UID revocation gate: non-API audiences and recreated SA UIDs must fail closed.
fn sa_token_audience_ok(has_aud: bool, aud_matches_api: bool, has_sa_uid: bool, sa_uid_matches: bool) -> bool
    ensures aud_must_match: !has_aud || aud_matches_api || !result
    ensures uid_must_match: !has_sa_uid || sa_uid_matches || !result
    ensures exact: result == ((!has_aud || aud_matches_api) && (!has_sa_uid || sa_uid_matches))
{
    if has_aud && !aud_matches_api { return false; }
    if has_sa_uid && !sa_uid_matches { return false; }
    return true;
}

// Outbound webhook & CRD conversion SSRF gate over resolved canonical IP properties.
fn webhook_ip_allowed(is_https: bool, is_loopback: bool, is_link_local: bool, is_metadata: bool, is_unspec: bool, allow_loopback: bool) -> bool
    ensures requires_https: is_https || !result
    ensures blocks_link_local: !is_link_local || !result
    ensures blocks_metadata: !is_metadata || !result
    ensures blocks_unspec: !is_unspec || !result
    ensures loopback_gated: !is_loopback || allow_loopback || !result
    ensures exact: result == (is_https && !is_link_local && !is_metadata && !is_unspec && (!is_loopback || allow_loopback))
{
    if !is_https || is_link_local || is_metadata || is_unspec { return false; }
    if is_loopback && !allow_loopback { return false; }
    return true;
}

fn job_cancelled_pod(deleted_ms: i64, terminating: bool, owned: bool) -> bool
    ensures guarded: !result || (deleted_ms > 0 && terminating && owned)
    ensures release: deleted_ms <= 0 || !terminating || !owned || result
{
    return deleted_ms > 0 && terminating && owned;
}

// Enterprise audit policy level gate: 0=None, 1=WritesOnly, 2=Metadata/All.
fn audit_level_allows(policy_level: i64, is_write: bool) -> bool
    requires policy_level >= 0 && policy_level <= 2
    ensures none_blocks: policy_level != 0 || !result
    ensures all_allows: policy_level != 2 || result
    ensures writes_only: policy_level != 1 || result == is_write
{
    if policy_level == 0 { return false; }
    if policy_level == 1 { return is_write; }
    return true;
}

// KMS v2 envelope bounds gate: requires non-empty key_id, bounded ciphertext, and valid timeout.
fn kms_envelope_valid(key_id_len: i64, ciphertext_len: i64, timeout_ms: i64) -> bool
    ensures bounded: result == (key_id_len >= 1 && key_id_len <= 256 && ciphertext_len >= 16 && ciphertext_len <= 1048576 && timeout_ms >= 100 && timeout_ms <= 30000)
{
    return key_id_len >= 1 && key_id_len <= 256 && ciphertext_len >= 16 && ciphertext_len <= 1048576 && timeout_ms >= 100 && timeout_ms <= 30000;
}

// CSI v1 volume mount fail-closed safety gate: requires valid volume ID, absolute target path, no traversal, and active node stage.
fn csi_volume_mount_allowed(has_vol_id: bool, is_abs_target: bool, has_traversal: bool, staged: bool, read_only_ok: bool) -> bool
    ensures blocks_traversal: !has_traversal || !result
    ensures requires_staged: staged || !result
    ensures exact: result == (has_vol_id && is_abs_target && !has_traversal && staged && read_only_ok)
{
    return has_vol_id && is_abs_target && !has_traversal && staged && read_only_ok;
}
