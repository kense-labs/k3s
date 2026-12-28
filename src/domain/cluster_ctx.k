// Bounded Context: Cluster (Nodes, Leases, Namespaces, RBAC Policies)
// Strict DDD Domain Layer: zero HTTP, SQL, or runtime I/O dependencies.

namespace cluster_ctx;

import std;
import json;
import kboot_ddd;

@kboot_ddd::BoundedContext("cluster", "1.0")
struct ClusterContext {}

// ---------------------------------------------------------------------------
// Value Objects
// ---------------------------------------------------------------------------

@kboot_ddd::ValueObject("DnsLabel")
struct DnsLabel {
    raw: u8[..63] = "",
}

@kboot_ddd::Invariant("rfc1123_dns_label")
fn dns_label_valid(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 63 { return false; }
    if s[0] == '-' || s[s.len - 1] == '-' { return false; }
    for c in s {
        let ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
        if !ok { return false; }
    }
    return true;
}

fn dns_label_parse(s: const u8[:]) -> DnsLabel, kboot_ddd::DomainError {
    if !dns_label_valid(s) {
        return DnsLabel { .. }, kboot_ddd::err_validation("name", "must be a valid RFC 1123 lowercase DNS label (1..63 chars, [a-z0-9-])");
    }
    return DnsLabel { raw: kboot_ddd::clip(s, 63) }, kboot_ddd::ok_err();
}

@kboot_ddd::ValueObject("DnsSubdomain")
struct DnsSubdomain {
    raw: u8[..253] = "",
}

fn dns_subdomain_valid(s: const u8[:]) -> bool {
    if s.len == 0 || s.len > 253 { return false; }
    var pos: i64 = 0;
    while pos < s.len {
        var dot = pos;
        while dot < s.len && s[dot] != '.' { dot += 1; }
        let seg = s[pos..dot];
        if seg.len == 0 { return false; }
        let first = seg[0];
        let last = seg[seg.len - 1];
        let f_ok = (first >= 'a' && first <= 'z') || (first >= '0' && first <= '9');
        let l_ok = (last >= 'a' && last <= 'z') || (last >= '0' && last <= '9');
        if !f_ok || !l_ok { return false; }
        for c in seg {
            if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') { return false; }
        }
        if dot == s.len { return true; }
        pos = dot + 1;
    }
    return false;
}

fn dns_subdomain_parse(s: const u8[:]) -> DnsSubdomain, kboot_ddd::DomainError {
    if !dns_subdomain_valid(s) {
        return DnsSubdomain { .. }, kboot_ddd::err_validation("name", "must be a valid RFC 1123 lowercase DNS subdomain (1..253 chars, [a-z0-9-.])");
    }
    return DnsSubdomain { raw: kboot_ddd::clip(s, 253) }, kboot_ddd::ok_err();
}

@kboot_ddd::ValueObject("PodSecurityLevel")
struct PodSecurityLevel {
    level: u8[..15] = "baseline",
}

fn psa_level_valid(s: const u8[:]) -> bool {
    return s == "privileged" || s == "baseline" || s == "restricted";
}

// ---------------------------------------------------------------------------
// Domain Event Metadata
// ---------------------------------------------------------------------------

@kboot_ddd::DomainEventMeta("cluster.node.registered", 1)
struct NodeRegisteredEvent { node_name: u8[..63] = "", runtime: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("cluster.node.not_ready", 1)
struct NodeNotReadyEvent { node_name: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("cluster.ns.created", 1)
struct NamespaceCreatedEvent { name: u8[..63] = "" }

@kboot_ddd::DomainEventMeta("cluster.ns.deleted", 1)
struct NamespaceDeletedEvent { name: u8[..63] = "" }

// ---------------------------------------------------------------------------
// Namespace Aggregate
// ---------------------------------------------------------------------------

@kboot_ddd::Aggregate("Namespace", "cluster")
struct NamespaceAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    name: u8[..63] = "",
    phase: u8[..15] = "Active",
    psa_enforce: u8[..15] = "baseline",
}

fn namespace_snapshot_valid(first: i64, current: i64) -> bool
    ensures positive: !result || current > 0
    ensures consistent: !result || first == 0 || first == current
    ensures accepted: result || current <= 0 || (first != 0 && first != current)
{
    return current > 0 && (first == 0 || first == current);
}

fn is_protected_namespace(name: const u8[:]) -> bool {
    return name == "default" || name == "kube-system" || name == "kube-public" || name == "kube-node-lease";
}

fn namespace_create(name: const u8[:], psa: const u8[:],
                    events: kboot_ddd::EventCollector&,
                    corr: const kboot_ddd::CorrelationContext&) -> NamespaceAggregate, kboot_ddd::DomainError {
    let lbl, err = dns_label_parse(name);
    if kboot_ddd::is_err(err) { return NamespaceAggregate { .. }, err; }
    let enf = if psa.len == 0 { "baseline" } else { psa };
    if !psa_level_valid(enf) {
        return NamespaceAggregate { .. }, kboot_ddd::err_validation("psa_enforce", "must be privileged, baseline, or restricted");
    }
    let meta = kboot_ddd::aggregate_create("ns");
    let ns = NamespaceAggregate {
        meta: meta,
        name: lbl.raw,
        phase: "Active",
        psa_enforce: kboot_ddd::clip(enf, 15),
    };
    var payload: u8[>..] = [];
    payload.append("{\"name\":");
    json::format_string(payload, ns.name[..]);
    payload.append(",\"psa_enforce\":");
    json::format_string(payload, ns.psa_enforce[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "cluster.ns.created", "Namespace", ns.meta, corr, payload[..]);
    return ns, kboot_ddd::ok_err();
}

@kboot_ddd::Invariant("protected_namespace_undeletable")
fn namespace_mark_terminating(ns: NamespaceAggregate&,
                              events: kboot_ddd::EventCollector&,
                              corr: const kboot_ddd::CorrelationContext&) -> kboot_ddd::DomainError {
    if is_protected_namespace(ns.name[..]) {
        return kboot_ddd::err_forbidden("cannot delete protected system namespace");
    }
    if ns.phase[..] == "Terminating" {
        return kboot_ddd::ok_err();
    }
    ns.phase = "Terminating";
    kboot_ddd::aggregate_touch(ns.meta);
    var payload: u8[>..] = [];
    payload.append("{\"name\":");
    json::format_string(payload, ns.name[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "cluster.ns.deleted", "Namespace", ns.meta, corr, payload[..]);
    return kboot_ddd::ok_err();
}

fn spec_namespace_active(ns: const NamespaceAggregate&) -> kboot_ddd::SpecResult {
    if ns.name.len == 0 || ns.phase[..] != "Active" {
        return kboot_ddd::spec_fail("namespace is not Active");
    }
    return kboot_ddd::spec_ok();
}

// ---------------------------------------------------------------------------
// Node Aggregate
// ---------------------------------------------------------------------------

let NODE_ROLE_CONTROL_PLANE: const u8[:] = "control_plane";
let NODE_ROLE_WORKER: const u8[:] = "worker";

// String equality over bounded byte slices is checked by the runtime tests below.
// The built-in verifier does not currently model slice contents in postconditions.
fn node_role_valid(role: const u8[:]) -> bool {
    return role == NODE_ROLE_CONTROL_PLANE || role == NODE_ROLE_WORKER;
}

fn node_role_is_control_plane(role: const u8[:]) -> bool {
    return role == NODE_ROLE_CONTROL_PLANE;
}

@kboot_ddd::Aggregate("Node", "cluster")
struct NodeAggregate {
    meta: kboot_ddd::AggregateMeta = kboot_ddd::AggregateMeta { .. },
    name: u8[..63] = "",
    internal_ip: u8[..63] = "127.0.0.1",
    runtime_version: u8[..63] = "",
    kubelet_version: u8[..31] = "v1.37.10+k3s1",
    os_image: u8[..63] = "k3s-krun",
    arch: u8[..31] = "unknown",
    node_role: u8[..31] = NODE_ROLE_WORKER,
    ready: bool = false,
    schedulable: bool = true,
    capacity_pods: i64 = 110,
    lease_expires_at_ms: i64 = 0,
    labels_json: u8[..511] = "{}",
    taints_json: u8[..511] = "[]",
    external_ip: u8[..63] = "",
    internal_ip6: u8[..63] = "",
    pod_cidr: u8[..31] = "",
    kubelet_port: i64 = 0,
}

fn node_register(name: const u8[:], ip: const u8[:], runtime_ver: const u8[:],
                 arch: const u8[:], lease_ttl_ms: i64, now_ms: i64,
                 events: kboot_ddd::EventCollector&,
                 corr: const kboot_ddd::CorrelationContext&, runtime_ready: bool,
                 node_role: const u8[:] = NODE_ROLE_WORKER) -> NodeAggregate, kboot_ddd::DomainError {
    let lbl, err = dns_label_parse(name);
    if kboot_ddd::is_err(err) { return NodeAggregate { .. }, err; }
    if ip.len == 0 || ip.len > 63 || contains(ip, 0) {
        return NodeAggregate { .. }, kboot_ddd::err_validation("internal_ip", "invalid node IP");
    }
    if !node_role_valid(node_role) {
        return NodeAggregate { .. }, kboot_ddd::err_validation("nodeRole", "node role must be control_plane or worker");
    }
    let ttl = if lease_ttl_ms < 1000 { 40000 } else { lease_ttl_ms };
    let meta = kboot_ddd::aggregate_create("node");
    let node = NodeAggregate {
        meta: meta,
        name: lbl.raw,
        internal_ip: kboot_ddd::clip(ip, 63),
        runtime_version: kboot_ddd::clip(runtime_ver, 63),
        kubelet_version: "v1.37.10+k3s1",
        os_image: "k3s-krun",
        arch: kboot_ddd::clip(if arch.len > 0 { arch } else { "unknown" }, 31),
        node_role: kboot_ddd::clip(node_role, 31),
        ready: runtime_ready,
        schedulable: true,
        capacity_pods: 110,
        lease_expires_at_ms: now_ms + ttl,
    };
    var payload: u8[>..] = [];
    payload.append("{\"node\":");
    json::format_string(payload, node.name[..]);
    payload.append(",\"runtime\":");
    json::format_string(payload, node.runtime_version[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "cluster.node.registered", "Node", node.meta, corr, payload[..]);
    return node, kboot_ddd::ok_err();
}

fn node_renew_lease(node: NodeAggregate&, lease_ttl_ms: i64, now_ms: i64, runtime_ready: bool) -> kboot_ddd::DomainError {
    if lease_ttl_ms < 1000 {
        return kboot_ddd::err_validation("lease_ttl_ms", "lease TTL must be >= 1000ms");
    }
    node.ready = runtime_ready;
    node.lease_expires_at_ms = now_ms + lease_ttl_ms;
    kboot_ddd::aggregate_touch(node.meta);
    return kboot_ddd::ok_err();
}

fn node_expire_if_stale(node: NodeAggregate&, now_ms: i64,
                        events: kboot_ddd::EventCollector&,
                        corr: const kboot_ddd::CorrelationContext&) -> bool {
    if !node.ready || now_ms <= node.lease_expires_at_ms {
        return false;
    }
    node.ready = false;
    kboot_ddd::aggregate_touch(node.meta);
    var payload: u8[>..] = [];
    payload.append("{\"node\":");
    json::format_string(payload, node.name[..]);
    payload.push('}');
    let _ = kboot_ddd::collector_record(events, "cluster.node.not_ready", "Node", node.meta, corr, payload[..]);
    return true;
}

fn daemonset_node_eligible(ready: bool, lease_valid: bool, schedulable: bool) -> bool
    ensures tolerates_cordon: result == (ready && lease_valid)
    ensures cordon_invariant: !ready || !lease_valid || result
{
    let _ = schedulable;
    return ready && lease_valid;
}

fn spec_node_schedulable(node: const NodeAggregate&, active_pods: i64, now_ms: i64) -> kboot_ddd::SpecResult {
    if !node.ready || now_ms > node.lease_expires_at_ms {
        return kboot_ddd::spec_fail("node is NotReady or lease expired");
    }
    if !node.schedulable {
        return kboot_ddd::spec_fail("node is cordoned (unschedulable)");
    }
    if active_pods >= node.capacity_pods {
        return kboot_ddd::spec_fail("node pod capacity exhausted");
    }
    return kboot_ddd::spec_ok();
}

// ---------------------------------------------------------------------------
// RBAC Policy Gate
// ---------------------------------------------------------------------------

fn audited_access_code(code: i32, written: bool) -> i32
    ensures unavailable: (written || code == 401 || code == 403) || result == 503
    ensures preserved: (!written && code != 401 && code != 403) || result == code
{
    if written || code == 401 || code == 403 { return code; }
    return 503;
}

fn valid_audit_path(explicit: bool, size: i64) -> bool
    ensures bounded: result == (size >= 0 && size <= 255 && (!explicit || size > 0))
{
    if size < 0 || size > 255 { return false; }
    return !explicit || size > 0;
}

// A worker credential may use only the assignment-checked status protocol.
fn status_protocol_allowed(worker: bool, patch: bool, standard: bool) -> bool
    ensures guarded: result == (!worker || (!patch && !standard))
{
    if !worker { return true; }
    return !patch && !standard;
}

@kboot_ddd::Policy("k8s_resource", "access")
fn policy_can_access(role: const u8[:], method: const u8[:], resource: const u8[:]) -> bool {
    if role == "system:masters" || role == "admin" { return true; }
    if resource.len == 0 { return false; }
    if role == "viewer" {
        return (method == "GET" || method == "WATCH") && resource != "secrets";
    }
    if role == "editor" {
        return resource != "secrets" && resource != "roles" && resource != "clusterroles" && resource != "rolebindings" && resource != "clusterrolebindings";
    }
    return false;
}

// Some SQLite builds wait for a blocking file lock inside sqlite_step.
// Never repeat that wait after the short contention window has expired.
fn checkpoint_retry_window(start_ms: i64, now_ms: i64) -> bool
    ensures bounded: result == (start_ms >= 0 && now_ms >= start_ms && now_ms - start_ms < 250)
{
    if start_ms < 0 || now_ms < start_ms { return false; }
    return now_ms - start_ms < 250;
}

// Another checkpoint owns the WAL checkpoint lock. A pinned reader with
// reported frame counts has already had its SQLite busy timeout.
fn retry_secret_checkpoint(busy: i64, frames: i64, copied: i64, retries: i64) -> bool
    ensures contention: result == (busy == 1 && frames == -1 && copied == -1 && retries >= 0 && retries < 20)
{
    if busy != 1 || frames != -1 || copied != -1 { return false; }
    return retries >= 0 && retries < 20;
}

// A completed SQLite TRUNCATE returns three zeros. Busy and non-WAL
// databases cannot establish that the old plaintext frames are gone.
fn secret_wal_cleared(busy: i64, frames: i64, copied: i64) -> bool
    ensures truncated: result == (busy == 0 && frames == 0 && copied == 0)
{
    if busy != 0 || frames != 0 { return false; }
    return copied == 0;
}

// K assigns zero to the first thread. A listener descriptor has different semantics.
fn proxy_thread_started(tid: i64) -> bool
    ensures valid: result == (tid >= 0)
{
    return tid >= 0;
}

fn proxy_should_forward(fd: i64, stopped: bool, shutdown: bool) -> bool
    ensures live: result == (fd > 0 && !stopped && !shutdown)
{
    if stopped || shutdown { return false; }
    return fd > 0;
}

// Maintenance must not run early, including after an invalid clock sample.
fn checkpoint_due(previous_ms: i64, now_ms: i64) -> bool
    ensures elapsed: result == (previous_ms >= 0 && now_ms >= previous_ms && now_ms - previous_ms >= 1000)
{
    if previous_ms < 0 || now_ms < previous_ms { return false; }
    return now_ms - previous_ms >= 1000;
}

// Managed worker stack reclamation is rate-limited independently of WAL work.
fn worker_trim_due(managed: bool, previous_ms: i64, now_ms: i64) -> bool
    ensures eligible: result == (managed && previous_ms >= 0 && now_ms >= previous_ms && now_ms - previous_ms >= 1000)
{
    if !managed || previous_ms < 0 || now_ms < previous_ms { return false; }
    return now_ms - previous_ms >= 1000;
}

// A bounded snapshot must still complete if reconciliation stalls.
fn defer_snapshot(in_flight: i64, now_ns: i64, deadline_ns: i64) -> bool
    ensures bounded: result == (in_flight > 0 && now_ns < deadline_ns)
{
    if now_ns >= deadline_ns { return false; }
    return in_flight > 0;
}

// A usable DNS endpoint must own the same local port for both transports.
fn dns_proxy_ready(tcp_port: i64, udp_port: i64) -> bool
    ensures paired: result == (tcp_port > 0 && tcp_port <= 65535 && udp_port == tcp_port)
{
    if tcp_port < 1 || tcp_port > 65535 { return false; }
    return udp_port == tcp_port;
}

// Node relay administrative verbs (EXEC/LOGS/POD_RESIZE) require per-node control-plane admin auth.
fn relay_op_allowed(is_admin_op: bool, is_admin_caller: bool) -> bool
    ensures admin_only: !is_admin_op || result == is_admin_caller
    ensures peer_data_ok: is_admin_op || result
{
    if is_admin_op { return is_admin_caller; }
    return true;
}

// Reading a mounted source requires a current, live registration even when
// the scheduler has not yet reconciled the expired lease.
fn may_read_pod_source(registered: bool, same_uid: bool, ready: bool, expires_ms: i64, now_ms: i64) -> bool
    ensures live: result == (registered && same_uid && ready && now_ms > 0 && now_ms < expires_ms)
{
    if !registered || !same_uid || !ready || now_ms <= 0 { return false; }
    return expires_ms > now_ms;
}

// Both policy binding kinds reference a named policy. A truncated identity
// could cause the request to be evaluated against a different policy.
fn valid_policy_reference(length: i64) -> bool
    ensures bounded: result == (length >= 1 && length <= 253)
{
    return length > 0 && length <= 253;
}

// Container admission must never publish a clipped set of resource defaults.
fn admitted_extra_fits(length: i64) -> bool
    ensures complete: result == (length >= 2 && length <= 65535)
{
    return length > 1 && length < 65536;
}

// Managed overlay reserves eight database owners for routing. Start the
// entire TLS pool within the previous combined idle budget of 34 owners.
fn initial_tls_workers(managed: bool) -> i64
    ensures bounded: result >= 2 && result <= 16
    ensures fixed: !managed || result == 16
    ensures idle: managed || result == 2
{
    if managed { return 16; }
    return 2;
}

// Two warm forwarders service light traffic. Only the overlay listener can
// acquire any of the remaining 30 slots, once for each outstanding queue item.
fn overlay_growth_slot(extra: i64, pending: i64) -> bool
    ensures eligible: result == (extra >= 0 && extra < 30 && pending > 0)
{
    if pending <= 0 || extra < 0 { return false; }
    return extra < 30;
}

// A listener accepts only positive descriptors. Exactly lane zero owns the
// queued descriptor that woke the thread. Other lanes must receive their own.
fn tls_activation_fd(first: i64, lane: i64) -> i64
    ensures owner: (result > 0) == (first > 0 && lane == 0)
    ensures exact: result == -1 || result == first
{
    if lane != 0 || first <= 0 { return -1; }
    return first;
}

// Thread creation alone does not establish database readiness.
fn tls_workers_ready(target: i64, started: i64, ready: i64) -> bool
    ensures complete: result == (target >= 2 && target <= 16 && started == target && ready == started)
{
    if target < 2 || target > 16 { return false; }
    return started == target && ready == target;
}

// Deterministic multi-control-plane failover ring index for Worker Agent HA.
fn next_control_plane_index(current: i64, total: i64, step: i64) -> i64
    requires valid_total: total >= 1 && total <= 16
    requires valid_current: current >= 0 && current < total
    requires valid_step: step >= 0 && step < total
    ensures in_range: result >= 0 && result < total
    ensures zero_identity: step != 0 || result == current
    ensures advances: step == 0 || result != current
{
    let sum = current + step;
    if sum >= total { return sum - total; }
    return sum;
}

// CRI runtime identity gate: default mode enforces krun CRI v1 only; explicit
// standard CRI mode accepts any valid CRI v1 runtime with a non-empty name.
fn cri_mode_accepts(standard_cri: bool, is_krun: bool, api_v1: bool, has_name: bool) -> bool
    ensures requires_v1: !result || (api_v1 && has_name)
    ensures default_krun_only: standard_cri || result == (is_krun && api_v1 && has_name)
    ensures standard_allows_any_v1: !standard_cri || result == (api_v1 && has_name)
{
    if !api_v1 || !has_name { return false; }
    if standard_cri { return true; }
    return is_krun;
}

// DNS upstream recursion gate: never forward cluster-local, reverse-arpa, or loopback resolvers.
fn dns_upstream_allowed(is_cluster_local: bool, is_reverse_arpa: bool,
                        is_loopback_up: bool, has_upstream: bool) -> bool
    ensures no_cluster_leak: !is_cluster_local || !result
    ensures no_loopback_loop: !is_loopback_up || !result
    ensures exact_gate: result == (!is_cluster_local && !is_reverse_arpa && !is_loopback_up && has_upstream)
{
    if is_cluster_local || is_reverse_arpa || is_loopback_up || !has_upstream { return false; }
    return true;
}

// Node relay credential grant gate: only an authenticated system:nodes worker bound to the matching (node_name, node_uid) may receive relay secrets.
fn relay_node_grant_matches(is_node_role: bool, has_bound_node: bool, name_matches: bool, uid_matches: bool) -> bool
    ensures requires_node_role: is_node_role || !result
    ensures requires_bound_identity: has_bound_node || !result
    ensures requires_match: (name_matches && uid_matches) || !result
    ensures exact: result == (is_node_role && has_bound_node && name_matches && uid_matches)
{
    if !is_node_role || !has_bound_node { return false; }
    return name_matches && uid_matches;
}

// A 15 s agent lease has three renewal opportunities. Measure from the
// beginning of the acknowledged request so a slow reply cannot extend it.
fn renewal_due(last_ok: i64, now: i64) -> bool
    ensures schedule: result == (last_ok <= 0 || now < last_ok || now - last_ok >= 4000)
{
    if last_ok <= 0 || now < last_ok { return true; }
    return now - last_ok >= 4000;
}

// Only a recently issued local 60 s lease can cover another observation.
// A follower's 15 s lease, clock reversal or readiness change forces renewal.
fn local_lease_covers_observation(now: i64, expires: i64, unchanged: bool) -> bool
    ensures fresh: result == (unchanged && now >= 0 && expires > now && expires - now > 55000 && expires - now <= 60000)
{
    if !unchanged || now < 0 || expires <= now { return false; }
    let left = expires - now;
    return left > 55000 && left <= 60000;
}

// Queued work must belong to the current Raft term and a live agent lease.
fn follower_pass_current(issued_term: i64, term: i64, started: i64, now: i64) -> bool
    ensures valid: result == (term > 0 && issued_term == term && started > 0 && now >= started && now - started < 15000)
{
    if term <= 0 || issued_term != term || started <= 0 || now < started { return false; }
    return now - started < 15000;
}

// Each LimitRange occupies one nonempty half-open span in the snapshot.
fn valid_limit_span(start: i64, stop: i64, total: i64) -> bool
    ensures bounded: !result || (start >= 0 && start < stop && stop <= total)
    ensures complete: start < 0 || stop <= start || total < stop || result
{
    return start >= 0 && stop > start && total >= stop;
}

// A delayed claim may bind only while the same scheduled node owns the Pod.
fn retry_claim_binding(scheduled: bool, deletion_ms: i64, assigned: bool, same_owner: bool) -> bool
    ensures live: !result || (scheduled && deletion_ms == 0)
    ensures owner: !result || (assigned && same_owner)
    ensures retry: !scheduled || deletion_ms != 0 || !assigned || !same_owner || result
{
    return scheduled && deletion_ms == 0 && assigned && same_owner;
}

// Worker renewal uses a single 20 s fencing window across all endpoints.
// Allow the first read to span a slow replicated write without multiplying
// that wait by the number of control planes.
fn heartbeat_wait_ms(age: i64) -> i64
    ensures bounded: result >= 0 && result <= 8500
    ensures expired: (result == 0) == (age < 0 || age >= 20000)
    ensures full: age < 0 || age > 11500 || result == 8500
    ensures remaining: age <= 11500 || age >= 20000 || result == 20000 - age
{
    if age < 0 || age >= 20000 { return 0; }
    if age <= 11500 { return 8500; }
    return 20000 - age;
}

// A routing hint can only select an existing member of the bounded endpoint set.
fn selectable_leader(index: i64, total: i64, same_host: bool, same_port: bool) -> bool
    ensures membership: result == (index >= 0 && index < total && total <= 16 && same_host && same_port)
{
    return same_host && same_port && total <= 16 && index >= 0 && index < total;
}
