"""Run the same frozen K obligations with either compiler interface."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SCOPES = {
    "cluster_ctx::namespace_snapshot_valid": ("namespace_snapshot", ("positive","consistent","accepted")),
    "enterprise_ctx::policy_flow_allowed": ("policy_flow", ("destination","source","permitted")),
    "enterprise_ctx::policy_port_protocol": ("policy_transport", ("default_tcp","match_transport")),
    "enterprise_ctx::policy_scan_allows": ("policy_scan", ("decision",)),
    "cluster_ctx::audited_access_code": ("audit_code", ("unavailable","preserved")),
    "cluster_ctx::valid_audit_path": ("audit_path", ("bounded",)),
    "cluster_ctx::status_protocol_allowed": ("status_protocol", ("guarded",)),
    "workload_ctx::host_port_conflict": ("host_port_conflict", ("overlaps",)),
    "workload_ctx::pod_start_worker_count": ("pod_start_workers", ("serial","bounded")),
    "workload_ctx::deletion_generation": ("deletion_generation", ("rejected","successor")),
    "workload_ctx::allow_host_ports": ("host_ports", ("authorized",)),
    "cluster_ctx::worker_trim_due": ("worker_trim", ("eligible",)),
    "enterprise_ctx::quota_fits": ("quota_fits", ("bounded",)),
    "cluster_ctx::proxy_thread_started": ("agent_proxy_thread", ("valid",)),
    "cluster_ctx::initial_tls_workers": ("tls_pool", ("bounded", "fixed", "idle")),
    "cluster_ctx::tls_activation_fd": ("tls_activation", ("owner", "exact")),
    "proto_layout::row_offset": ("proto_offset", ("valid", "bounded", "exact")),
    "cluster_ctx::tls_workers_ready": ("tls_ready", ("complete",)),
    "cluster_ctx::overlay_growth_slot": ("overlay_growth", ("eligible",)),
    "cluster_ctx::proxy_should_forward": ("agent_proxy", ("live",)),
    "config_ctx::secret_term_matches": ("secret_term", ("positive","inverted")),
    "config_ctx::secret_delete_allowed": ("secret_delete", ("scoped","preview","eligible")),
    "config_ctx::configmap_value_fits": ("configmap_value", ("bounded",)),
    "cluster_ctx::admitted_extra_fits": ("admitted_extra", ("complete",)),
    "workload_ctx::pull_volume_image": ("volume_pull", ("forbidden","needed")),
    "workload_ctx::can_place_daemon": ("daemon_placement", ("current","available")),
    "workload_ctx::certificate_lifetime": ("certificate_lifetime", ("defaulted","exact","rejected")),
    "cluster_ctx::dns_proxy_ready": ("dns_proxy", ("paired",)),
    "workload_ctx::projection_lifetime": ("projection_lifetime", ("bounded","valid","exact","capped")),
    "workload_ctx::allow_pod_identity": ("pod_identity", ("bound",)),
    "raft_ctx::expire_turn": ("expire_turn", ("held","advanced","ordered")),
    "raft_ctx::covered_by_round": ("raft_round", ("covered",)),
    "raft_ctx::can_capture_catchup": ("catchup", ("unbound",)),
    "ieee_crc::table_index": ("crc_index", ("bounded","low")),
    "raft_ctx::campaign_current": ("campaign", ("current",)),
    "cluster_ctx::defer_snapshot": ("snapshot_barrier", ("bounded",)),
    "workload_ctx::valid_trust_projection": ("trust_projection", ("permitted",)),
    "workload_ctx::may_project_volume": ("volume_assignment", ("authorized",)),
    "raft_ctx::can_publish_join": ("join", ("stable",)),
    "cluster_ctx::valid_policy_reference": ("policy_reference", ("bounded",)),
    "cluster_ctx::may_read_pod_source": ("source_reader", ("live",)),
    "cluster_ctx::checkpoint_retry_window": ("checkpoint_window", ("bounded",)),
    "cluster_ctx::retry_secret_checkpoint": ("checkpoint_retry", ("contention",)),
    "cluster_ctx::secret_wal_cleared": ("secret_wal", ("truncated",)),
    "cluster_ctx::checkpoint_due": ("checkpoint", ("elapsed",)),
    "workload_ctx::compensate_start": ("start_rollback", ("authorized",)),
    "raft_ctx::has_write_quorum": ("raft_quorum", ("majority",)),
    "workload_ctx::deployment_reconcile_delta": ("workload", ("delta", "bounded_cleanup")),
    "state_space::bucket": ("state_space", ("in_range",)),
    "workload_ctx::watch_history_expired": ("watch_history", ("expired",)),
    "workload_ctx::hpa_sample_target": ("hpa_sample", ("stable",)),
    "enterprise_ctx::rbac_group_allowed": ("rbac_group_allowed", ("explicit_group", "closed_unmatched")),
    "enterprise_ctx::impersonation_allowed": ("impersonation_allowed", ("requires_user", "requires_user_auth", "requires_group_auth", "exact_decision")),
    "workload_ctx::host_path_policy_ok": ("host_path_policy_ok", ("safe_only",)),
    "raft_ctx::candidate_log_up_to_date": ("raft_candidate_log", ("term_wins", "stale_term_rejected", "exact_order")),
    "raft_ctx::commit_advance_allowed": ("raft_commit_advance", ("requires_quorum", "monotonic")),
    "cluster_ctx::daemonset_node_eligible": ("daemonset_node_eligible", ("tolerates_cordon", "cordon_invariant")),
    "enterprise_ctx::pdb_desired_from_scaled": ("pdb_desired_healthy", ("non_negative", "min_exact", "max_bounded", "unset_zero")),
    "workload_ctx::effective_grace_period_sec": ("grace_period_sec", ("bounded", "override_wins", "spec_used", "default_30")),
    "cluster_ctx::next_control_plane_index": ("agent_cp_failover", ("in_range", "zero_identity", "advances")),
    "cluster_ctx::cri_mode_accepts": ("cri_mode_gate", ("requires_v1", "default_krun_only", "standard_allows_any_v1")),
    "enterprise_ctx::ssa_field_conflict": ("ssa_conflict", ("forced_clears", "same_owner_ok", "unchanged_ok", "exact_conflict")),
    "enterprise_ctx::cel_eval_budget_ok": ("cel_budget", ("bounded",)),
    "cluster_ctx::dns_upstream_allowed": ("dns_upstream_gate", ("no_cluster_leak", "no_loopback_loop", "exact_gate")),
    "enterprise_ctx::ingress_path_matches": ("ingress_path_match", ("exact_only_equal", "prefix_requires_eq", "prefix_boundary")),
    "config_ctx::secret_aad_matches": ("secret_aad_gate", ("v2_requires_all", "v1_legacy_compat", "exact_aad")),
    "raft_ctx::raft_log_commit_safe": ("raft_log_single_db", ("requires_quorum", "commit_within_log", "applied_within_commit")),
    "workload_ctx::host_path_overlap_gate": ("host_path_overlap", ("symmetric", "blocks_descendant", "blocks_ancestor")),
    "enterprise_ctx::rbac_non_resource_gate": ("rbac_non_resource", ("resource_never_nru", "exact")),
    "enterprise_ctx::cel_not_safe": ("cel_not_safe", ("fail_closed_err", "fail_closed_budget", "exact")),
    "enterprise_ctx::netpol_pod_selector_same_ns": ("netpol_same_ns", ("same_ns_required", "exact")),
    "cluster_ctx::relay_op_allowed": ("relay_op_allowed", ("admin_only", "peer_data_ok")),
    "raft_ctx::leader_lease_active": ("leader_lease_active", ("active_only_when_leader_and_unexpired",)),
    "raft_ctx::raft_follower_commit_bound": ("raft_follower_commit_bound", ("monotonic", "bounded_by_staged", "bounded_by_leader")),
    "workload_ctx::deployment_rollout_budget": ("deployment_rollout_budget", ("non_negative", "bounded_stale", "zero_unavail_single", "recreate_full")),
    "workload_ctx::statefulset_scaledown_unready_excess": ("statefulset_scaledown_unready_excess", ("terminating_blocks", "excess_allowed", "lower_requires_ready")),
    "workload_ctx::mount_byte_safe": ("mount_byte_safe", ("no_ctrl", "no_del", "exact")),
    "enterprise_ctx::rbac_bind_kind_valid": ("rbac_bind_kind_valid", ("rejects_empty", "rejects_both", "cluster_only_cluster_role", "exact")),
    "enterprise_ctx::subresource_write_scoped": ("subresource_write_scoped", ("status_blocks_spec", "status_blocks_meta", "approval_blocks_spec", "approval_blocks_meta", "exact")),
    "enterprise_ctx::sa_token_audience_ok": ("sa_token_audience_ok", ("aud_must_match", "uid_must_match", "exact")),
    "enterprise_ctx::webhook_ip_allowed": ("webhook_ip_allowed", ("requires_https", "blocks_link_local", "blocks_metadata", "blocks_unspec", "loopback_gated", "exact")),
    "cluster_ctx::relay_node_grant_matches": ("relay_node_grant_matches", ("requires_node_role", "requires_bound_identity", "requires_match", "exact")),
    "raft_ctx::staged_apply_term_match": ("staged_apply_term_match", ("requires_file", "requires_hash", "requires_index_match", "requires_term_match", "exact")),
    "raft_ctx::lease_window_safe": ("lease_window_safe", ("positive", "strict_margin", "exact")),
}


def validate(name, report, uncached):
    summary = report["summary"]
    function, = report["functions"]
    clauses = SCOPES[name][1]
    proved = [o["clause"] for o in function["obligations"]
              if o["kind"] == "ensures" and o["tier"] == "SMT-Verified"]
    if (report["ok"] is not True or report["solver"] != "builtin" or
            summary["freeze_ok"] is not True or report["escape_hatches"] or report["assumed_ffi"] or
            function["name"] != name or tuple(proved) != clauses or summary["smt_verified"] != len(clauses)
            or any(summary[key] != 0 for key in ("counterexamples", "weak_spec", "vacuous", "unknown",
                                                 "failed", "bounded_checked", "assumed_ffi"))
            or (uncached and summary["cached_hits"] != 0)):
        raise ValueError(f"unexpected proof result for {name}: {summary}")
    print(f"PASS {name} builtin frozen={','.join(proved)} cached={summary['cached_hits']}", flush=True)


def verify(compiler, flags):
    command = [compiler, "verify", "verify_workload.k", "--solver", "builtin", "--json", "--stats", *flags]
    help_text = subprocess.run([compiler, "verify", "--help"], cwd=ROOT, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, check=True).stdout

    def run(prefix, lock):
        result = subprocess.run([*command, "--only", prefix, "--check-freeze", lock],
                                cwd=ROOT, stdout=subprocess.PIPE, text=True)
        if result.returncode:
            raise SystemExit(result.stdout or f"K verification failed ({result.returncode})")
        return json.loads(result.stdout)

    uncached = "--no-cache" in flags
    # Older releases expose only a single prefix. Never retry a failed proof.
    if "--only @file" not in help_text:
        for name, (lock, _) in SCOPES.items():
            validate(name, run(name, ROOT / "specs" / (lock + ".lock")), uncached)
        return
    with tempfile.TemporaryDirectory() as tmp:
        manifest = Path(tmp) / "scopes"
        manifest.write_text("\n".join(SCOPES) + "\n")
        for i, (lock, _) in enumerate(SCOPES.values()):
            (Path(tmp) / f"mod_{i}.lock").symlink_to(ROOT / "specs" / (lock + ".lock"))
        batch = run("@" + str(manifest), tmp)
    if batch["ok"] is not True or [s["prefix"] for s in batch["scopes"]] != list(SCOPES):
        raise ValueError("incomplete or failed K verification batch")
    for scope in batch["scopes"]:
        validate(scope["prefix"], scope["result"], uncached)


if __name__ == "__main__":
    verify(sys.argv[1], sys.argv[2:])
