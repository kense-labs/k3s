namespace raft_ctx;

// A queued background tick can observe another round's completed write.
// Explicit writes, joins and campaigns must always retain their image.
fn tick_image_covered(tick_term: i64, term: i64, current_rv: i64, committed_rv: i64,
                      commit_index: i64, applied: i64, staged: i64, digest_len: i64) -> bool
    ensures covered: result == (tick_term > 0 && term == tick_term && current_rv > 0 && current_rv == committed_rv && commit_index > 0 && applied == commit_index && staged == commit_index && digest_len == 64)
{
    if tick_term <= 0 || term != tick_term || current_rv <= 0 || current_rv != committed_rv { return false; }
    return commit_index > 0 && applied == commit_index && staged == commit_index && digest_len == 64;
}

// Voters include the local server. Compare acknowledgements to the
// remainder so counting the majority cannot overflow by doubling acks.
fn has_write_quorum(voters: i64, acks: i64) -> bool
    ensures majority: result == (voters > 0 && acks > 0 && acks <= voters && acks > voters - acks)
{
    if voters <= 0 || acks <= 0 || acks > voters { return false; }
    return voters - acks < acks;
}

// A staged join is tied to a single leadership term and log position.
fn can_publish_join(leader: bool, term: i64, index: i64, current_term: i64, current_index: i64) -> bool
    ensures stable: result == (leader && term > 0 && index >= 0 && index < 9223372036854775807 && current_term == term && current_index == index)
{
    if !leader || term <= 0 || index < 0 || index == 9223372036854775807 { return false; }
    return current_term == term && current_index == index;
}

// A delayed majority is evidence only for the campaign that requested it.
fn campaign_current(term: i64, current_term: i64, heartbeat: i64, current_heartbeat: i64,
                    unchanged: bool, pre_vote: bool) -> bool
    ensures current: result == (unchanged && term > 0 && term == current_term && heartbeat >= 0 && heartbeat == current_heartbeat && (!pre_vote || term < 9223372036854775807))
{
    if !unchanged || term <= 0 || heartbeat < 0 { return false; }
    if pre_vote && term == 9223372036854775807 { return false; }
    return term == current_term && heartbeat == current_heartbeat;
}

// A live backup is only eligible for a heartbeat with no staged payload.
fn can_capture_catchup(sending_image: bool, delta_bytes: i64, snapshot_bytes: i64) -> bool
    ensures unbound: result == (!sending_image && delta_bytes == 0 && snapshot_bytes == 0)
{
    if sending_image || delta_bytes != 0 { return false; }
    return snapshot_bytes == 0;
}

// Only calls already waiting at the start of an acknowledged round can
// share its result. A heartbeat can never attest to an image write.
fn covered_by_round(ticket: i64, through: i64, term: i64, ack_term: i64,
                    index: i64, ack_index: i64, same_group: bool,
                    needs_image: bool, sent_image: bool) -> bool
    ensures covered: result == (ticket > 0 && ticket <= through && term > 0 && term == ack_term && index >= 0 && index == ack_index && same_group && (!needs_image || sent_image))
{
    if ticket <= 0 || ticket > through || term <= 0 || term != ack_term { return false; }
    if index < 0 || index != ack_index || !same_group { return false; }
    return sent_image || !needs_image;
}

// The magnitude is the last admitted or expired ticket. A negative
// cursor retains the current owner's exclusion across waiter timeouts.
fn expire_turn(cursor: i64, ticket: i64) -> i64
    requires cursor > -9223372036854775807 - 1 && ticket > 0
    ensures held: (result < 0) == (cursor < 0)
    ensures advanced: (result >= ticket || result <= -ticket)
    ensures ordered: (cursor >= 0 && result >= cursor) || (cursor < 0 && result <= cursor)
{
    if cursor < 0 {
        if cursor <= -ticket { return cursor; }
        return -ticket;
    }
    if cursor >= ticket { return cursor; }
    return ticket;
}

// Raft §5.4.1 election restriction: higher last-applied term always wins; equal term compares index.
fn candidate_log_up_to_date(cand_term: i64, cand_index: i64, local_term: i64, local_index: i64) -> bool
    ensures term_wins: (cand_term > local_term) == (cand_term > local_term && result)
    ensures stale_term_rejected: !(cand_term < local_term && result)
    ensures exact_order: result == (cand_term > local_term || (cand_term == local_term && cand_index >= local_index))
{
    if cand_term > local_term { return true; }
    if cand_term < local_term { return false; }
    return cand_index >= local_index;
}

// Commit index may only advance strictly after quorum confirmation.
fn commit_advance_allowed(quorum_confirmed: bool, current_index: i64, target_index: i64) -> bool
    ensures requires_quorum: quorum_confirmed || !result
    ensures monotonic: !result || (target_index >= current_index && current_index >= 0)
{
    if !quorum_confirmed || current_index < 0 { return false; }
    return target_index >= current_index;
}

// Single-DB Log-First Raft invariant: committed <= persisted log_idx, applied <= commit_idx, quorum required.
fn raft_log_commit_safe(log_idx: i64, commit_idx: i64, applied_idx: i64, has_quorum: bool) -> bool
    ensures requires_quorum: has_quorum || !result
    ensures commit_within_log: !result || (commit_idx >= 0 && commit_idx <= log_idx)
    ensures applied_within_commit: !result || (applied_idx >= 0 && applied_idx <= commit_idx)
{
    if !has_quorum || log_idx < 0 || commit_idx < 0 || applied_idx < 0 { return false; }
    return commit_idx <= log_idx && applied_idx <= commit_idx;
}

// Leader lease fencing: a Raft leader may execute controller/scheduler work or serve
// linearizable lease reads only while holding an active quorum lease strictly before expiry.
fn leader_lease_active(is_leader: bool, now_ms: i64, lease_until_ms: i64) -> bool
    ensures active_only_when_leader_and_unexpired: result == (is_leader && now_ms >= 0 && lease_until_ms > now_ms)
{
    return is_leader && now_ms >= 0 && lease_until_ms > now_ms;
}

// Two-phase Raft follower commit rule: follower commit_index advances monotonically,
// never exceeds its locally staged durable entry, and never exceeds leader_commit.
fn raft_follower_commit_bound(staged_idx: i64, leader_commit: i64, current_commit: i64) -> i64
    requires valid: staged_idx >= 0 && leader_commit >= 0 && current_commit >= 0 && current_commit <= staged_idx
    ensures monotonic: result >= current_commit
    ensures bounded_by_staged: result <= staged_idx
    ensures bounded_by_leader: leader_commit < current_commit || result <= leader_commit
{
    if leader_commit <= current_commit { return current_commit; }
    if leader_commit > staged_idx { return staged_idx; }
    return leader_commit;
}

// Phase 2 staged-apply safety gate: a follower may only apply `.raft-staged.db` when the
// staged file exists, its content digest matches, and its (staged_index, staged_term)
// match the leader's committed (commit_idx, commit_term) — preventing cross-term stale apply.
fn staged_apply_term_match(staged_idx: i64, staged_term: i64, commit_idx: i64, commit_term: i64,
                           hash_matches: bool, has_file: bool) -> bool
    ensures requires_file: has_file || !result
    ensures requires_hash: hash_matches || !result
    ensures requires_index_match: !result || (staged_idx > 0 && staged_idx == commit_idx)
    ensures requires_term_match: !result || (staged_term > 0 && staged_term == commit_term)
    ensures exact: result == (has_file && hash_matches && staged_idx > 0 && staged_idx == commit_idx && staged_term > 0 && staged_term == commit_term)
{
    if !has_file || !hash_matches { return false; }
    if staged_idx <= 0 || staged_term <= 0 { return false; }
    return staged_idx == commit_idx && staged_term == commit_term;
}

// Monotonic leader lease window invariant: lease duration plus worst-case clock drift margin
// must stay strictly below the follower election guard so dual active leases are impossible.
fn lease_window_safe(lease_ms: i64, election_guard_ms: i64, max_skew_ms: i64) -> bool
    ensures positive: !result || (lease_ms > 0 && election_guard_ms > 0 && max_skew_ms >= 0)
    ensures strict_margin: !result || (lease_ms <= 9223372036854775807 - max_skew_ms && lease_ms + max_skew_ms < election_guard_ms)
    ensures exact: result == (lease_ms > 0 && election_guard_ms > 0 && max_skew_ms >= 0 && lease_ms <= 9223372036854775807 - max_skew_ms && lease_ms + max_skew_ms < election_guard_ms)
{
    if lease_ms <= 0 || election_guard_ms <= 0 || max_skew_ms < 0 { return false; }
    if lease_ms > 9223372036854775807 - max_skew_ms { return false; }
    return lease_ms + max_skew_ms < election_guard_ms;
}

fn pair_indexes(a: i64, b: i64, count: i64) -> bool
    ensures separate: result == (count == 3 && a >= 0 && a < b && b < count)
{
    return count == 3 && a >= 0 && a < b && b < count;
}

// Keep watch history tighter in Raft HA mode to prevent state.db bloat and write amplification.
fn watch_keep_window(raft_enabled: bool) -> i64
    ensures bounded: result >= 500 && result <= 4000
    ensures raft_tighter: !raft_enabled || result <= 2000
{
    return if raft_enabled { 2000 } else { 4000 };
}

fn watch_prune_cutoff(current_rv: i64, keep_window: i64) -> i64
    requires current_rv >= 0 && current_rv <= 9223372036854775000
    requires keep_window >= 100 && keep_window <= 100000
    ensures non_negative: result >= 0
    ensures keeps_window: result == 0 || current_rv - result == keep_window
{
    if current_rv <= keep_window + 250 { return 0; }
    return current_rv - keep_window;
}

// Verify 4 KiB SQLite page-delta bounds before applying a replicated patch.
fn delta_patch_bounds_ok(page_idx: i64, new_len: i64, max_bytes: i64) -> bool
    requires max_bytes > 0 && max_bytes <= 268435456
    ensures valid: result == (new_len >= 4096 && new_len <= max_bytes && (new_len % 4096) == 0 && page_idx >= 0 && page_idx < new_len / 4096)
{
    if new_len < 4096 || new_len > max_bytes || (new_len % 4096) != 0 { return false; }
    return page_idx >= 0 && page_idx < new_len / 4096;
}

// Determine when Raft should emit a full checkpoint instead of an incremental delta.
fn needs_full_checkpoint(commits_since_base: i64, delta_bytes: i64, base_bytes: i64) -> bool
    requires commits_since_base >= 0 && commits_since_base <= 1000000
    requires delta_bytes >= 0 && delta_bytes <= 268435456
    requires base_bytes >= 0 && base_bytes <= 268435456
    ensures trigger: result == (base_bytes == 0 || commits_since_base >= 256 || delta_bytes * 2 >= base_bytes)
{
    return base_bytes == 0 || commits_since_base >= 256 || delta_bytes * 2 >= base_bytes;
}

// Validate SQLite WAL frame bounds (32-byte header + N * (24-byte frame hdr + 4096-byte page)).
fn wal_frame_offset_ok(frame_idx: i64, wal_len: i64) -> bool
    requires wal_len >= 0 && wal_len <= 268435456
    ensures valid: result == (frame_idx >= 0 && frame_idx <= 65535 && 32 + (frame_idx + 1) * 4120 <= wal_len)
{
    if frame_idx < 0 || frame_idx > 65535 { return false; }
    return 32 + (frame_idx + 1) * 4120 <= wal_len;
}

// SQLite page numbers in WAL frames are 1-based; verify within committed db_size_pages.
fn wal_dirty_page_valid(page_no: i64, db_size_pages: i64) -> bool
    requires db_size_pages >= 0 && db_size_pages <= 65536
    ensures valid: result == (db_size_pages > 0 && page_no >= 1 && page_no <= db_size_pages)
{
    return db_size_pages > 0 && page_no >= 1 && page_no <= db_size_pages;
}

// Group commit batch bounds: coalesce 2-5 ms concurrent writes into one Raft quorum + fdatasync.
fn group_commit_batch_ok(batch_count: i64, batch_bytes: i64, wait_ms: i64) -> bool
    ensures bounded: result == (batch_count >= 1 && batch_count <= 256 && batch_bytes >= 0 && batch_bytes <= 16777216 && wait_ms >= 0 && wait_ms <= 50)
{
    return batch_count >= 1 && batch_count <= 256 && batch_bytes >= 0 && batch_bytes <= 16777216 && wait_ms >= 0 && wait_ms <= 50;
}

// WAL incremental checkpoint safety: applied frames never exceed committed frames on a valid base DB.
fn wal_checkpoint_safe(committed_frames: i64, applied_frames: i64, base_pages: i64) -> bool
    ensures safe: result == (base_pages > 0 && base_pages <= 65536 && committed_frames >= 0 && applied_frames >= 0 && applied_frames <= committed_frames)
{
    return base_pages > 0 && base_pages <= 65536 && committed_frames >= 0 && applied_frames >= 0 && applied_frames <= committed_frames;
}

// Lock-free in-memory watch ring window check: seq is still resident in the fixed ring buffer.
fn watch_ring_slot_valid(head: i64, seq: i64, cap: i64) -> bool
    requires cap > 0 && cap <= 65536
    ensures in_window: result == (head >= 0 && seq > 0 && seq <= head && head - seq < cap)
{
    return head >= 0 && seq > 0 && seq <= head && head - seq < cap;
}

// Lock-free watch ring slot index mapping.
fn watch_ring_index(seq: i64, cap: i64) -> i64
    requires seq >= 0 && cap > 0 && cap <= 65536
    ensures bounded: result >= 0 && result < cap
    ensures exact: result == seq % cap
{
    return seq % cap;
}

// Bounded Follower->Leader retry gate on transient 503 (leader lease refresh / failover) or transport failure (status == 0).
fn forward_retry_allowed(attempt: i64, status: i32) -> bool
    requires attempt >= 0 && attempt <= 16
    ensures bounded: !result || attempt < 2
    ensures transient_only: !result || (status == 0 || status == 503)
    ensures exact: result == (attempt < 2 && (status == 0 || status == 503))
{
    return attempt < 2 && (status == 0 || status == 503);
}

// Keep-Alive TLS 1.3 client pool slot bounds and idle-eviction gate.
fn tls_pool_slot_valid(idx: i64, cap: i64, idle_ms: i64, max_idle_ms: i64) -> bool
    requires cap > 0 && cap <= 64
    requires max_idle_ms > 0 && max_idle_ms <= 600000
    ensures in_bounds: !result || (idx >= 0 && idx < cap)
    ensures fresh: !result || (idle_ms >= 0 && idle_ms < max_idle_ms)
    ensures exact: result == (idx >= 0 && idx < cap && idle_ms >= 0 && idle_ms < max_idle_ms)
{
    return idx >= 0 && idx < cap && idle_ms >= 0 && idle_ms < max_idle_ms;
}

// Leader lease pre-renewal gate: renew proactively once <= 50% of TTL remains.
fn lease_should_prerenew(now_ms: i64, lease_until_ms: i64, ttl_ms: i64) -> bool
    requires now_ms >= 0 && lease_until_ms >= 0 && ttl_ms >= 100 && ttl_ms <= 60000
    ensures exact: result == (lease_until_ms <= now_ms || lease_until_ms - now_ms <= ttl_ms / 2)
{
    return lease_until_ms <= now_ms || lease_until_ms - now_ms <= ttl_ms / 2;
}
