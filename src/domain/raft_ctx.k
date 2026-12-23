namespace raft_ctx;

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
