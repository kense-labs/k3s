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
