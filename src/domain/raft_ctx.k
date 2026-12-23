namespace raft_ctx;

// Voters include the local server. Compare acknowledgements to the
// remainder so counting the majority cannot overflow by doubling acks.
fn has_write_quorum(voters: i64, acks: i64) -> bool
    ensures majority: result == (voters > 0 && acks > 0 && acks <= voters && acks > voters - acks)
{
    if voters <= 0 || acks <= 0 || acks > voters { return false; }
    return voters - acks < acks;
}
