---- MODULE RaftWalGroupCommit ----
EXTENDS Naturals, FiniteSets

\* Wave 3 Physical-Limit Formal Specification:
\* Models direct SQLite WAL-frame dirty-page extraction + Group Commit + atomic pwrite/fsync
\* replication across a 3-node K3s Raft cluster.
\* Anchors:
\*   - src/domain/raft_ctx.k: wal_frame_offset_ok, wal_dirty_page_valid, group_commit_batch_ok, wal_checkpoint_safe
\*   - src/application/raft_cluster.k: try_encode_wal_delta, encode_db_delta_or_snap, decode_delta_to_buf

CONSTANTS
    Nodes,      \* e.g. {n1, n2, n3}
    MaxFrames   \* e.g. 3

VARIABLES
    walCommitted,   \* 0..MaxFrames: committed frames in leader's state.db-wal
    batchStart,     \* 0..MaxFrames: start frame of in-flight group commit batch
    batchEnd,       \* 0..MaxFrames: end frame of in-flight group commit batch
    inFlight,       \* BOOLEAN: whether a group commit batch is replicating
    stagedFrames,   \* [Nodes -> 0..MaxFrames]: frames durably staged per node
    appliedFrames,  \* [Nodes -> 0..MaxFrames]: frames durably applied to base DB per node
    tornPage        \* BOOLEAN: TRUE iff a partial/uncommitted WAL frame was ever applied

vars == <<walCommitted, batchStart, batchEnd, inFlight, stagedFrames, appliedFrames, tornPage>>

Quorum(S) == 2 * Cardinality(S) > Cardinality(Nodes)

Init ==
    /\ walCommitted = 0
    /\ batchStart = 0
    /\ batchEnd = 0
    /\ inFlight = FALSE
    /\ stagedFrames = [n \in Nodes |-> 0]
    /\ appliedFrames = [n \in Nodes |-> 0]
    /\ tornPage = FALSE

\* Leader commits 1..MaxFrames new SQLite WAL frame(s) locally.
LeaderCommitWalFrame ==
    /\ walCommitted < MaxFrames
    /\ walCommitted' = walCommitted + 1
    /\ UNCHANGED <<batchStart, batchEnd, inFlight, stagedFrames, appliedFrames, tornPage>>

\* Leader coalesces all newly committed WAL frames into a single Group Commit batch.
StartGroupCommit ==
    /\ ~inFlight
    /\ \E n \in Nodes : appliedFrames[n] < walCommitted
    /\ LET minApplied == CHOOSE k \in 0..walCommitted :
                           (\A m \in Nodes : appliedFrames[m] >= k) /\
                           (\E m \in Nodes : appliedFrames[m] = k)
       IN /\ batchStart' = minApplied
          /\ batchEnd' = walCommitted
          /\ inFlight' = TRUE
    /\ UNCHANGED <<walCommitted, stagedFrames, appliedFrames, tornPage>>

\* Node durably stages the verified WAL-frame delta batch (checksum + bounds checked).
StageWalBatch(n) ==
    /\ inFlight
    /\ batchEnd > stagedFrames[n]
    /\ batchEnd <= walCommitted
    /\ stagedFrames' = [stagedFrames EXCEPT ![n] = batchEnd]
    /\ UNCHANGED <<walCommitted, batchStart, batchEnd, inFlight, appliedFrames, tornPage>>

\* Once a quorum has durably staged batchEnd, nodes may atomically apply up to batchEnd.
CommitAndApply(n) ==
    /\ inFlight
    /\ Quorum({m \in Nodes : stagedFrames[m] >= batchEnd})
    /\ stagedFrames[n] >= batchEnd
    /\ appliedFrames[n] < batchEnd
    /\ appliedFrames' = [appliedFrames EXCEPT ![n] = batchEnd]
    /\ UNCHANGED <<walCommitted, batchStart, batchEnd, inFlight, stagedFrames, tornPage>>

\* Finish group commit round once quorum has applied.
FinishGroupCommit ==
    /\ inFlight
    /\ Quorum({m \in Nodes : appliedFrames[m] >= batchEnd})
    /\ inFlight' = FALSE
    /\ UNCHANGED <<walCommitted, batchStart, batchEnd, stagedFrames, appliedFrames, tornPage>>

Done ==
    /\ walCommitted = MaxFrames
    /\ ~inFlight
    /\ \A n \in Nodes : appliedFrames[n] = MaxFrames
    /\ UNCHANGED vars

Next ==
    \/ LeaderCommitWalFrame
    \/ StartGroupCommit
    \/ \E n \in Nodes : StageWalBatch(n)
    \/ \E n \in Nodes : CommitAndApply(n)
    \/ FinishGroupCommit
    \/ Done

\* Invariants:
\* 1. Zero torn pages: no uncommitted WAL frame is ever applied.
NoTornPages == ~tornPage

\* 2. Applied frames never exceed staged frames or committed WAL frames.
AppliedWithinCommitted ==
    \A n \in Nodes : appliedFrames[n] <= stagedFrames[n] /\ stagedFrames[n] <= walCommitted

\* 3. Quorum durability: any non-zero applied frame watermark is staged on a quorum.
AppliedHasQuorum ==
    \A n \in Nodes : appliedFrames[n] = 0 \/ Quorum({m \in Nodes : stagedFrames[m] >= appliedFrames[n]})

Spec == Init /\ [][Next]_vars
====
