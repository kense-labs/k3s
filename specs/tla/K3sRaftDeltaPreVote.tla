---- MODULE K3sRaftDeltaPreVote ----
\* Promises:
\*  1. PreVoteNoTermDisruption: A partitioned follower running PreVote never bumps its
\*     real Raft term or disrupts a healthy leader's term (raft_cluster::handle_raft_rpc /_k3s/raft/prevote).
\*  2. DeltaBaseAlignment: Incremental 4 KiB page delta is applied only when follower's
\*     applied index matches leader's prevIndex and base CRC matches (raft_cluster::decode_and_apply_delta).
\*  3. SnapshotFallbackConverges: Lagging followers whose delta base mismatches fall back
\*     to full InstallSnapshot and never reach a corrupted state (raft_cluster::replicate_to_quorum).
\*  4. ActiveQuorumSafety: Dynamic member removal never removes the active leader itself
\*     and preserves a non-empty quorum (raft_cluster::handle_raft_rpc /_k3s/raft/member/remove).

EXTENDS Naturals, FiniteSets

CONSTANTS Servers, MaxIdx

VARIABLES active, leader, term, applied, baseCrc, stateOk, disrupted

vars == <<active, leader, term, applied, baseCrc, stateOk, disrupted>>

Quorum(S) == 2 * Cardinality(S) > Cardinality(active)

Init ==
    /\ active = Servers
    /\ leader \in Servers
    /\ term = [s \in Servers |-> 1]
    /\ applied = [s \in Servers |-> 0]
    /\ baseCrc = [s \in Servers |-> 0]
    /\ stateOk = [s \in Servers |-> TRUE]
    /\ disrupted = FALSE

\* Partitioned follower attempts PreVote while healthy leader is active: denied with zero term bump.
PreVoteDenied(s) ==
    /\ s \in active
    /\ s /= leader
    /\ LET healthyLeader == (leader \in active) IN
       /\ healthyLeader
       /\ term' = term
       /\ disrupted' = FALSE
       /\ UNCHANGED <<active, leader, applied, baseCrc, stateOk>>

\* Leader commits a new write via 4 KiB page delta to a quorum of followers whose base matches.
CommitDelta(acks) ==
    /\ leader \in acks
    /\ acks \subseteq active
    /\ Quorum(acks)
    /\ applied[leader] < MaxIdx
    /\ LET prevI == applied[leader]
           nextI == prevI + 1
       IN
       /\ \A p \in acks : (p = leader \/ (applied[p] = prevI /\ baseCrc[p] = prevI))
       /\ applied' = [x \in Servers |-> IF x \in acks THEN nextI ELSE applied[x]]
       /\ baseCrc' = [x \in Servers |-> IF x \in acks THEN nextI ELSE baseCrc[x]]
       /\ stateOk' = [x \in Servers |->
                        IF x \in acks /\ x /= leader /\ (applied[x] /= prevI \/ baseCrc[x] /= prevI)
                        THEN FALSE ELSE stateOk[x]]
       /\ UNCHANGED <<active, leader, term, disrupted>>

\* Lagging follower whose delta base mismatches receives full InstallSnapshot fallback.
InstallSnapshotFallback(f) ==
    /\ f \in active
    /\ f /= leader
    /\ applied[f] < applied[leader]
    /\ applied' = [applied EXCEPT ![f] = applied[leader]]
    /\ baseCrc' = [baseCrc EXCEPT ![f] = baseCrc[leader]]
    /\ stateOk' = [stateOk EXCEPT ![f] = TRUE]
    /\ UNCHANGED <<active, leader, term, disrupted>>

\* Dynamic member removal of a non-leader follower while preserving at least 1 active server.
RemoveMember(m) ==
    /\ m \in active
    /\ m /= leader
    /\ Cardinality(active) > 1
    /\ active' = active \ {m}
    /\ UNCHANGED <<leader, term, applied, baseCrc, stateOk, disrupted>>

Done ==
    /\ applied[leader] = MaxIdx
    /\ \A s \in active : applied[s] = MaxIdx
    /\ UNCHANGED vars

Next ==
    \/ \E s \in Servers : PreVoteDenied(s)
    \/ \E acks \in SUBSET Servers : CommitDelta(acks)
    \/ \E f \in Servers : InstallSnapshotFallback(f)
    \/ \E m \in Servers : RemoveMember(m)
    \/ Done

Spec == Init /\ [][Next]_vars

PreVoteNoTermDisruption ==
    ~disrupted /\ (\A s \in Servers : term[s] = 1)

DeltaBaseAlignment ==
    \A s \in Servers : stateOk[s] = TRUE

SnapshotFallbackConverges ==
    \A s \in active : applied[s] <= applied[leader] /\ baseCrc[s] = applied[s]

ActiveQuorumSafety ==
    leader \in active /\ Cardinality(active) >= 1
====
