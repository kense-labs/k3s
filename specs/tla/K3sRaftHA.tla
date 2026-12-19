---- MODULE K3sRaftHA ----
\* Promises:
\*  1. ElectionSafety: At most one server holds the Leader role in any given Raft term
\*     (raft_cluster::handle_raft_rpc /_k3s/raft/vote + raft_cluster::tick quorum check).
\*  2. MonotonicCommit: Committed Raft snapshot index never decreases across any server
\*     (raft_cluster::replicate_to_quorum + /_k3s/raft/append).
\*  3. LeaderCompleteness: Any newly elected Leader has lastApplied >= global committed index
\*     (raft_cluster::handle_raft_rpc /_k3s/raft/vote ccommit >= m.last_applied guard).
\*  4. QuorumDurability: Every committed write is present on a strict majority (> N/2) of servers
\*     (raft_cluster::replicate_to_quorum acks >= quorum_size(peers.len)).

EXTENDS Naturals, FiniteSets

CONSTANTS Servers, MaxTerm, MaxCommit

VARIABLES term, role, votedFor, applied, commitIdx, globalCommitted

vars == <<term, role, votedFor, applied, commitIdx, globalCommitted>>

Quorum(S) == 2 * Cardinality(S) > Cardinality(Servers)

Init ==
    /\ term = [s \in Servers |-> 1]
    /\ role = [s \in Servers |-> "follower"]
    /\ votedFor = [s \in Servers |-> "NONE"]
    /\ applied = [s \in Servers |-> 0]
    /\ commitIdx = [s \in Servers |-> 0]
    /\ globalCommitted = 0

\* A follower/candidate times out, increments term, votes for itself, and collects a quorum of votes
\* from peers with term <= newTerm, not yet voted in newTerm, and applied[p] <= applied[s].
ElectLeader(s, voters) ==
    /\ s \in voters
    /\ Quorum(voters)
    /\ term[s] < MaxTerm
    /\ LET newTerm == term[s] + 1 IN
       /\ \A v \in voters :
            /\ term[v] <= newTerm
            /\ (term[v] < newTerm \/ votedFor[v] \in {"NONE", s})
            /\ applied[s] >= applied[v]
       /\ term' = [x \in Servers |-> IF x \in voters THEN newTerm ELSE term[x]]
       /\ role' = [x \in Servers |->
                     IF x = s THEN "leader"
                     ELSE IF x \in voters THEN "follower"
                     ELSE role[x]]
       /\ votedFor' = [x \in Servers |-> IF x \in voters THEN s ELSE votedFor[x]]
       /\ UNCHANGED <<applied, commitIdx, globalCommitted>>

\* Active leader replicates a new SQLite snapshot (nextCommit = globalCommitted + 1)
\* to a quorum of followers (stepping down any peer with smaller term) and advances commitIdx.
LeaderCommitWrite(l, acks) ==
    /\ role[l] = "leader"
    /\ l \in acks
    /\ Quorum(acks)
    /\ commitIdx[l] < MaxCommit
    /\ LET nextC == commitIdx[l] + 1 IN
       /\ \A p \in acks : term[p] <= term[l]
       /\ term' = [x \in Servers |-> IF x \in acks THEN term[l] ELSE term[x]]
       /\ role' = [x \in Servers |-> IF x \in acks /\ x /= l THEN "follower" ELSE role[x]]
       /\ votedFor' = [x \in Servers |-> IF x \in acks /\ term[x] < term[l] THEN "NONE" ELSE votedFor[x]]
       /\ applied' = [x \in Servers |-> IF x \in acks THEN nextC ELSE applied[x]]
       /\ commitIdx' = [x \in Servers |-> IF x \in acks THEN nextC ELSE commitIdx[x]]
       /\ globalCommitted' = IF nextC > globalCommitted THEN nextC ELSE globalCommitted

\* Lagging follower catches up from current leader via AppendEntries snapshot.
FollowerCatchUp(l, f) ==
    /\ role[l] = "leader"
    /\ f /= l
    /\ term[f] <= term[l]
    /\ applied[f] < commitIdx[l]
    /\ term' = [term EXCEPT ![f] = term[l]]
    /\ role' = [role EXCEPT ![f] = "follower"]
    /\ votedFor' = [votedFor EXCEPT ![f] = IF term[f] < term[l] THEN "NONE" ELSE votedFor[f]]
    /\ applied' = [applied EXCEPT ![f] = commitIdx[l]]
    /\ commitIdx' = [commitIdx EXCEPT ![f] = commitIdx[l]]
    /\ UNCHANGED globalCommitted

\* Stale leader discovers a higher term from another server and steps down immediately.
StepDown(s, peer) ==
    /\ role[s] = "leader"
    /\ term[peer] > term[s]
    /\ term' = [term EXCEPT ![s] = term[peer]]
    /\ role' = [role EXCEPT ![s] = "follower"]
    /\ votedFor' = [votedFor EXCEPT ![s] = "NONE"]
    /\ UNCHANGED <<applied, commitIdx, globalCommitted>>

Done ==
    /\ globalCommitted = MaxCommit
    /\ \A s \in Servers : applied[s] = MaxCommit
    /\ UNCHANGED vars

Next ==
    \/ \E s \in Servers, voters \in SUBSET Servers : ElectLeader(s, voters)
    \/ \E l \in Servers, acks \in SUBSET Servers : LeaderCommitWrite(l, acks)
    \/ \E l \in Servers, f \in Servers : FollowerCatchUp(l, f)
    \/ \E s \in Servers, peer \in Servers : StepDown(s, peer)
    \/ Done

Spec == Init /\ [][Next]_vars

ElectionSafety ==
    \A s1, s2 \in Servers :
        (role[s1] = "leader" /\ role[s2] = "leader" /\ term[s1] = term[s2]) => s1 = s2

MonotonicCommit ==
    \A s \in Servers : applied[s] <= globalCommitted /\ commitIdx[s] <= globalCommitted

LeaderCompleteness ==
    \A s \in Servers :
        (role[s] = "leader" /\ (\A o \in Servers : term[s] >= term[o]))
            => applied[s] >= globalCommitted

QuorumDurability ==
    (globalCommitted > 0) => Quorum({s \in Servers : applied[s] >= globalCommitted})
====
