---- MODULE K3sRaftUncommittedRollback ----
EXTENDS Naturals, FiniteSets

\* Wave C First-Principles Formal Specification:
\* Models Raft two-phase commit separating follower log staging (.raft-staged.db) from
\* leader-confirmed commit/apply (state.db). Proves:
\*   1. Followers NEVER speculatively commit or apply an entry before leader quorum confirmation.
\*   2. Every committed entry is always confirmed by a quorum of servers.
\*   3. Every committed entry remains durably held by a quorum across elections (leaders may
\*      only roll back a brand-new write staged in their OWN term that failed quorum, NEVER an
\*      entry inherited from a previous term that may already be committed!).
\*   4. Election Safety holds across terms (at most one leader per term, Raft §5.4.1 log check).
\* Anchors:
\*   - src/domain/raft_ctx.k: raft_follower_commit_bound, candidate_log_up_to_date
\*   - src/application/raft_cluster.k: replicate_to_quorum, handle_raft_rpc (/append, /vote)

CONSTANTS
    Servers,    \* e.g. {s1, s2, s3}
    MaxTerm,    \* e.g. 2
    MaxIdx      \* e.g. 2

VARIABLES
    term,           \* [Servers -> 1..MaxTerm]
    role,           \* [Servers -> {"follower", "leader"}]
    stagedIdx,      \* [Servers -> 0..MaxIdx] last staged (possibly uncommitted) entry
    stagedTerm,     \* [Servers -> 0..MaxTerm] term of last staged entry
    stagedOrigin,   \* [Servers -> {"none", "self", "inherited"}]
    commitIdx,      \* [Servers -> 0..MaxIdx] committed & applied index in state.db
    commitTerm,     \* [Servers -> 0..MaxTerm] term of committed entry
    committedEver   \* SUBSET (1..MaxIdx) indices that achieved quorum confirmation

vars == <<term, role, stagedIdx, stagedTerm, stagedOrigin, commitIdx, commitTerm, committedEver>>

Quorum(S) == 2 * Cardinality(S) > Cardinality(Servers)

LogUpToDate(ct, ci, vt, vi) ==
    ct > vt \/ (ct = vt /\ ci >= vi)

Init ==
    /\ term = [s \in Servers |-> 1]
    /\ role = [s \in Servers |-> IF s = CHOOSE x \in Servers : TRUE THEN "leader" ELSE "follower"]
    /\ stagedIdx = [s \in Servers |-> 0]
    /\ stagedTerm = [s \in Servers |-> 0]
    /\ stagedOrigin = [s \in Servers |-> "none"]
    /\ commitIdx = [s \in Servers |-> 0]
    /\ commitTerm = [s \in Servers |-> 0]
    /\ committedEver = {}

\* Leader stages a new client write locally in its current term without advancing commitIdx yet.
LeaderStage(l) ==
    /\ role[l] = "leader"
    /\ stagedIdx[l] = commitIdx[l]
    /\ commitIdx[l] < MaxIdx
    /\ LET nxt == commitIdx[l] + 1 IN
        /\ stagedIdx' = [stagedIdx EXCEPT ![l] = nxt]
        /\ stagedTerm' = [stagedTerm EXCEPT ![l] = term[l]]
        /\ stagedOrigin' = [stagedOrigin EXCEPT ![l] = "self"]
    /\ UNCHANGED <<term, role, commitIdx, commitTerm, committedEver>>

\* Phase 1 AppendEntries: Follower stages leader's entry into .raft-staged.db WITHOUT
\* advancing commitIdx/state.db. Overwrites any lower-term conflicting uncommitted stage.
FollowerStage(l, f) ==
    /\ role[l] = "leader"
    /\ f /= l
    /\ term[f] <= term[l]
    /\ stagedIdx[l] > commitIdx[l]
    /\ (stagedIdx[f] /= stagedIdx[l] \/ stagedTerm[f] /= stagedTerm[l])
    /\ stagedIdx[l] > commitIdx[f]
    /\ term' = [term EXCEPT ![f] = term[l]]
    /\ role' = [role EXCEPT ![f] = "follower"]
    /\ stagedIdx' = [stagedIdx EXCEPT ![f] = stagedIdx[l]]
    /\ stagedTerm' = [stagedTerm EXCEPT ![f] = stagedTerm[l]]
    /\ stagedOrigin' = [stagedOrigin EXCEPT ![f] = "inherited"]
    /\ UNCHANGED <<commitIdx, commitTerm, committedEver>>

\* Leader confirms quorum of current-term staged replicas -> advances commitIdx & committedEver.
LeaderCommitQuorum(l) ==
    /\ role[l] = "leader"
    /\ stagedIdx[l] > commitIdx[l]
    /\ stagedTerm[l] = term[l]
    /\ LET idx == stagedIdx[l]
           t == stagedTerm[l]
           holders == {s \in Servers : (stagedIdx[s] >= idx /\ stagedTerm[s] = t) \/ commitIdx[s] >= idx}
       IN
        /\ Quorum(holders)
        /\ commitIdx' = [commitIdx EXCEPT ![l] = idx]
        /\ commitTerm' = [commitTerm EXCEPT ![l] = t]
        /\ stagedOrigin' = [stagedOrigin EXCEPT ![l] = "none"]
        /\ committedEver' = committedEver \cup {idx}
    /\ UNCHANGED <<term, role, stagedIdx, stagedTerm>>

\* Leader fails quorum on a brand-new write IT staged ("self") -> returns 503 and rolls back local DB.
\* Never rolls back an "inherited" staged entry (it may already have been committed in a prior term!).
LeaderRollbackMinority(l) ==
    /\ role[l] = "leader"
    /\ stagedIdx[l] > commitIdx[l]
    /\ stagedOrigin[l] = "self"
    /\ LET idx == stagedIdx[l]
           t == stagedTerm[l]
           holders == {s \in Servers : (stagedIdx[s] >= idx /\ stagedTerm[s] = t) \/ commitIdx[s] >= idx}
       IN
        /\ ~Quorum(holders)
        /\ stagedIdx' = [stagedIdx EXCEPT ![l] = commitIdx[l]]
        /\ stagedTerm' = [stagedTerm EXCEPT ![l] = commitTerm[l]]
        /\ stagedOrigin' = [stagedOrigin EXCEPT ![l] = "none"]
    /\ UNCHANGED <<term, role, commitIdx, commitTerm, committedEver>>

\* Phase 2 AppendEntries (leaderCommit): Follower applies committed entry to state.db
\* strictly bounded by leader's commitIdx and matching term.
FollowerApplyCommitted(l, f) ==
    /\ role[l] = "leader"
    /\ f /= l
    /\ term[f] <= term[l]
    /\ commitIdx[f] < commitIdx[l]
    /\ term' = [term EXCEPT ![f] = term[l]]
    /\ role' = [role EXCEPT ![f] = "follower"]
    /\ stagedIdx' = [stagedIdx EXCEPT ![f] = IF commitIdx[l] >= stagedIdx[f] THEN commitIdx[l] ELSE stagedIdx[f]]
    /\ stagedTerm' = [stagedTerm EXCEPT ![f] = IF commitIdx[l] >= stagedIdx[f] THEN commitTerm[l] ELSE stagedTerm[f]]
    /\ stagedOrigin' = [stagedOrigin EXCEPT ![f] = IF commitIdx[l] >= stagedIdx[f] THEN "none" ELSE stagedOrigin[f]]
    /\ commitIdx' = [commitIdx EXCEPT ![f] = commitIdx[l]]
    /\ commitTerm' = [commitTerm EXCEPT ![f] = commitTerm[l]]
    /\ UNCHANGED <<committedEver>>

\* Raft §5.4.1 Election: voters check candidate's persisted (stagedTerm, stagedIdx) >= local.
\* Newly elected leader preserves any inherited staged entry (origin="inherited", re-stamped to
\* new term so it must reach quorum in the new term before committing — Raft §5.4.2 Figure 8).
ElectNewLeader(c, V) ==
    /\ V \subseteq Servers
    /\ c \in V
    /\ Quorum(V)
    /\ term[c] < MaxTerm
    /\ LET nt == term[c] + 1 IN
        /\ \A v \in V :
            /\ term[v] < nt
            /\ LogUpToDate(stagedTerm[c], stagedIdx[c], stagedTerm[v], stagedIdx[v])
        /\ term' = [s \in Servers |-> IF s \in V THEN nt ELSE term[s]]
        /\ role' = [s \in Servers |-> IF s = c THEN "leader" ELSE IF s \in V THEN "follower" ELSE role[s]]
        /\ stagedTerm' = [stagedTerm EXCEPT ![c] = IF stagedIdx[c] > commitIdx[c] THEN nt ELSE stagedTerm[c]]
        /\ stagedOrigin' = [stagedOrigin EXCEPT ![c] = IF stagedIdx[c] > commitIdx[c] THEN "inherited" ELSE "none"]
    /\ UNCHANGED <<stagedIdx, commitIdx, commitTerm, committedEver>>

\* Phase 2 AppendEntries (no snapshot payload): Follower applies local .raft-staged.db ONLY
\* when (stagedIdx, stagedTerm) exactly match leader's committed (commitIdx, commitTerm).
FollowerApplyStagedPhase2(l, f) ==
    /\ role[l] = "leader"
    /\ f /= l
    /\ term[f] <= term[l]
    /\ commitIdx[f] < commitIdx[l]
    /\ stagedIdx[f] = commitIdx[l]
    /\ stagedTerm[f] = commitTerm[l]
    /\ term' = [term EXCEPT ![f] = term[l]]
    /\ role' = [role EXCEPT ![f] = "follower"]
    /\ stagedOrigin' = [stagedOrigin EXCEPT ![f] = "none"]
    /\ commitIdx' = [commitIdx EXCEPT ![f] = commitIdx[l]]
    /\ commitTerm' = [commitTerm EXCEPT ![f] = commitTerm[l]]
    /\ UNCHANGED <<stagedIdx, stagedTerm, committedEver>>

\* Concurrent /sync snapshot pull: serves ONLY leader's committed snapshot (never uncommitted
\* stagedIdx) and updates follower monotonically under g_meta_mutex.
FollowerSyncSnapshot(l, f) ==
    /\ role[l] = "leader"
    /\ f /= l
    /\ (term[l] > term[f] \/ (term[l] = term[f] /\ commitIdx[l] > commitIdx[f]))
    /\ commitIdx[l] > 0
    /\ term' = [term EXCEPT ![f] = term[l]]
    /\ role' = [role EXCEPT ![f] = "follower"]
    /\ stagedIdx' = [stagedIdx EXCEPT ![f] = IF commitIdx[l] >= stagedIdx[f] THEN commitIdx[l] ELSE stagedIdx[f]]
    /\ stagedTerm' = [stagedTerm EXCEPT ![f] = IF commitIdx[l] >= stagedIdx[f] THEN commitTerm[l] ELSE stagedTerm[f]]
    /\ stagedOrigin' = [stagedOrigin EXCEPT ![f] = IF commitIdx[l] >= stagedIdx[f] THEN "none" ELSE stagedOrigin[f]]
    /\ commitIdx' = [commitIdx EXCEPT ![f] = commitIdx[l]]
    /\ commitTerm' = [commitTerm EXCEPT ![f] = commitTerm[l]]
    /\ UNCHANGED <<committedEver>>

Done ==
    /\ \A s \in Servers : commitIdx[s] = MaxIdx
    /\ UNCHANGED vars

Next ==
    \/ \E l \in Servers : LeaderStage(l)
    \/ \E l, f \in Servers : FollowerStage(l, f)
    \/ \E l \in Servers : LeaderCommitQuorum(l)
    \/ \E l \in Servers : LeaderRollbackMinority(l)
    \/ \E l, f \in Servers : FollowerApplyCommitted(l, f)
    \/ \E l, f \in Servers : FollowerApplyStagedPhase2(l, f)
    \/ \E l, f \in Servers : FollowerSyncSnapshot(l, f)
    \/ \E c \in Servers, V \in SUBSET Servers : ElectNewLeader(c, V)
    \/ Done

\* Invariants:
\* 1. No server ever applies/commits past its staged durable entry.
FollowerCommitBoundedByStaged ==
    \A s \in Servers : commitIdx[s] <= stagedIdx[s]

\* 2. Every committed entry on any server was confirmed by a quorum of servers.
CommittedAlwaysQuorumReplicated ==
    \A s \in Servers : commitIdx[s] = 0 \/ commitIdx[s] \in committedEver

\* 3. Every committed entry is durably preserved on a quorum of servers (no lost commits across elections).
CommittedDurablyHeldByQuorum ==
    \A idx \in committedEver : Quorum({s \in Servers : stagedIdx[s] >= idx})

\* 4. Election Safety: at most one leader per term.
NoDuplicateLeaderPerTerm ==
    \A s1, s2 \in Servers :
        (role[s1] = "leader" /\ role[s2] = "leader" /\ term[s1] = term[s2]) => s1 = s2

\* 5. Phase 2 / Sync safety: committed entry term never mismatches matching staged term.
NoCrossTermStagedApply ==
    \A s \in Servers :
        commitIdx[s] > 0 => (stagedIdx[s] = commitIdx[s] => stagedTerm[s] = commitTerm[s])

Spec == Init /\ [][Next]_vars
====
