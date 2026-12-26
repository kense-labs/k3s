---- MODULE K3sLeaderLeaseFencing ----
EXTENDS Naturals, FiniteSets

\* Wave C First-Principles Formal Specification:
\* Models Raft leader quorum lease step-down and controller/scheduler cross-node lease fencing.
\* Anchors:
\*   - src/domain/raft_ctx.k: leader_lease_active
\*   - src/application/raft_cluster.k: tick, has_valid_leader_lease, replicate_to_quorum
\*   - src/interfaces/cli.k: reconcile_bg_thread

CONSTANTS
    Servers,    \* e.g. {s1, s2, s3}
    MaxTerm,    \* e.g. 3
    MaxTick     \* e.g. 4

VARIABLES
    nowTick,        \* 0..MaxTick logical monotonic clock
    term,           \* [Servers -> 1..MaxTerm]
    role,           \* [Servers -> {"follower", "leader"}]
    leaseUntil,     \* [Servers -> 0..MaxTick+1] leader quorum lease expiry tick
    reconciling     \* [Servers -> BOOLEAN] whether controller/scheduler loop is currently active

vars == <<nowTick, term, role, leaseUntil, reconciling>>

Quorum(S) == 2 * Cardinality(S) > Cardinality(Servers)

HasValidLease(s) == role[s] = "leader" /\ nowTick < leaseUntil[s]

Init ==
    /\ nowTick = 0
    /\ term = [s \in Servers |-> 1]
    /\ role = [s \in Servers |-> IF s = CHOOSE x \in Servers : TRUE THEN "leader" ELSE "follower"]
    /\ leaseUntil = [s \in Servers |-> IF s = CHOOSE x \in Servers : TRUE THEN 1 ELSE 0]
    /\ reconciling = [s \in Servers |-> FALSE]

\* Leader renews its lease only when a quorum of peers are at <= its term and no higher-term lease is active.
RenewLease(l, Q) ==
    /\ role[l] = "leader"
    /\ Q \subseteq Servers
    /\ l \in Q
    /\ Quorum(Q)
    /\ \A q \in Q : term[q] <= term[l]
    /\ nowTick < MaxTick
    /\ term' = [s \in Servers |-> IF s \in Q THEN term[l] ELSE term[s]]
    /\ role' = [s \in Servers |-> IF s \in Q /\ s /= l THEN "follower" ELSE role[s]]
    /\ leaseUntil' = [s \in Servers |-> IF s = l THEN nowTick + 1 ELSE IF s \in Q THEN 0 ELSE leaseUntil[s]]
    /\ UNCHANGED <<nowTick, reconciling>>

\* Partitioned leader whose lease expired automatically steps down and halts reconciling.
LeaseExpireStepDown(l) ==
    /\ role[l] = "leader"
    /\ nowTick >= leaseUntil[l]
    /\ role' = [role EXCEPT ![l] = "follower"]
    /\ leaseUntil' = [leaseUntil EXCEPT ![l] = 0]
    /\ reconciling' = [reconciling EXCEPT ![l] = FALSE]
    /\ UNCHANGED <<nowTick, term>>

\* Advance logical clock; any reconciling node whose lease expires immediately stops reconciling.
AdvanceClock ==
    /\ nowTick < MaxTick
    /\ LET nt == nowTick + 1 IN
        /\ nowTick' = nt
        /\ reconciling' = [s \in Servers |-> reconciling[s] /\ role[s] = "leader" /\ nt < leaseUntil[s]]
    /\ UNCHANGED <<term, role, leaseUntil>>

\* New leader election succeeds only after any prior leader's lease has expired (election guard > lease window)
\* and newly elected leader starts with leaseUntil=0 until it confirms a quorum round in its new term.
ElectLeader(c, Q) ==
    /\ Q \subseteq Servers
    /\ c \in Q
    /\ Quorum(Q)
    /\ term[c] < MaxTerm
    /\ \A s \in Servers : ~HasValidLease(s)
    /\ LET nt == term[c] + 1 IN
        /\ \A q \in Q : term[q] < nt
        /\ term' = [s \in Servers |-> IF s \in Q THEN nt ELSE term[s]]
        /\ role' = [s \in Servers |-> IF s = c THEN "leader" ELSE IF s \in Q THEN "follower" ELSE role[s]]
        /\ leaseUntil' = [s \in Servers |-> IF s \in Q THEN 0 ELSE leaseUntil[s]]
        /\ reconciling' = [s \in Servers |-> IF s \in Q THEN FALSE ELSE reconciling[s]]
    /\ UNCHANGED <<nowTick>>

StartReconcile(s) ==
    /\ HasValidLease(s)
    /\ ~reconciling[s]
    /\ reconciling' = [reconciling EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<nowTick, term, role, leaseUntil>>

FinishReconcile(s) ==
    /\ reconciling[s]
    /\ reconciling' = [reconciling EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<nowTick, term, role, leaseUntil>>

Done ==
    /\ nowTick = MaxTick
    /\ UNCHANGED vars

Next ==
    \/ \E l \in Servers, Q \in SUBSET Servers : RenewLease(l, Q)
    \/ \E l \in Servers : LeaseExpireStepDown(l)
    \/ AdvanceClock
    \/ \E c \in Servers, Q \in SUBSET Servers : ElectLeader(c, Q)
    \/ \E s \in Servers : StartReconcile(s)
    \/ \E s \in Servers : FinishReconcile(s)
    \/ Done

\* Invariants:
AtMostOneValidLease ==
    \A s1, s2 \in Servers : (HasValidLease(s1) /\ HasValidLease(s2)) => s1 = s2

NoSplitBrainReconcile ==
    \A s1, s2 \in Servers : (reconciling[s1] /\ reconciling[s2]) => s1 = s2

ReconcileRequiresValidLease ==
    \A s \in Servers : reconciling[s] => HasValidLease(s)

LeaseStrictlyBounded ==
    \A s \in Servers : HasValidLease(s) => leaseUntil[s] <= nowTick + 1

Spec == Init /\ [][Next]_vars
====
