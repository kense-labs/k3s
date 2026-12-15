------------------------ MODULE DeploymentWrite ------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Limit
VARIABLES uid, version, snapshot, active, pending, rv, events, expected,
          stale, aborted, lost
state == <<uid, version, active, pending, rv, events>>
vars == <<state, snapshot, expected, stale, aborted, lost>>
Init == /\ uid = 1 /\ version = 1 /\ snapshot = <<1,1>>
        /\ active = {} /\ pending = {}
        /\ rv = 0 /\ events = 0 /\ expected = 0
        /\ stale = FALSE /\ aborted = FALSE /\ lost = FALSE
Alive == version > 0
Read == /\ Alive /\ snapshot' = <<uid, version>>
        /\ UNCHANGED <<state, expected, stale, aborted, lost>>
Commit(n) == /\ rv' = rv + 1
             /\ events' = events + n
             /\ expected' = expected + n
             /\ UNCHANGED <<snapshot, aborted>>
Create(p) ==
    /\ Alive /\ p \notin active \cup pending
    /\ snapshot[1] = uid
    /\ snapshot[2] = version
    /\ stale' = (snapshot # <<uid,version>>)
    /\ active' = active \cup {p}
    /\ Commit(1)
    /\ UNCHANGED <<uid, version, pending, lost>>
Patch == /\ Alive /\ version < 3
         /\ version' = version + 1 /\ Commit(1)
         /\ UNCHANGED <<uid, active, pending, stale, lost>>
Delete ==
    /\ Alive /\ version' = 0
    /\ pending' = pending \cup active
    /\ active' = {}
    /\ lost' = ~((pending \cup active) \subseteq pending')
    /\ Commit(1 + Cardinality(active))
    /\ UNCHANGED <<uid, stale>>
Replace == /\ ~Alive /\ uid = 1
           /\ uid' = 2 /\ version' = 1 /\ Commit(1)
           /\ UNCHANGED <<active, pending, stale, lost>>
Finalize(p) == /\ p \in pending /\ pending' = pending \ {p}
               /\ UNCHANGED <<uid, version, snapshot, active, rv, events,
                              expected, stale, aborted, lost>>
\* Inject a failed delete after any subset of the child updates, or a
\* rejected patch. Only committed state may be observed after rollback.
Abort(marked) ==
    /\ Alive /\ marked \subseteq active
    /\ active' = active
    /\ UNCHANGED <<uid, version, pending, rv, events, expected, snapshot, stale, lost>>
    /\ aborted' = (state' # state)
Step == \/ Read \/ Patch \/ Delete \/ Replace
        \/ \E p \in 1..Limit : Create(p) \/ Finalize(p)
        \/ \E marked \in SUBSET active : Abort(marked)
Next == IF rv < 8 /\ (Alive \/ uid = 1 \/ pending # {}) THEN Step ELSE UNCHANGED vars
Spec == Init /\ [][Next]_vars
CurrentOwner == ~stale
NoActiveOrphan == Alive \/ active = {}
KeepFinalizers == ~lost
Rollback == ~aborted
CompleteEvents == events = expected
========================================================================
