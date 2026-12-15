-------------------------- MODULE InventoryRead --------------------------
EXTENDS Naturals, FiniteSets
CONSTANT Limit
Ids == 1..Limit
VARIABLES live, seen, phase, removed, created, published
vars == <<live, seen, phase, removed, created, published>>

\* One SQLite snapshot, one owner, one node. All IDs are present in CRI.
\* A read error can happen before any row, between rows or after the last.
Init == /\ live \in SUBSET Ids
        /\ seen = {}
        /\ phase = "reading"
        /\ removed = {}
        /\ created = 0
        /\ published = FALSE

Read == /\ phase = "reading"
        /\ \E i \in live \ seen : seen' = seen \cup {i}
        /\ UNCHANGED <<live, phase, removed, created, published>>

Finish == /\ phase = "reading"
          /\ phase' \in IF seen = live THEN {"done","error"} ELSE {"error"}
          /\ UNCHANGED <<live, seen, removed, created, published>>

Apply == /\ phase \in {"done","error"}
         /\ removed' = IF phase = "done" THEN Ids \ seen ELSE {}
         /\ created' = IF phase = "done" THEN Limit - Cardinality(seen) ELSE 0
         /\ published' = (phase = "done")
         /\ phase' = "applied"
         /\ UNCHANGED <<live, seen>>

Spec == Init /\ [][Read \/ Finish \/ Apply \/ (phase = "applied" /\ UNCHANGED vars)]_vars
NoLiveRemoval == removed \cap live = {}
NoExcessReplicas == Cardinality(live) + created <= Limit
NoPartialResponse == published => seen = live
=============================================================================
