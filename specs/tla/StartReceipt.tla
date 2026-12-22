---- MODULE StartReceipt ----
EXTENDS Naturals, FiniteSets
\* One immutable assignment and one serialized worker. Inventory is durable.
\* A retry can race a delayed status request. Only one CAS can commit.
CONSTANT Limit
VARIABLES issued, live, request, fresh, delayed, committed
vars == <<issued,live,request,fresh,delayed,committed>>
Init == /\ issued = 0 /\ live = {} /\ request = 0
        /\ fresh = FALSE /\ delayed = {} /\ committed = 0
Scheduled == committed = 0 /\ request = 0
Launch ==
    /\ Scheduled /\ issued < Limit
    /\ live = {}
    /\ issued' = issued + 1 /\ live' = live \cup {issued+1}
    /\ request' = issued+1 /\ fresh' = TRUE
    /\ UNCHANGED <<delayed,committed>>
Recover ==
    /\ Scheduled /\ Cardinality(live) = 1
    /\ request' \in live /\ fresh' = FALSE
    /\ UNCHANGED <<issued,live,delayed,committed>>
Finish == request' = 0 /\ fresh' = FALSE
Reject ==
    /\ request # 0 /\ Finish
    /\ live' = IF fresh THEN live \ {request} ELSE live
    /\ UNCHANGED <<issued,delayed,committed>>
Lost ==
    /\ request # 0 /\ Finish
    /\ delayed' \in {delayed, delayed \cup {request}}
    /\ live' = live
    /\ UNCHANGED <<issued,committed>>
Commit ==
    /\ committed = 0 /\ request # 0 /\ Finish
    /\ committed' = request
    /\ UNCHANGED <<issued,delayed,live>>
\* A second local tick can observe a sandbox during postStart. Its
\* inventory-to-CAS pass requires the permit held by the first request.
OtherTick ==
    /\ committed = 0 /\ Cardinality(live) = 1
    /\ request = 0
    /\ committed' \in live
    /\ UNCHANGED <<issued,live,delayed,request,fresh>>
LateCommit ==
    /\ committed = 0 /\ delayed # {}
    /\ committed' \in delayed
    /\ UNCHANGED <<issued,delayed,live,request,fresh>>
Next == Launch \/ Recover \/ Reject \/ Lost \/ Commit \/ LateCommit \/ OtherTick \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars
SingleInstance == Cardinality(live) <= 1
CommittedExists == committed = 0 \/ committed \in live
UncertainRetained == delayed \subseteq live
====
