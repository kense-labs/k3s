---- MODULE CriCleanup ----
EXTENDS Naturals
CONSTANT Generations
VARIABLES current, live, confirmed, pending, accepted
vars == <<current, live, confirmed, pending, accepted>>

\* A name can be reused. An assignment can move and its revision can change.
Assignments == [uid : 1..Generations, node : {"a","b"}, revision : 1..2]
Init ==
    /\ current \in Assignments
    /\ live = TRUE
    /\ confirmed = FALSE
    /\ pending = {}
    /\ accepted = {}

\* Stop and Remove can succeed with a lost response. Only NotFound confirms removal.
Remove ==
    /\ live
    /\ live' = FALSE
    /\ UNCHANGED <<current, confirmed, pending, accepted>>
NotFound ==
    /\ ~live
    /\ confirmed' = TRUE
    /\ pending' = pending \cup {current}
    /\ UNCHANGED <<current, live, accepted>>

\* Delay an acknowledgement across a reassignment or delete/recreate.
Replace ==
    /\ confirmed
    /\ current' \in Assignments \ {current}
    /\ live' = TRUE
    /\ confirmed' = FALSE
    /\ UNCHANGED <<pending, accepted>>

\* apiserver_service::matches_pod_assignment and DELETE CAS
Finalize(ack) ==
    /\ ack.uid = current.uid
    /\ ack.node = current.node
    /\ ack.revision = current.revision
    /\ accepted' = {ack}
    /\ UNCHANGED <<current, live, confirmed, pending>>

Next ==
    \/ /\ accepted = {}
       /\ (Remove \/ NotFound \/ (pending = {current} /\ Replace)
           \/ \E ack \in pending : Finalize(ack))
    \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars
NoLivePurge == accepted # {} => (~live /\ confirmed)
NoStaleAck == accepted \subseteq {current}
====
