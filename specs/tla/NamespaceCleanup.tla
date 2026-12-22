---- MODULE NamespaceCleanup ----
EXTENDS Naturals
CONSTANT PodCount
VARIABLES generation, phase, rows, live, pending, objects
vars == <<generation, phase, rows, live, pending, objects>>
Pods(g) == {<<g,i>> : i \in 1..PodCount}

Init ==
    /\ generation = 1
    /\ phase = "Active"
    /\ rows \in SUBSET Pods(1)
    /\ live = rows
    /\ pending = {}
    /\ objects = {1}

\* SQLite serializes namespace deletion with pod writes. A rollback stutters.
Delete ==
    /\ phase = "Active"
    /\ phase' = IF rows = {} THEN "Absent" ELSE "Terminating"
    /\ objects' = {}
    /\ UNCHANGED <<generation,rows,live,pending>>

\* A runtime acknowledgement can be lost. Retry can confirm the same removal.
Stop(p) ==
    /\ phase = "Terminating"
    /\ p \in live
    /\ live' = live \ {p}
    /\ UNCHANGED <<generation,phase,rows,pending,objects>>

Confirm(p) ==
    /\ phase = "Terminating"
    /\ p \in rows \ live
    /\ pending' = pending \cup {p}
    /\ UNCHANGED <<generation,phase,rows,live,objects>>

\* Pod identity is (generation, name). Keep delivered acks available for replay.
Finalize(ack) ==
    /\ phase = "Terminating"
    /\ ack \in pending
    /\ ack[1] = generation
    /\ rows' = rows \ {<<generation, ack[2]>>}
    /\ phase' = IF rows' = {} THEN "Absent" ELSE "Terminating"
    /\ UNCHANGED <<generation,live,pending,objects>>

Recreate ==
    /\ phase = "Absent"
    /\ generation < 2
    /\ generation' = generation+1
    /\ phase' = "Active"
    /\ rows' = Pods(generation')
    /\ live' = live \cup rows'
    /\ objects' = objects \cup {generation'}
    /\ UNCHANGED pending

Progress ==
    \/ \E p \in live : Stop(p)
    \/ \E p \in rows \ (live \cup pending) : Confirm(p)
    \/ \E p \in rows \cap pending : Finalize(p)
\* An admitted create may reach storage after Delete. The INSERT
\* rechecks namespace phase in its own SQLite write snapshot.
InsertDocument ==
    /\ phase = "Active"
    /\ objects' = objects \cup {generation}
    /\ UNCHANGED <<generation,phase,rows,live,pending>>
Next ==
    \/ InsertDocument
    \/ Delete
    \/ Progress
    \/ \E ack \in pending : Finalize(ack)
    \/ Recreate
    \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars /\ WF_vars(Progress)
NoOrphan == live \subseteq rows
NameReserved == rows # {} => phase # "Absent"
NoStaleObjects == objects = (IF phase = "Active" THEN {generation} ELSE {})
EventuallyReleased == (phase = "Terminating") ~> (phase = "Absent")
====
