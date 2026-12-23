---- MODULE RaftRound ----
EXTENDS Naturals, FiniteSets
CONSTANT Clients
Ids == 1..Clients
VARIABLES phase, issued, cutoff, waiting, image, writes, ack, stable, served
vars == <<phase, issued, cutoff, waiting, image, writes, ack, stable, served>>
Init ==
    /\ phase = "idle" /\ issued = 0 /\ cutoff = 0 /\ waiting = {}
    /\ image = FALSE /\ writes = {} /\ ack = FALSE /\ stable = TRUE /\ served = {}
Issue ==
    /\ phase \in {"idle","sending","ready"} /\ issued < Clients
    /\ issued' = issued + 1
    /\ writes' \in {writes, writes \cup {issued+1}}
    /\ UNCHANGED <<phase,cutoff,waiting,image,ack,stable,served>>
Begin ==
    /\ phase = "idle" /\ issued > 0
    /\ phase' = "sending" /\ cutoff' = issued /\ waiting' = 1..issued
    /\ image' \in BOOLEAN
    /\ UNCHANGED <<issued,writes,ack,stable,served>>
Finish ==
    /\ phase = "sending" /\ phase' = "ready"
    /\ ack' \in BOOLEAN /\ stable' \in BOOLEAN
    /\ UNCHANGED <<issued,cutoff,waiting,image,writes,served>>
Use ==
    /\ phase = "ready" /\ phase' = "done"
    /\ served' = {i \in 1..issued : i <= cutoff /\ ack /\ stable /\ (image \/ i \notin writes)}
    /\ UNCHANGED <<issued,cutoff,waiting,image,writes,ack,stable>>
Progress == Begin \/ Finish \/ Use
Next == Issue \/ Progress \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Progress) /\ WF_vars(Issue)
Covered == served \subseteq waiting /\ (served # {} => ack /\ stable)
Payload == ~image => served \intersect writes = {}
Complete == <>(phase = "done")
====
