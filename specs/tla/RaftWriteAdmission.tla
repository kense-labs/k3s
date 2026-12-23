---- MODULE RaftWriteAdmission ----
\* One client-visible API mutation. The network may change after admission.
\* "local" represents a visible SQLite write, not a durable quorum commit.
EXTENDS Naturals, FiniteSets
CONSTANT Voters
VARIABLES phase, probes, local, replies, matching, leader, success
vars == <<phase, probes, local, replies, matching, leader, success>>
Majority(s) == Cardinality(s) * 2 > Cardinality(Voters)
Init ==
    /\ phase = "probe"
    /\ probes = {}
    /\ local = FALSE
    /\ replies = {}
    /\ matching = {}
    /\ leader = TRUE
    /\ success = FALSE
Probe ==
    /\ phase = "probe"
    /\ probes' \in SUBSET Voters
    /\ phase' = IF Majority(probes') THEN "dispatch" ELSE "done"
    /\ UNCHANGED <<local, replies, matching, leader, success>>
Dispatch ==
    /\ phase = "dispatch"
    /\ local' = TRUE
    /\ phase' = "replicate"
    /\ UNCHANGED <<probes, replies, matching, leader, success>>
Replicate ==
    /\ phase = "replicate"
    /\ replies' \in SUBSET Voters
    /\ matching' \in SUBSET replies'
    /\ leader' \in BOOLEAN
    /\ phase' = "respond"
    /\ UNCHANGED <<probes, local, success>>
Respond ==
    /\ phase = "respond"
    /\ success' = (leader /\ Majority(matching))
    /\ phase' = "done"
    /\ UNCHANGED <<probes, local, replies, matching, leader>>
Next == Probe \/ Dispatch \/ Replicate \/ Respond \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Admission == local => Majority(probes)
Confirmed == success => Majority(matching)
Leadership == success => leader
Terminates == <>(phase = "done")
====
