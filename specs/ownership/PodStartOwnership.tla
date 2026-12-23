---- MODULE PodStartOwnership ----
EXTENDS Naturals
VARIABLES owner, read, removed, phase
vars == <<owner, read, removed, phase>>

Init == /\ owner = "none" /\ read = "unknown"
        /\ removed = FALSE /\ phase = "started"

\* The failed creator races recovery, pod replacement or a different winner.
Race == /\ phase = "started"
        /\ owner' \in {"none", "adopted", "replacement", "other"}
        /\ phase' = "conflict" /\ UNCHANGED <<read, removed>>
Inspect == /\ phase = "conflict"
           /\ read' \in {owner, "unknown"}
           /\ phase' = "checked" /\ UNCHANGED <<owner, removed>>
Resolve == /\ phase = "checked"
           /\ removed' = (read \in {"replacement", "other"})
           /\ phase' = "done" /\ UNCHANGED <<owner, read>>
Next == Race \/ Inspect \/ Resolve \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
KeepAdopted == owner = "adopted" => ~removed
RequireEvidence == read \in {"unknown","none"} => ~removed
Settles == <>(phase = "done")
====
