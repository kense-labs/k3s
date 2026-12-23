---- MODULE PodStartOwnership ----
EXTENDS Naturals
VARIABLES owner, read, removed, phase
vars == <<owner, read, removed, phase>>

Init == /\ owner = "none" /\ read = "unknown"
        /\ removed = FALSE /\ phase = "started"

\* The failed creator races recovery, pod replacement or a different winner.
Race == /\ phase = "started"
        /\ owner' \in {"none", "adopted", "replacement", "other", "privateCreator"}
        /\ phase' = "conflict" /\ UNCHANGED <<read, removed>>
Inspect == /\ phase = "conflict"
           /\ read' \in {owner, "unknown"}
           /\ phase' = "checked" /\ UNCHANGED <<owner, removed>>
\* Only an exclusive creator can have evidence of its own status transaction abort.
\* An unbound row without this evidence stays "none".
Resolve == /\ phase = "checked"
           /\ removed' = (read \in {"replacement", "other"} \/ read = "privateCreator")
           /\ phase' = "done" /\ UNCHANGED <<owner, read>>
Next == Race \/ Inspect \/ Resolve \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
KeepAdopted == owner = "adopted" => ~removed
RequireEvidence == read \in {"unknown","none"} => ~removed
RetireAborted == (phase = "done" /\ read = "privateCreator") => removed
Settles == <>(phase = "done")
====
