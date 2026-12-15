---- MODULE SandboxReceipt ----
EXTENDS Naturals, FiniteSets
\* A committed RunPodSandbox lost its reply. List entries are classified
\* relative to the original node lifetime, attempt and Pod UID.
CONSTANT Limit
Rows == 1..Limit
Kinds == {"current","otherNode","otherAttempt","otherPod"}
VARIABLES inventory, complete, stage, selected
vars == <<inventory,complete,stage,selected>>
Init == /\ inventory \in [Rows -> Kinds]
        /\ complete \in BOOLEAN
        /\ stage = "read" /\ selected = 0
Candidates == {i \in Rows : inventory[i] # "otherNode" /\ inventory[i] # "otherAttempt"}
Recover ==
    /\ stage = "read"
    /\ LET accept == complete /\ Cardinality(Candidates) = 1
           sid == IF accept THEN CHOOSE i \in Candidates : TRUE ELSE 0
       IN selected' = IF sid # 0 /\ inventory[sid] # "otherPod" THEN sid ELSE 0
    /\ stage' = "done"
    /\ UNCHANGED <<inventory,complete>>
Next == Recover \/ (stage = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
Owned == selected # 0 => inventory[selected] = "current"
Unambiguous == selected # 0 => (complete /\ Cardinality(Candidates) = 1)
Resume == (stage = "done" /\ complete /\ Cardinality(Candidates) = 1 /\
           (\E i \in Candidates : inventory[i] = "current")) => selected # 0
Progress == <>(stage = "done")
====
