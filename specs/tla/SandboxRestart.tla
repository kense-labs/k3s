---- MODULE SandboxRestart ----
EXTENDS Naturals, FiniteSets
\* After the attempt was saved, crashes discard only volatile observations.
\* Inventory is authoritative on success. No new sandbox can join this attempt.
CONSTANT Limit
Rows == 1..Limit
VARIABLES initial, valid, remaining, observed, phase
vars == <<initial,valid,remaining,observed,phase>>
Init == /\ initial \in SUBSET Rows
        /\ valid \in BOOLEAN
        /\ remaining = initial /\ observed = {}
        /\ phase = "pending"
Read == /\ phase = "pending" /\ valid
        /\ observed' = remaining /\ phase' = "listed"
        /\ UNCHANGED <<initial,valid,remaining>>
Remove == /\ phase = "listed" /\ Cardinality(observed) = 1
          /\ remaining' = remaining \ observed
          /\ phase' \in {"confirmed","pending"}
          /\ observed' = {}
          /\ UNCHANGED <<initial,valid>>
Clear == /\ phase \in {"listed","confirmed"} /\ observed = {}
         /\ phase' = "retry"
         /\ UNCHANGED <<initial,valid,remaining,observed>>
Restart == /\ phase # "retry"
           /\ phase' = "pending" /\ observed' = {}
           /\ UNCHANGED <<initial,valid,remaining>>
Next == Read \/ Remove \/ Clear \/ Restart \/ (phase = "retry" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
Intact == ~valid => phase = "pending"
NoDuplicate == phase = "retry" => remaining = {}
NoAmbiguousDelete == Cardinality(initial) > 1 => remaining = initial
====
