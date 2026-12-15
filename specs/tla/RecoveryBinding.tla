---- MODULE RecoveryBinding ----
EXTENDS Naturals
\* One serialized worker and one durable CRI instance. Limit bounds transient
\* list failures and rejected writes. Successful reads see the original CID.
CONSTANT Limit
VARIABLES runtime, stage, faults, starts, present, phase, version, events
vars == <<runtime,stage,faults,starts,present,phase,version,events>>
Init == /\ runtime \in {"Created","Running","Exit0","Exit7","Exit137"}
        /\ starts = IF runtime = "Created" THEN 0 ELSE 1
        /\ stage = "list" /\ present = TRUE /\ faults = Limit
        /\ phase = "Scheduled" /\ version = 2 /\ events = 0
ListFailure ==
    /\ stage = "list" /\ faults > 0
    /\ stage' = "list" /\ faults' = faults - 1
    /\ UNCHANGED <<runtime,starts,present,phase,version,events>>
Inspect ==
    /\ stage = "list" /\ present
    /\ stage' = IF runtime = "Created" THEN "start" ELSE "bind"
    /\ UNCHANGED <<runtime,faults,starts,present,phase,version,events>>
Start ==
    /\ stage = "start" /\ starts' = starts + 1
    /\ runtime' \in {"Running","Exit0","Exit7","Exit137"} /\ stage' = "bind"
    /\ UNCHANGED <<faults,present,phase,version,events>>
Reject ==
    /\ stage = "bind" /\ faults > 0 /\ faults' = faults - 1
    /\ stage' = "list" /\ present' = present
    /\ UNCHANGED <<runtime,starts,phase,version,events>>
Expected == IF runtime = "Running" THEN "Running" ELSE IF runtime = "Exit0" THEN "Succeeded" ELSE "Failed"
Commit ==
    /\ stage = "bind" /\ stage' = "done" /\ phase' = Expected
    /\ version' = version + 1 /\ events' = events + 1
    /\ UNCHANGED <<runtime,faults,starts,present>>
Next == ListFailure \/ Inspect \/ Start \/ Reject \/ Commit \/ (stage = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
OnlyCreatedStarts == stage = "start" => runtime = "Created"
OneStart == starts <= 1
RetainInstance == present
AccurateBinding == stage = "done" => (phase = Expected /\ starts = 1)
AtomicVersion == /\ version = 2 + events
                 /\ events = IF stage = "done" THEN 1 ELSE 0
Progress == <>(stage = "done")
====
