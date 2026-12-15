---- MODULE SandboxJournal ----
EXTENDS Naturals, FiniteSets
\* One Pod lifetime, competing creators with possibly stale batch lists.
\* Each step commits or has no effect. Crash loses the lock, not the file.
CONSTANT Limit
Workers == 1..Limit
VARIABLES owners, phase, saved, sandbox, container
vars == <<owners,phase,saved,sandbox,container>>
Init == /\ owners = {} /\ phase = "idle"
        /\ saved = FALSE /\ sandbox = FALSE /\ container = FALSE
Acquire(w) ==
    /\ owners = {}
    /\ owners' = owners \cup {w} /\ phase' = "locked"
    /\ UNCHANGED <<saved,sandbox,container>>
Refresh ==
    /\ phase = "locked" /\ ~container
    /\ phase' = "empty" /\ sandbox' = FALSE /\ saved' = FALSE
    /\ UNCHANGED <<owners,container>>
Persist ==
    /\ phase = "empty" /\ saved' = TRUE /\ phase' = "ready"
    /\ UNCHANGED <<owners,sandbox,container>>
Submit ==
    /\ phase = "ready" /\ sandbox' = TRUE /\ phase' = "sent"
    /\ UNCHANGED <<owners,saved,container>>
Create ==
    /\ phase = "sent" /\ container' = TRUE /\ phase' = "created"
    /\ UNCHANGED <<owners,saved,sandbox>>
Clear ==
    /\ phase = "created" /\ saved' = FALSE /\ phase' = "done"
    /\ UNCHANGED <<owners,sandbox,container>>
Release ==
    /\ owners # {} /\ owners' = {} /\ phase' = "idle"
    /\ UNCHANGED <<saved,sandbox,container>>
Next == (\E w \in Workers : Acquire(w)) \/ Refresh \/ Persist \/ Submit \/ Create \/ Clear \/ Release
Spec == Init /\ [][Next]_vars
ExclusiveWriter == Cardinality(owners) <= 1
Recoverable == sandbox => saved \/ container
KeepCreated == container => sandbox
====
