---- MODULE RecoveryIdempotency ----
EXTENDS Naturals
\* Two callers share one durable CID. Start is conditional at the runtime,
\* not just at observation. First binding compares against Scheduled V2.
CONSTANT Limit
Workers == 1..2
VARIABLES pc, starts, version, events, faults, present
vars == <<pc, starts, version, events, faults, present>>
Init == /\ pc = [i \in Workers |-> "read"]
        /\ starts \in 0..1 /\ version = 2 /\ events = 0
        /\ faults = Limit /\ present = TRUE
Move(i, p) == pc' = [pc EXCEPT ![i] = p]
Read(i) ==
    /\ pc[i] = "read"
    /\ Move(i, IF version # 2 THEN "done" ELSE IF starts = 0 THEN "start" ELSE "write")
    /\ UNCHANGED <<starts,version,events,faults,present>>
Start(i) ==
    /\ pc[i] = "start" /\ Move(i,"write")
    /\ starts' = IF starts = 0 THEN starts + 1 ELSE starts
    /\ UNCHANGED <<version,events,faults,present>>
Write(i) ==
    /\ pc[i] = "write" /\ Move(i,"ack")
    /\ IF version = 2
       THEN /\ version' = version + 1 /\ events' = events + 1
       ELSE UNCHANGED <<version,events>>
    /\ UNCHANGED <<starts,faults,present>>
Ack(i) == /\ pc[i] = "ack" /\ Move(i,"done")
          /\ UNCHANGED <<starts,version,events,faults,present>>
\* Before write: rejected or interrupted. After write: lost acknowledgement.
Crash(i) == /\ pc[i] # "done" /\ faults > 0
            /\ Move(i,"read") /\ faults' = faults - 1
            /\ present' = present
            /\ UNCHANGED <<starts,version,events>>
Done == \A i \in Workers : pc[i] = "done"
Next == (\E i \in Workers : Read(i) \/ Start(i) \/ Write(i) \/ Ack(i) \/ Crash(i))
        \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
SingleExecution == starts <= 1
SingleBinding == version <= 3
SingleEvent == events = version - 2
DurableCID == present
Converged == <>(Done /\ version = 3 /\ starts = 1)
====
