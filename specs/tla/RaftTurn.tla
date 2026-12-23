---- MODULE RaftTurn ----
EXTENDS Integers, FiniteSets
CONSTANT Clients
Ids == 1..Clients
VARIABLES cursor, owners, waiting, violation
vars == <<cursor,owners,waiting,violation>>
Init == cursor = 0 /\ owners = {} /\ waiting = Ids /\ violation = FALSE
Start(t) ==
    /\ t \in waiting /\ cursor = t - 1
    /\ cursor' = -t /\ owners' = owners \cup {t}
    /\ waiting' = waiting \ {t}
    /\ violation' = (violation \/ (\E j \in waiting : j < t))
Expire(t) ==
    /\ t \in waiting
    /\ cursor' = IF cursor < 0 THEN -t ELSE t
    /\ waiting' = {j \in waiting : j > t}
    /\ UNCHANGED <<owners,violation>>
Release ==
    /\ owners # {} /\ cursor < 0
    /\ cursor' = -cursor /\ owners' = {}
    /\ UNCHANGED <<waiting,violation>>
Progress == Release \/ (\E t \in Ids : Start(t) \/ Expire(t))
Done == owners = {} /\ waiting = {}
Next == Progress \/ (Done /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Progress)
Exclusive == Cardinality(owners) <= 1 /\ (cursor < 0) = (owners # {})
Ordered == ~violation
Frontier == (\A t \in Ids : (t \in waiting) = (t > cursor /\ t > -cursor))
Completes == <>Done
====
