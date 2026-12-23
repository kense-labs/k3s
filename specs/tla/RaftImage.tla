---- MODULE RaftImage ----
EXTENDS Naturals
CONSTANT Changes
VARIABLES live, target, phase, first, second
vars == <<live, target, phase, first, second>>
Init == live = 1 /\ target = 0 /\ phase = "stage" /\ first = 0 /\ second = 0
Commit ==
    /\ live <= Changes /\ phase # "done"
    /\ live' = live + 1 /\ UNCHANGED <<target,phase,first,second>>
Stage ==
    /\ phase = "stage" /\ target' = live /\ phase' = "append"
    /\ UNCHANGED <<live,first,second>>
Append ==
    /\ phase = "append" /\ phase' \in {"retry","accepted"}
    /\ first' = target /\ UNCHANGED <<live,target,second>>
Retry ==
    /\ phase = "retry" /\ second' = target /\ phase' = "done"
    /\ UNCHANGED <<live,target,first>>
Accept ==
    /\ phase = "accepted" /\ second' = first /\ phase' = "done"
    /\ UNCHANGED <<live,target,first>>
Progress == Stage \/ Append \/ Retry \/ Accept
Next == Commit \/ Progress \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Progress)
OneImage == phase = "done" => first = target /\ second = target /\ target > 0
Completes == <>(phase = "done")
====
