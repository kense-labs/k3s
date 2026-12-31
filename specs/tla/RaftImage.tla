---- MODULE RaftImage ----
EXTENDS Naturals
CONSTANT Changes
VARIABLES live, target, phase, first, second, published
vars == <<live, target, phase, first, second, published>>
Init == live = 1 /\ target = 0 /\ phase = "stage" /\ first = 0 /\ second = 0 /\ published = "none"
Commit ==
    /\ live <= Changes /\ phase # "done"
    /\ live' = live + 1 /\ UNCHANGED <<target,phase,first,second,published>>
Stage ==
    /\ phase = "stage" /\ target' = live /\ phase' = "append"
    /\ UNCHANGED <<live,first,second,published>>
Append ==
    /\ phase = "append" /\ phase' \in {"retry","accepted"}
    /\ first' = target /\ UNCHANGED <<live,target,second,published>>
Retry ==
    /\ phase = "retry" /\ second' = target /\ phase' = "done" /\ published' = "both"
    /\ UNCHANGED <<live,target,first>>
Accept ==
    /\ phase \in {"accepted", "rejected"} /\ second' = first /\ phase' = "done" /\ published' = "both"
    /\ UNCHANGED <<live,target,first>>
\* A follower accepted "first". A phase-one retry carries a different
\* image, but the original digest. Rejection must preserve the old stage
\* even if a later valid retransmission would otherwise hide the damage.
Reject ==
    /\ phase \in {"accepted", "rejected"} /\ phase' = "rejected"
    /\ \E incoming \in 1..(Changes+1) :
          /\ incoming # target
          /\ first' = first
    /\ UNCHANGED <<live,target,second,published>>
\* A storage error can leave just the baseline installed. No ack is
\* allowed. The same stage must remain usable for a later successful retry.
PublishFailure ==
    /\ phase \in {"accepted", "rejected", "retry"}
    /\ published' \in {"none", "baseOnly"}
    /\ second' = second
    /\ UNCHANGED <<live,target,phase,first>>
PublicationSafe == second # 0 => published = "both"
StageIntact == phase = "rejected" => first = target
Progress == Stage \/ Append \/ Retry \/ Accept
Next == Commit \/ Reject \/ PublishFailure \/ Progress \/ (phase = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Progress)
OneImage == phase = "done" => first = target /\ second = target /\ target > 0
Completes == <>(phase = "done")
====
