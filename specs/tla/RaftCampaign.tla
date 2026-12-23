---- MODULE RaftCampaign ----
EXTENDS Naturals
\* One server observes a majority after an arbitrary network delay. A new
\* heartbeat, vote or membership update invalidates the captured ballot.
CONSTANT Changes
VARIABLES phase, stamp, observed, locked, stale, granted, persisted
vars == <<phase, stamp, observed, locked, stale, granted, persisted>>
Init ==
    /\ phase = "preVote" /\ stamp = 0 /\ observed = 0
    /\ locked = FALSE /\ stale = FALSE /\ granted = FALSE /\ persisted = FALSE
Refresh ==
    /\ ~locked /\ stamp < Changes /\ phase # "done"
    /\ stamp' = stamp + 1
    /\ UNCHANGED <<phase,observed,locked,stale,granted,persisted>>
Check ==
    /\ phase # "done" /\ ~locked
    /\ LET valid == observed = stamp
       IN /\ locked' = valid /\ phase' = IF valid THEN phase ELSE "done"
    /\ UNCHANGED <<stamp,observed,stale,granted,persisted>>
Publish(ok) ==
    /\ locked
    /\ persisted' = ok /\ granted' = ok
    /\ stale' = (ok /\ observed # stamp)
    /\ phase' = IF ok /\ phase = "preVote" THEN "vote" ELSE "done"
    /\ locked' = FALSE
    /\ UNCHANGED <<stamp,observed>>
Finish == phase = "done" /\ UNCHANGED vars
Progress == Check \/ \E ok \in BOOLEAN : Publish(ok)
Next == Refresh \/ Progress \/ Finish
Spec == Init /\ [][Next]_vars /\ WF_vars(Progress)
CurrentBallot == ~stale
DurableGrant == granted => persisted
Settles == <>(phase = "done")
====
