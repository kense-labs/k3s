---- MODULE JobRetirement ----
EXTENDS Naturals
CONSTANT Slots
\* Two Job UIDs share a name. Slot 1 has a user finalizer that the Job
\* controller must never remove. No unrelated owner releases it in this model.
Kids == (1..2) \X (1..Slots)
Held == {p \in Kids : p[2] = 1}
VARIABLES owner, view, pods, deleting, tracker, holds, retired, wrongDelete
vars == <<owner, view, pods, deleting, tracker, holds, retired, wrongDelete>>
Init ==
    /\ owner = 1 /\ view = 1 /\ pods = {} /\ deleting = {}
    /\ tracker = {} /\ holds = {} /\ retired = {} /\ wrongDelete = FALSE
Refresh ==
    /\ owner # 0 /\ view' = owner
    /\ UNCHANGED <<owner,pods,deleting,tracker,holds,retired,wrongDelete>>
Recreate ==
    /\ owner = 0 /\ retired = {1} /\ owner' = 2
    /\ UNCHANGED <<view,pods,deleting,tracker,holds,retired,wrongDelete>>
Spawn ==
    /\ view = owner
    /\ \E p \in Kids \ pods :
        /\ p[1] = view /\ pods' = pods \cup {p}
        /\ tracker' = tracker \cup {p} /\ holds' = holds \cup ({p} \cap Held)
    /\ UNCHANGED <<owner,view,deleting,retired,wrongDelete>>
Cancel ==
    /\ \E p \in pods : deleting' = deleting \cup {p}
    /\ UNCHANGED <<owner,view,pods,tracker,holds,retired,wrongDelete>>
Owned == {p \in pods : p[1] = owner}
\* The single SQLite writer publishes all marks together, including
\* releases on already terminating children. A failed mark or DELETE rolls back.
Remove ==
    /\ owner # 0 /\ owner = view
    /\ owner' = 0 /\ retired' = retired \cup {owner}
    /\ wrongDelete' = (owner # view)
    /\ deleting' = deleting \cup Owned
    /\ tracker' = tracker \ Owned
    /\ holds' = holds
    /\ UNCHANGED <<view,pods>>
Abort ==
    /\ owner # 0 /\ Owned # {}
    /\ \E partial \in SUBSET Owned : tracker' = tracker
    /\ UNCHANGED <<owner,view,pods,deleting,holds,retired,wrongDelete>>
Purge ==
    /\ (deleting \ (tracker \cup holds)) # {}
    /\ pods' = pods \ (deleting \ (tracker \cup holds))
    /\ deleting' = deleting \cap pods'
    /\ UNCHANGED <<owner,view,tracker,holds,retired,wrongDelete>>
Next == Refresh \/ Recreate \/ Spawn \/ Cancel \/ Remove \/ Abort \/ Purge
        \/ (owner = 0 /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Purge)
CorrectOwner == ~wrongDelete
NoLiveOrphan == \A p \in pods : p[1] \in retired => p \in deleting
Tracking == tracker = {p \in pods : p[1] \notin retired}
UserHolds == holds = (pods \cap Held)
Drains == \A p \in Kids \ Held : (p[1] \in retired) ~> (p \notin pods)
====
