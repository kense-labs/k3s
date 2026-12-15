---- MODULE PvcReclaim ----
EXTENDS Naturals, FiniteSets
\* Repeated generations of one namespace/name. A generation represents its
\* UID-derived directory. Deletion and queue insertion share a DB commit.
CONSTANT Limit
VARIABLES generation, claim, mounted, queued, dirs
vars == <<generation,claim,mounted,queued,dirs>>
Init == /\ generation = 1 /\ claim = 1 /\ mounted = 0
        /\ dirs = {1} /\ queued = {}
Mount == /\ claim # 0 /\ mounted = 0
         /\ mounted' = claim /\ UNCHANGED <<generation,claim,dirs,queued>>
Finalize == /\ mounted # 0 /\ mounted' = 0
            /\ UNCHANGED <<generation,claim,dirs,queued>>
Retire ==
    /\ claim # 0 /\ claim' = 0
    /\ queued' = queued \cup {claim}
    /\ UNCHANGED <<generation,mounted,dirs>>
Delete == mounted = 0 /\ Retire
NamespaceDelete == Retire
Recreate ==
    /\ claim = 0 /\ mounted = 0 /\ generation < Limit
    /\ generation' = generation+1 /\ claim' = generation+1
    /\ dirs' = dirs \cup {generation+1}
    /\ UNCHANGED <<mounted,queued>>
Remove(i) ==
    /\ i \in queued /\ mounted = 0
    /\ dirs' = dirs \ {i}
    /\ UNCHANGED <<generation,claim,mounted,queued>>
Ack(i) ==
    /\ i \in queued /\ i \notin dirs
    /\ queued' = queued \ {i}
    /\ UNCHANGED <<generation,claim,mounted,dirs>>
Next == Mount \/ Finalize \/ Delete \/ NamespaceDelete \/ Recreate
        \/ (\E i \in queued : Remove(i) \/ Ack(i)) \/ UNCHANGED vars
Spec == Init /\ [][Next]_vars
KeepMounted == mounted # 0 => mounted \in dirs
KeepReplacement == claim # 0 => claim \in dirs
NoLostWork == dirs \subseteq (queued \cup {claim})
====
