------------------------ MODULE DaemonPlacement ------------------------
EXTENDS Naturals
CONSTANT Nodes
VARIABLES live, version, cached, active, failed
vars == <<live,version,cached,active,failed>>
Init == /\ live = TRUE /\ version = 1 /\ cached = 1
        /\ active = [i \in 1..Nodes |-> 0] /\ failed = FALSE
Observe == /\ live /\ cached' = version
           /\ UNCHANGED <<live,version,active,failed>>
Roll == /\ live /\ version = 1 /\ version' = 2
        /\ UNCHANGED <<live,cached,active,failed>>
Place(i) == /\ live /\ version = cached /\ active[i] = 0
            /\ active' = [active EXCEPT ![i] = @ + 1]
            /\ UNCHANGED <<live,version,cached,failed>>
Delete == /\ live /\ live' = FALSE
          /\ active' = [i \in 1..Nodes |-> 0]
          /\ UNCHANGED <<version,cached,failed>>
Abort == /\ live /\ failed' = TRUE
         /\ UNCHANGED <<live,version,cached,active>>
Done == /\ ~live /\ UNCHANGED vars
Next == Observe \/ Roll \/ (\E i \in 1..Nodes : Place(i)) \/ Delete \/ Abort \/ Done
NoOrphans == ~live => \A i \in 1..Nodes : active[i] = 0
Unique == \A i \in 1..Nodes : active[i] <= 1
NoStale == [][(cached # version /\ live /\ live') => active' = active]_vars
Rollback == [][(~failed /\ failed') => live' = live /\ active' = active]_vars
=============================================================================
