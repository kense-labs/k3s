-------------------------- MODULE HostPortPublication -------------------------
EXTENDS Naturals
VARIABLES generation, phase, sent, route, lossUsed
vars == <<generation, phase, sent, route, lossUsed>>
Init == /\ generation = 1 /\ phase = "Starting" /\ sent = {}
        /\ route = 0 /\ lossUsed = FALSE

Commit == /\ phase = "Starting"
          /\ phase' = "Running"
          /\ UNCHANGED <<generation, sent, route, lossUsed>>

Send == /\ phase = "Running"
        /\ generation \notin sent
        /\ sent' = sent \cup {generation}
        /\ UNCHANGED <<generation, phase, route, lossUsed>>

Deliver(g) == /\ g \in sent
              /\ g = generation
              /\ route' = g
              /\ UNCHANGED <<generation, phase, sent, lossUsed>>

Lose == /\ generation \in sent /\ route = 0 /\ ~lossUsed
        /\ sent' = sent \ {generation} /\ lossUsed' = TRUE
        /\ UNCHANGED <<generation, phase, route>>

Replace == /\ generation = 1
           /\ generation' = 2 /\ phase' = "Starting"
           /\ route' = 0
           /\ UNCHANGED <<sent, lossUsed>>

Forward == Commit \/ Send \/ Deliver(generation)
Next == Forward \/ Lose \/ Replace \/ (\E g \in {1,2}: Deliver(g))
Spec == Init /\ [][Next]_vars /\ WF_vars(Forward)
Committed == route = 0 \/ phase = "Running"
Current == route = 0 \/ route = generation
Recovers == <>[](route = generation)
=============================================================================
