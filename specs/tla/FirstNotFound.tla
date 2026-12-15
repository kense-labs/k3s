---- MODULE FirstNotFound ----
EXTENDS Naturals
\* One serialized worker. Stop can arrive at any stage after spawn ACK.
\* Model a cooperative host (no guest-installed handler), not wall-clock time.
CONSTANT Limit
VARIABLES stage, stop, tries, version, bound
vars == <<stage,stop,tries,version,bound>>
Init == /\ stage = "fork" /\ stop = "none" /\ tries = 1
        /\ version = 2 /\ bound = FALSE
MaskedFork == TRUE
DefaultRun == TRUE
Dispatch ==
    /\ stop = "none" /\ stage \in {"fork","exec","run"}
    /\ stop' = CASE stage = "fork" -> IF MaskedFork THEN "pending" ELSE "lost"
                 [] stage = "run" /\ ~DefaultRun -> "lost"
                 [] OTHER -> "delivered"
    /\ UNCHANGED <<stage,tries,version,bound>>
Advance ==
    /\ stage \in {"fork","exec"} /\ stop \in {"none","pending"}
    /\ stage' = IF stage = "fork" THEN "exec" ELSE "run"
    /\ stop' = IF stop = "pending" THEN "delivered" ELSE stop
    /\ UNCHANGED <<tries,version,bound>>
Reap == /\ stop = "delivered" /\ stage # "removed"
        /\ stage' = "removed" /\ UNCHANGED <<stop,tries,version,bound>>
Missing ==
    /\ stage = "removed"
    /\ stage' = IF tries < Limit THEN "fork" ELSE "done"
    /\ tries' = IF tries < Limit THEN tries+1 ELSE tries
    /\ stop' = "none" /\ version' = version /\ bound' = FALSE
Next == Dispatch \/ Advance \/ Reap \/ Missing \/ (stage = "done" /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ WF_vars(Next)
NoLostStop == stop # "lost"
UnboundRetry == ~bound /\ version = 2
Progress == <>(stage = "done")
====
