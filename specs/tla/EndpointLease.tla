---- MODULE EndpointLease ----
EXTENDS Naturals
\* A single Pod remains bound to generation 1. A replacement node may
\* reuse the name, while a proxy still holds the old endpoint inventory.
CONSTANT Limit
VARIABLES generation, ready, valid, listed, badPublish, badDial
vars == <<generation,ready,valid,listed,badPublish,badDial>>
Init == /\ generation = 1 /\ ready = TRUE /\ valid = TRUE
        /\ listed = FALSE /\ badPublish = FALSE /\ badDial = FALSE
Live == generation = 1 /\ ready /\ valid
Change ==
    /\ generation' \in generation..Limit
    /\ ready' \in BOOLEAN /\ valid' \in BOOLEAN
    /\ UNCHANGED <<listed,badPublish,badDial>>
Publish ==
    /\ listed' = (generation = 1 /\ ready /\ valid)
    /\ badPublish' = (listed' # Live)
    /\ UNCHANGED <<generation,ready,valid,badDial>>
Dial ==
    /\ listed
    /\ generation = 1
    /\ ready
    /\ valid
    /\ badDial' = ~Live
    /\ UNCHANGED <<generation,ready,valid,listed,badPublish>>
Next == Change \/ Publish \/ Dial
Spec == Init /\ [][Next]_vars
ExactSnapshot == ~badPublish
NoStaleDial == ~badDial
====
