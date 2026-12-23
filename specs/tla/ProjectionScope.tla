-------------------------- MODULE ProjectionScope --------------------------
EXTENDS Naturals
CONSTANT Slots
VARIABLES mounted, slot, external, assignment, request, signing, output
vars == <<mounted, slot, external, assignment, request, signing, output>>

Init == /\ mounted \in BOOLEAN /\ slot \in 1..Slots
        /\ external \in BOOLEAN /\ assignment \in BOOLEAN
        /\ request \in 1..Slots /\ signing \in BOOLEAN
        /\ output = "none"
\* The caller can select only the volume/path pair, never an audience.
Resolve == /\ output = "none"
           /\ output' = IF assignment /\ mounted /\ request = slot
                        THEN IF external THEN IF signing THEN "oidc" ELSE "denied"
                             ELSE "api"
                        ELSE "denied"
           /\ UNCHANGED <<mounted,slot,external,assignment,request,signing>>
Retry == /\ output # "none" /\ output' = "none"
         /\ request' \in 1..Slots /\ assignment' \in BOOLEAN /\ signing' \in BOOLEAN
         /\ UNCHANGED <<mounted,slot,external>>
Next == Resolve \/ Retry
Scoped == output \in {"api","oidc"} => assignment /\ mounted /\ request = slot
NoFallback == external => output # "api"
Signer == output = "oidc" => external /\ signing
Available == assignment /\ mounted /\ request = slot /\ (~external \/ signing) => output # "denied"
=============================================================================
