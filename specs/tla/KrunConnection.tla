---- MODULE KrunConnection ----
EXTENDS Naturals
CONSTANT Limit
Peers == {"krun", "foreign", "duplicate", "offline"}
VARIABLES endpoint, peer, phase, epoch, checked, delivered
vars == <<endpoint,peer,phase,epoch,checked,delivered>>
Init == /\ endpoint \in Peers /\ peer = "offline" /\ phase = "idle"
        /\ epoch = 0 /\ checked = 0 /\ delivered = {}
Replace == /\ endpoint' \in Peers
           /\ UNCHANGED <<peer,phase,epoch,checked,delivered>>
Connect == /\ phase = "idle" /\ epoch < Limit
           /\ epoch' = epoch+1 /\ peer' = endpoint
           /\ phase' = "probe"
           /\ UNCHANGED <<endpoint,checked,delivered>>
Probe == /\ phase = "probe"
         /\ IF peer = "krun"
            THEN /\ checked' = epoch /\ phase' = "ready"
            ELSE /\ UNCHANGED checked /\ phase' = "idle"
         /\ UNCHANGED <<endpoint,peer,epoch,delivered>>
Send == /\ phase = "ready"
        /\ delivered' = delivered \cup {peer}
        /\ phase' = "idle"
        /\ UNCHANGED <<endpoint,peer,epoch,checked>>
Next == Replace \/ Connect \/ Probe \/ Send
Spec == Init /\ [][Next]_vars
OnlyKrun == delivered \subseteq {"krun"}
FreshProbe == phase = "ready" => checked = epoch
====
