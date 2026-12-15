---- MODULE SecretRotation ----
EXTENDS Naturals
CONSTANT Count
VARIABLES primary, other, stage, rows, target, draft, left
vars == <<primary,other,stage,rows,target,draft,left>>
Ids == 1..Count
Keys == 1..3
Init ==
    /\ primary = 1 /\ other = 0 /\ stage = "steady"
    /\ rows = [i \in Ids |-> 1]
    /\ target = 0 /\ draft = rows /\ left = {}
Write(i) ==
    /\ target = 0
    /\ rows' = [rows EXCEPT ![i] = primary]
    /\ UNCHANGED <<primary,other,stage,target,draft,left>>
Prepare(k) ==
    /\ target = 0 /\ stage # "rotate"
    /\ k # primary
    /\ other' = k /\ stage' = "prepare"
    /\ UNCHANGED <<primary,rows,target,draft,left>>
Promote(k) ==
    /\ target = 0 /\ stage # "rotate"
    /\ k # primary /\ (other = 0 \/ k = other)
    /\ other' = primary /\ primary' = k /\ stage' = "rotate"
    /\ UNCHANGED <<rows,target,draft,left>>
\* Enabled encryption, one rotation client. A transaction sees a stable row set.
Begin(k) ==
    /\ target = 0
    /\ target' = k /\ draft' = rows /\ left' = Ids
    /\ UNCHANGED <<primary,other,stage,rows>>
Rewrite(i) ==
    /\ i \in left
    /\ draft' = [draft EXCEPT ![i] = target]
    /\ left' = left \ {i}
    /\ UNCHANGED <<primary,other,stage,rows,target>>
Commit ==
    /\ target # 0 /\ left = {}
    /\ primary' = target /\ other' = 0 /\ stage' = "steady"
    /\ rows' = draft /\ target' = 0
    /\ UNCHANGED <<draft,left>>
Abort ==
    /\ target # 0
    /\ target' = 0 /\ left' = {}
    /\ rows' = rows
    /\ UNCHANGED <<primary,other,stage,draft>>
Next ==
    \/ \E i \in Ids : Write(i) \/ Rewrite(i)
    \/ \E k \in Keys : Prepare(k) \/ Promote(k) \/ Begin(k)
    \/ Commit \/ Abort
Spec == Init /\ [][Next]_vars
Readable == \A i \in Ids : rows[i] = primary \/ (stage = "rotate" /\ rows[i] = other)
Complete == stage = "steady" => (other = 0 /\ \A i \in Ids : rows[i] = primary)
====
