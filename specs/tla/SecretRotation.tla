---- MODULE SecretRotation ----
EXTENDS Naturals
CONSTANT Count
VARIABLES primary, other, stage, rows, target, draft, left, sizes, pending, wrapped
vars == <<primary,other,stage,rows,target,draft,left,sizes,pending,wrapped>>
Ids == 1..Count
Keys == 1..3
\* Fixed payload lengths for this workload. Writes change keys only.
Lengths == [i \in Ids |-> IF i = 1 THEN 8100 ELSE 1800]
\* IDs of authenticated wrapped DEKs published in the same transaction.
Init ==
    /\ wrapped = {1}
    /\ sizes = Lengths /\ pending = sizes
    /\ primary = 1 /\ other = 0 /\ stage = "steady"
    /\ rows = [i \in Ids |-> 1]
    /\ target = 0 /\ draft = rows /\ left = {}
Write(i) ==
    /\ UNCHANGED wrapped
    /\ UNCHANGED <<sizes,pending>>
    /\ target = 0
    /\ rows' = [rows EXCEPT ![i] = primary]
    /\ UNCHANGED <<primary,other,stage,target,draft,left>>
Prepare(k) ==
    /\ wrapped' = {primary,k}
    /\ UNCHANGED <<sizes,pending>>
    /\ target = 0 /\ stage # "rotate"
    /\ k # primary
    /\ other' = k /\ stage' = "prepare"
    /\ UNCHANGED <<primary,rows,target,draft,left>>
Promote(k) ==
    /\ wrapped' = {primary,k}
    /\ UNCHANGED <<sizes,pending>>
    /\ target = 0 /\ stage # "rotate"
    /\ k # primary /\ (other = 0 \/ k = other)
    /\ other' = primary /\ primary' = k /\ stage' = "rotate"
    /\ UNCHANGED <<rows,target,draft,left>>
\* Enabled encryption, one rotation client. A transaction sees a stable row set.
Begin(k) ==
    /\ UNCHANGED wrapped
    /\ pending' = sizes /\ UNCHANGED sizes
    /\ target = 0
    /\ target' = k /\ draft' = rows /\ left' = Ids
    /\ UNCHANGED <<primary,other,stage,rows>>
Rewrite(i) ==
    /\ UNCHANGED wrapped
    /\ pending' = [pending EXCEPT ![i] = sizes[i]]
    /\ UNCHANGED sizes
    /\ i \in left
    /\ draft' = [draft EXCEPT ![i] = target]
    /\ left' = left \ {i}
    /\ UNCHANGED <<primary,other,stage,rows,target>>
Commit ==
    /\ wrapped' = {target}
    /\ sizes' = pending /\ UNCHANGED pending
    /\ target # 0 /\ left = {}
    /\ primary' = target /\ other' = 0 /\ stage' = "steady"
    /\ rows' = draft /\ target' = 0
    /\ UNCHANGED <<draft,left>>
Abort ==
    /\ UNCHANGED wrapped
    /\ UNCHANGED <<sizes,pending>>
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
PayloadLengthsPreserved == sizes = Lengths
WrappedKeys == wrapped = IF other = 0 THEN {primary} ELSE {primary,other}
====
