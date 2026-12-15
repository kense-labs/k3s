-------------------------- MODULE ServiceListener --------------------------
EXTENDS Naturals
CONSTANT Limit
Ports == 1..Limit
UIDs == 1..2
VARIABLES claims, sockets, pending, delivered, used
vars == <<claims, sockets, pending, delivered, used>>
Empty == [p \in Ports |-> 0]
Init == /\ claims = {}
        /\ used = {}
        /\ sockets = Empty
        /\ pending = Empty
        /\ delivered = {}
Owners(p) == {u \in UIDs : <<p,u>> \in claims}
Current(p) == IF Owners(p) = {} THEN 0 ELSE CHOOSE u \in Owners(p) : TRUE
Reserve(u, ps) ==
    /\ u \notin used /\ ps # {}
    /\ \A p \in ps : Owners(p) = {}
    /\ claims' = claims \cup (ps \X {u})
    /\ used' = used \cup {u}
    /\ UNCHANGED <<sockets,pending,delivered>>
Delete(u) ==
    /\ claims' = claims \ (Ports \X {u})
    /\ UNCHANGED <<sockets,pending,delivered,used>>
Sync == /\ sockets' = [p \in Ports |-> Current(p)]
        /\ UNCHANGED <<claims,pending,delivered,used>>
Accept(p) ==
    /\ sockets[p] # 0 /\ pending[p] = 0
    /\ pending' = [pending EXCEPT ![p] = sockets[p]]
    /\ UNCHANGED <<claims,sockets,delivered,used>>
Dispatch(p) ==
    /\ pending[p] # 0
    /\ delivered' = IF pending[p] = Current(p)
                     THEN delivered \cup {<<pending[p],Current(p)>>}
                     ELSE delivered
    /\ pending' = [pending EXCEPT ![p] = 0]
    /\ UNCHANGED <<claims,sockets,used>>
Next == \/ \E u \in UIDs : (\E ps \in SUBSET Ports : Reserve(u,ps)) \/ Delete(u)
        \/ Sync
        \/ \E p \in Ports : Accept(p) \/ Dispatch(p)
Spec == Init /\ [][Next]_vars
Exclusive == \A p \in Ports : \A u,v \in Owners(p) : u = v
SameLifetime == delivered \subseteq {<<u,u>> : u \in UIDs}
============================================================================
