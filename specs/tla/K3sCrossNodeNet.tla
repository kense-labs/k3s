---- MODULE K3sCrossNodeNet ----
\* Promises:
\*  1. DisjointNodePodCIDRs: Every registered node receives a distinct /24 Pod CIDR slot;
\*     no two nodes ever share the same Pod CIDR subnet
\*     (apiserver_service::allocate_node_pod_cidr).
\*  2. NoCrossNodeIPCollision: Live Pods running across different nodes never share the
\*     same (cidrSlot, hostOctet) IPv4 address.
\*  3. TaintTolerationSafety: No Pod lacking a matching toleration is ever scheduled onto
\*     a node carrying a NoSchedule taint
\*     (scheduler_service::node_matches_pod_constraints).
\*  4. CrossNodeRelayAuthorized: No cross-node data-plane relay (DIAL/LOGS/EXEC) succeeds
\*     without presenting the valid HMAC-derived relay secret
\*     (node_relay::handle_relay_conn ct_eq check).

EXTENDS Naturals, FiniteSets

CONSTANTS Nodes, Slots, Pods, Tokens, ValidRelaySecret

VARIABLES nodeSlot, nodeTainted, podNode, podTolerates, podIpSlot, relayAccepted

vars == <<nodeSlot, nodeTainted, podNode, podTolerates, podIpSlot, relayAccepted>>

Init ==
    /\ nodeSlot = [n \in Nodes |-> 0]
    /\ nodeTainted = [n \in Nodes |-> FALSE]
    /\ podNode = [p \in Pods |-> "NONE"]
    /\ podTolerates = [p \in Pods |-> FALSE]
    /\ podIpSlot = [p \in Pods |-> 0]
    /\ relayAccepted = [t \in Tokens |-> FALSE]

RegisterNode(n, sl) ==
    /\ nodeSlot[n] = 0
    /\ sl \in Slots
    /\ \A other \in Nodes : nodeSlot[other] /= sl
    /\ nodeSlot' = [nodeSlot EXCEPT ![n] = sl]
    /\ UNCHANGED <<nodeTainted, podNode, podTolerates, podIpSlot, relayAccepted>>

ToggleNodeTaint(n) ==
    /\ nodeSlot[n] /= 0
    /\ ~nodeTainted[n]
    /\ \A p \in Pods : podNode[p] /= n
    /\ nodeTainted' = [nodeTainted EXCEPT ![n] = TRUE]
    /\ UNCHANGED <<nodeSlot, podNode, podTolerates, podIpSlot, relayAccepted>>

GrantPodToleration(p) ==
    /\ podNode[p] = "NONE"
    /\ ~podTolerates[p]
    /\ podTolerates' = [podTolerates EXCEPT ![p] = TRUE]
    /\ UNCHANGED <<nodeSlot, nodeTainted, podNode, podIpSlot, relayAccepted>>

SchedulePod(p, n) ==
    /\ podNode[p] = "NONE"
    /\ nodeSlot[n] /= 0
    /\ (~nodeTainted[n] \/ podTolerates[p])
    /\ podNode' = [podNode EXCEPT ![p] = n]
    /\ podIpSlot' = [podIpSlot EXCEPT ![p] = nodeSlot[n]]
    /\ UNCHANGED <<nodeSlot, nodeTainted, podTolerates, relayAccepted>>

RelayDialAttempt(t) ==
    /\ ~relayAccepted[t]
    /\ t = ValidRelaySecret
    /\ relayAccepted' = [relayAccepted EXCEPT ![t] = TRUE]
    /\ UNCHANGED <<nodeSlot, nodeTainted, podNode, podTolerates, podIpSlot>>

Done ==
    /\ \A n \in Nodes : nodeSlot[n] /= 0
    /\ \A p \in Pods : podNode[p] /= "NONE"
    /\ UNCHANGED vars

Next ==
    \/ \E n \in Nodes, sl \in Slots : RegisterNode(n, sl)
    \/ \E n \in Nodes : ToggleNodeTaint(n)
    \/ \E p \in Pods : GrantPodToleration(p)
    \/ \E p \in Pods, n \in Nodes : SchedulePod(p, n)
    \/ \E t \in Tokens : RelayDialAttempt(t)
    \/ Done

Spec == Init /\ [][Next]_vars

DisjointNodePodCIDRs ==
    \A n1, n2 \in Nodes :
        (nodeSlot[n1] /= 0 /\ nodeSlot[n1] = nodeSlot[n2]) => n1 = n2

NoCrossNodeIPCollision ==
    \A p1, p2 \in Pods :
        (podNode[p1] /= "NONE" /\ podNode[p2] /= "NONE" /\ podNode[p1] /= podNode[p2])
            => podIpSlot[p1] /= podIpSlot[p2]

TaintTolerationSafety ==
    \A p \in Pods :
        (podNode[p] /= "NONE" /\ nodeTainted[podNode[p]]) => podTolerates[p]

CrossNodeRelayAuthorized ==
    \A t \in Tokens : relayAccepted[t] => t = ValidRelaySecret
====
