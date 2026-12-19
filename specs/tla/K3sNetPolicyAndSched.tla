---- MODULE K3sNetPolicyAndSched ----
\* Promises:
\*  1. CidrExceptIsolation: Any packet whose IP falls inside an ipBlock.except CIDR
\*     is strictly denied even when inside the parent CIDR (enterprise_ctx::netpol_peer_allows).
\*  2. EgressDefaultDeny: When a Pod is isolated by an Egress NetworkPolicy, traffic to
\*     non-whitelisted destinations is strictly denied (enterprise_ctx::netpol_eval_spec).
\*  3. NoResourceOversubscription: Total CPU/Memory requests of scheduled Pods on any node
\*     never exceed allocatable capacity (scheduler_service::pod_fits_resources).
\*  4. PdbMinAvailablePreserved: Voluntary eviction via /eviction never drops healthy Pods
\*     below MinAvailable (enterprise_service::pdb_allows_eviction).

EXTENDS Naturals, FiniteSets

CONSTANTS Nodes, Pods, NodeCap, MinAvail

VARIABLES podNode, usedCap, healthy, pktAllowed, pktInExcept, egressIsolated, pktWhitelisted

vars == <<podNode, usedCap, healthy, pktAllowed, pktInExcept, egressIsolated, pktWhitelisted>>

Init ==
    /\ podNode = [p \in Pods |-> "NONE"]
    /\ usedCap = [n \in Nodes |-> 0]
    /\ healthy = MinAvail + 1
    /\ pktAllowed = FALSE
    /\ pktInExcept = FALSE
    /\ egressIsolated = TRUE
    /\ pktWhitelisted = FALSE

\* Schedule a pending Pod requesting 1 unit of CPU/Memory onto a node with capacity.
SchedulePod(p, n) ==
    /\ podNode[p] = "NONE"
    /\ usedCap[n] + 1 <= NodeCap
    /\ podNode' = [podNode EXCEPT ![p] = n]
    /\ usedCap' = [usedCap EXCEPT ![n] = usedCap[n] + 1]
    /\ UNCHANGED <<healthy, pktAllowed, pktInExcept, egressIsolated, pktWhitelisted>>

\* Voluntary PDB-guarded eviction of a healthy Pod.
EvictPod ==
    /\ healthy > MinAvail
    /\ healthy' = healthy - 1
    /\ UNCHANGED <<podNode, usedCap, pktAllowed, pktInExcept, egressIsolated, pktWhitelisted>>

\* Evaluate an IP packet against NetworkPolicy ipBlock CIDR + except + Egress allowlist.
EvalPacket(inCidr, inExc, wl) ==
    /\ pktInExcept' = inExc
    /\ pktWhitelisted' = wl
    /\ pktAllowed' = (inCidr /\ ~inExc /\ (~egressIsolated \/ wl))
    /\ UNCHANGED <<podNode, usedCap, healthy, egressIsolated>>

Done ==
    /\ (\A p \in Pods : podNode[p] /= "NONE" \/ (\A n \in Nodes : usedCap[n] = NodeCap))
    /\ healthy = MinAvail
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Pods, n \in Nodes : SchedulePod(p, n)
    \/ EvictPod
    \/ \E ic \in BOOLEAN, ie \in BOOLEAN, wl \in BOOLEAN : EvalPacket(ic, ie, wl)
    \/ Done

Spec == Init /\ [][Next]_vars

CidrExceptIsolation ==
    pktInExcept => ~pktAllowed

EgressDefaultDeny ==
    (egressIsolated /\ ~pktWhitelisted) => ~pktAllowed

NoResourceOversubscription ==
    \A n \in Nodes : usedCap[n] <= NodeCap

PdbMinAvailablePreserved ==
    healthy >= MinAvail
====
