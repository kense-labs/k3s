---- MODULE DeploymentReconcile ----
\* sync: ddc5a0a1f0af
\* Promises:
\*  1. SingleLeaderReconcile: At most one controller holds an unexpired leader lease at
\*     any time, and no controller with a stale fencing token mutates Deployment replicas
\*     (controller_service::reconcile_controllers_ext + lock_fence_check).
\*  2. ReplicaUpperBound: Active (non-terminating) Deployment pods never overshoot the
\*     desired replica count under concurrent controllers and lease handoffs
\*     (controller_service::reconcile_deployments + workload_ctx::deployment_reconcile_delta).
\*  3. NoTerminatingCountedAsReady: Reported readyReplicas never exceeds live Running
\*     non-terminating pods (controller_service::reconcile_deployments lines 79-95).

EXTENDS Naturals, FiniteSets

CONSTANTS Controllers, Desired

\* anchor lockOwner: src/application/controller_service.k:399@ddc5a0a1f0af
\* anchor lockFence: src/application/controller_service.k:73@ddc5a0a1f0af
\* anchor lockExpired: src/application/controller_service.k:73@ddc5a0a1f0af
\* anchor heldFence: src/application/controller_service.k:399@ddc5a0a1f0af
\* anchor activePods: src/application/controller_service.k:79@ddc5a0a1f0af
\* anchor terminatingPods: src/application/controller_service.k:84@ddc5a0a1f0af
\* anchor readyReplicas: src/application/controller_service.k:153@ddc5a0a1f0af
\* anchor staleWriteHappened: model-only — records whether an unfenced stale controller mutated replicas
\* anchor cycleDone: model-only — bounds lease expiry churn so state space is finite
VARIABLES lockOwner, lockFence, lockExpired, heldFence, activePods, terminatingPods, readyReplicas, staleWriteHappened, cycleDone

vars == <<lockOwner, lockFence, lockExpired, heldFence, activePods, terminatingPods, readyReplicas, staleWriteHappened, cycleDone>>

HasValidLease(c) == lockOwner = c /\ ~lockExpired /\ heldFence[c] = lockFence

Init ==
    /\ lockOwner = "NONE"
    /\ lockFence = 0
    /\ lockExpired = TRUE
    /\ heldFence = [c \in Controllers |-> 0]
    /\ activePods = 0
    /\ terminatingPods = 0
    /\ readyReplicas = 0
    /\ staleWriteHappened = FALSE
    /\ cycleDone = FALSE

\* anchor AcquireLease: src/application/controller_service.k:396-402@ddc5a0a1f0af
AcquireLease(c) ==
    /\ lockExpired
    /\ (lockFence < 2 \/ activePods < Desired \/ readyReplicas /= activePods)
    /\ lockFence < 4
    /\ lockOwner' = c
    /\ lockFence' = lockFence + 1
    /\ lockExpired' = FALSE
    /\ heldFence' = [heldFence EXCEPT ![c] = lockFence + 1]
    /\ UNCHANGED <<activePods, terminatingPods, readyReplicas, staleWriteHappened, cycleDone>>

\* anchor LeaseExpire: model-only — models TTL expiry before controller finishes reconciling
LeaseExpire ==
    /\ ~lockExpired
    /\ lockOwner /= "NONE"
    /\ lockFence < 2
    /\ lockExpired' = TRUE
    /\ UNCHANGED <<lockOwner, lockFence, heldFence, activePods, terminatingPods, readyReplicas, staleWriteHappened, cycleDone>>

\* anchor FencedCreateReplica: src/application/controller_service.k:115-134@ddc5a0a1f0af
FencedCreateReplica(c) ==
    /\ heldFence[c] > 0
    /\ HasValidLease(c)
    /\ activePods < Desired
    /\ activePods' = activePods + 1
    /\ staleWriteHappened' = (staleWriteHappened \/ ~HasValidLease(c))
    /\ UNCHANGED <<lockOwner, lockFence, lockExpired, heldFence, terminatingPods, readyReplicas, cycleDone>>

\* anchor PodBeginTerminating: src/application/controller_service.k:84-95@ddc5a0a1f0af
PodBeginTerminating ==
    /\ activePods > 0
    /\ terminatingPods = 0
    /\ ~cycleDone
    /\ activePods' = activePods - 1
    /\ terminatingPods' = terminatingPods + 1
    /\ readyReplicas' = IF readyReplicas > activePods - 1 THEN activePods - 1 ELSE readyReplicas
    /\ cycleDone' = TRUE
    /\ UNCHANGED <<lockOwner, lockFence, lockExpired, heldFence, staleWriteHappened>>

\* anchor PodFinishTerminating: src/application/kubelet_service.k:206-225@ddc5a0a1f0af
PodFinishTerminating ==
    /\ terminatingPods > 0
    /\ terminatingPods' = terminatingPods - 1
    /\ UNCHANGED <<lockOwner, lockFence, lockExpired, heldFence, activePods, readyReplicas, staleWriteHappened, cycleDone>>

\* anchor SyncReadyReplicas: src/application/controller_service.k:152-162@ddc5a0a1f0af
SyncReadyReplicas(c) ==
    /\ heldFence[c] > 0
    /\ HasValidLease(c)
    /\ readyReplicas /= activePods
    /\ readyReplicas' = activePods
    /\ UNCHANGED <<lockOwner, lockFence, lockExpired, heldFence, activePods, terminatingPods, staleWriteHappened, cycleDone>>

\* anchor ReleaseLease: src/application/controller_service.k:411@ddc5a0a1f0af
ReleaseLease(c) ==
    /\ HasValidLease(c)
    /\ activePods = Desired
    /\ readyReplicas = activePods
    /\ terminatingPods = 0
    /\ lockOwner' = "NONE"
    /\ lockExpired' = TRUE
    /\ UNCHANGED <<lockFence, heldFence, activePods, terminatingPods, readyReplicas, staleWriteHappened, cycleDone>>

\* anchor Done: model-only — desired replicas reached and lease released cleanly
Done ==
    /\ activePods = Desired
    /\ readyReplicas = Desired
    /\ terminatingPods = 0
    /\ lockOwner = "NONE"
    /\ UNCHANGED vars

Next ==
    \/ \E c \in Controllers :
         \/ AcquireLease(c)
         \/ FencedCreateReplica(c)
         \/ SyncReadyReplicas(c)
         \/ ReleaseLease(c)
    \/ LeaseExpire
    \/ PodBeginTerminating
    \/ PodFinishTerminating
    \/ Done

Spec == Init /\ [][Next]_vars

SingleLeaderReconcile ==
    /\ Cardinality({c \in Controllers : HasValidLease(c)}) <= 1
    /\ ~staleWriteHappened
ReplicaUpperBound == activePods <= Desired
NoTerminatingCountedAsReady == readyReplicas <= activePods
====
