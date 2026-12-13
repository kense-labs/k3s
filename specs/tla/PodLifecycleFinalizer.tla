---- MODULE PodLifecycleFinalizer ----
\* sync: ddc5a0a1f0af
\* Promises:
\*  1. NoDoubleBind: A Pod is bound to at most one Node across its entire lifetime
\*     (workload_ctx::pod_schedule + scheduler_service::schedule_pending_pods CAS).
\*  2. NoOrphanedLiveContainer: Once a Pod row is purged from SQLite, no live Kiri
\*     container remains (kubelet_service::cleanup_terminating_pod + rollback compensation).
\*  3. NoZombieResurrection: A Pod marked Terminating or Purged never transitions back
\*     to Running even if a Kubelet container start races with deletion
\*     (kubelet_service::start_scheduled_pod CAS + rollback).
\*  4. FinalizerRequiredBeforePurge: A Pod is never purged while finalizer
\*     k3s.io/kiri-cleanup is present or its Kiri container is still alive
\*     (workload_ctx::pod_complete_cleanup + pod_can_purge).

EXTENDS Naturals

CONSTANTS Nodes

\* anchor phase: src/domain/workload_ctx.k:95@ddc5a0a1f0af
\* anchor boundNode: src/domain/workload_ctx.k:193@ddc5a0a1f0af
\* anchor bindCount: src/domain/workload_ctx.k:193@ddc5a0a1f0af
\* anchor finalizer: src/domain/workload_ctx.k:114@ddc5a0a1f0af
\* anchor deleted: src/domain/workload_ctx.k:286@ddc5a0a1f0af
\* anchor dbVer: src/domain/workload_ctx.k:95@ddc5a0a1f0af
\* anchor kiriAlive: src/application/kubelet_service.k:78@ddc5a0a1f0af
\* anchor kubeletLoadedVer: src/application/kubelet_service.k:109@ddc5a0a1f0af
\* anchor kubeletPc: model-only — tracks Kubelet split start_scheduled_pod vs CAS commit
VARIABLES phase, boundNode, bindCount, finalizer, deleted, dbVer, kiriAlive, kubeletLoadedVer, kubeletPc

vars == <<phase, boundNode, bindCount, finalizer, deleted, dbVer, kiriAlive, kubeletLoadedVer, kubeletPc>>

Init ==
    /\ phase = "Pending"
    /\ boundNode = "NONE"
    /\ bindCount = 0
    /\ finalizer = TRUE
    /\ deleted = FALSE
    /\ dbVer = 1
    /\ kiriAlive = FALSE
    /\ kubeletLoadedVer = 0
    /\ kubeletPc = "idle"

\* anchor SchedulePod: src/application/scheduler_service.k:14-60@ddc5a0a1f0af
SchedulePod(n) ==
    /\ phase = "Pending" /\ boundNode = "NONE"
    /\ ~deleted
    /\ phase' = "Scheduled"
    /\ boundNode' = n
    /\ bindCount' = bindCount + 1
    /\ dbVer' = dbVer + 1
    /\ UNCHANGED <<finalizer, deleted, kiriAlive, kubeletLoadedVer, kubeletPc>>

\* anchor KubeletStartInKiri: src/application/kubelet_service.k:36-85@ddc5a0a1f0af
\* Non-atomic split: Kubelet reads Scheduled pod and starts container in Kiri BEFORE SQLite CAS!
KubeletStartInKiri ==
    /\ kubeletPc = "idle"
    /\ phase = "Scheduled"
    /\ ~deleted
    /\ ~kiriAlive
    /\ kiriAlive' = TRUE
    /\ kubeletLoadedVer' = dbVer
    /\ kubeletPc' = "kiri_started"
    /\ UNCHANGED <<phase, boundNode, bindCount, finalizer, deleted, dbVer>>

\* anchor KubeletCommitRunning: src/application/kubelet_service.k:109-135@ddc5a0a1f0af
\* SQLite CAS checks version = loaded_version /\ phase = 'Scheduled' /\ deletion_timestamp_ms = 0;
\* on CAS failure, compensates by stopping & removing the Kiri container!
KubeletCommitRunning ==
    /\ kubeletPc = "kiri_started"
    /\ IF dbVer = kubeletLoadedVer /\ phase = "Scheduled" /\ ~deleted
       THEN /\ phase' = "Running"
            /\ dbVer' = dbVer + 1
            /\ kubeletPc' = "idle"
            /\ UNCHANGED kiriAlive
       ELSE /\ kiriAlive' = FALSE
            /\ kubeletPc' = "idle"
            /\ UNCHANGED <<phase, dbVer>>
    /\ UNCHANGED <<boundNode, bindCount, finalizer, deleted, kubeletLoadedVer>>

\* anchor RequestDeletePod: src/application/apiserver_service.k:644-685@ddc5a0a1f0af
RequestDeletePod ==
    /\ ~deleted
    /\ phase \in {"Pending", "Scheduled", "Running"}
    /\ deleted' = TRUE
    /\ phase' = "Terminating"
    /\ dbVer' = dbVer + 1
    /\ UNCHANGED <<boundNode, bindCount, finalizer, kiriAlive, kubeletLoadedVer, kubeletPc>>

\* anchor KubeletStopKiriContainer: src/application/kubelet_service.k:191-205@ddc5a0a1f0af
KubeletStopKiriContainer ==
    /\ phase = "Terminating"
    /\ deleted
    /\ kiriAlive
    /\ kubeletPc = "idle"
    /\ kiriAlive' = FALSE
    /\ UNCHANGED <<phase, boundNode, bindCount, finalizer, deleted, dbVer, kubeletLoadedVer, kubeletPc>>

\* anchor KubeletClearFinalizerAndPurge: src/application/kubelet_service.k:206-225@ddc5a0a1f0af
KubeletClearFinalizerAndPurge ==
    /\ phase = "Terminating"
    /\ deleted
    /\ ~kiriAlive
    /\ kubeletPc = "idle"
    /\ finalizer
    /\ finalizer' = FALSE
    /\ phase' = "Purged"
    /\ dbVer' = dbVer + 1
    /\ UNCHANGED <<boundNode, bindCount, deleted, kiriAlive, kubeletLoadedVer, kubeletPc>>

\* anchor Done: model-only — pod cleanly purged with no live Kiri container
Done ==
    /\ phase = "Purged"
    /\ kubeletPc = "idle"
    /\ UNCHANGED vars

Next ==
    \/ \E n \in Nodes : SchedulePod(n)
    \/ KubeletStartInKiri
    \/ KubeletCommitRunning
    \/ RequestDeletePod
    \/ KubeletStopKiriContainer
    \/ KubeletClearFinalizerAndPurge
    \/ Done

Spec == Init /\ [][Next]_vars

NoDoubleBind == bindCount <= 1 /\ (boundNode /= "NONE" => bindCount = 1)
NoOrphanedLiveContainer == (phase = "Purged") => ~kiriAlive
NoZombieResurrection == deleted => (phase /= "Running")
FinalizerRequiredBeforePurge == (phase = "Purged") => (~finalizer /\ ~kiriAlive /\ deleted)
====
