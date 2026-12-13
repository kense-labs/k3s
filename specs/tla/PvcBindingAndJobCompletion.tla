---- MODULE PvcBindingAndJobCompletion ----
\* sync: ddc5a0a1f0af
\* Promises:
\*  1. PvcBoundAtMostOnce: Local-Path PVC provisioning binds each PersistentVolumeClaim
\*     to at most one distinct host volume 1-to-1, and never binds two claims to the
\*     same volume (enterprise_ctx::pvc_bind + controller_service::reconcile_pvcs).
\*  2. JobActiveWithinParallelism: Batch Job active pods never exceed spec.parallelism
\*     (enterprise_ctx::job_reconcile_evaluate + controller_service::reconcile_jobs).
\*  3. JobTerminalConvergence: A Batch Job reaches Complete iff succeeded >= completions
\*     and reaches Failed iff failed > backoffLimit, spawning zero new pods once terminal
\*     (enterprise_ctx::job_reconcile_evaluate).

EXTENDS Naturals

CONSTANTS Claims, Volumes, MaxCompletions, Parallelism, BackoffLimit

\* anchor pvcPhase: src/domain/enterprise_ctx.k:307@ddc5a0a1f0af
\* anchor pvcVol: src/domain/enterprise_ctx.k:320@ddc5a0a1f0af
\* anchor volOwner: src/application/controller_service.k:379@ddc5a0a1f0af
\* anchor jobActive: src/domain/enterprise_ctx.k:171@ddc5a0a1f0af
\* anchor jobSucceeded: src/domain/enterprise_ctx.k:171@ddc5a0a1f0af
\* anchor jobFailed: src/domain/enterprise_ctx.k:171@ddc5a0a1f0af
\* anchor jobStatus: src/domain/enterprise_ctx.k:223@ddc5a0a1f0af
VARIABLES pvcPhase, pvcVol, volOwner, jobActive, jobSucceeded, jobFailed, jobStatus

vars == <<pvcPhase, pvcVol, volOwner, jobActive, jobSucceeded, jobFailed, jobStatus>>

Init ==
    /\ pvcPhase = [c \in Claims |-> "Pending"]
    /\ pvcVol = [c \in Claims |-> "NONE"]
    /\ volOwner = [v \in Volumes |-> "NONE"]
    /\ jobActive = 0
    /\ jobSucceeded = 0
    /\ jobFailed = 0
    /\ jobStatus = "Active"

\* anchor BindPvc: src/application/controller_service.k:363-388@ddc5a0a1f0af
BindPvc(c, v) ==
    /\ pvcPhase[c] = "Pending"
    /\ volOwner[v] = "NONE"
    /\ pvcPhase' = [pvcPhase EXCEPT ![c] = "Bound"]
    /\ pvcVol' = [pvcVol EXCEPT ![c] = v]
    /\ volOwner' = [volOwner EXCEPT ![v] = c]
    /\ UNCHANGED <<jobActive, jobSucceeded, jobFailed, jobStatus>>

\* anchor JobSpawnPod: src/domain/enterprise_ctx.k:223-248@ddc5a0a1f0af
JobSpawnPod ==
    /\ jobStatus = "Active"
    /\ jobActive < Parallelism
    /\ jobActive + jobSucceeded < MaxCompletions
    /\ jobFailed <= BackoffLimit
    /\ jobActive' = jobActive + 1
    /\ UNCHANGED <<pvcPhase, pvcVol, volOwner, jobSucceeded, jobFailed, jobStatus>>

\* anchor JobPodSucceed: src/application/controller_service.k:278-323@ddc5a0a1f0af
JobPodSucceed ==
    /\ jobActive > 0
    /\ jobStatus = "Active"
    /\ jobActive' = jobActive - 1
    /\ jobSucceeded' = jobSucceeded + 1
    /\ jobStatus' = IF jobSucceeded + 1 >= MaxCompletions THEN "Complete" ELSE "Active"
    /\ UNCHANGED <<pvcPhase, pvcVol, volOwner, jobFailed>>

\* anchor JobPodFail: src/application/controller_service.k:278-323@ddc5a0a1f0af
JobPodFail ==
    /\ jobActive > 0
    /\ jobStatus = "Active"
    /\ jobActive' = jobActive - 1
    /\ jobFailed' = jobFailed + 1
    /\ jobStatus' = IF jobFailed + 1 > BackoffLimit THEN "Failed" ELSE "Active"
    /\ UNCHANGED <<pvcPhase, pvcVol, volOwner, jobSucceeded>>

\* anchor DrainInFlightJobPod: model-only — drains remaining active pods after Job enters terminal state
DrainInFlightJobPod ==
    /\ jobActive > 0
    /\ jobStatus \in {"Complete", "Failed"}
    /\ jobActive' = jobActive - 1
    /\ UNCHANGED <<pvcPhase, pvcVol, volOwner, jobSucceeded, jobFailed, jobStatus>>

\* anchor Done: model-only — all PVCs bound 1-to-1 and Batch Job reached terminal Complete or Failed
Done ==
    /\ \A c \in Claims : pvcPhase[c] = "Bound"
    /\ jobStatus \in {"Complete", "Failed"}
    /\ jobActive = 0
    /\ UNCHANGED vars

Next ==
    \/ \E c \in Claims, v \in Volumes : BindPvc(c, v)
    \/ JobSpawnPod
    \/ JobPodSucceed
    \/ JobPodFail
    \/ DrainInFlightJobPod
    \/ Done

Spec == Init /\ [][Next]_vars

PvcBoundAtMostOnce ==
    \A c1, c2 \in Claims : (c1 /= c2 /\ pvcVol[c1] /= "NONE") => (pvcVol[c1] /= pvcVol[c2])
JobActiveWithinParallelism == jobActive <= Parallelism
JobTerminalConvergence ==
    /\ (jobStatus = "Complete" => jobSucceeded >= MaxCompletions)
    /\ (jobStatus = "Failed" => jobFailed > BackoffLimit)
====
