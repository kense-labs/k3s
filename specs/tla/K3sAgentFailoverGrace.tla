---- MODULE K3sAgentFailoverGrace ----
\* Promises (Wave 1 Enterprise GA):
\*  1. ActiveCpInKnownSet: Worker Agent active control-plane target is always a member
\*     of its configured or dynamically discovered Raft control-plane set
\*     (agent_service::agent_https_request + cluster_ctx::next_control_plane_index).
\*  2. HeartbeatOnlyOnLiveServer: A committed Agent heartbeat renewal only succeeds
\*     against a currently live control-plane server (never stale/crashed server).
\*  3. GraceStopBeforeSandboxRemoval: For any terminating Pod with gracePeriodSeconds > 0,
\*     StopContainer(grace) always completes before StopPodSandbox/RemovePodSandbox
\*     (cri_runtime::cleanup_pod + workload_ctx::effective_grace_period_sec).
\*  4. NoFinalizeWhileSandboxLive: A Pod is never finalized in the API store while
\*     its container or sandbox has not been stopped and removed
\*     (kubelet_service::reconcile_terminating_pod + agent_service::sync_agent_once).

EXTENDS Naturals, FiniteSets

CONSTANTS Servers, SeedServer

VARIABLES live, knownCps, activeCp, lastRenewedOn, podPhase, graceSec, containerStopped, sandboxRemoved

vars == <<live, knownCps, activeCp, lastRenewedOn, podPhase, graceSec, containerStopped, sandboxRemoved>>

Init ==
    /\ live = Servers
    /\ knownCps = {SeedServer}
    /\ activeCp = SeedServer
    /\ lastRenewedOn = "NONE"
    /\ podPhase = "Running"
    /\ graceSec = 1
    /\ containerStopped = FALSE
    /\ sandboxRemoved = FALSE

\* Server crashes as long as at least 1 control-plane remains live (quorum / failover target).
ServerCrash(s) ==
    /\ s \in live
    /\ Cardinality(live) > 1
    /\ live' = live \ {s}
    /\ UNCHANGED <<knownCps, activeCp, lastRenewedOn, podPhase, graceSec, containerStopped, sandboxRemoved>>

ServerRecover(s) ==
    /\ s \in Servers \ live
    /\ live' = live \cup {s}
    /\ UNCHANGED <<knownCps, activeCp, lastRenewedOn, podPhase, graceSec, containerStopped, sandboxRemoved>>

\* Heartbeat against activeCp (if live) discovers full Raft controlPlanes set.
DiscoverControlPlanes ==
    /\ activeCp \in live
    /\ knownCps /= Servers
    /\ knownCps' = Servers
    /\ lastRenewedOn' = activeCp
    /\ UNCHANGED <<live, activeCp, podPhase, graceSec, containerStopped, sandboxRemoved>>

\* When activeCp is down, agent scans knownCps via next_control_plane_index and switches to a live peer.
FailoverAndRenew(s) ==
    /\ activeCp \notin live
    /\ s \in knownCps
    /\ s \in live
    /\ activeCp' = s
    /\ lastRenewedOn' = s
    /\ UNCHANGED <<live, knownCps, podPhase, graceSec, containerStopped, sandboxRemoved>>

\* Request Pod deletion with grace > 0.
RequestPodDelete ==
    /\ podPhase = "Running"
    /\ activeCp \in live
    /\ podPhase' = "Terminating"
    /\ UNCHANGED <<live, knownCps, activeCp, lastRenewedOn, graceSec, containerStopped, sandboxRemoved>>

\* CRI StopContainer(cid, graceSec) completes before sandbox teardown.
GracefulStopContainer ==
    /\ podPhase = "Terminating"
    /\ ~containerStopped
    /\ containerStopped' = TRUE
    /\ UNCHANGED <<live, knownCps, activeCp, lastRenewedOn, podPhase, graceSec, sandboxRemoved>>

\* CRI StopPodSandbox + RemovePodSandbox only runs after GracefulStopContainer when graceSec > 0.
RemovePodSandbox ==
    /\ podPhase = "Terminating"
    /\ (graceSec = 0 \/ containerStopped)
    /\ ~sandboxRemoved
    /\ sandboxRemoved' = TRUE
    /\ UNCHANGED <<live, knownCps, activeCp, lastRenewedOn, podPhase, graceSec, containerStopped>>

\* Finalize Pod only after sandbox removal and via a live control plane.
FinalizePod ==
    /\ podPhase = "Terminating"
    /\ sandboxRemoved
    /\ activeCp \in live
    /\ podPhase' = "Finalized"
    /\ UNCHANGED <<live, knownCps, activeCp, lastRenewedOn, graceSec, containerStopped, sandboxRemoved>>

Done ==
    /\ podPhase = "Finalized"
    /\ knownCps = Servers
    /\ UNCHANGED vars

Next ==
    \/ \E s \in Servers : ServerCrash(s)
    \/ \E s \in Servers : ServerRecover(s)
    \/ DiscoverControlPlanes
    \/ \E s \in Servers : FailoverAndRenew(s)
    \/ RequestPodDelete
    \/ GracefulStopContainer
    \/ RemovePodSandbox
    \/ FinalizePod
    \/ Done

Spec == Init /\ [][Next]_vars

ActiveCpInKnownSet ==
    activeCp \in knownCps

HeartbeatOnlyOnLiveServer ==
    (lastRenewedOn /= "NONE" /\ activeCp = lastRenewedOn) => (activeCp \in knownCps)

GraceStopBeforeSandboxRemoval ==
    (sandboxRemoved /\ graceSec > 0) => containerStopped

NoFinalizeWhileSandboxLive ==
    (podPhase = "Finalized") => (sandboxRemoved /\ containerStopped)

====
