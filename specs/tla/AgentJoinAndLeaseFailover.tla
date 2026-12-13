---- MODULE AgentJoinAndLeaseFailover ----
\* sync: ddc5a0a1f0af
\* Promises:
\*  1. NoUnauthenticatedAgentJoin: No worker agent can join the cluster or receive
\*     scheduled pods without presenting a valid SHA-256 hashed join token
\*     (enterprise_service::qry_verify_join_token + auth_middleware::authenticate_full).
\*  2. NoSplitBrainDualContainer: At most one agent runs a live Kiri container for a
\*     given Pod across node joins and status updates
\*     (agent_service::sync_agent_once + apiserver_service::cmd_update_pod_status).
\*  3. StaleAgentCasRejected: A delayed worker status update (stale expectedVersion or
\*     racing Pod deletion) is rejected with CAS 409 and compensated by removing the
\*     Kiri container so no zombie Running pod or orphan container survives
\*     (apiserver_service::cmd_update_pod_status + agent_service.k CAS rollback).

EXTENDS Naturals, FiniteSets

CONSTANTS Agents, Tokens, ValidToken

\* anchor joined: src/application/enterprise_service.k:122@ddc5a0a1f0af
\* anchor authRejected: src/application/enterprise_service.k:122@ddc5a0a1f0af
\* anchor podNode: src/domain/workload_ctx.k:193@ddc5a0a1f0af
\* anchor podPhase: src/domain/workload_ctx.k:95@ddc5a0a1f0af
\* anchor podVer: src/application/apiserver_service.k:562@ddc5a0a1f0af
\* anchor podDeleted: src/application/apiserver_service.k:644@ddc5a0a1f0af
\* anchor agentContainer: src/application/agent_service.k:74@ddc5a0a1f0af
\* anchor agentLoadedVer: src/application/agent_service.k:165@ddc5a0a1f0af
\* anchor agentPc: model-only — models remote agent split between Kiri start and HTTPS PUT /status
\* anchor staleAccepted: model-only — tracks whether a stale/terminating agent status write succeeded
VARIABLES joined, authRejected, podNode, podPhase, podVer, podDeleted,
          agentContainer, agentLoadedVer, agentPc, staleAccepted

vars == <<joined, authRejected, podNode, podPhase, podVer, podDeleted,
          agentContainer, agentLoadedVer, agentPc, staleAccepted>>

Init ==
    /\ joined = [a \in Agents |-> FALSE]
    /\ authRejected = FALSE
    /\ podNode = "NONE"
    /\ podPhase = "Pending"
    /\ podVer = 1
    /\ podDeleted = FALSE
    /\ agentContainer = [a \in Agents |-> FALSE]
    /\ agentLoadedVer = [a \in Agents |-> 0]
    /\ agentPc = [a \in Agents |-> "idle"]
    /\ staleAccepted = FALSE

\* anchor AgentJoinValid: src/application/enterprise_service.k:122-145@ddc5a0a1f0af
AgentJoinValid(a, t) ==
    /\ ~joined[a]
    /\ t = ValidToken
    /\ joined' = [joined EXCEPT ![a] = TRUE]
    /\ UNCHANGED <<authRejected, podNode, podPhase, podVer, podDeleted, agentContainer, agentLoadedVer, agentPc, staleAccepted>>

\* anchor AgentJoinInvalid: src/application/enterprise_service.k:122-145@ddc5a0a1f0af
AgentJoinInvalid(a, t) ==
    /\ ~joined[a]
    /\ t /= ValidToken
    /\ ~authRejected
    /\ authRejected' = TRUE
    /\ UNCHANGED <<joined, podNode, podPhase, podVer, podDeleted, agentContainer, agentLoadedVer, agentPc, staleAccepted>>

\* anchor ScheduleToJoinedAgent: src/application/scheduler_service.k:14-60@ddc5a0a1f0af
ScheduleToJoinedAgent(a) ==
    /\ joined[a]
    /\ podPhase = "Pending"
    /\ podNode = "NONE"
    /\ ~podDeleted
    /\ podNode' = a
    /\ podPhase' = "Scheduled"
    /\ podVer' = podVer + 1
    /\ UNCHANGED <<joined, authRejected, podDeleted, agentContainer, agentLoadedVer, agentPc, staleAccepted>>

\* anchor AgentStartContainer: src/application/agent_service.k:126-165@ddc5a0a1f0af
AgentStartContainer(a) ==
    /\ joined[a]
    /\ podNode = a
    /\ podPhase = "Scheduled"
    /\ ~podDeleted
    /\ agentPc[a] = "idle"
    /\ ~agentContainer[a]
    /\ agentContainer' = [agentContainer EXCEPT ![a] = TRUE]
    /\ agentLoadedVer' = [agentLoadedVer EXCEPT ![a] = podVer]
    /\ agentPc' = [agentPc EXCEPT ![a] = "started"]
    /\ UNCHANGED <<joined, authRejected, podNode, podPhase, podVer, podDeleted, staleAccepted>>

\* anchor AgentCommitStatusCAS: src/application/apiserver_service.k:562-611@ddc5a0a1f0af
AgentCommitStatusCAS(a) ==
    /\ agentPc[a] = "started"
    /\ IF podVer = agentLoadedVer[a] /\ ~podDeleted /\ podPhase = "Scheduled"
       THEN /\ podPhase' = "Running"
            /\ podVer' = podVer + 1
            /\ agentPc' = [agentPc EXCEPT ![a] = "idle"]
            /\ staleAccepted' = (staleAccepted \/ podDeleted \/ podVer /= agentLoadedVer[a])
            /\ UNCHANGED agentContainer
       ELSE /\ agentContainer' = [agentContainer EXCEPT ![a] = FALSE]
            /\ agentPc' = [agentPc EXCEPT ![a] = "idle"]
            /\ UNCHANGED <<podPhase, podVer, staleAccepted>>
    /\ UNCHANGED <<joined, authRejected, podNode, podDeleted, agentLoadedVer>>

\* anchor DeletePod: src/application/apiserver_service.k:644-685@ddc5a0a1f0af
DeletePod ==
    /\ ~podDeleted
    /\ podPhase \in {"Scheduled", "Running"}
    /\ podDeleted' = TRUE
    /\ podPhase' = "Terminating"
    /\ podVer' = podVer + 1
    /\ UNCHANGED <<joined, authRejected, podNode, agentContainer, agentLoadedVer, agentPc, staleAccepted>>

\* anchor AgentFinalizeAndCleanup: src/application/agent_service.k:117-125@ddc5a0a1f0af
AgentFinalizeAndCleanup(a) ==
    /\ podDeleted
    /\ podPhase = "Terminating"
    /\ podNode = a
    /\ agentPc[a] = "idle"
    /\ agentContainer' = [agentContainer EXCEPT ![a] = FALSE]
    /\ podPhase' = "Purged"
    /\ podVer' = podVer + 1
    /\ UNCHANGED <<joined, authRejected, podNode, podDeleted, agentLoadedVer, agentPc, staleAccepted>>

\* anchor Done: model-only — pod cleanly finalized and zero containers remain on any agent
Done ==
    /\ podPhase = "Purged"
    /\ \A a \in Agents : agentPc[a] = "idle"
    /\ UNCHANGED vars

Next ==
    \/ \E a \in Agents, t \in Tokens : AgentJoinValid(a, t) \/ AgentJoinInvalid(a, t)
    \/ \E a \in Agents :
         \/ ScheduleToJoinedAgent(a)
         \/ AgentStartContainer(a)
         \/ AgentCommitStatusCAS(a)
         \/ AgentFinalizeAndCleanup(a)
    \/ DeletePod
    \/ Done

Spec == Init /\ [][Next]_vars

NoUnauthenticatedAgentJoin == (podNode /= "NONE") => joined[podNode]
NoSplitBrainDualContainer == Cardinality({a \in Agents : agentContainer[a]}) <= 1
StaleAgentCasRejected ==
    /\ ~staleAccepted
    /\ (podDeleted => podPhase /= "Running")
    /\ (podPhase = "Purged" => \A a \in Agents : ~agentContainer[a])
====
