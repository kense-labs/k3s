---- MODULE ResourceVersionCAS ----
\* sync: e2718a0d7835
\* Promises:
\*  1. NoLostUpdate: Persisted Deployment version strictly equals 1 + committedWrites
\*     across concurrent API writers (apiserver_service::cmd_scale_deployment CAS).
\*  2. MonotonicResourceVersion: Cluster global resourceVersion (kk3s_seq) advances
\*     strictly monotonically by 1 on every committed write and rolls back on CAS 409
\*     (schema::next_rv + apiserver_service::cmd_scale_deployment).
\*  3. OutboxMatchesCommittedWrites: Exactly one Transactional Outbox event is persisted
\*     per committed write and zero for rolled-back CAS conflicts
\*     (apiserver_service::commit_uow + kboot_orm::flush_uow_outbox).

EXTENDS Naturals

CONSTANTS Actors

\* anchor dbVersion: src/application/apiserver_service.k:744@e2718a0d7835
\* anchor globalRv: src/infrastructure/schema.k:193@e2718a0d7835
\* anchor committedWrites: src/application/apiserver_service.k:755@e2718a0d7835
\* anchor outboxCount: src/application/apiserver_service.k:43@e2718a0d7835
\* anchor loadedVer: src/application/apiserver_service.k:725@e2718a0d7835
\* anchor pc: model-only — API writer progress across qry_get_deployment -> SQLite CAS -> commit_uow
\* anchor retried: model-only — bounds each API writer to at most one retry after 409 Conflict
VARIABLES dbVersion, globalRv, committedWrites, outboxCount, loadedVer, pc, retried

vars == <<dbVersion, globalRv, committedWrites, outboxCount, loadedVer, pc, retried>>

Init ==
    /\ dbVersion = 1
    /\ globalRv = 1
    /\ committedWrites = 0
    /\ outboxCount = 0
    /\ loadedVer = [a \in Actors |-> 0]
    /\ pc = [a \in Actors |-> "init"]
    /\ retried = [a \in Actors |-> FALSE]

\* anchor LoadDeployment: src/application/apiserver_service.k:724-734@e2718a0d7835
LoadDeployment(a) ==
    /\ pc[a] = "init"
    /\ loadedVer' = [loadedVer EXCEPT ![a] = dbVersion]
    /\ pc' = [pc EXCEPT ![a] = "loaded"]
    /\ UNCHANGED <<dbVersion, globalRv, committedWrites, outboxCount, retried>>

\* anchor CasScaleCommit: src/application/apiserver_service.k:736-764@e2718a0d7835
CasScaleCommit(a) ==
    /\ pc[a] = "loaded"
    /\ IF dbVersion = loadedVer[a]
       THEN /\ dbVersion' = loadedVer[a] + 1
            /\ globalRv' = globalRv + 1
            /\ committedWrites' = committedWrites + 1
            /\ outboxCount' = outboxCount + 1
            /\ pc' = [pc EXCEPT ![a] = "done"]
       ELSE /\ UNCHANGED <<dbVersion, globalRv, committedWrites, outboxCount>>
            /\ pc' = [pc EXCEPT ![a] = "conflict"]
    /\ UNCHANGED <<loadedVer, retried>>

\* anchor RetryAfter409: model-only — client retries PATCH after 409 Conflict
RetryAfter409(a) ==
    /\ pc[a] = "conflict"
    /\ ~retried[a]
    /\ retried' = [retried EXCEPT ![a] = TRUE]
    /\ pc' = [pc EXCEPT ![a] = "init"]
    /\ UNCHANGED <<dbVersion, globalRv, committedWrites, outboxCount, loadedVer>>

\* anchor Surface409: model-only — client accepts 409 Conflict without retrying
Surface409(a) ==
    /\ pc[a] = "conflict"
    /\ pc' = [pc EXCEPT ![a] = "done"]
    /\ UNCHANGED <<dbVersion, globalRv, committedWrites, outboxCount, loadedVer, retried>>

\* anchor Done: model-only — all API writers finished (committed or 409)
Done ==
    /\ \A a \in Actors : pc[a] = "done"
    /\ UNCHANGED vars

Next ==
    \/ \E a \in Actors :
         \/ LoadDeployment(a)
         \/ CasScaleCommit(a)
         \/ RetryAfter409(a)
         \/ Surface409(a)
    \/ Done

Spec == Init /\ [][Next]_vars

NoLostUpdate == dbVersion = 1 + committedWrites
MonotonicResourceVersion == globalRv >= 1 /\ globalRv = 1 + committedWrites
OutboxMatchesCommittedWrites == outboxCount = committedWrites
====
