---- MODULE K3sKrunSupShutdown ----
EXTENDS Naturals

\* Wave A First-Principles Formal Specification:
\* Models the k3s -> krun -> krun-sup controlled shutdown handshake over supd.sock + SIGTERM.
\* Proves zero leftover krun-sup processes in the systemd unit cgroup after krun exits.
\* Anchors:
\*   - krun/src/infrastructure/knix_session.k: supervise_mux, shutdown_mux_if_idle
\*   - krun/src/adapters/cri_transport.k: serve_cri_gateway

CONSTANTS
    MaxSlots \* e.g. 2

VARIABLES
    krunState,   \* "running", "draining", "exited"
    supState,    \* "absent", "running", "shutting_down", "reaped"
    slots,       \* 0..MaxSlots active container slots inside krun-sup
    termSent,    \* BOOLEAN: SIGTERM delivered to krun-sup
    frameSent    \* BOOLEAN: SHUTDOWN_IF_IDLE frame sent on supd.sock

vars == <<krunState, supState, slots, termSent, frameSent>>

Init ==
    /\ krunState = "running"
    /\ supState = "absent"
    /\ slots = 0
    /\ termSent = FALSE
    /\ frameSent = FALSE

SpawnContainer ==
    /\ krunState = "running"
    /\ slots < MaxSlots
    /\ supState \in {"absent", "running"}
    /\ supState' = "running"
    /\ slots' = slots + 1
    /\ UNCHANGED <<krunState, termSent, frameSent>>

ContainerExit ==
    /\ slots > 0
    /\ supState \in {"running", "shutting_down"}
    /\ slots' = slots - 1
    /\ UNCHANGED <<krunState, supState, termSent, frameSent>>

KrunBeginShutdown ==
    /\ krunState = "running"
    /\ krunState' = "draining"
    /\ UNCHANGED <<supState, slots, termSent, frameSent>>

\* krun sends SHUTDOWN_IF_IDLE on supd.sock; if slots==0 sup immediately begins shutdown;
\* if slots>0 sup replies busy and krun may retry once containers drain or escalate to SIGTERM.
SendShutdownIfIdle ==
    /\ krunState = "draining"
    /\ supState = "running"
    /\ (~frameSent \/ slots = 0)
    /\ frameSent' = TRUE
    /\ supState' = IF slots = 0 THEN "shutting_down" ELSE "running"
    /\ UNCHANGED <<krunState, slots, termSent>>

SendSigtermToSup ==
    /\ krunState = "draining"
    /\ supState = "running"
    /\ frameSent
    /\ slots > 0
    /\ ~termSent
    /\ termSent' = TRUE
    /\ supState' = "shutting_down"
    /\ slots' = 0
    /\ UNCHANGED <<krunState, frameSent>>

SupFinishAndReap ==
    /\ supState = "shutting_down"
    /\ slots = 0
    /\ supState' = "reaped"
    /\ UNCHANGED <<krunState, slots, termSent, frameSent>>

KrunFinishExit ==
    /\ krunState = "draining"
    /\ supState \in {"absent", "reaped"}
    /\ krunState' = "exited"
    /\ UNCHANGED <<supState, slots, termSent, frameSent>>

Done ==
    /\ krunState = "exited"
    /\ UNCHANGED vars

Next ==
    \/ SpawnContainer
    \/ ContainerExit
    \/ KrunBeginShutdown
    \/ SendShutdownIfIdle
    \/ SendSigtermToSup
    \/ SupFinishAndReap
    \/ KrunFinishExit
    \/ Done

\* Invariants:
NoOrphanSupAfterKrunExit ==
    krunState = "exited" => (supState \in {"absent", "reaped"} /\ slots = 0)

SupReapRequiresZeroSlots ==
    supState = "reaped" => slots = 0

IdleShutdownOnlyWhenZeroSlots ==
    (supState = "shutting_down" /\ ~termSent) => slots = 0

Spec == Init /\ [][Next]_vars
====
