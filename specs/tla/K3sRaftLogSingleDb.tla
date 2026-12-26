---- MODULE K3sRaftLogSingleDb ----
EXTENDS Naturals, FiniteSets

\* Wave 4 Enterprise GA Formal Specification:
\* Models single-DB Log-First Raft persistence (k3s_raft_log) and AEAD+AAD Secret binding.
\* Anchors:
\*   - src/application/raft_cluster.k: append_raft_log_entry, commit_raft_log_up_to
\*   - src/infrastructure/secret_cipher.k: encrypt_secret_v2, decrypt_secret_v2

CONSTANTS
    Nodes,      \* e.g. {n1, n2, n3}
    MaxIdx,     \* e.g. 3
    Namespaces  \* e.g. {ns1, ns2}

VARIABLES
    logIdx,       \* [Nodes -> 0..MaxIdx] last persisted k3s_raft_log index per node
    commitIdx,    \* [Nodes -> 0..MaxIdx] committed index (must be <= logIdx)
    appliedIdx,   \* [Nodes -> 0..MaxIdx] state-machine applied index (must be <= commitIdx)
    secretOwner,  \* Namespaces: owner namespace bound in AEAD AAD
    aadTampered,  \* TRUE if ciphertext was transplanted to another namespace
    decryptOk     \* TRUE if decrypt_secret_v2 succeeded on last check

vars == <<logIdx, commitIdx, appliedIdx, secretOwner, aadTampered, decryptOk>>

Quorum(S) == 2 * Cardinality(S) > Cardinality(Nodes)

Init ==
    /\ logIdx = [n \in Nodes |-> 0]
    /\ commitIdx = [n \in Nodes |-> 0]
    /\ appliedIdx = [n \in Nodes |-> 0]
    /\ secretOwner \in Namespaces
    /\ aadTampered = FALSE
    /\ decryptOk = FALSE

AppendToLog(n) ==
    /\ logIdx[n] < MaxIdx
    /\ logIdx' = [logIdx EXCEPT ![n] = @ + 1]
    /\ UNCHANGED <<commitIdx, appliedIdx, secretOwner, aadTampered, decryptOk>>

CommitOnQuorum(idx) ==
    /\ idx \in 1..MaxIdx
    /\ Quorum({n \in Nodes : logIdx[n] >= idx})
    /\ \E n \in Nodes : commitIdx[n] < idx /\ logIdx[n] >= idx
    /\ commitIdx' = [n \in Nodes |-> IF logIdx[n] >= idx /\ commitIdx[n] < idx THEN idx ELSE commitIdx[n]]
    /\ UNCHANGED <<logIdx, appliedIdx, secretOwner, aadTampered, decryptOk>>

ApplyCommitted(n) ==
    /\ appliedIdx[n] < commitIdx[n]
    /\ appliedIdx' = [appliedIdx EXCEPT ![n] = @ + 1]
    /\ UNCHANGED <<logIdx, commitIdx, secretOwner, aadTampered, decryptOk>>

TransplantCiphertext(otherNs) ==
    /\ otherNs \in Namespaces
    /\ otherNs /= secretOwner
    /\ ~aadTampered
    /\ aadTampered' = TRUE
    /\ decryptOk' = FALSE
    /\ UNCHANGED <<logIdx, commitIdx, appliedIdx, secretOwner>>

VerifySecretAead(reqNs) ==
    /\ reqNs \in Namespaces
    /\ decryptOk' = (~aadTampered /\ reqNs = secretOwner)
    /\ UNCHANGED <<logIdx, commitIdx, appliedIdx, secretOwner, aadTampered>>

Done ==
    /\ \A n \in Nodes : appliedIdx[n] = MaxIdx
    /\ UNCHANGED vars

Next ==
    \/ \E n \in Nodes : AppendToLog(n)
    \/ \E idx \in 1..MaxIdx : CommitOnQuorum(idx)
    \/ \E n \in Nodes : ApplyCommitted(n)
    \/ \E ns \in Namespaces : TransplantCiphertext(ns)
    \/ \E ns \in Namespaces : VerifySecretAead(ns)
    \/ Done

\* Invariants:
\* 1. Single-DB Log-First safety: committed index never exceeds persisted k3s_raft_log index.
CommitNeverExceedsLog ==
    \A n \in Nodes : commitIdx[n] <= logIdx[n]

\* 2. State machine never applies uncommitted Raft log entries.
ApplyNeverExceedsCommit ==
    \A n \in Nodes : appliedIdx[n] <= commitIdx[n]

\* 3. Quorum durability: any committed index >= 1 is persisted on a quorum of nodes.
CommittedHasQuorum ==
    \A n \in Nodes : commitIdx[n] = 0 \/ Quorum({m \in Nodes : logIdx[m] >= commitIdx[n]})

\* 4. AEAD+AAD cross-namespace transplant is always rejected.
AadTransplantRejected ==
    aadTampered => ~decryptOk

Spec == Init /\ [][Next]_vars
====
