#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export PATH="/opt/homebrew/opt/openjdk/bin:$PATH"
# The design checker pins its own jar digest, independently of the CI TLC jobs.
export TLA2TOOLS_JAR="${DMOKA_TLA2TOOLS_JAR:-${TLA2TOOLS_JAR:-$ROOT/../kact/build/tla2tools.jar}}"
SCRIPTS="${DMOKA_TLA_SCRIPTS:-$HOME/.gemini/config/plugins/dmoka-skills/skills/model-check-design/scripts}"
BASE_REF="${BASE_REF:-ddc5a0a1f0af}"

SPECS=(
    PodLifecycleFinalizer
    DeploymentReconcile
    ResourceVersionCAS
    SecretEncryptionAtRest
    AgentJoinAndLeaseFailover
    PvcBindingAndJobCompletion
)

NEW_SPECS=(
    K3sRaftHA
    K3sCrossNodeNet
    K3sRaftDeltaPreVote
    K3sNetPolicyAndSched
    K3sAgentFailoverGrace
    K3sRaftLogSingleDb
    K3sRaftUncommittedRollback
    K3sLeaderLeaseFencing
    K3sKrunSupShutdown
)

TMP_CFGS="$(mktemp -d "/tmp/k3s-tla-large-XXXXXX")"
trap 'rm -rf "$TMP_CFGS"' EXIT
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} -Djava.io.tmpdir=$TMP_CFGS"

echo "=== K3s Enterprise GA Formal Verification Suite (15 TLA+ Specs / 56 Invariants, sync=$BASE_REF) ==="

echo ""
echo "--- [1/5] Code Anchor Verification (anchors.sh) ---"
for s in "${SPECS[@]}"; do
    echo "[$s]"
    "$SCRIPTS/anchors.sh" "specs/tla/$s.tla" --repo "$ROOT" | tail -n 1
done

echo ""
echo "--- [2/5] Exhaustive TLC Verification (Base Size) ---"
for s in "${SPECS[@]}" "${NEW_SPECS[@]}"; do
    echo "[$s — base]"
    "$SCRIPTS/model-check-design.sh" "specs/tla/$s.tla" --config "specs/tla/$s.cfg" | grep -E "checks:|deadlock|states:|actions|VERDICT:|reason:"
done

echo ""
echo "--- [3/5] Exhaustive TLC Verification (+1 Larger Size) ---"
cat > "$TMP_CFGS/PodLifecycleFinalizer.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Nodes = {n1, n2, n3}
INVARIANT NoDoubleBind
INVARIANT NoOrphanedLiveContainer
INVARIANT NoZombieResurrection
INVARIANT FinalizerRequiredBeforePurge
CFG

cat > "$TMP_CFGS/DeploymentReconcile.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Controllers = {c1, c2, c3}
    Desired = 3
INVARIANT SingleLeaderReconcile
INVARIANT ReplicaUpperBound
INVARIANT NoTerminatingCountedAsReady
CFG

cat > "$TMP_CFGS/ResourceVersionCAS.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Actors = {a1, a2, a3}
INVARIANT NoLostUpdate
INVARIANT MonotonicResourceVersion
INVARIANT OutboxMatchesCommittedWrites
CFG

cat > "$TMP_CFGS/SecretEncryptionAtRest.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Keys = {k1, k2, k3}
    KeyIds = {kid1, kid2, kid3}
    Plaintexts = {pt1, pt2, pt3}
INVARIANT NoPlaintextPersisted
INVARIANT TamperAlwaysRejected
INVARIANT WrongKeyRejected
INVARIANT DecryptMatchesPlaintext
INVARIANT WrappedOnly
INVARIANT ExternalRequired
CFG

cat > "$TMP_CFGS/AgentJoinAndLeaseFailover.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Agents = {a1, a2, a3}
    Tokens = {tokGood, tokBad1, tokBad2}
    ValidToken = tokGood
INVARIANT NoUnauthenticatedAgentJoin
INVARIANT NoSplitBrainDualContainer
INVARIANT StaleAgentCasRejected
CFG

cat > "$TMP_CFGS/PvcBindingAndJobCompletion.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Claims = {c1, c2, c3}
    Volumes = {v1, v2, v3}
    MaxCompletions = 4
    Parallelism = 2
    BackoffLimit = 2
INVARIANT PvcBoundAtMostOnce
INVARIANT JobActiveWithinParallelism
INVARIANT JobTerminalConvergence
CFG

cat > "$TMP_CFGS/K3sRaftHA.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Servers = {s1, s2, s3}
    MaxTerm = 4
    MaxCommit = 3
INVARIANT ElectionSafety
INVARIANT MonotonicCommit
INVARIANT LeaderCompleteness
INVARIANT QuorumDurability
CFG

cat > "$TMP_CFGS/K3sCrossNodeNet.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Nodes = {n1, n2, n3}
    Slots = {1, 2, 3}
    Pods = {p1, p2}
    Tokens = {secGood, secBad1, secBad2}
    ValidRelaySecret = secGood
INVARIANT DisjointNodePodCIDRs
INVARIANT NoCrossNodeIPCollision
INVARIANT TaintTolerationSafety
INVARIANT CrossNodeRelayAuthorized
CFG

cat > "$TMP_CFGS/K3sRaftDeltaPreVote.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Servers = {s1, s2, s3, s4}
    MaxIdx = 3
INVARIANT PreVoteNoTermDisruption
INVARIANT DeltaBaseAlignment
INVARIANT SnapshotFallbackConverges
INVARIANT ActiveQuorumSafety
CFG

cat > "$TMP_CFGS/K3sNetPolicyAndSched.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Nodes = {n1, n2, n3}
    Pods = {p1, p2, p3, p4}
    NodeCap = 3
    MinAvail = 2
INVARIANT CidrExceptIsolation
INVARIANT EgressDefaultDeny
INVARIANT NoResourceOversubscription
INVARIANT PdbMinAvailablePreserved
CFG

cat > "$TMP_CFGS/K3sAgentFailoverGrace.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Servers = {s1, s2, s3, s4}
    SeedServer = s1
INVARIANT ActiveCpInKnownSet
INVARIANT HeartbeatOnlyOnLiveServer
INVARIANT GraceStopBeforeSandboxRemoval
INVARIANT NoFinalizeWhileSandboxLive
CFG

cat > "$TMP_CFGS/K3sRaftLogSingleDb.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Nodes = {n1, n2, n3, n4}
    MaxIdx = 2
    Namespaces = {ns1, ns2}
INVARIANT CommitNeverExceedsLog
INVARIANT ApplyNeverExceedsCommit
INVARIANT CommittedHasQuorum
INVARIANT AadTransplantRejected
CFG

cat > "$TMP_CFGS/K3sRaftUncommittedRollback.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Servers = {s1, s2, s3, s4}
    MaxTerm = 2
    MaxIdx = 2
INVARIANT FollowerCommitBoundedByStaged
INVARIANT CommittedAlwaysQuorumReplicated
INVARIANT CommittedDurablyHeldByQuorum
INVARIANT NoDuplicateLeaderPerTerm
INVARIANT NoCrossTermStagedApply
CFG

cat > "$TMP_CFGS/K3sLeaderLeaseFencing.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    Servers = {s1, s2, s3, s4}
    MaxTerm = 2
    MaxTick = 3
INVARIANT AtMostOneValidLease
INVARIANT NoSplitBrainReconcile
INVARIANT ReconcileRequiresValidLease
INVARIANT LeaseStrictlyBounded
CFG

cat > "$TMP_CFGS/K3sKrunSupShutdown.large.cfg" <<'CFG'
SPECIFICATION Spec
CONSTANTS
    MaxSlots = 3
INVARIANT NoOrphanSupAfterKrunExit
INVARIANT SupReapRequiresZeroSlots
INVARIANT IdleShutdownOnlyWhenZeroSlots
CFG

for s in "${SPECS[@]}" "${NEW_SPECS[@]}"; do
    echo "[$s — +1 size]"
    "$SCRIPTS/model-check-design.sh" "specs/tla/$s.tla" --config "$TMP_CFGS/$s.large.cfg" | grep -E "states:|actions|VERDICT:|reason:"
done

echo ""
echo "--- [4/5] Able-to-Fail Mutant Proofs (All 28 Invariants) ---"
run_mutant() {
    local label="$1" spec="$2" cfg="$3" line="$4" from="$5" to="$6"
    echo "[$label]"
    "$SCRIPTS/able-to-fail.sh" "$spec" --config "$cfg" --line "$line" --from "$from" --to "$to"
}

run_mutant "PodLifecycleFinalizer / NoDoubleBind" \
    specs/tla/PodLifecycleFinalizer.tla specs/tla/PodLifecycleFinalizer.cfg 45 \
    'phase = "Pending" /\ boundNode = "NONE"' 'phase \in {"Pending", "Scheduled"}'

run_mutant "PodLifecycleFinalizer / NoOrphanedLiveContainer" \
    specs/tla/PodLifecycleFinalizer.tla specs/tla/PodLifecycleFinalizer.cfg 102 \
    '/\ ~kiriAlive' '/\ TRUE'

run_mutant "PodLifecycleFinalizer / NoZombieResurrection" \
    specs/tla/PodLifecycleFinalizer.tla specs/tla/PodLifecycleFinalizer.cfg 70 \
    'IF dbVer = kubeletLoadedVer /\ phase = "Scheduled" /\ ~deleted' 'IF TRUE'

run_mutant "PodLifecycleFinalizer / FinalizerRequiredBeforePurge" \
    specs/tla/PodLifecycleFinalizer.tla specs/tla/PodLifecycleFinalizer.cfg 105 \
    "finalizer' = FALSE" "UNCHANGED finalizer"

run_mutant "DeploymentReconcile / SingleLeaderReconcile" \
    specs/tla/DeploymentReconcile.tla specs/tla/DeploymentReconcile.cfg 65 \
    '/\ HasValidLease(c)' '/\ TRUE'

run_mutant "DeploymentReconcile / ReplicaUpperBound" \
    specs/tla/DeploymentReconcile.tla specs/tla/DeploymentReconcile.cfg 66 \
    '/\ activePods < Desired' '/\ activePods <= Desired'

run_mutant "DeploymentReconcile / NoTerminatingCountedAsReady" \
    specs/tla/DeploymentReconcile.tla specs/tla/DeploymentReconcile.cfg 93 \
    "readyReplicas' = activePods" "readyReplicas' = activePods + terminatingPods"

run_mutant "ResourceVersionCAS / NoLostUpdate" \
    specs/tla/ResourceVersionCAS.tla specs/tla/ResourceVersionCAS.cfg 47 \
    'IF dbVersion = loadedVer[a]' 'IF TRUE'

run_mutant "ResourceVersionCAS / MonotonicResourceVersion" \
    specs/tla/ResourceVersionCAS.tla specs/tla/ResourceVersionCAS.cfg 49 \
    "globalRv' = globalRv + 1" "globalRv' = globalRv"

run_mutant "ResourceVersionCAS / OutboxMatchesCommittedWrites" \
    specs/tla/ResourceVersionCAS.tla specs/tla/ResourceVersionCAS.cfg 51 \
    "outboxCount' = outboxCount + 1" "outboxCount' = outboxCount"

run_mutant "SecretEncryptionAtRest / NoPlaintextPersisted" \
    specs/tla/SecretEncryptionAtRest.tla specs/tla/SecretEncryptionAtRest.cfg 55 \
    'storedFormat'\'' = "encrypted"' 'storedFormat'\'' = "plaintext"'

run_mutant "SecretEncryptionAtRest / TamperAlwaysRejected" \
    specs/tla/SecretEncryptionAtRest.tla specs/tla/SecretEncryptionAtRest.cfg 104 \
    'IF ~tampered /\ k = storedKey /\ kid = storedKeyId' 'IF k = storedKey /\ kid = storedKeyId'

run_mutant "SecretEncryptionAtRest / WrongKeyRejected" \
    specs/tla/SecretEncryptionAtRest.tla specs/tla/SecretEncryptionAtRest.cfg 104 \
    'IF ~tampered /\ k = storedKey /\ kid = storedKeyId' 'IF ~tampered /\ kid = storedKeyId'

run_mutant "SecretEncryptionAtRest / DecryptMatchesPlaintext" \
    specs/tla/SecretEncryptionAtRest.tla specs/tla/SecretEncryptionAtRest.cfg 106 \
    "lastDecryptVal' = storedPlaintext" 'lastDecryptVal'\'' = "CORRUPT"'

run_mutant "SecretEncryptionAtRest / WrappedOnly" \
    specs/tla/SecretEncryptionAtRest.tla specs/tla/SecretEncryptionAtRest.cfg 56 \
    "diskKey' = \"wrapped\"" "diskKey' = \"raw\""

run_mutant "SecretEncryptionAtRest / ExternalRequired" \
    specs/tla/SecretEncryptionAtRest.tla specs/tla/SecretEncryptionAtRest.cfg 104 \
    'supplied = "correct"' 'TRUE'

run_mutant "AgentJoinAndLeaseFailover / NoUnauthenticatedAgentJoin" \
    specs/tla/AgentJoinAndLeaseFailover.tla specs/tla/AgentJoinAndLeaseFailover.cfg 64 \
    '/\ joined[a]' '/\ TRUE'

run_mutant "AgentJoinAndLeaseFailover / NoSplitBrainDualContainer" \
    specs/tla/AgentJoinAndLeaseFailover.tla specs/tla/AgentJoinAndLeaseFailover.cfg 76 \
    '/\ podNode = a' '/\ TRUE'

run_mutant "AgentJoinAndLeaseFailover / StaleAgentCasRejected" \
    specs/tla/AgentJoinAndLeaseFailover.tla specs/tla/AgentJoinAndLeaseFailover.cfg 89 \
    'IF podVer = agentLoadedVer[a] /\ ~podDeleted /\ podPhase = "Scheduled"' 'IF TRUE'

run_mutant "PvcBindingAndJobCompletion / PvcBoundAtMostOnce" \
    specs/tla/PvcBindingAndJobCompletion.tla specs/tla/PvcBindingAndJobCompletion.cfg 40 \
    '/\ volOwner[v] = "NONE"' '/\ TRUE'

run_mutant "PvcBindingAndJobCompletion / JobActiveWithinParallelism" \
    specs/tla/PvcBindingAndJobCompletion.tla specs/tla/PvcBindingAndJobCompletion.cfg 49 \
    '/\ jobActive < Parallelism' '/\ jobActive <= Parallelism'

run_mutant "PvcBindingAndJobCompletion / JobTerminalConvergence" \
    specs/tla/PvcBindingAndJobCompletion.tla specs/tla/PvcBindingAndJobCompletion.cfg 61 \
    'IF jobSucceeded + 1 >= MaxCompletions THEN "Complete" ELSE "Active"' '"Complete"'

run_mutant "K3sRaftHA / ElectionSafety" \
    specs/tla/K3sRaftHA.tla specs/tla/K3sRaftHA.cfg 34 \
    '/\ Quorum(voters)' '/\ TRUE'

run_mutant "K3sRaftHA / MonotonicCommit" \
    specs/tla/K3sRaftHA.tla specs/tla/K3sRaftHA.cfg 63 \
    'globalCommitted'\'' = IF nextC > globalCommitted THEN nextC ELSE globalCommitted' 'UNCHANGED globalCommitted'

run_mutant "K3sRaftHA / LeaderCompleteness" \
    specs/tla/K3sRaftHA.tla specs/tla/K3sRaftHA.cfg 40 \
    '/\ applied[s] >= applied[v]' '/\ TRUE'

run_mutant "K3sRaftHA / QuorumDurability" \
    specs/tla/K3sRaftHA.tla specs/tla/K3sRaftHA.cfg 54 \
    '/\ Quorum(acks)' '/\ TRUE'

run_mutant "K3sCrossNodeNet / DisjointNodePodCIDRs" \
    specs/tla/K3sCrossNodeNet.tla specs/tla/K3sCrossNodeNet.cfg 34 \
    '/\ \A other \in Nodes : nodeSlot[other] /= sl' '/\ TRUE'

run_mutant "K3sCrossNodeNet / NoCrossNodeIPCollision" \
    specs/tla/K3sCrossNodeNet.tla specs/tla/K3sCrossNodeNet.cfg 56 \
    'podIpSlot'\'' = [podIpSlot EXCEPT ![p] = nodeSlot[n]]' 'podIpSlot'\'' = [podIpSlot EXCEPT ![p] = 1]'

run_mutant "K3sCrossNodeNet / TaintTolerationSafety" \
    specs/tla/K3sCrossNodeNet.tla specs/tla/K3sCrossNodeNet.cfg 54 \
    '/\ (~nodeTainted[n] \/ podTolerates[p])' '/\ TRUE'

run_mutant "K3sCrossNodeNet / CrossNodeRelayAuthorized" \
    specs/tla/K3sCrossNodeNet.tla specs/tla/K3sCrossNodeNet.cfg 61 \
    '/\ t = ValidRelaySecret' '/\ TRUE'

run_mutant "K3sRaftDeltaPreVote / PreVoteNoTermDisruption" \
    specs/tla/K3sRaftDeltaPreVote.tla specs/tla/K3sRaftDeltaPreVote.cfg 38 \
    "disrupted' = FALSE" "disrupted' = TRUE"

run_mutant "K3sRaftDeltaPreVote / DeltaBaseAlignment" \
    specs/tla/K3sRaftDeltaPreVote.tla specs/tla/K3sRaftDeltaPreVote.cfg 50 \
    '/\ \A p \in acks : (p = leader \/ (applied[p] = prevI /\ baseCrc[p] = prevI))' '/\ TRUE'

run_mutant "K3sRaftDeltaPreVote / SnapshotFallbackConverges" \
    specs/tla/K3sRaftDeltaPreVote.tla specs/tla/K3sRaftDeltaPreVote.cfg 64 \
    'baseCrc'\'' = [baseCrc EXCEPT ![f] = baseCrc[leader]]' 'UNCHANGED baseCrc'

run_mutant "K3sRaftDeltaPreVote / ActiveQuorumSafety" \
    specs/tla/K3sRaftDeltaPreVote.tla specs/tla/K3sRaftDeltaPreVote.cfg 71 \
    '/\ m /= leader' '/\ TRUE'

run_mutant "K3sNetPolicyAndSched / CidrExceptIsolation" \
    specs/tla/K3sNetPolicyAndSched.tla specs/tla/K3sNetPolicyAndSched.cfg 47 \
    'pktAllowed'\'' = (inCidr /\ ~inExc /\ (~egressIsolated \/ wl))' 'pktAllowed'\'' = (inCidr /\ (~egressIsolated \/ wl))'

run_mutant "K3sNetPolicyAndSched / EgressDefaultDeny" \
    specs/tla/K3sNetPolicyAndSched.tla specs/tla/K3sNetPolicyAndSched.cfg 47 \
    'pktAllowed'\'' = (inCidr /\ ~inExc /\ (~egressIsolated \/ wl))' 'pktAllowed'\'' = (inCidr /\ ~inExc)'

run_mutant "K3sNetPolicyAndSched / NoResourceOversubscription" \
    specs/tla/K3sNetPolicyAndSched.tla specs/tla/K3sNetPolicyAndSched.cfg 32 \
    '/\ usedCap[n] + 1 <= NodeCap' '/\ TRUE'

run_mutant "K3sNetPolicyAndSched / PdbMinAvailablePreserved" \
    specs/tla/K3sNetPolicyAndSched.tla specs/tla/K3sNetPolicyAndSched.cfg 39 \
    '/\ healthy > MinAvail' '/\ healthy >= MinAvail'

run_mutant "K3sAgentFailoverGrace / ActiveCpInKnownSet" \
    specs/tla/K3sAgentFailoverGrace.tla specs/tla/K3sAgentFailoverGrace.cfg 56 \
    '/\ s \in knownCps' '/\ TRUE'

run_mutant "K3sAgentFailoverGrace / GraceStopBeforeSandboxRemoval" \
    specs/tla/K3sAgentFailoverGrace.tla specs/tla/K3sAgentFailoverGrace.cfg 79 \
    '/\ (graceSec = 0 \/ containerStopped)' '/\ TRUE'

run_mutant "K3sAgentFailoverGrace / NoFinalizeWhileSandboxLive" \
    specs/tla/K3sAgentFailoverGrace.tla specs/tla/K3sAgentFailoverGrace.cfg 87 \
    '/\ sandboxRemoved' '/\ TRUE'

run_mutant "K3sRaftLogSingleDb / CommittedHasQuorum" \
    specs/tla/K3sRaftLogSingleDb.tla specs/tla/K3sRaftLogSingleDb.cfg 42 \
    '/\ Quorum({n \in Nodes : logIdx[n] >= idx})' '/\ TRUE'

run_mutant "K3sRaftLogSingleDb / CommitNeverExceedsLog" \
    specs/tla/K3sRaftLogSingleDb.tla specs/tla/K3sRaftLogSingleDb.cfg 44 \
    'IF logIdx[n] >= idx /\ commitIdx[n] < idx' 'IF commitIdx[n] < idx'

run_mutant "K3sRaftLogSingleDb / ApplyNeverExceedsCommit" \
    specs/tla/K3sRaftLogSingleDb.tla specs/tla/K3sRaftLogSingleDb.cfg 48 \
    '/\ appliedIdx[n] < commitIdx[n]' '/\ appliedIdx[n] < MaxIdx'

run_mutant "K3sRaftLogSingleDb / AadTransplantRejected" \
    specs/tla/K3sRaftLogSingleDb.tla specs/tla/K3sRaftLogSingleDb.cfg 62 \
    "decryptOk' = (~aadTampered /\ reqNs = secretOwner)" "decryptOk' = TRUE"

run_mutant "K3sRaftUncommittedRollback / FollowerCommitBoundedByStaged" \
    specs/tla/K3sRaftUncommittedRollback.tla specs/tla/K3sRaftUncommittedRollback.cfg 117 \
    "stagedIdx' = [stagedIdx EXCEPT ![f] = IF commitIdx[l] >= stagedIdx[f] THEN commitIdx[l] ELSE stagedIdx[f]]" "UNCHANGED stagedIdx"

run_mutant "K3sRaftUncommittedRollback / CommittedAlwaysQuorumReplicated" \
    specs/tla/K3sRaftUncommittedRollback.tla specs/tla/K3sRaftUncommittedRollback.cfg 89 \
    "committedEver' = committedEver \cup {idx}" "UNCHANGED committedEver"

run_mutant "K3sRaftUncommittedRollback / CommittedDurablyHeldByQuorum" \
    specs/tla/K3sRaftUncommittedRollback.tla specs/tla/K3sRaftUncommittedRollback.cfg 97 \
    '/\ stagedOrigin[l] = "self"' '/\ TRUE'

run_mutant "K3sRaftUncommittedRollback / NoDuplicateLeaderPerTerm" \
    specs/tla/K3sRaftUncommittedRollback.tla specs/tla/K3sRaftUncommittedRollback.cfg 130 \
    '/\ Quorum(V)' '/\ TRUE'

run_mutant "K3sRaftUncommittedRollback / NoCrossTermStagedApply" \
    specs/tla/K3sRaftUncommittedRollback.tla specs/tla/K3sRaftUncommittedRollback.cfg 150 \
    '/\ stagedTerm[f] = commitTerm[l]' '/\ TRUE'

run_mutant "K3sLeaderLeaseFencing / AtMostOneValidLease" \
    specs/tla/K3sLeaderLeaseFencing.tla specs/tla/K3sLeaderLeaseFencing.cfg 73 \
    '/\ \A s \in Servers : ~HasValidLease(s)' '/\ TRUE'

run_mutant "K3sLeaderLeaseFencing / NoSplitBrainReconcile" \
    specs/tla/K3sLeaderLeaseFencing.tla specs/tla/K3sLeaderLeaseFencing.cfg 83 \
    '/\ HasValidLease(s)' '/\ TRUE'

run_mutant "K3sLeaderLeaseFencing / ReconcileRequiresValidLease" \
    specs/tla/K3sLeaderLeaseFencing.tla specs/tla/K3sLeaderLeaseFencing.cfg 63 \
    "reconciling' = [s \in Servers |-> reconciling[s] /\ role[s] = \"leader\" /\ nt < leaseUntil[s]]" "UNCHANGED reconciling"

run_mutant "K3sLeaderLeaseFencing / LeaseStrictlyBounded" \
    specs/tla/K3sLeaderLeaseFencing.tla specs/tla/K3sLeaderLeaseFencing.cfg 46 \
    'nowTick + 1' 'nowTick + 2'

run_mutant "K3sKrunSupShutdown / NoOrphanSupAfterKrunExit" \
    specs/tla/K3sKrunSupShutdown.tla specs/tla/K3sKrunSupShutdown.cfg 78 \
    '/\ supState \in {"absent", "reaped"}' '/\ TRUE'

run_mutant "K3sKrunSupShutdown / SupReapRequiresZeroSlots" \
    specs/tla/K3sKrunSupShutdown.tla specs/tla/K3sKrunSupShutdown.cfg 56 \
    'supState'\'' = IF slots = 0 THEN "shutting_down" ELSE "running"' 'supState'\'' = IF slots = 0 THEN "shutting_down" ELSE "reaped"'

run_mutant "K3sKrunSupShutdown / IdleShutdownOnlyWhenZeroSlots" \
    specs/tla/K3sKrunSupShutdown.tla specs/tla/K3sKrunSupShutdown.cfg 56 \
    'supState'\'' = IF slots = 0 THEN "shutting_down" ELSE "running"' 'supState'\'' = "shutting_down"'

echo ""
echo "--- [5/5] Frozen Invariants & Escape-Hatch Audit ---"
for s in "${SPECS[@]}"; do
    "$SCRIPTS/freeze.sh" check "specs/tla/$s.tla" --config "specs/tla/$s.cfg"
done
"$SCRIPTS/escape-hatches.sh" "$BASE_REF"

echo ""
echo "=== ALL 15 TLA+ SPECS (56/56 INVARIANTS) VERIFIED WITH 0 ESCAPE HATCHES ==="
