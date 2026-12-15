#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

export PATH="/opt/homebrew/opt/openjdk/bin:$PATH"
export TLA2TOOLS_JAR="${TLA2TOOLS_JAR:-$ROOT/../kact/build/tla2tools.jar}"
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

TMP_CFGS="$(mktemp -d "/tmp/k3s-tla-large-XXXXXX")"
trap 'rm -rf "$TMP_CFGS"' EXIT
export JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:-} -Djava.io.tmpdir=$TMP_CFGS"

echo "=== K3s Enterprise GA Formal Verification Suite (6 TLA+ Specs / 20 Invariants, sync=$BASE_REF) ==="

echo ""
echo "--- [1/5] Code Anchor Verification (anchors.sh) ---"
for s in "${SPECS[@]}"; do
    echo "[$s]"
    "$SCRIPTS/anchors.sh" "specs/tla/$s.tla" --repo "$ROOT" | tail -n 1
done

echo ""
echo "--- [2/5] Exhaustive TLC Verification (Base Size) ---"
for s in "${SPECS[@]}"; do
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

for s in "${SPECS[@]}"; do
    echo "[$s — +1 size]"
    "$SCRIPTS/model-check-design.sh" "specs/tla/$s.tla" --config "$TMP_CFGS/$s.large.cfg" | grep -E "states:|actions|VERDICT:|reason:"
done

echo ""
echo "--- [4/5] Able-to-Fail Mutant Proofs (All 20 Invariants) ---"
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
    specs/tla/SecretEncryptionAtRest.tla specs/tla/SecretEncryptionAtRest.cfg 52 \
    'storedFormat'\'' = "encrypted"' 'storedFormat'\'' = "plaintext"'

run_mutant "SecretEncryptionAtRest / TamperAlwaysRejected" \
    specs/tla/SecretEncryptionAtRest.tla specs/tla/SecretEncryptionAtRest.cfg 96 \
    'IF ~tampered /\ k = storedKey /\ kid = storedKeyId' 'IF k = storedKey /\ kid = storedKeyId'

run_mutant "SecretEncryptionAtRest / WrongKeyRejected" \
    specs/tla/SecretEncryptionAtRest.tla specs/tla/SecretEncryptionAtRest.cfg 96 \
    'IF ~tampered /\ k = storedKey /\ kid = storedKeyId' 'IF ~tampered /\ kid = storedKeyId'

run_mutant "SecretEncryptionAtRest / DecryptMatchesPlaintext" \
    specs/tla/SecretEncryptionAtRest.tla specs/tla/SecretEncryptionAtRest.cfg 98 \
    "lastDecryptVal' = storedPlaintext" 'lastDecryptVal'\'' = "CORRUPT"'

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

echo ""
echo "--- [5/5] Frozen Invariants & Escape-Hatch Audit ---"
for s in "${SPECS[@]}"; do
    "$SCRIPTS/freeze.sh" check "specs/tla/$s.tla" --config "specs/tla/$s.cfg"
done
"$SCRIPTS/escape-hatches.sh" "$BASE_REF"

echo ""
echo "=== ALL 6 TLA+ SPECS (20/20 INVARIANTS) VERIFIED WITH 0 ESCAPE HATCHES ==="
