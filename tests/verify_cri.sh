#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
jar="$(realpath "${TLA2TOOLS_JAR:-../kact/build/tla2tools.jar}")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cp specs/tla/{EndpointLease,KrunConnection,PvcDelete,PvcReclaim,SandboxReceipt,SandboxRestart,SandboxJournal,RecoveryIdempotency,RecoveryBinding,FirstNotFound,InventoryRead,CriCleanup,NamespaceCleanup,SecretRotation,MetadataWrite,NodeWrite,NodeLifetime,StartReceipt,DeploymentWrite,PodObservation,ServiceListener,ContainerIdentity,ProxyRelay,PkiPublication,WorkerScope,GatewayOwner}.{tla,cfg} "$tmp/"
cd "$tmp"
# TLC extracts standard modules to java.io.tmpdir. Keep concurrent runs isolated.
mkdir modules
run_tlc() {
    java "-Djava.io.tmpdir=$PWD/modules" -cp "$jar" tlc2.TLC -workers 2 -cleanup "$@"
}
check_model() {
    run_tlc -config CriCleanup.cfg CriCleanup.tla >"$1.log" 2>&1
}
for size in 2 3; do
    echo "CONSTANT Generations = $size" >size
    sed '/CONSTANT/d' CriCleanup.cfg >base
    cat size base >CriCleanup.cfg
    check_model "size$size" || { cat "size$size.log"; exit 1; }
    grep 'No error has been found' "size$size.log"
done
cp CriCleanup.tla original
for key in uid node revision; do
    sed "/ack\\.$key = current\\.$key/s/ack\\.$key = current\\.$key/TRUE/" original >CriCleanup.tla
    if check_model "$key"; then echo "Missed stale $key"; exit 1; fi
    grep -E 'Invariant (NoLivePurge|NoStaleAck) is violated' "$key.log" || { cat "$key.log"; exit 1; }
done

check_namespace() {
    run_tlc -config NamespaceCleanup.cfg NamespaceCleanup.tla >"$1.log" 2>&1
}
cp NamespaceCleanup.cfg config
cp NamespaceCleanup.tla source
for size in 2 3; do
    sed "s/PodCount = 2/PodCount = $size/" config >NamespaceCleanup.cfg
    check_namespace "namespace$size" || { cat "namespace$size.log"; exit 1; }
    grep -E 'No error has been found|distinct states found' "namespace$size.log"
done
for invariant in NameReserved NoOrphan NoStaleObjects; do
    case "$invariant" in
        NameReserved) sed "s/IF rows' = {}/IF TRUE/" source >NamespaceCleanup.tla ;;
        NoOrphan) sed 's/ack\[1\] = generation/TRUE/' source >NamespaceCleanup.tla ;;
        NoStaleObjects) sed "s/objects' = {}/objects' = objects/" source >NamespaceCleanup.tla ;;
    esac
    if check_namespace "$invariant"; then echo "Missed $invariant"; exit 1; fi
    grep "Invariant $invariant is violated" "$invariant.log" || { cat "$invariant.log"; exit 1; }
done

sed '/^InsertDocument ==/,/^Next ==/s/phase = "Active"/TRUE/' source >NamespaceCleanup.tla
if check_namespace stale_insert; then echo "Missed stale namespace insert"; exit 1; fi
grep "Invariant NoStaleObjects is violated" stale_insert.log || { cat stale_insert.log; exit 1; }

cp SecretRotation.tla rotation
check_rotation() {
    run_tlc -config SecretRotation.cfg SecretRotation.tla >"$1.log" 2>&1
}
for size in 2 3; do
    sed "s/Count = .*/Count = $size/" SecretRotation.cfg >config
    mv config SecretRotation.cfg
    echo "[SecretRotation count=$size]"
    check_rotation "rotation$size" || { cat "rotation$size.log"; exit 1; }
    grep -E 'No error has been found|distinct states found' "rotation$size.log"
done
for fault in overwrite premature partial truncate discard; do
    invariant=Readable
    case "$fault" in
        discard) sed "/^Promote(k) ==/,/^Begin(k) ==/s/wrapped' = {primary,k}/wrapped' = {k}/" rotation >SecretRotation.tla
                 invariant=WrappedKeys ;;
        truncate) sed 's/= sizes\[i\]/= 1800/' rotation >SecretRotation.tla
                  invariant=PayloadLengthsPreserved ;;
        overwrite) sed 's/stage # "rotate"/TRUE/g' rotation >SecretRotation.tla ;;
        premature) sed 's/target # 0 .*left = {}/target # 0/' rotation >SecretRotation.tla ;;
        partial) sed "s/rows' = rows$/rows' = draft/" rotation >SecretRotation.tla ;;
    esac
    if check_rotation "$fault"; then echo "Missed rotation fault $fault"; exit 1; fi
    grep "Invariant $invariant is violated" "$fault.log" || { cat "$fault.log"; exit 1; }
done

check_metadata() {
    run_tlc -config MetadataWrite.cfg MetadataWrite.tla >"$1.log" 2>&1
}
cp MetadataWrite.tla metadata
for size in 2 3; do
    sed "s/Limit = .*/Limit = $size/" MetadataWrite.cfg >config
    mv config MetadataWrite.cfg
    check_metadata "metadata$size" || { cat "metadata$size.log"; exit 1; }
    grep -E 'No error has been found|distinct states found' "metadata$size.log"
done
for fault in uid rev deleting event; do
    invariant=Fresh
    case "$fault" in
        uid|rev) sed "s/prior\\.$fault = row\\.$fault/TRUE/" metadata >MetadataWrite.tla ;;
        deleting) sed '/^CanCommit ==/,/^Commit ==/s/~row.deleting/TRUE/' metadata >MetadataWrite.tla ;;
        event) sed "s/events' = Append.*/events' = events/" metadata >MetadataWrite.tla
               invariant=OneEvent ;;
    esac
    if check_metadata "metadata-$fault"; then echo "Missed metadata fault $fault"; exit 1; fi
    grep "Invariant $invariant is violated" "metadata-$fault.log" || { cat "metadata-$fault.log"; exit 1; }
done

check_gateway() {
    run_tlc GatewayOwner.tla >"$1.log" 2>&1
}
cp GatewayOwner.tla gateway
for size in 2 3; do
    sed "s/Count = .*/Count = $size/" GatewayOwner.cfg >config
    mv config GatewayOwner.cfg
    check_gateway "gateway$size" || { cat "gateway$size.log"; exit 1; }
    grep -E 'No error has been found|distinct states found' "gateway$size.log"
done
for key in ExclusiveDir ExclusiveSocket OnlyOwnChild BorrowedSurvives NoAbandonedSocket; do
    case "$key" in
        ExclusiveDir) sed '/^    .*Holders : Dir(i) # Dir(j)$/d' gateway ;;
        ExclusiveSocket) sed '/^    .*Holders : Socket(i) # Socket(j)$/d' gateway ;;
        OnlyOwnChild) sed '/^    .* i = j$/d' gateway ;;
        NoAbandonedSocket) sed 's/!\[i\] = "stopping"/![i] = IF @ = "stopping" THEN "abandoned" ELSE "stopping"/' gateway ;;
        BorrowedSurvives) sed "s/external' = external/external' = FALSE/" gateway ;;
    esac >GatewayOwner.tla
    if check_gateway "$key"; then echo "Missed $key"; exit 1; fi
    grep "Invariant $key is violated" "$key.log" || { cat "$key.log"; exit 1; }
done

check_node() {
    run_tlc NodeWrite.tla >"$1.log" 2>&1
}
cp NodeWrite.tla node
for size in 2 3; do
    sed "s/Limit = .*/Limit = $size/" NodeWrite.cfg >config
    mv config NodeWrite.cfg
    check_node "node$size" || { cat "node$size.log"; exit 1; }
    grep -E 'No error has been found|distinct states found' "node$size.log"
done
for fault in uid rev label event; do
    invariant=Fresh
    case "$fault" in
        uid|rev) sed "/row\.$fault = prior\.$fault/d" node >NodeWrite.tla ;;
        label) sed 's/!.label = ~prior.label/!.label = prior.label/' node >NodeWrite.tla
               invariant=AtomicFields ;;
        event) sed "s/events' = Append.*/events' = events/" node >NodeWrite.tla
               invariant=ExactEvents ;;
    esac
    if check_node "node-$fault"; then echo "Missed node fault $fault"; exit 1; fi
    grep "Invariant $invariant is violated" "node-$fault.log" || { cat "node-$fault.log"; exit 1; }
done

check_worker() {
    run_tlc WorkerScope.tla >"$1.log" 2>&1
}
cp WorkerScope.tla worker
for size in 2 3; do
    sed "s/Count = .*/Count = $size/" WorkerScope.cfg >config
    mv config WorkerScope.cfg
    check_worker "worker$size" || { cat "worker$size.log"; exit 1; }
    grep -E 'No error has been found|distinct states found' "worker$size.log"
done
for fault in read revoked identity node uid rev scheduled deleting activeNS ref source readerOK; do
    invariant=CurrentAssignment
    case "$fault" in
        scheduled|deleting|activeNS|ref|readerOK) sed "/(~env .*$fault/d" worker >WorkerScope.tla
              invariant=PrivateEnvironment ;;
        source) sed 's/source == ref/source == requested/' worker >WorkerScope.tla
              invariant=PrivateEnvironment ;;
        read) sed '/n = pod.node$/d' worker >WorkerScope.tla
              invariant=PrivateRead ;;
        revoked) sed '/^Write(/,/^Next ==/{ /n .*valid$/d; }' worker >WorkerScope.tla
                 invariant=BoundWriter ;;
        identity) sed '/n = claimed$/d' worker >WorkerScope.tla
                  invariant=BoundWriter ;;
        node|uid|rev) sed "/ = pod\.$fault$/ { /n = pod.node$/!d; }" worker >WorkerScope.tla ;;
    esac
    if check_worker "worker-$fault"; then echo "Missed worker fault $fault"; exit 1; fi
    grep "Invariant $invariant is violated" "worker-$fault.log" || { cat "worker-$fault.log"; exit 1; }
done

for guard in readerOK mounted live activeNS sameSource selected 'request = pod' 'n = request.node'; do
    invariant=PrivateEnvironment
    if [[ $guard == 'request = pod' ]]; then invariant=CurrentAssignment; fi
    if [[ $guard == 'n = request.node' ]]; then invariant=BoundWriter; fi
    awk -v guard="$guard" '/^Volume\(/ {scope=1} /^Done ==/ {scope=0}
        !(scope && $0 == "    /\\ " guard)' worker >WorkerScope.tla
    if check_worker "volume-$guard"; then echo "Missed volume fault $guard"; exit 1; fi
    grep "Invariant $invariant is violated" "volume-$guard.log" || { cat "volume-$guard.log"; exit 1; }
    echo "CAUGHT volume $guard"
done

check_lifetime() {
    run_tlc NodeLifetime.tla >"$1.log" 2>&1
}
cp NodeLifetime.tla lifetime
for size in 2 3; do
    sed "s/Count = .*/Count = $size/" NodeLifetime.cfg >config
    mv config NodeLifetime.cfg
    check_lifetime "life$size" || { cat "life$size.log"; exit 1; }
    grep -E 'No error has been found|distinct states found' "life$size.log"
done
for fault in bind delete retire access heartbeat; do
    case "$fault" in
        bind) sed '/plan = epoch$/d' lifetime >NodeLifetime.tla
              invariant=CurrentOwner ;;
        delete) sed '/pod = 0$/d' lifetime >NodeLifetime.tla
              invariant=CurrentOwner ;;
        retire) sed "s/issued' = 0/issued' = issued/" lifetime >NodeLifetime.tla
              invariant=RetiredGrants ;;
        access) sed '/ticket = pod$/d' lifetime >NodeLifetime.tla
              invariant=PrivatePod ;;
        heartbeat) sed '/ticket = issued$/d' lifetime >NodeLifetime.tla
              invariant=CurrentLease ;;
    esac
    if check_lifetime "life-$fault"; then echo "Missed lifetime fault $fault"; exit 1; fi
    grep "Invariant $invariant is violated" "life-$fault.log" || { cat "life-$fault.log"; exit 1; }
done

check_receipt() {
    run_tlc StartReceipt.tla >"$1.log" 2>&1
}
cp StartReceipt.tla receipt
for size in 2 3; do
    sed "s/Limit = .*/Limit = $size/" StartReceipt.cfg >config
    mv config StartReceipt.cfg
    check_receipt "receipt$size" || { cat "receipt$size.log"; exit 1; }
    grep -E 'No error has been found|distinct states found' "receipt$size.log"
done
for fault in duplicate lost race overlap; do
    case "$fault" in
        overlap) sed '/^OtherTick ==/,/^LateCommit ==/s/request = 0/TRUE/' receipt >StartReceipt.tla
                 invariant=CommittedExists ;;
        duplicate) sed '/^    .* live = {}$/d' receipt >StartReceipt.tla
                   invariant=SingleInstance ;;
        lost) sed "s/live' = live$/live' = {}/" receipt >StartReceipt.tla
              invariant=UncertainRetained ;;
        race) sed 's|IF fresh THEN|IF fresh \\/ committed # 0 THEN|' receipt >StartReceipt.tla
              invariant=CommittedExists ;;
    esac
    if check_receipt "receipt-$fault"; then echo "Missed receipt fault $fault"; exit 1; fi
    grep "Invariant $invariant is violated" "receipt-$fault.log" || { cat "receipt-$fault.log"; exit 1; }
done

# Models with a single Limit parameter share the same positive and negative checks.
bounded_model() {
    model=$1
    cp "$model.tla" original
    for size in "$2" "$3"; do
        sed "s/Limit = .*/Limit = $size/" "$model.cfg" >config
        mv config "$model.cfg"
        run_tlc "$model.tla" >result 2>&1 || { cat result; exit 1; }
        grep -E 'No error has been found|distinct states found' result
    done
}
counterexample() {
    sed "$2" original >"$model.tla"
    if run_tlc "$model.tla" >result 2>&1; then
        echo "Missed $model mutation $2"
        exit 1
    fi
    grep "Invariant $1 is violated" result || { cat result; exit 1; }
}

bounded_model DeploymentWrite 2 3
counterexample CurrentOwner '/snapshot\[1\] = uid/d'
counterexample CurrentOwner '/snapshot\[2\] = version/d'
counterexample NoActiveOrphan "s/active' = {}/active' = active/"
counterexample KeepFinalizers "s/pending' = pending .* active$/pending' = pending/"
counterexample Rollback "s/active' = active$/active' = active \\\\ marked/"
counterexample CompleteEvents "s/events' = events + n/events' = events + 1/"

bounded_model PkiPublication 1 2
counterexample NoSilentReplacement 's/~directory .*~config/~config/'
counterexample NoSilentReplacement 's/~directory .*~config/~directory/'
counterexample TrustedRoot '/^    .* ValidRoot$/d'
counterexample ServerPair '/^    .* ValidServer$/d'
counterexample AdminPair '/^    .* ValidAdmin$/d'

bounded_model SandboxReceipt 2 3
counterexample Owned '/^Candidates/s/inventory\[i\] # "otherNode"/TRUE/'
counterexample Owned '/^Candidates/s/inventory\[i\] # "otherAttempt"/TRUE/'
counterexample Owned 's/inventory\[sid\] # "otherPod"/TRUE/'
counterexample Unambiguous '/LET accept/s/complete/TRUE/'
counterexample Unambiguous '/LET accept/s/= 1/>= 1/'
counterexample Resume 's/THEN sid ELSE 0/THEN 0 ELSE 0/'

bounded_model SandboxRestart 2 3
counterexample Intact '/^Read/s/valid/TRUE/'
counterexample NoDuplicate '/^Clear/s/observed = {}/TRUE/'
counterexample NoAmbiguousDelete '/^Remove/s/= 1/>= 1/'

bounded_model KrunConnection 2 3
counterexample OnlyKrun 's/IF peer = "krun"/IF peer # "offline"/'
counterexample OnlyKrun 's/delivered .*{peer}/delivered \\cup {endpoint}/'
counterexample FreshProbe "s/checked' = epoch/checked' = checked/"
bounded_model PvcDelete 2 3
counterexample SameClaim '/^ .*client\[1\] = uid/d'
counterexample SameRevision '/^ .*client\[2\] = rev/d'
counterexample SameClaim '/^ .*snapshot\[1\] = uid/d'
counterexample SameRevision '/^ .*snapshot\[2\] = rev/d'
counterexample Detached '/^ .*~mounted$/d'

bounded_model PvcReclaim 2 3
counterexample KeepMounted '/^Remove(i)/,/dirs.* = dirs/s/mounted = 0/TRUE/'
counterexample KeepReplacement "/dirs' = dirs .*{i}/s/{i}/{generation}/"
counterexample NoLostWork "/queued' = queued .*{claim}/s/= queued .*/= queued/"
counterexample NoLostWork '/^Ack(i)/,/queued.* = queued/s/i \\notin dirs/TRUE/'

bounded_model SandboxJournal 2 3
counterexample ExclusiveWriter '/^    .* owners = {}$/s/owners = {}/TRUE/'
counterexample Recoverable '/phase = "empty"/s/TRUE/FALSE/'
counterexample KeepCreated '/phase = "locked"/s/~container/TRUE/'

bounded_model RecoveryIdempotency 2 3
counterexample SingleExecution 's/IF starts = 0 THEN starts + 1 ELSE starts/starts + 1/'
counterexample SingleBinding 's/IF version = 2/IF TRUE/'
counterexample SingleEvent "s/events' = events + 1/events' = events + 2/"
counterexample DurableCID "s/present' = present/present' = FALSE/"

bounded_model RecoveryBinding 2 3
counterexample OnlyCreatedStarts "s/stage' = \"list\" .* faults' = faults - 1/stage' = \"start\" \/\\\\ faults' = faults - 1/"
counterexample OneStart "s/starts' = starts + 1/starts' = starts + 2/"
counterexample RetainInstance "s/present' = present/present' = FALSE/"
counterexample AccurateBinding "s/phase' = Expected/phase' = \"Running\"/"
counterexample AtomicVersion "s/version' = version + 1/version' = version + 2/"

bounded_model FirstNotFound 2 3
counterexample NoLostStop 's/MaskedFork == TRUE/MaskedFork == FALSE/'
counterexample NoLostStop 's/DefaultRun == TRUE/DefaultRun == FALSE/'
counterexample UnboundRetry "s/bound' = FALSE/bound' = TRUE/"

bounded_model PodObservation 2 3
counterexample BoundInstance '/ c # 0$/d'
counterexample CurrentInstance '/ v = version$/d'
counterexample CurrentInstance '/ cid = 0 .* c = cid$/d'
counterexample ConsistentExit '/ (p = "Succeeded") = (e = 0)$/d'
counterexample ConfirmedLoss '/ reply = "NotFound"$/d'
counterexample AtomicRollback "s/revision' = revision$/revision' = revision + 1/"
counterexample OneEvent "s/events' = events + 1/events' = events/"

bounded_model ProxyRelay 2 3
counterexample InOrder '/ pending\[d\] = <<>>$/d'
counterexample InOrder 's/= Tail(@)/= <<>>/'
counterexample Drained '/ Len(pending\[d\]) = 0$/d'
counterexample Drained "s/closed' = closed .*$/closed' = Directions/"

bounded_model ContainerIdentity 1 2
counterexample NonRoot 's/Effective > 0/Effective >= 0/'
counterexample GroupHasUser '/ group = Missing .* Effective # Missing$/d'
counterexample Preserved "s/uid' = Effective/uid' = pod/"
counterexample Preserved "s/gid' = Decode(Wire(gid))/gid' = Missing/"
counterexample Preserved 's/IF id = Missing/IF id <= 0/'
counterexample Preserved "s/uid' = uid$/uid' = Limit/"

bounded_model EndpointLease 2 3
counterexample ExactSnapshot "/listed' =/s/generation = 1/TRUE/"
counterexample ExactSnapshot "/listed' =/s/ready/TRUE/"
counterexample ExactSnapshot "/listed' =/s/valid/TRUE/"
counterexample NoStaleDial '/ generation = 1$/d'
counterexample NoStaleDial '/ ready$/d'
counterexample NoStaleDial '/^    .* valid$/d'

bounded_model ServiceListener 1 2
counterexample Exclusive '/Owners(p) = {}$/d'
counterexample SameLifetime 's/IF pending\[p\] = Current(p)/IF Current(p) # 0/'
counterexample SameLifetime 's/IF pending\[p\] = Current(p)/IF sockets[p] = Current(p)/'

bounded_model InventoryRead 2 4
counterexample NoLiveRemoval '/removed.*IF phase/s/phase = "done"/TRUE/'
counterexample NoExcessReplicas '/created.*IF phase/s/phase = "done"/TRUE/'
counterexample NoPartialResponse '/published.*phase = "done"/s/phase = "done"/TRUE/'
