------------------------ MODULE PodObservation -------------------------
EXTENDS Naturals
CONSTANT Limit
VARIABLES phase, cid, ip, code, version, revision, events, stale, lost, partial
row == <<phase,cid,ip,code,version>>
vars == <<row,revision,events,stale,lost,partial>>
Init == /\ phase = "Scheduled" /\ cid = 0 /\ ip = 0 /\ code = 0
        /\ version = 1 /\ revision = 0 /\ events = 0
        /\ stale = FALSE /\ lost = FALSE /\ partial = FALSE
Commit(v,c) ==
    /\ v = version
    /\ cid = 0 \/ c = cid
    /\ stale' = (v # version \/ (cid # 0 /\ c # cid))
    /\ version' = version + 1
    /\ revision' = revision + 1
    /\ events' = events + 1
    /\ UNCHANGED partial
Start(c,a) ==
    /\ phase = "Scheduled" /\ Commit(version,c)
    /\ cid' = c /\ ip' = a /\ phase' = "Running"
    /\ UNCHANGED <<code,lost>>
Address(v,c,a) ==
    /\ phase = "Running" /\ ip = 0 /\ Commit(v,c)
    /\ ip' = a /\ UNCHANGED <<phase,cid,code,lost>>
Finish(v,c,p,e) ==
    /\ phase \in {"Scheduled","Running"} /\ Commit(v,c)
    /\ c # 0
    /\ (p = "Succeeded") = (e = 0)
    /\ phase' = p /\ code' = e /\ lost' = FALSE
    /\ cid' = c /\ UNCHANGED ip
Observe(v,c,reply) ==
    /\ phase = "Running" /\ Commit(v,c)
    /\ reply = "NotFound"
    /\ phase' = "Failed" /\ code' = 137
    /\ lost' = (reply # "NotFound")
    /\ UNCHANGED <<ip,cid>>
Abort == /\ UNCHANGED <<row,events,stale,lost>>
         /\ revision' = revision
         /\ partial' = (revision' # revision)
Next == \/ Abort
        \/ \E c \in 1..Limit, a \in 0..Limit : Start(c,a)
        \/ \E v \in 1..version, c \in 1..Limit :
             \/ \E a \in 1..Limit : Address(v,c,a)

             \/ \E reply \in {"NotFound","Unavailable"} : Observe(v,c,reply)
        \/ \E v \in 1..version, c \in 0..Limit, p \in {"Succeeded","Failed"}, e \in {0,7,137} :
             Finish(v,c,p,e)
Spec == Init /\ [][Next]_vars
CurrentInstance == ~stale
BoundInstance == phase # "Scheduled" => cid # 0
ConsistentExit == (phase = "Failed") = (code # 0)
ConfirmedLoss == ~lost
AtomicRollback == ~partial
OneEvent == events + 1 = version /\ revision = events
========================================================================
