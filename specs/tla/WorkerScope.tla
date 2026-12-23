---- MODULE WorkerScope ----
EXTENDS Naturals
CONSTANT Count
Nodes == 1..Count
VARIABLES valid, pod, visible, accepted
vars == <<valid,pod,visible,accepted>>
Row(n,u,r) == [node |-> n, uid |-> u, rev |-> r]
Init ==
    /\ valid = Nodes /\ pod = Row(1,1,1)
    /\ visible = {} /\ accepted = {}
\* n identifies the stored node binding. claimed comes from the request body.
\* A request is authenticated at admission. Revocation affects later requests.
Revoke(n) ==
    /\ n \in valid /\ valid' = valid \ {n}
    /\ UNCHANGED <<pod,visible,accepted>>
Replace(n) ==
    /\ pod.uid = 1 /\ pod' = Row(n,2,1)
    /\ UNCHANGED <<valid,visible,accepted>>
Progress ==
    /\ pod.rev = 1 /\ pod' = Row(pod.node,pod.uid,2)
    /\ UNCHANGED <<valid,visible,accepted>>
Read(n) ==
    /\ n \in valid
    /\ n = pod.node
    /\ visible' = {[actor |-> n, owner |-> pod.node, active |-> n \in valid]}
    /\ UNCHANGED <<pod,valid,accepted>>
\* Request-local snapshot. Only the persisted reference can select a value.
Write(n,claimed,u,r,env,scheduled,deleting,activeNS,ref,requested,readerOK) ==
    /\ n \in valid
    /\ n = claimed
    /\ claimed = pod.node
    /\ u = pod.uid
    /\ r = pod.rev
    /\ (~env \/ readerOK)
    /\ (~env \/ scheduled)
    /\ (~env \/ ~deleting)
    /\ (~env \/ activeNS)
    /\ (~env \/ ref # 0)
    /\ LET source == ref
           safe == readerOK /\ scheduled /\ ~deleting /\ activeNS /\ ref # 0 /\ source = ref
       IN accepted' = {[actor |-> n, active |-> n \in valid, request |-> Row(claimed,u,r), target |-> pod, leaked |-> env /\ ~safe]}
    /\ UNCHANGED <<pod,valid,visible>>
\* The volume selector and its key list come from the persisted assignment.
\* Each request checks one stale/foreign field, or all fields match.
Volume(n,request,mounted,live,activeNS,sameSource,selected,readerOK) ==
    /\ n \in valid
    /\ n = request.node
    /\ request = pod
    /\ readerOK
    /\ mounted
    /\ live
    /\ activeNS
    /\ sameSource
    /\ selected
    /\ accepted' = {[actor |-> n, active |-> n \in valid, request |-> request,
                      target |-> pod, leaked |-> ~(readerOK /\ mounted /\ live /\ activeNS /\ sameSource /\ selected)]}
    /\ UNCHANGED <<pod,valid,visible>>
Done == valid = {} /\ pod.uid = 2 /\ pod.rev = 2 /\ UNCHANGED vars
Next ==
    \/ Done
    \/ \E n \in Nodes :
        \* Token still valid after lease expiry or loss of readiness.
        \/ Volume(n,pod,TRUE,TRUE,TRUE,TRUE,TRUE,FALSE)
        \/ Write(n,n,pod.uid,pod.rev,TRUE,TRUE,FALSE,TRUE,1,2,FALSE)
        \/ Volume(n,pod,TRUE,TRUE,TRUE,TRUE,TRUE,TRUE)
        \/ Volume(n,Row(n,3-pod.uid,pod.rev),TRUE,TRUE,TRUE,TRUE,TRUE,TRUE)
        \/ Volume(n,Row(n,pod.uid,3-pod.rev),TRUE,TRUE,TRUE,TRUE,TRUE,TRUE)
        \/ Volume(n,Row(n,pod.uid,pod.rev),TRUE,TRUE,TRUE,TRUE,TRUE,TRUE)
        \/ Volume(n,pod,FALSE,TRUE,TRUE,TRUE,TRUE,TRUE)
        \/ Volume(n,pod,TRUE,FALSE,TRUE,TRUE,TRUE,TRUE)
        \/ Volume(n,pod,TRUE,TRUE,FALSE,TRUE,TRUE,TRUE)
        \/ Volume(n,pod,TRUE,TRUE,TRUE,FALSE,TRUE,TRUE)
        \/ Volume(n,pod,TRUE,TRUE,TRUE,TRUE,FALSE,TRUE)
    \/ Progress
    \/ \E n \in Nodes : Revoke(n) \/ Replace(n) \/ Read(n)
    \/ \E n,c \in Nodes, u,r \in 1..2 :
        \/ Write(n,c,u,r,FALSE,FALSE,FALSE,FALSE,0,0,TRUE)
        \/ \E scheduled,deleting,activeNS \in BOOLEAN, ref \in 0..1 :
           Write(n,c,u,r,TRUE,scheduled,deleting,activeNS,ref,2,TRUE)
Spec == Init /\ [][Next]_vars
PrivateRead == \A x \in visible : x.actor = x.owner /\ x.active
BoundWriter == \A x \in accepted : x.actor = x.request.node /\ x.active
CurrentAssignment == \A x \in accepted : x.request = x.target
PrivateEnvironment == \A x \in accepted : ~x.leaked
====
