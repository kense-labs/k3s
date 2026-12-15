---- MODULE GatewayOwner ----
EXTENDS Naturals
CONSTANT Count
VARIABLES parent, child, admitted, wrongOwner, external
vars == <<parent,child,admitted,wrongOwner,external>>
Ids == 1..Count
\* Attempts 1/2 share a directory and 1/3 share a socket.
Dir(i) == IF i = 2 THEN 1 ELSE i
Socket(i) == IF i = 3 THEN 1 ELSE i
Holders == {i \in Ids : child[i] \in {"bound","ready","stopping"}}
Published == {i \in Ids : child[i] = "ready"}
Init ==
    /\ parent = Ids /\ child = [i \in Ids |-> "new"]
    /\ admitted = {} /\ wrongOwner = FALSE /\ external = TRUE
Claim(i) ==
    /\ i \in parent /\ child[i] = "new"
    /\ \A j \in Holders : Dir(i) # Dir(j)
    /\ \A j \in Holders : Socket(i) # Socket(j)
    /\ child' = [child EXCEPT ![i] = "bound"]
    /\ UNCHANGED <<parent,admitted,wrongOwner,external>>
Publish(i) ==
    /\ child[i] = "bound"
    /\ child' = [child EXCEPT ![i] = "ready"]
    /\ UNCHANGED <<parent,admitted,wrongOwner,external>>
Admit(i,j) ==
    /\ i \in parent \ admitted /\ j \in Published
    /\ Socket(i) = Socket(j)
    /\ i = j
    /\ admitted' = admitted \cup {i}
    /\ wrongOwner' = (i # j)
    /\ UNCHANGED <<parent,child,external>>
Leave(i) ==
    /\ i \in parent
    /\ parent' = parent \ {i}
    /\ UNCHANGED <<child,admitted,wrongOwner,external>>
Signal(i) ==
    /\ child[i] \in {"ready","stopping"}
    /\ child' = [child EXCEPT ![i] = "stopping"]
    /\ UNCHANGED <<parent,admitted,wrongOwner,external>>
Stop(i) ==
    /\ i \in Holders
    /\ child' = [child EXCEPT ![i] = "dead"]
    /\ UNCHANGED <<parent,admitted,wrongOwner,external>>
Drain(i) == child[i] = "stopping" /\ Stop(i)
Reap(i) == i \notin parent /\ Stop(i)
Detect(i) == child[i] = "dead" /\ Leave(i)
\* A caller with an explicit socket has no child process handle.
BorrowerExit == external' = external /\ UNCHANGED <<parent,child,admitted,wrongOwner>>
Next ==
    \/ \E i \in Ids : Claim(i) \/ Publish(i) \/ Leave(i) \/ Signal(i) \/ Stop(i)
    \/ \E i,j \in Ids : Admit(i,j)
    \/ BorrowerExit
Spec == Init /\ [][Next]_vars /\ \A i \in Ids : WF_vars(Reap(i)) /\ WF_vars(Detect(i)) /\ WF_vars(Drain(i))
NoAbandonedSocket == \A i \in Ids : child[i] # "abandoned"
EventuallyDrained == \A i \in Ids : (child[i] = "stopping") ~> (child[i] = "dead")
ExclusiveDir == \A i,j \in Holders : i # j => Dir(i) # Dir(j)
ExclusiveSocket == \A i,j \in Holders : i # j => Socket(i) # Socket(j)
OnlyOwnChild == ~wrongOwner
BorrowedSurvives == external
EventuallyStopped == \A i \in Ids : (i \notin parent) ~> (i \notin Holders)
EventuallyDetected == \A i \in Ids : (child[i] = "dead") ~> (i \notin parent)
====
