-------------------------- MODULE PodIdentity --------------------------
EXTENDS Naturals
CONSTANT Ids
VARIABLES pod, worker, account, ready, mount, deleting, token, accepted
vars == <<pod, worker, account, ready, mount, deleting, token, accepted>>
Init == /\ pod = 1 /\ worker = 1 /\ account = 1
        /\ ready = TRUE /\ mount = TRUE /\ deleting = FALSE
        /\ token = <<0,0,0>> /\ accepted = FALSE

\* A new binding or changed policy invalidates the previous decision.
Change == /\ pod' \in pod..Ids /\ worker' \in worker..Ids
          /\ account' \in account..Ids
          /\ ready' \in BOOLEAN /\ mount' \in BOOLEAN
          /\ deleting' \in BOOLEAN
          /\ token' = token /\ accepted' = FALSE
Issue == /\ ready /\ mount /\ ~deleting
         /\ token' = <<pod,worker,account>> /\ accepted' = FALSE
         /\ UNCHANGED <<pod,worker,account,ready,mount,deleting>>
Expire == /\ token' = <<0,0,0>> /\ accepted' = FALSE
          /\ UNCHANGED <<pod,worker,account,ready,mount,deleting>>
Review == /\ accepted' = (token[1] = pod /\ token[2] = worker /\ token[3] = account
                         /\ ready /\ mount /\ ~deleting)
          /\ UNCHANGED <<pod,worker,account,ready,mount,deleting,token>>
Next == Change \/ Issue \/ Review \/ Expire
Binding == accepted => token = <<pod,worker,account>>
Policy == accepted => (ready /\ mount /\ ~deleting)
=============================================================================
