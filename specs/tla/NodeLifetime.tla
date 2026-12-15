---- MODULE NodeLifetime ----
EXTENDS Naturals
CONSTANT Count
\* Consecutive instances of one DNS name. Zero means no record.
\* ticket holds an authenticated request that may outlive its credential.
VARIABLES epoch, live, issued, ticket, plan, pod, exposed, staleLease
vars == <<epoch,live,issued,ticket,plan,pod,exposed,staleLease>>
Init ==
    /\ epoch = 1 /\ live = FALSE /\ issued = 0 /\ ticket = 0
    /\ plan = 0 /\ pod = 0 /\ exposed = FALSE /\ staleLease = FALSE
Issue ==
    /\ issued = 0 /\ issued' = epoch
    /\ UNCHANGED <<epoch,live,ticket,plan,pod,exposed,staleLease>>
Authenticate ==
    /\ issued = epoch /\ ticket' = issued
    /\ UNCHANGED <<epoch,live,issued,plan,pod,exposed,staleLease>>
\* Registration and renewal revalidate the grant in a writer transaction.
Heartbeat ==
    /\ ticket # 0
    /\ ticket = issued
    /\ live' = TRUE
    /\ staleLease' = (ticket # epoch)
    /\ UNCHANGED <<epoch,issued,ticket,plan,pod,exposed>>
\* An independent request may finish registration while a prior call is paused.
Register ==
    /\ live = FALSE /\ issued = epoch /\ live' = TRUE
    /\ UNCHANGED <<epoch,issued,ticket,plan,pod,exposed,staleLease>>
Observe ==
    /\ live /\ plan' = epoch
    /\ UNCHANGED <<epoch,live,issued,ticket,pod,exposed,staleLease>>
Bind ==
    /\ live /\ pod = 0 /\ plan # 0
    /\ plan = epoch
    /\ pod' = plan
    /\ UNCHANGED <<epoch,live,issued,ticket,plan,exposed,staleLease>>
Access ==
    /\ live /\ pod # 0 /\ ticket # 0
    /\ ticket = pod
    /\ exposed' = (ticket # pod)
    /\ UNCHANGED <<epoch,live,issued,ticket,plan,pod,staleLease>>
Finalize ==
    /\ pod # 0 /\ pod' = 0
    /\ UNCHANGED <<epoch,live,issued,ticket,plan,exposed,staleLease>>
Delete ==
    /\ live /\ epoch < Count
    /\ pod = 0
    /\ epoch' = epoch + 1 /\ live' = FALSE
    /\ issued' = 0
    /\ UNCHANGED <<ticket,plan,pod,exposed,staleLease>>
Next == Register \/ Issue \/ Authenticate \/ Heartbeat \/ Observe \/ Bind \/ Access \/ Finalize \/ Delete
Spec == Init /\ [][Next]_vars
CurrentOwner == pod = 0 \/ (live /\ pod = epoch)
RetiredGrants == issued = 0 \/ issued = epoch
PrivatePod == exposed = FALSE
CurrentLease == staleLease = FALSE
====
