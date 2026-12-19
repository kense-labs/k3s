--------------------------- MODULE PvcDelete ---------------------------
EXTENDS Naturals
CONSTANT Limit
\* A name can resolve to another UID at exactly the same revision.
\* The client snapshot and the server read are separate operations.
VARIABLES uid, rev, mounted, client, snapshot, deleted
vars == <<uid,rev,mounted,client,snapshot,deleted>>
Init == /\ uid = 1 /\ rev = 1 /\ mounted = FALSE
        /\ client = <<0,0>> /\ snapshot = <<0,0>> /\ deleted = FALSE
Observe == /\ client = <<0,0>>
           /\ client' = <<uid,rev>>
           /\ UNCHANGED <<uid,rev,mounted,snapshot,deleted>>
Read == /\ client # <<0,0>> /\ snapshot = <<0,0>>
        /\ client[1] = uid
        /\ client[2] = rev
        /\ snapshot' = <<uid,rev>>
        /\ UNCHANGED <<uid,rev,mounted,client,deleted>>
Recreate == /\ ~mounted /\ uid < Limit
            /\ uid' = uid + 1 /\ rev' = 1
            /\ UNCHANGED <<mounted,client,snapshot,deleted>>
Update == /\ rev < Limit /\ rev' = rev + 1
          /\ UNCHANGED <<uid,mounted,client,snapshot,deleted>>
Mount == /\ mounted' = ~mounted /\ UNCHANGED <<uid,rev,client,snapshot,deleted>>
Commit == /\ snapshot # <<0,0>>
          /\ snapshot[1] = uid
          /\ snapshot[2] = rev
          /\ ~mounted
          /\ deleted' = TRUE
          /\ UNCHANGED <<uid,rev,mounted,client,snapshot>>
Next == (~deleted /\ (Observe \/ Read \/ Recreate \/ Update \/ Mount \/ Commit)) \/ (deleted /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars
SameClaim == deleted => client[1] = uid
SameRevision == deleted => client[2] = rev
Detached == deleted => ~mounted
========================================================================
