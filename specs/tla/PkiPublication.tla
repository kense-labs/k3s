------------------------- MODULE PkiPublication -------------------------
EXTENDS Naturals
CONSTANT Limit
VARIABLES files, directory, config, running, silent
vars == <<files,directory,config,running,silent>>
\* Each key and certificate carries the identity of its public point.
\* Missing or corrupt files have identity 0. A leaf also records its signer.
Missing(i) == IF i < 3 THEN 0 ELSE <<0,0>>
Empty == [i \in 1..6 |-> Missing(i)]
Bundle(root,leaf) == <<root,root,<<root,leaf>>,<<root,leaf>>,<<root,leaf>>,<<root,leaf>>>>
Init == /\ files = Empty /\ directory = FALSE /\ config = FALSE
        /\ running = FALSE /\ silent = FALSE
ValidRoot == files[2] # 0 /\ files[1] = files[2]
ValidServer == files[4][1] # 0 /\ files[3] = files[4] /\ files[4][1] = files[2]
ValidAdmin == files[6][1] # 0 /\ files[5] = files[6] /\ files[6][1] = files[2]
\* Only the absence of both data sources allows automatic initialization.
Bootstrap ==
    /\ ~directory /\ ~config
    /\ files' = Bundle(1,1) /\ directory' = TRUE
    /\ silent' = (directory \/ config)
    /\ UNCHANGED <<config,running>>
Start ==
    /\ directory
    /\ ValidRoot
    /\ ValidServer
    /\ ValidAdmin
    /\ running' = TRUE /\ config' = TRUE
    /\ UNCHANGED <<files,directory,silent>>
\* Explicit rotation, or interruption after any atomic file replacement.
\* A leaf renewal retains the first two files.
Issue(root,leaf,last,first) ==
    /\ IF first = 3 THEN ValidRoot /\ root = files[2] ELSE TRUE
    /\ files' = [i \in 1..6 |-> IF i \in first..last THEN Bundle(root,leaf)[i] ELSE files[i]]
    /\ directory' = TRUE
    /\ UNCHANGED <<config,running,silent>>
Damage ==
    /\ directory
    /\ \/ /\ files' = Empty /\ directory' = FALSE
       \/ /\ \E i \in 1..6 : files' = [files EXCEPT ![i] = Missing(i)]
          /\ directory' = TRUE
    /\ UNCHANGED <<config,running,silent>>
Step == \/ Bootstrap \/ Start \/ Damage
        \/ \E root,leaf \in 1..Limit, last \in 0..6, first \in {1,3} : Issue(root,leaf,last,first)
Next == IF running THEN running' = FALSE /\ UNCHANGED <<files,directory,config,silent>> ELSE Step
Spec == Init /\ [][Next]_vars
NoSilentReplacement == ~silent
TrustedRoot == running => ValidRoot
ServerPair == running => ValidServer
AdminPair == running => ValidAdmin
========================================================================
