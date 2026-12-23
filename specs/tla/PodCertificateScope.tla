-------------------------- MODULE PodCertificateScope --------------------------
EXTENDS Naturals
CONSTANT Ids
VARIABLES assignment, mounted, validProof, account, node, signer, key,
          pending, signedKey, result
vars == <<assignment,mounted,validProof,account,node,signer,key,pending,signedKey,result>>
Init == /\ assignment \in BOOLEAN /\ mounted \in BOOLEAN /\ validProof \in BOOLEAN
        /\ account = 1 /\ node = 1 /\ signer = 1 /\ key = 1
        /\ pending = <<>> /\ signedKey = 0 /\ result = "idle"

\* Assignment includes Pod UID, Node UID, lease, namespace and object version.
Issue == /\ result = "idle"
         /\ pending' = IF assignment /\ mounted /\ validProof
                       THEN <<account,node,signer,key>> ELSE <<>>
         /\ result' = IF pending' = <<>> THEN "rejected" ELSE "requested"
         /\ UNCHANGED <<assignment,mounted,validProof,account,node,signer,key,signedKey>>
\* One change between request and delivery may invalidate any binding.
Sign == /\ result = "requested"
        /\ assignment' \in BOOLEAN /\ mounted' \in BOOLEAN
        /\ account' \in 1..Ids /\ node' \in 1..Ids /\ signer' \in 1..Ids
        /\ key' \in 1..Ids /\ signedKey' \in 0..Ids
        /\ result' = "poll"
        /\ UNCHANGED <<validProof,pending>>
Poll == /\ result = "poll"
        /\ result' = IF assignment /\ mounted /\ pending[1] = account /\ pending[2] = node
                        /\ pending[3] = signer /\ pending[4] = key /\ signedKey = key
                     THEN "delivered" ELSE "blocked"
        /\ UNCHANGED <<assignment,mounted,validProof,account,node,signer,key,pending,signedKey>>
Retry == /\ result \in {"rejected","delivered","blocked"}
         /\ assignment' \in BOOLEAN /\ mounted' \in BOOLEAN /\ validProof' \in BOOLEAN
         /\ account' = 1 /\ node' = 1 /\ signer' = 1 /\ key' = 1
         /\ pending' = <<>> /\ signedKey' = 0 /\ result' = "idle"
Next == Issue \/ Sign \/ Poll \/ Retry
Requested == result = "requested" => assignment /\ mounted /\ validProof
IssueAvailable == result = "rejected" => ~(assignment /\ mounted /\ validProof)
Matches == assignment /\ mounted /\ pending = <<account,node,signer,key>> /\ signedKey = key
Bound == result = "delivered" => Matches
Available == result = "blocked" => ~Matches
=============================================================================
