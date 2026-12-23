----------------------- MODULE ServiceUdpWithdrawal -----------------------
EXTENDS Naturals
CONSTANT Capacity
VARIABLES phase, pending, closing, ack, crossed
vars == <<phase, pending, closing, ack, crossed>>

Init == /\ phase = "poll" /\ pending = 0
        /\ closing = FALSE /\ ack = FALSE /\ crossed = FALSE
Enqueue == /\ ~closing /\ pending < Capacity
           /\ pending' = pending + 1
           /\ UNCHANGED <<phase, closing, ack, crossed>>
Revoke == /\ ~closing /\ closing' = TRUE
          /\ UNCHANGED <<phase, pending, ack, crossed>>
\* Successful last readiness check admits a single nonblocking send.
\* Shutdown may race that send. No new admission may follow shutdown.
Admit == /\ phase = "poll" /\ pending > 0 /\ ~closing
         /\ pending' = pending - 1 /\ phase' = "send"
         /\ crossed' = closing
         /\ UNCHANGED <<closing, ack>>
Send == /\ phase = "send" /\ phase' = "upstream"
        /\ UNCHANGED <<closing, pending, ack, crossed>>
\* A reply or timeout can return control to the guest poll. Neither is
\* required for withdrawal, since shutdown wakes both waits.
AcceptReply == /\ phase = "upstream" /\ ~closing
               /\ phase' = "reply" /\ crossed' = closing
               /\ UNCHANGED <<closing, pending, ack>>
Return == /\ (phase = "reply" \/ (phase = "upstream" /\ ~closing))
          /\ phase' = "poll" /\ UNCHANGED <<closing, pending, ack, crossed>>
Wake == /\ closing /\ phase \in {"poll", "upstream"}
        /\ phase' = "joined" /\ UNCHANGED <<closing, pending, ack, crossed>>
Remove == /\ phase = "joined" /\ ~ack
          /\ ack' = TRUE /\ pending' = 0
          /\ UNCHANGED <<phase, closing, crossed>>
Idle == ack /\ UNCHANGED vars
Next == Enqueue \/ Revoke \/ Admit \/ Send \/ AcceptReply \/ Return \/ Wake \/ Remove \/ Idle
Spec == Init /\ [][Next]_vars /\ WF_vars(Send) /\ WF_vars(Return) /\ WF_vars(Wake) /\ WF_vars(Remove)
NoStaleAdmission == ~crossed
JoinedBeforeRemoval == ack => (closing /\ phase = "joined" /\ pending = 0)
Withdrawal == closing ~> ack
=============================================================================
