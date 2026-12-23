---- MODULE SecretWalCleanup ----
EXTENDS Naturals
CONSTANT Readers
VARIABLES stage, pins, encrypted, mainPlain, walPlain, ack
vars == <<stage, pins, encrypted, mainPlain, walPlain, ack>>

\* Standalone enable, starting with a disabled store. A passive checkpoint
\* can put a plaintext page in both files. Readers pin that WAL generation.
Init == /\ stage = "idle" /\ pins = 0 /\ encrypted = FALSE
        /\ mainPlain = FALSE /\ walPlain = TRUE /\ ack = FALSE
Read == /\ stage \in {"idle", "writing"} /\ pins < Readers /\ ~encrypted
        /\ pins' = pins + 1
        /\ UNCHANGED <<stage, encrypted, mainPlain, walPlain, ack>>
Release == /\ pins > 0 /\ pins' = pins - 1
           /\ UNCHANGED <<stage, encrypted, mainPlain, walPlain, ack>>
Passive == /\ ~encrypted /\ ~mainPlain /\ mainPlain' = TRUE
           /\ UNCHANGED <<stage, pins, encrypted, walPlain, ack>>
Begin == /\ stage = "idle" /\ stage' = "writing"
         /\ UNCHANGED <<pins, encrypted, mainPlain, walPlain, ack>>
Commit == /\ stage = "writing" /\ stage' = "pending" /\ encrypted' = TRUE
          /\ UNCHANGED <<pins, mainPlain, walPlain, ack>>
\* An interruption never acknowledges the logical commit as physical cleanup.
Interrupt == /\ stage \in {"writing","pending","flushed"} /\ stage' = "idle"
             /\ UNCHANGED <<pins, encrypted, mainPlain, walPlain, ack>>
Busy == /\ stage = "pending" /\ pins > 0 /\ stage' = "idle"
        /\ UNCHANGED <<pins, encrypted, mainPlain, walPlain, ack>>
Flush == /\ stage = "pending" /\ pins = 0 /\ stage' = "flushed"
         /\ mainPlain' = FALSE /\ walPlain' = FALSE
         /\ UNCHANGED <<pins, encrypted, ack>>
Report == /\ stage = "flushed" /\ stage' = "done" /\ ack' = TRUE
          /\ UNCHANGED <<pins, encrypted, mainPlain, walPlain>>
Done == stage = "done" /\ UNCHANGED vars
Next == Read \/ Release \/ Passive \/ Begin \/ Commit \/ Interrupt \/ Busy \/ Flush \/ Report \/ Done
\* Progress once transient failures stop and readers eventually release.
Spec == Init /\ [][Next]_vars /\ WF_vars(Release) /\ WF_vars(Begin)
        /\ WF_vars(Commit) /\ WF_vars(Flush) /\ WF_vars(Report)
NoEarlyAck == ack => (encrypted /\ ~mainPlain /\ ~walPlain /\ pins = 0)
SnapshotSafe == pins > 0 => walPlain
Atomic == stage \in {"pending","flushed","done"} => encrypted
Settles == (<>[][~Interrupt]_vars) => <>ack
====
