---- MODULE SecretCheckpointRetry ----
EXTENDS Naturals
CONSTANT Limit
VARIABLES retries, held, pins, stage, walPlain
vars == <<retries, held, pins, stage, walPlain>>

\* One invocation after a committed rewrite. A concurrent checkpoint
\* can stay active forever. Its release does not release a reader.
Init == /\ retries = 0 /\ stage = "pending" /\ walPlain = TRUE
        /\ held \in BOOLEAN /\ pins \in BOOLEAN
Release == /\ stage = "pending" /\ held /\ held' = FALSE
           /\ UNCHANGED <<retries, pins, stage, walPlain>>
Retry == /\ stage = "pending" /\ held /\ retries < Limit
         /\ retries' = retries + 1
         /\ UNCHANGED <<held, pins, stage, walPlain>>
Reject == /\ stage = "pending" /\ IF held THEN retries = Limit ELSE pins
          /\ stage' = "failed"
          /\ UNCHANGED <<retries, held, pins, walPlain>>
Flush == /\ stage = "pending" /\ ~held /\ ~pins
         /\ stage' = "success" /\ walPlain' = FALSE
         /\ UNCHANGED <<retries, held, pins>>
Attempt == Retry \/ Reject \/ Flush
Done == stage # "pending" /\ UNCHANGED vars
Spec == Init /\ [][Release \/ Attempt \/ Done]_vars /\ WF_vars(Attempt)
Bounded == retries \in 0..Limit
Clean == stage = "success" => (~held /\ ~pins /\ ~walPlain)
Exhausted == stage = "failed" => (walPlain /\ IF held THEN retries = Limit ELSE pins)
Terminates == <>(stage # "pending")
====
