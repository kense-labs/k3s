---- MODULE SnapshotWatch ----
EXTENDS Naturals, FiniteSets
CONSTANT Writers
Ids == 1..Writers
VARIABLES phase, busy, rv, step, sampled, body, expired
vars == <<phase,busy,rv,step,sampled,body,expired>>
\* Each explicit pass registers before the first of two independent commits.
\* Other passes may overlap. A snapshot is allowed to finish at its deadline.
Init ==
    /\ phase = [i \in Ids |-> 0]
    /\ busy = 0 /\ rv = 0
    /\ step = "wait" /\ sampled = 0 /\ body = 0 /\ expired = FALSE
Advance(i) ==
    /\ phase[i] < 4
    /\ phase' = [phase EXCEPT ![i] = @ + 1]
    /\ busy' = CASE phase[i] = 0 -> busy + 1
                  [] phase[i] = 3 -> busy - 1
                  [] OTHER -> busy
    /\ rv' = IF phase[i] \in {1,2} THEN rv + 1 ELSE rv
    /\ UNCHANGED <<step,sampled,body,expired>>
Expire ==
    /\ ~expired /\ step # "sent"
    /\ expired' = TRUE
    /\ UNCHANGED <<phase,busy,rv,step,sampled,body>>
Poll ==
    /\ UNCHANGED <<phase,busy,rv,expired>>
    /\ CASE step = "wait" ->
              /\ rv > 0
              /\ sampled' = rv /\ step' = "check" /\ UNCHANGED body
         [] step = "check" ->
              /\ step' = IF busy > 0 /\ ~expired THEN "wait" ELSE "read"
              /\ UNCHANGED <<sampled,body>>
         [] step = "read" ->
              /\ body' = rv /\ step' = "validate" /\ UNCHANGED sampled
         [] step = "validate" ->
              /\ step' = IF sampled # rv /\ ~expired THEN "wait" ELSE "sent"
              /\ UNCHANGED <<sampled,body>>
         [] step = "sent" -> UNCHANGED <<step,sampled,body>>
Next == (\E i \in Ids : Advance(i)) \/ Poll \/ Expire
Spec == Init /\ [][Next]_vars /\ WF_vars(Poll) /\ WF_vars(Expire)
Counted == busy = Cardinality({i \in Ids : phase[i] \in 1..3})
\* No partial pass or mismatch at publication before timeout. Later commits
\* do not invalidate an earlier response.
Consistent == step = "sent" /\ ~expired =>
    /\ body = sampled
    /\ (rv = sampled => \A i \in Ids : phase[i] # 2)
Completes == (rv > 0) ~> (step = "sent")
====
