---- MODULE NodeWrite ----
EXTENDS Naturals, Sequences
CONSTANT Limit
VARIABLES row, prior, op, writes, events, stale
vars == <<row,prior,op,writes,events,stale>>
New(u) == [uid |-> u, rev |-> 1, live |-> TRUE, cordon |-> FALSE, label |-> FALSE]
Init ==
    /\ row = New(1) /\ prior = row /\ op = "idle"
    /\ writes = <<>> /\ events = <<>> /\ stale = FALSE
\* An administrator loads one snapshot before preparing a patch or deletion.
Load ==
    /\ row.live /\ op = "idle" /\ op' \in {"patch","delete"}
    /\ prior' = row
    /\ UNCHANGED <<row,writes,events,stale>>
\* Independent lease renewal and same-name replacement can occur during the read gap.
Renew ==
    /\ row.live /\ row.rev < Limit
    /\ row' = [row EXCEPT !.rev = @ + 1]
    /\ UNCHANGED <<prior,op,writes,events,stale>>
Replace ==
    /\ row.uid < Limit
    /\ row' = New(row.uid + 1)
    /\ UNCHANGED <<prior,op,writes,events,stale>>
Matches ==
    /\ row.live
    /\ row.uid = prior.uid
    /\ row.rev = prior.rev
Commit ==
    /\ op # "idle" /\ Matches /\ row.rev < Limit
    /\ row' = IF op = "delete"
              THEN [row EXCEPT !.live = FALSE, !.rev = @ + 1]
              ELSE [row EXCEPT !.cordon = ~prior.cordon, !.label = ~prior.label, !.rev = @ + 1]
    /\ writes' = Append(writes, <<row.uid,row.rev+1,op>>)
    /\ events' = Append(events, <<prior.uid,prior.rev+1,op>>)
    /\ stale' = (prior # row)
    /\ op' = "idle"
    /\ UNCHANGED prior
\* Failed SQL, a failed event insert or a rejected precondition leaves no publication.
Abort ==
    /\ op # "idle" /\ op' = "idle"
    /\ UNCHANGED <<row,prior,writes,events,stale>>
Done == ~row.live /\ row.uid = Limit /\ op = "idle" /\ UNCHANGED vars
Next == Done \/ Load \/ Renew \/ Replace \/ Commit \/ Abort
Spec == Init /\ [][Next]_vars
Fresh == ~stale
AtomicFields == row.cordon = row.label
ExactEvents == writes = events
====
