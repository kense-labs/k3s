---- MODULE MetadataWrite ----
EXTENDS Naturals, Sequences
CONSTANT Limit
VARIABLES row, prior, pending, events, writes, bad
vars == <<row, prior, pending, events, writes, bad>>
New(u) == [uid |-> u, rev |-> 1, value |-> 0, deleting |-> FALSE]
Init ==
    /\ row = New(1) /\ prior = row /\ pending = FALSE
    /\ events = <<>> /\ writes = 0 /\ bad = FALSE

\* One read/merge outside the write transaction, with competing commits.
Load ==
    /\ ~pending /\ ~row.deleting
    /\ prior' = row /\ pending' = TRUE
    /\ UNCHANGED <<row,events,writes,bad>>
CanCommit ==
    /\ prior.uid = row.uid
    /\ prior.rev = row.rev
    /\ ~row.deleting
Commit ==
    /\ pending /\ CanCommit /\ row.rev < Limit
    /\ row' = [row EXCEPT !.rev = @ + 1, !.value = prior.value + 1]
    /\ writes' = writes + 1
    /\ events' = Append(events, <<row.uid,row.rev+1>>)
    /\ bad' = (prior # row)
    /\ pending' = FALSE
    /\ UNCHANGED prior
RejectOrRollback ==
    /\ pending /\ pending' = FALSE
    /\ UNCHANGED <<row,prior,events,writes,bad>>
OtherWriter ==
    /\ ~row.deleting /\ row.rev < Limit
    /\ row' = [row EXCEPT !.rev = @ + 1, !.value = @ + 2]
    /\ UNCHANGED <<prior,pending,events,writes,bad>>
\* Model a deletion marker independently of version changes.
Mark ==
    /\ ~row.deleting
    /\ row' = [row EXCEPT !.deleting = TRUE]
    /\ UNCHANGED <<prior,pending,events,writes,bad>>
Recreate ==
    /\ row.deleting /\ row.uid < Limit
    /\ row' = New(row.uid + 1)
    /\ UNCHANGED <<prior,pending,events,writes,bad>>
Done == row.deleting /\ row.uid = Limit /\ ~pending /\ UNCHANGED vars
Next == Load \/ Commit \/ RejectOrRollback \/ OtherWriter \/ Mark \/ Recreate \/ Done
Spec == Init /\ [][Next]_vars
Fresh == ~bad
OneEvent == Len(events) = writes
Unique == \A i,j \in 1..Len(events) : i # j => events[i] # events[j]
====
