---- MODULE ProxyRelay ----
EXTENDS Naturals, Sequences
CONSTANT Limit
VARIABLES read, sent, pending, closed
vars == <<read, sent, pending, closed>>
Directions == {0, 1}
\* Distinct symbols identify direction and offset. A recv can supply one
\* or two symbols. A short send accepts one symbol, EAGAIN stutters.
Input(d) == [i \in 1..Limit |-> d * Limit + i]
Init ==
    /\ read = [d \in Directions |-> 0]
    /\ sent = [d \in Directions |-> <<>>]
    /\ pending = sent
    /\ closed = {}
Receive(d,n) ==
    /\ read[d] + n <= Limit
    /\ pending[d] = <<>>
    /\ read' = [read EXCEPT ![d] = @ + n]
    /\ pending' = [pending EXCEPT ![d] = SubSeq(Input(d),read[d]+1,read[d]+n)]
    /\ UNCHANGED <<sent, closed>>
Send(d) ==
    /\ pending[d] # <<>>
    /\ sent' = [sent EXCEPT ![d] = Append(@, Head(pending[d]))]
    /\ pending' = [pending EXCEPT ![d] = Tail(@)]
    /\ UNCHANGED <<read, closed>>
HalfClose(d) ==
    /\ d \notin closed
    /\ read[d] = Limit
    /\ Len(pending[d]) = 0
    /\ closed' = closed \cup {d}
    /\ UNCHANGED <<read, sent, pending>>
Step(d) == (\E n \in 1..2: Receive(d,n)) \/ Send(d) \/ HalfClose(d)
Next == (\E d \in Directions: Step(d)) \/ (closed = Directions /\ UNCHANGED vars)
Spec == Init /\ [][Next]_vars /\ (\A d \in Directions: WF_vars(Step(d)))
InOrder == \A d \in Directions: sent[d] \o pending[d] = SubSeq(Input(d),1,read[d])
Drained == \A d \in closed: sent[d] = Input(d)
Complete == <>(closed = Directions)
====
