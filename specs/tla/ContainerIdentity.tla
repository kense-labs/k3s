----------------------- MODULE ContainerIdentity -----------------------
EXTENDS Integers
CONSTANT Limit
VARIABLES pod, container, group, requireNonRoot, phase, uid, gid
vars == <<pod,container,group,requireNonRoot,phase,uid,gid>>
Missing == -1
IDs == Missing..Limit
Effective == IF container = Missing THEN pod ELSE container
Init ==
    /\ pod \in IDs /\ container \in IDs /\ group \in IDs
    /\ requireNonRoot \in BOOLEAN
    /\ phase = "Request" /\ uid = Missing /\ gid = Missing
Admit ==
    /\ phase = "Request"
    /\ ~requireNonRoot \/ Effective > 0
    /\ group = Missing \/ Effective # Missing
    /\ uid' = Effective /\ gid' = group
    /\ phase' = "Stored"
Relay ==
    /\ phase = "Stored"
    /\ uid' = uid /\ gid' = gid
    /\ phase' = "Agent"
Wire(id) == IF id = Missing THEN <<>> ELSE <<id>>
Decode(wrapper) == IF wrapper = <<>> THEN Missing ELSE wrapper[1]
Create ==
    /\ phase = "Agent"
    /\ uid' = Decode(Wire(uid))
    /\ gid' = Decode(Wire(gid))
    /\ phase' = "Created"
Run ==
    /\ phase = "Created"
    /\ uid' = IF uid = Missing THEN Limit ELSE uid
    /\ gid' = IF gid = Missing THEN uid' ELSE gid
    /\ phase' = "Running"
Exec ==
    /\ phase = "Running"
    /\ uid' = uid
    /\ gid' = gid
    /\ phase' = "Exec"
Next == /\ UNCHANGED <<pod,container,group,requireNonRoot>>
        /\ Admit \/ Relay \/ Create \/ Run \/ Exec \/ UNCHANGED <<uid,gid,phase>>
Spec == Init /\ [][Next]_vars
NonRoot == (phase # "Request" /\ requireNonRoot) => uid > 0
GroupHasUser == (phase # "Request" /\ group # Missing) => Effective # Missing
Preserved == (phase # "Request") =>
    /\ (Effective # Missing => uid = Effective)
    /\ (group # Missing => gid = group)
====
