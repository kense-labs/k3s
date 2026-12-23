"""Match the compiled decoder against the pre-packing v1.37.3 descriptor set."""
import hashlib
import json
import sys

# Canonical [message boundaries, rows] from 94c56df src/interfaces/k8s_proto.k.
EXPECTED = "7699f882a45cc7ea54c3653187cfd55340a12d5b1a557057d435c533ceeabdce"


def check(lines):
    starts, ends, rows = [], [], []
    for line in lines:
        fields = line.rstrip("\n").split(" ")
        if fields[0] == "range" and len(fields) == 3:
            starts.append(int(fields[1]))
            ends.append(int(fields[2]))
        elif fields[0] == "field" and len(fields) == 6:
            rows.append([int(fields[1]), fields[2], *map(int, fields[3:])])
        else:
            raise ValueError("invalid decoder output")
    data = json.dumps([[starts, ends], rows], separators=(",", ":")).encode()
    if len(starts) != 505 or len(rows) != 1890 or hashlib.sha256(data).hexdigest() != EXPECTED:
        raise ValueError("Kubernetes v1.37.3 protobuf descriptor drift")
    print("PASS 505 message ranges and 1890 field descriptors")


if __name__ == "__main__":
    check(sys.stdin)
