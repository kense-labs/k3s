"""Count remaining sandbox and container resources in the isolated test daemon."""
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "krun/tests"))
from cri_soak_chaos import H2GrpcClient, pb_fields, pb_bytes


def count(sock, node=None, *, details=None):
    client = H2GrpcClient(sock)
    total = 0
    for method, labels in (("ListPodSandbox", 5), ("ListContainers", 8)):
        status, data = client.call("/runtime.v1.RuntimeService/" + method, b"")
        if status:
            raise RuntimeError((method, status))
        if details is not None:
            details[method] = []
            details[method+"Owners"] = []
            if method == "ListContainers":
                details["runtimeIds"] = []
        for field, wire, item in pb_fields(data):
            if field != 1 or wire != 2:
                raise ValueError("unexpected CRI list entry")
            tags = {}
            for key, _, encoded in pb_fields(item):
                if key == labels:
                    entry = {k: v for k, _, v in pb_fields(encoded)}
                    tags[entry[1]] = entry.get(2, b"")
            if node is None or tags.get(b"k3s.io/node") == node.encode():
                total += 1
                if details is not None:
                    fields = dict((k, v) for k, _, v in pb_fields(item))
                    sandbox = fields[1 if method == "ListPodSandbox" else 2]
                    sid = sandbox.decode("ascii")
                    details[method].append(sid)
                    uid = tags[b"k3s.io/uid"].decode("ascii")
                    details[method+"Owners"].append((sid,uid))
                    if method == "ListContainers":
                        cid = fields[1].decode("ascii")
                        details["runtimeIds"].append((uid,"krun://"+cid))
    client.close()
    return total


def cleanup_test_sandboxes(sock):
    # Only used by the private, temporary daemon created for this test run.
    client = H2GrpcClient(sock)
    try:
        status, data = client.call("/runtime.v1.RuntimeService/ListPodSandbox",b"")
        if status:
            raise RuntimeError(("ListPodSandbox",status))
        for field, _, item in pb_fields(data):
            if field == 1:
                sid = next(v for k,_,v in pb_fields(item) if k == 1)
                status,_ = client.call("/runtime.v1.RuntimeService/RemovePodSandbox",pb_bytes(1,sid))
                if status:
                    raise RuntimeError(("RemovePodSandbox",sid,status))
    finally:
        client.close()


def remaining_pods(sock, db_file):
    import json
    import sqlite3
    import time
    from contextlib import closing

    uri = Path(db_file).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
        db.row_factory = sqlite3.Row
        pods = [dict(row) for row in db.execute("""
            SELECT id, namespace, name, phase, node_name, node_uid, owner_uid,
                   finalizer, deletion_timestamp_ms, runtime_container_id
              FROM k3s_pods ORDER BY id
        """)]
    print(json.dumps(dict(time_ms=time.time_ns() // 1_000_000, remaining=pods)), flush=True)
    details = {}
    count(sock, details=details)
    print(json.dumps(details), flush=True)


if __name__ == "__main__":
    endpoint = os.environ["K3S_TEST_CRI"].removeprefix("unix://")
    if sys.argv[1:2] == ["--remaining-pods"]:
        remaining_pods(endpoint, sys.argv[2])
    else:
        print(count(endpoint, *sys.argv[1:]))


def stage_created(sock, pod, node_uid, *, sandbox_attempt=None):
    """Stage a sandbox attempt or a created container in a private daemon."""
    meta = pod["metadata"]
    container = pod["spec"]["containers"][0]
    labels = {"managed-by":"k3s", "uid":meta["uid"], "node":pod["spec"]["nodeName"],
              "node-uid":node_uid, "namespace":meta["namespace"], "pod":meta["name"]}

    def field(index, value):
        return pb_bytes(index, value.encode())

    def pairs(index, values):
        return b"".join(pb_bytes(index, field(1,k)+field(2,v)) for k,v in values.items())

    client = H2GrpcClient(sock)
    try:
        def create(method, body):
            status, result = client.call("/runtime.v1.RuntimeService/"+method, body)
            assert status == 0, (method,status)
            return next(v.decode() for k,_,v in pb_fields(result) if k == 1)
        metadata = field(1,meta["name"])+field(2,meta["uid"])+field(3,meta["namespace"])
        tags = {"k3s.io/"+k:v for k,v in labels.items()}
        if sandbox_attempt is not None:
            tags["k3s.io/start-attempt"] = sandbox_attempt
        sandbox = pb_bytes(1,metadata)+field(2,meta["name"])+pairs(6,tags)
        sid = create("RunPodSandbox",pb_bytes(1,sandbox))
        if sandbox_attempt is not None:
            return sid,None
        tags["k3s.io/sandbox"] = sid
        cfg = (pb_bytes(1,field(1,meta["name"])) + pb_bytes(2,field(1,container["image"])) +
               b"".join(field(3,arg) for arg in container["command"]) +
               pairs(6,{item["name"]:item["value"] for item in container["env"]}) + pairs(9,tags))
        cid = create("CreateContainer",field(1,sid)+pb_bytes(2,cfg)+pb_bytes(3,sandbox))
        return sid,cid
    finally:
        client.close()


def remove_staged(sock,sid):
    client = H2GrpcClient(sock)
    try:
        status,_ = client.call("/runtime.v1.RuntimeService/RemovePodSandbox",pb_bytes(1,sid.encode()))
        assert status == 0, status
    finally:
        client.close()
