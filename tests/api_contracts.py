"""Exercise discovery, representations and namespace lifetimes through the live TLS API."""
import base64
from contextlib import closing
import sqlite3
from datetime import datetime
import http.client
import json
from pathlib import Path
import socket
import ssl
import sys
import time


class ApiConnection(http.client.HTTPSConnection):
    """Retire idle sockets before the server's five-second read deadline."""
    last_response = None

    def getresponse(self):
        response = super().getresponse()
        self.last_response = time.monotonic()
        return response

    def request(self, *args, **kwargs):
        # Slow, independent worker operations may leave this admin connection
        # idle. Decide before transmitting anything. Never replay a request.
        if self.last_response is not None and time.monotonic() - self.last_response >= 4:
            self.close()
            self.last_response = None
        return super().request(*args, **kwargs)


class Api:
    def __init__(self, port, tls, host="127.0.0.1"):
        if not ssl.HAS_TLSv1_3:
            raise RuntimeError(f"Live API tests require TLS 1.3. {sys.executable} uses {ssl.OPENSSL_VERSION}")
        context = ssl.create_default_context(cafile=tls/"server-ca.crt")
        context.verify_flags |= ssl.VERIFY_X509_STRICT
        context.load_cert_chain(tls/"client-admin.crt", tls/"client-admin.key")
        self.context = context
        self.conn = ApiConnection(host, port, context=context, timeout=10)

    def call(self, path, method="GET", body=None, status=(200,), table=False,
             content_type=None, raw=False, headers=None):
        accept = "text/plain" if raw else "application/json"
        if table:
            accept += ";as=Table;g=meta.k8s.io;v=v1"
        content = content_type or ("application/merge-patch+json" if method == "PATCH" else "application/json")
        if isinstance(body, bytes):
            if content_type is None:
                content = "application/vnd.kubernetes.protobuf"
        elif isinstance(body, str):
            body = body.encode()
        elif body is not None:
            body = json.dumps(body)
        req_headers = {"Content-Type": content, "Accept": accept}
        if headers:
            req_headers.update(headers)
        self.conn.request(method, path, body, req_headers)
        response = self.conn.getresponse()
        data = response.read()
        assert response.status in status, (method, path, response.status, status, data[:240])
        if raw:
            return data.decode("utf-8", errors="replace")
        obj = json.loads(data)
        if response.status >= 400:
            assert obj["kind"] == "Status" and obj["code"] == response.status, path
        return obj

    def create(self, path, name, **fields):
        obj = self.call(path, "POST", {"metadata": {"name": name}, **fields}, (201,))
        assert obj["metadata"]["name"] == name, path
        return obj


def pb_field(tag, data):
    assert 0 < tag < 16
    size = len(data)
    prefix = bytearray([(tag << 3) | 2])
    while size >= 128:
        prefix.append(128 | (size & 127))
        size >>= 7
    prefix.append(size)
    return bytes(prefix) + data


def protobuf(kind, payload):
    meta = pb_field(1, b"v1") + pb_field(2, kind)
    return b"k8s\0" + pb_field(1, meta) + pb_field(2, payload)


def configmap_wire(api, collection):
    for data in (False, {"key": 42}, {"key": ["bad"]}):
        api.call(collection, "POST", {"metadata":{"name":"invalid"}, "data":data}, (422,))
    api.call(collection+"/invalid", status=(404,))
    # Include a multi-byte length and unknown fixed32 fields in both map and message.
    unknown = b"\x7d\x00\x00\x00\x01"
    labels = [pb_field(11, pb_field(1, key) + pb_field(2, b"live")) for key in (b"stage", b"track")]
    meta = pb_field(1, b"wire") + b"".join(labels)
    data = pb_field(1, b"msg") + unknown + pb_field(2, b"A"*140)
    # A valid prefix must never commit if any later field is malformed.
    header = pb_field(1, meta)
    for broken in (header + b"\x12\x04x", header + b"\x20\x80", header + unknown[:-1],
                   header + b"\x7f", header + b"\x10\x01", header + header,
                   pb_field(1, meta + b"\x5a\x02x"),
                   pb_field(1, meta + pb_field(11,b"\x0a\x02x")),
                   header + pb_field(2,b"\x0a\x01k\x12\x02x"),
                   header + pb_field(2,data + pb_field(2,b"duplicate"))):
        api.call(collection, "POST", protobuf(b"ConfigMap", broken), (422,))
        api.call(collection+"/wire", status=(404,))
    # Singular scalar fields follow protobuf last-wins semantics.  Keep the
    # duplicate metadata container checks above strict while accepting a
    # repeated ObjectMeta.name and verifying the final value is persisted.
    duplicate = api.call(collection, "POST",
                         protobuf(b"ConfigMap", pb_field(1, meta + pb_field(1, b"other"))),
                         (201,))
    assert duplicate["metadata"]["name"] == "other"
    api.call(collection+"/other", "DELETE")
    payload = pb_field(1, meta) + pb_field(2, data) + b"\x20\x01" + unknown
    mutable = api.call(collection, "POST",
                       protobuf(b"ConfigMap", payload + b"\x20\x00"),
                       (201,))
    assert mutable["metadata"]["name"] == "wire" and not mutable.get("immutable", False)
    api.call(collection+"/wire", "DELETE")
    for wire in (protobuf(b"Secret",payload), protobuf(b"ConfigMap",header+b"\x20\x02"),
                 protobuf(b"ConfigMap",header+pb_field(3,data+pb_field(2,b"duplicate")))):
        api.call(collection,"POST",wire,(422,))
        api.call(collection+"/wire", status=(404,))
    # ConfigMap field 3 is binaryData in the Kubernetes v1 protobuf schema.
    # The API exposes its bytes as canonical base64 under binaryData while
    # field 2 remains the UTF-8 data map.
    binary = api.call(collection,"POST",protobuf(b"ConfigMap",header+pb_field(3,data)),(201,))
    assert binary["binaryData"]["msg"] == base64.b64encode(b"A"*140).decode()
    api.call(collection+"/wire","DELETE")
    created = api.call(collection, "POST", protobuf(b"ConfigMap", payload), (201,))
    target = collection+"/wire"
    assert created["immutable"] and created["data"] == {"msg":"A"*140}
    api.call(target, "PUT", {"data":{"msg":"replacement"}}, (422,))
    assert api.call(target) == created
    api.call(target, "DELETE")
    secrets = collection.rsplit("/",1)[0]+"/secrets"
    pair = pb_field(1,b"key") + pb_field(2,b"original")
    raw = header + pb_field(2,pair) + pb_field(3,b"Opaque")
    for tail in (b"\x28\x02",pb_field(4,b"\x0a\x02x")):
        api.call(secrets,"POST",protobuf(b"Secret",raw+tail),(422,))
        api.call(secrets+"/wire",status=(404,))
    duplicate_type = api.call(secrets,"POST",protobuf(b"Secret",raw+pb_field(3,b"Opaque")),(201,))
    assert duplicate_type["type"] == "Opaque"
    api.call(secrets+"/wire","DELETE")
    locked = api.call(secrets,"POST",protobuf(b"Secret",raw+b"\x28\x01"),(201,))
    assert locked["immutable"] is True
    api.call(secrets+"/wire","PATCH",{"stringData":{"key":"changed"}},(422,))
    assert api.call(secrets+"/wire") == locked
    api.call(secrets+"/wire","DELETE")
    override = pb_field(1,b"key") + pb_field(2,b"replacement")
    other = pb_field(1,b"other") + pb_field(2,b"\x01\t\n")
    raw += pb_field(2,other) + pb_field(4,override)
    secret = api.call(secrets,"POST",protobuf(b"Secret",raw),(201,))
    assert {k:base64.b64decode(v) for k,v in secret["data"].items()} == {"key":b"replacement","other":b"\x01\t\n"}
    api.call(secrets+"/wire","DELETE")
    print("  [OK] Protobuf rejects malformed partial writes, applies last-wins scalars, Secret stringData overrides data")


def node_writes(api, db_path):
    collection = "/api/v1/nodes"
    name = "node-edit"
    path = collection + "/" + name
    registration = {"metadata":{"name":name},"ip":"10.1.2.3","arch":"arm64","ready":False,"runtimeVersion":"krun://test"}
    api.call(collection,"POST",dict(registration,arch="x"*32),(422,))
    for version in (None, "containerd://2", "cri-o://1", "krun://", "krun://a\0b", "krun://"+"v"*57):
        api.call(collection,"POST",dict(registration,runtimeVersion=version),(422,))
    api.call(collection,"POST",{k:v for k,v in registration.items() if k!="runtimeVersion"},(422,))
    api.call(path,status=(404,))
    original = api.call(collection,"POST",registration)
    api.call(collection,"POST",dict(registration,runtimeVersion="other://1",ready=True),(422,))
    assert api.call(path) == original
    query = "?fieldSelector=metadata.name%3D" + name
    for route in (collection+query+"&watch=true", "/api/v1/watch/nodes"+query):
        event = api.call(route)
        assert event == {"type":"ADDED","object":original}
    assert api.call(collection+query)["items"] == [original]
    assert api.call(collection+query+"&labelSelector=kubernetes.io%2Fhostname%3Dmissing")["items"] == []
    api.call(collection+"?watch=true&fieldSelector=status.phase%3DReady",status=(422,))
    uid = original["metadata"]["uid"]
    rv = original["metadata"]["resourceVersion"]
    patch = {"metadata":{"uid":uid,"resourceVersion":rv,"labels":{"team":"blue","keep":"yes"}},
             "spec":{"unschedulable":True}}
    for bad in ({"spec":{"unschedulable":"false"}},{"spec":{"extra":True}},
                {"metadata":{"labels":{"k3s.io/runtime":"other"}}},
                {"metadata":{"labels":{"team":"a"*512}}},{"metadata":{"labels":{"team":1}}},
                {"status":{"conditions":[]},"unsupported":True},{"metadata":{"name":"other"}}):
        api.call(path,"PATCH",bad,(422,))
    with closing(sqlite3.connect(db_path, timeout=5)) as db:
        def events():
            return db.execute("SELECT event_type,aggregate_version FROM _kboot_outbox "
                              "WHERE aggregate_id=? AND event_type IN ('node.updated','node.deleted') "
                              "ORDER BY aggregate_version",(uid,)).fetchall()

        for table, action, condition in [
            ("k3s_nodes","UPDATE","NEW.name='node-edit'"),
            ("_kboot_outbox","INSERT","NEW.event_type='node.updated'")]:
            db.execute(f"CREATE TRIGGER reject_node BEFORE {action} ON {table} WHEN {condition} "
                       "BEGIN SELECT RAISE(ABORT,'injected node fault'); END")
            try:
                api.call(path,"PATCH",patch,(500,))
                assert api.call(path)==original and events()==[]
            finally:
                db.execute("DROP TRIGGER reject_node")
        db.execute("CREATE TRIGGER skip_node BEFORE UPDATE ON k3s_nodes WHEN NEW.name='node-edit' "
                   "BEGIN SELECT RAISE(IGNORE); END")
        try:
            api.call(path,"PATCH",patch,(409,))
            assert api.call(path)==original and events()==[]
        finally:
            db.execute("DROP TRIGGER skip_node")
        first = api.call(path,"PATCH",patch)
        assert first["spec"]["unschedulable"] and first["metadata"]["labels"]["team"]=="blue"
        assert int(first["metadata"]["resourceVersion"])==int(rv)+1
        api.call(path,"PATCH",patch,(409,))
        api.call(path,"DELETE",{"preconditions":{"resourceVersion":rv}},(409,))
        api.call(path,"DELETE",{"preconditions":{"uid":12}},(422,))
        assert api.call(path)==first
        second = api.call(path,"PATCH",{"metadata":{"labels":{"team":None,"new":"value"}}})
        labels = second["metadata"]["labels"]
        assert "team" not in labels and labels["keep"]=="yes" and labels["new"]=="value"
        second["spec"]["unschedulable"] = False
        third = api.call(path,"PUT",second)
        assert not third["spec"]["unschedulable"] and third["metadata"]["labels"]==labels
        assert api.call(path)==third
        renewed = api.call(collection,"POST",registration)
        assert renewed["metadata"]["labels"]==labels
        api.call(path,"PUT",third,(409,))
        db.execute("CREATE TRIGGER reject_delete BEFORE INSERT ON _kboot_outbox "
                   "WHEN NEW.event_type='node.deleted' BEGIN SELECT RAISE(ABORT,'injected'); END")
        try:
            api.call(path,"DELETE",{"preconditions":{"uid":uid}},(500,))
            assert api.call(path)==renewed
        finally:
            db.execute("DROP TRIGGER reject_delete")
        api.call(path,"DELETE",{"preconditions":{"uid":uid}})
        assert events()==[("node.updated",int(rv)+i) for i in (1,2,3)]+[("node.deleted",int(rv)+5)]
    api.call(path,"GET",status=(404,))
    api.call(path,"PATCH",patch,(404,))
    replacement = api.call(collection,"POST",registration)
    assert replacement["metadata"]["uid"]!=uid
    api.call(path,"DELETE",{"preconditions":{"uid":uid}},(409,))
    api.call(path,"PATCH",patch,(409,))
    assert api.call(path)==replacement
    # Changes to status belong to the status subresource. The main endpoint
    # must ignore them even when the supplied conditions would erase Ready.
    assert replacement["status"]["conditions"]
    ignored = api.call(path, "PATCH", {"status": {"conditions": []}}, (200,))
    assert ignored["status"] == replacement["status"] == api.call(path)["status"]
    api.call(path,"DELETE")


def discovery(api):
    assert api.call("/openapi/v2")["swagger"]=="2.0"
    api.conn.request("GET","/metrics")
    metrics = api.conn.getresponse()
    assert metrics.status==200 and b"k3s_apiserver_requests_total" in metrics.read()
    for path in ("/apis/storage.k8s.io/v1/storageclasses/missing","/api/v1/persistentvolumes/missing"):
        api.call(path,status=(404,))
    assert "v1" in api.call("/api")["versions"]
    groups = {g["name"]: g["preferredVersion"]["groupVersion"] for g in api.call("/apis")["groups"]}
    expected = {"apps": "deployments", "batch": "jobs", "networking.k8s.io": "ingresses",
                "storage.k8s.io": "storageclasses", "authorization.k8s.io": "selfsubjectaccessreviews",
                "rbac.authorization.k8s.io": "clusterroles", "apiextensions.k8s.io": "customresourcedefinitions",
                "apps.k3s.io": "widgets"}
    for group, resource in expected.items():
        version = groups[group]
        doc = api.call("/apis/" + version)
        assert doc["groupVersion"] == version and resource in {r["name"] for r in doc["resources"]}, group
    assert "pods" in {r["name"] for r in api.call("/api/v1")["resources"]}
    api.call("/api/v1/unregistered", status=(404,))
    runtime = api.call("/k3s/ddd")
    assert runtime["runtime"] == "krun" and runtime["krun_alive"]
    review = "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
    api.call(review, "POST", {"spec":{}}, (422,))
    for verb, resource, sub in (("get","pods","log"), ("create","pods","exec"),
                                ("delete","pods",""), ("update","configmaps","")):
        attrs = {"namespace":"demo","verb":verb,"resource":resource,"subresource":sub}
        result = api.call(review,"POST",{"spec":{"resourceAttributes":attrs}},(201,))
        assert result["status"]["allowed"]


def metadata_write(api, path):
    first = api.call(path)
    version = first["metadata"]["resourceVersion"]
    marker = "test.k3s.io/marker"
    for bad in ({"labels":{"key":True}}, {"annotations":{"note":"x"*4096}},
                {"name":"different"}, {"finalizers":["unsupported"]}):
        api.call(path,"PATCH",{"metadata":bad},(422,))
    api.call(path,"PATCH",{"metadata":{"uid":"wrong"}},(409,))
    for invalid in (None, 1.5):
        api.call(path,"PATCH",{"metadata":{},"kind":invalid},(422,))
    assert api.call(path)["metadata"]["resourceVersion"] == version
    api.call(path,"PATCH",{"metadata":{},"spec":{"unexpected":1}},(422,))
    patch = {"metadata":{"labels":{marker:"ready"},"annotations":{"note":"one","keep":"two"}}}
    updated = api.call(path,"PATCH",patch)
    meta = updated["metadata"]
    assert meta["uid"] == first["metadata"]["uid"] and int(meta["resourceVersion"]) > int(version)
    assert meta["labels"][marker] == "ready" and meta["annotations"]["note"] == "one"
    assert meta == api.call(path)["metadata"], path
    assert meta in [row["metadata"] for row in api.call(path.rsplit("/",1)[0])["items"]], path
    api.call(path,"PUT",first,(409,))
    cleared = api.call(path,"PATCH",{"metadata":{"labels":{marker:None},"annotations":{"note":None}}})
    assert marker not in cleared["metadata"].get("labels",{})
    annotations = cleared["metadata"]["annotations"]
    assert "note" not in annotations and annotations.pop("keep") == "two"
    restored = api.call(path,"PUT",cleared)
    assert restored["metadata"].get("annotations",{}) == first["metadata"].get("annotations",{})
    assert restored["metadata"] == api.call(path)["metadata"]


def representations(api):
    core = "/api/v1"
    apps = "/apis/apps/v1"
    network = "/apis/networking.k8s.io/v1"
    for base, resource, name, table in [
        (core, "pods", None, True), (core, "serviceaccounts", "reader-sa", False),
        (core, "services", "web-svc", True), (core, "endpoints", "web-svc", False),
        (core, "persistentvolumeclaims", "data-pvc", True), (core, "configmaps", "app-cfg", False),
        (core, "secrets", "app-sec", False), (apps, "deployments", "web", True),
        (apps, "daemonsets", "node-mon", True), (network, "ingresses", "web-ing", True),
        (network, "networkpolicies", None, True), (core, "events", None, True),
    ]:
        if resource in ("services","daemonsets","persistentvolumeclaims","ingresses"):
            metadata_write(api, base+"/namespaces/demo/"+resource+"/"+name)
        for scope in ("", "/namespaces/demo"):
            path = base + scope + "/" + resource
            doc = api.call(path)
            assert doc["kind"].endswith("List"), path
            items = doc["items"]
            if scope:
                assert all(row["metadata"]["namespace"] == "demo" for row in items), path
            if name:
                assert any(row["metadata"]["name"] == name for row in items), (path, name)
            if resource == "pods":
                assert any(row["metadata"]["name"].startswith("web-") for row in items)
            if table:
                check_table(api, path, name)
    for path in ("/api/v1/nodes", "/api/v1/persistentvolumes", "/apis/storage.k8s.io/v1/storageclasses"):
        records = api.call(path)["items"]
        assert records
        key = records[0]["metadata"]["name"]
        assert api.call(path+"/"+key)["metadata"]["name"] == key
        check_table(api, path, key)
    deployments = api.call(apps+"/namespaces/demo/deployments")["items"]
    owner = next(item["metadata"]["uid"] for item in deployments if item["metadata"]["name"]=="web")
    replicas = api.call(apps+"/namespaces/demo/replicasets")["items"]
    assert any(ref["uid"] == owner for item in replicas for ref in item["metadata"]["ownerReferences"])
    for resource, name in (("jobs", "compute-job"), ("cronjobs", "tick-cj")):
        items = api.call("/apis/batch/v1/namespaces/demo/"+resource)["items"]
        assert name in {v["metadata"]["name"] for v in items}


def check_table(api, path, name):
    table = api.call(path, table=True)
    assert table["kind"] == "Table" and table["apiVersion"] == "meta.k8s.io/v1", path
    columns = table["columnDefinitions"]
    assert columns and all(len(row["cells"]) == len(columns) for row in table["rows"]), path
    if name:
        assert any(name in row["cells"] for row in table["rows"]), (path, name)


def wait_for(api, path, phase):
    deadline = time.monotonic()+30
    while time.monotonic() < deadline:
        api.call("/k3s/reconcile", "POST")
        value = api.call(path, status=(200, 404))
        if phase is None and value.get("code") == 404:
            return
        if phase and value["kind"] == "Pod" and value["status"]["phase"] == phase:
            return value
        time.sleep(.1)
    raise AssertionError((path, phase, value["kind"]))


def verify_host_port(port, pod):
    expected = " ".join([pod["status"]["podIP"], pod["spec"]["nodeName"]]*2 +
                        [pod["metadata"]["namespace"], "__fieldRef:metadata.name"]).encode()
    assert pod["status"]["podIP"] and pod["spec"]["nodeName"]
    deadline = time.monotonic()+8
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1) as conn:
                with conn.makefile("rb") as stream:
                    data = stream.readline(1024).strip()
            if data:
                assert data == expected, (data, expected)
                return
        except OSError:
            pass
        time.sleep(.1)
    raise AssertionError("hostPort never delivered guest response")


def exec_contract(api, target, ready):
    for include_key in (False,True):
        headers = {"Connection":"Upgrade","Upgrade":"websocket","Sec-WebSocket-Version":"13"}
        if include_key:
            headers["Sec-WebSocket-Key"]="dGhlIHNhbXBsZSBub25jZQ=="
        api.conn.request("GET",target+"/exec",headers=headers)
        response = api.conn.getresponse()
        data = json.loads(response.read())
        api.conn.close()
        assert response.status==422 and data["code"]==422
    if ready:
        headers["Sec-WebSocket-Protocol"]="v4.channel.k8s.io"
        api.conn.request("GET",target+"/exec?command=/bin/echo&command=check&stdout=true",headers=headers)
        response = api.conn.getresponse()
        assert response.status==101 and response.getheader("Sec-WebSocket-Protocol")=="v4.channel.k8s.io"
        assert response.getheader("Sec-WebSocket-Accept")=="s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        response.close()
        api.conn.close()


def pipelined_list(api):
    with socket.create_connection(("127.0.0.1",api.conn.port),timeout=8) as raw:
        with api.context.wrap_socket(raw,server_hostname="127.0.0.1") as conn:
            conn.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n"
                         b"GET /api/v1/nodes HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            with conn.makefile("rb") as stream:
                replies = stream.read()
            assert replies.count(b"HTTP/1.1 200 OK")==2 and b'"NodeList"' in replies


def storage_contract(api, claims):
    def spec(value):
        return {"resources":{"requests":{"storage":value}}}

    for value in (None, 0, "", "-1", "0Mi", "1MB", "1.5Gi", "9223372036854775808", "8388608Ti"):
        api.call(claims,"POST",{"metadata":{"name":"invalid-size"},"spec":spec(value)},(422,))
    api.call(claims+"/invalid-size",status=(404,))
    for n,(value,mib) in enumerate((("32",1), ("1025Ki",2), ("10Mi",10), ("1Gi",1024),
                                    ("1Ti",1048576), ("1k",1), ("10M",10), ("1G",954), ("1T",953675))):
        name = f"size-{n}"
        claim = api.create(claims,name,spec=spec(value))
        assert claim["spec"]["resources"]["requests"]["storage"] == f"{mib}Mi", claim
        api.call(claims+"/"+name,"DELETE")
    print("  [OK] PVC byte quantities round up to MiB and invalid or overflowing requests leave no claim")


def pod_lifecycle(api):
    scope = "/api/v1/namespaces"
    name = "finalizer-check"
    path = scope+"/"+name
    pods = path+"/pods"
    target = pods+"/session"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    payload = {"metadata":{"name":"session","labels":{"stage":"one","track":"live"}},
               "spec":{"restartPolicy":"Never","containers":[{"name":"session","image":"alpine:3.10",
                         "ports":[{"containerPort":8081,"hostPort":port}],
                         "env":[{"name":key,"valueFrom":{"fieldRef":{"fieldPath":field}}}
                                for key,field in (("ADDRESS","status.podIP"),("NODE","spec.nodeName"),("NS","metadata.namespace"))],
                         "command":["/bin/sh","-c"],
                         "args":["while true; do echo $ADDRESS $NODE $(POD_IP) $(NODE_NAME) $NS $LITERAL | nc -l -p 8081; done"]}]}}
    container = payload["spec"]["containers"][0]
    container["env"].append({"name":"LITERAL", "value":"__fieldRef:metadata.name"})
    api.create(scope,name)
    watch_path = "/api/v1/watch/namespaces/"+name+"/pods"
    for collection in (pods,watch_path,"/api/v1/pods"):
        for bad in ("bad", "status.unknown=x", "metadata.name=x,", "spec.nodeName===x", "metadata.name="+"x"*256):
            api.call(collection+"?fieldSelector="+bad,status=(422,))
    configmap_wire(api, path+"/configmaps")
    bindings = "/apis/rbac.authorization.k8s.io/v1/namespaces/"+name+"/rolebindings"
    api.call(bindings,"POST",{"metadata":{"name":"missing-role"},
                              "subjects":[{"kind":"User","name":"test-user"}]},(422,))
    storage_contract(api,path+"/persistentvolumeclaims")
    for resource in ("jobs","cronjobs"):
        endpoint = "/apis/batch/v1/namespaces/"+name+"/"+resource
        assert api.call(endpoint)["items"] == []
        api.call(endpoint+"/absent",status=(404,))
        for fields in ({"command":"raw"},{"args":[1]},{"hostPort":1,"args":["x"*512]}):
            template = {"template":{"spec":{"containers":[{"image":"alpine:3.10",**fields}]}}}
            spec = {"jobTemplate":{"spec":template}} if resource=="cronjobs" else template
            api.call(endpoint,"POST",{"metadata":{"name":"invalid"},"spec":spec},(422,))
        if resource == "cronjobs":
            # CronJob PodTemplates support the same envFrom and container
            # ports fields as Pods. Keep these valid-field checks explicit so
            # the invalid probes above remain focused on rejected shapes.
            for suffix, fields in (("envfrom", {"envFrom":[{"secretRef":{"name":"x"}}]}),
                                   ("ports", {"ports":[{"containerPort":80}]})):
                template = {"template":{"spec":{"containers":[{"image":"alpine:3.10",**fields}]}}}
                obj = api.call(endpoint,"POST",{"metadata":{"name":"valid-"+suffix},
                                                   "spec":{"jobTemplate":{"spec":template}}},(201,))
                assert obj["metadata"]["name"] == "valid-"+suffix
                api.call(endpoint+"/valid-"+suffix,"DELETE",status=(200,202,204))
        assert api.call(endpoint)["items"] == []
    for bad in ({"name":"bad","image":"alpine:3.10","command":"sleep"},
                {"metadata":{"name":"bad"},"spec":{"containers":[container,container]}},
                {"metadata":{"name":"bad"},"spec":{"containers":{"main":container}}}):
        api.call(pods,"POST",bad,(422,))
    for field, value in (("command","raw"),("args",["valid",42]),("args",["before\0after"]),
                         ("env",{}),("env",[{}]),("env",[{"name":"X","value":False}]),
                         ("env",[{"name":"X"},{"name":"X"}]),
                         ("env",[{"name":"X","value":"x","valueFrom":{}}]),
                         ("env",[{"name":"X","valueFrom":{"fieldRef":{"fieldPath":"unknown"}}}]),
                         ("ports",{}),("ports",[{"containerPort":80},{"containerPort":65536}]),
                         ("ports",[{"containerPort":80,"hostPort":-1}]),("args",["x"*8192]), ("command",["x"*4096]), ("env",[{"name":"X","value":"v"*1024}])):
        invalid = {"metadata":payload["metadata"],"spec":{"containers":[{**container,field:value}]}}
        api.call(pods,"POST",invalid,(422,))
    extended = {"name":"extended","image":"alpine:3.10","command":["x"*256],"args":["x"*512],
                "ports":[{"containerPort":80},{"containerPort":81}]}
    api.call(pods,"POST",{"metadata":{"name":"extended"},
                          "spec":{"nodeSelector":{"test":"offline"},"containers":[extended]}},(201,))
    stored = api.call(pods+"/extended")["spec"]["containers"][0]
    for key, value in extended.items():
        assert stored[key] == value, key
    api.call(pods+"/extended","DELETE",status=(200,202,204))
    wait_for(api,pods+"/extended",None)
    api.call(pods,"POST",payload,(201,))
    first = wait_for(api,target,"Running")
    exec_contract(api,target,True)
    actual = first["spec"]["containers"][0]
    for field in ("env","args","command","ports"):
        assert actual[field] == container[field], field
    event = api.call("/api/v1/watch/namespaces/"+name+"/pods?fieldSelector=metadata.name%3Dsession")
    assert event["type"] == "ADDED" and event["object"]["metadata"]["uid"] == first["metadata"]["uid"]
    selector = "metadata.namespace=="+name+",metadata.name=session,status.phase!=Failed"
    for collection in (pods,"/api/v1/pods"):
        query = collection+"?fieldSelector="+selector
        for flag in ("1","true"):
            watched = api.call(query+"&watch="+flag)
            assert watched["type"]=="ADDED" and watched["object"]["metadata"]["uid"]==first["metadata"]["uid"]
        listed = api.call(query+"&notwatch=true")
        assert [p["metadata"]["uid"] for p in listed["items"]] == [first["metadata"]["uid"]]
    metadata_write(api,target)
    verify_host_port(port, first)
    api.call(target+"/exec", "POST", {"cmd":"exit 0"}, (422,))
    for query in ("?labelSelector=stage%3Done%2Ctrack%21%3Dstopped", "?fieldSelector=metadata.name%3Dsession",
                  "?labelSelector=stage", "?fieldSelector=metadata.namespace%3D"+name,
                  "?fieldSelector=spec.nodeName%3D"+first["spec"]["nodeName"]):
        assert [p["metadata"]["name"] for p in api.call(pods+query)["items"]] == ["session"]
    assert not api.call(pods+"?labelSelector=stage%21%3Done")["items"]
    assert not api.call(pods+"?fieldSelector=spec.nodeName%3Dabsent")["items"]
    assert not api.call(pods+"?fieldSelector=metadata.name%3Dsession%GG")["items"]
    assert not api.call(pods+"?fieldSelector=metadata.namespace%3Dabsent")["items"]
    assert not api.call(pods+"?fieldSelector=status.phase%21%3DRunning")["items"]
    api.call(path,"DELETE")
    wait_for(api,path,None)
    api.call(target,status=(404,))
    api.call(pods,"POST",payload,(404,))
    api.create(scope,name)
    api.call(pods,"POST",payload,(201,))
    second = wait_for(api,target,"Running")
    verify_host_port(port, second)
    assert first["metadata"]["uid"] != second["metadata"]["uid"]
    stale = {"uid":first["metadata"]["uid"],"expectedVersion":int(first["metadata"]["resourceVersion"]),
             "nodeName":first["spec"]["nodeName"]}
    api.call(target, "DELETE", {"preconditions":{"uid":first["metadata"]["uid"]}}, (409,))
    api.call(target, "DELETE", {"preconditions":{"resourceVersion":"0"}}, (409,))
    uid = pb_field(1, first["metadata"]["uid"].encode())
    api.call(target, "DELETE", protobuf(b"DeleteOptions", pb_field(2, uid)), (409,))
    # Repeated singular message fields are valid protobuf and retain the
    # precondition.  The stale UID therefore remains a conflict after the
    # decoder applies the duplicate field.
    api.call(target, "DELETE", protobuf(b"DeleteOptions", pb_field(2, uid+uid)), (409,))
    api.call(target, "DELETE", protobuf(b"DeleteOptions", b"\x12\x01\x01"), (422,))
    api.call(target, "DELETE", {"preconditions":{"uid":False}}, (422,))
    api.call(target+"/finalize","POST",stale,(409,))
    current = api.call(target)
    assert current["metadata"]["uid"] == second["metadata"]["uid"]
    assert current["status"]["phase"] == "Running"
    api.call(path,"DELETE")
    wait_for(api,path,None)


def policies(api, ns):
    root = "/apis/networking.k8s.io/v1/namespaces/"+ns+"/networkpolicies"
    path = root+"/isolate"
    spec = {"podSelector":{"matchLabels":{"role":"db"}}, "policyTypes":["Ingress"],
            "ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"name":"app"}}}]}]}
    first = api.create(root, "isolate", spec=spec)
    assert first["spec"] == api.call(path)["spec"] == spec
    assert first["spec"] == api.call(root)["items"][0]["spec"]
    check_table(api,root,"isolate")
    row, = api.call(root,table=True)["rows"]
    assert row["object"] == first and json.loads(row["cells"][1]) == spec["podSelector"]
    api.conn.request("PATCH",path,b"{}",{"Content-Type":"application/json-patch+json"})
    denied = api.conn.getresponse()
    assert denied.status == 422 and json.loads(denied.read())["code"] == 422
    api.call(root, "POST", first, (409,))
    api.call(path, "PATCH", [], (422,))
    api.call(path, "PATCH", {"metadata":{"name":"another"}}, (422,))
    api.call(path, "PATCH", {"spec":{"podSelector":None}}, (422,))
    api.call(path, "PATCH", {"spec":{"podSelector":{"matchLabels":{"x":"a"*2048}}}}, (422,))
    assert api.call(path) == first
    patch = {"ingress":None, "egress":[], "policyTypes":["Egress"]}
    second = api.call(path, "PATCH", {"spec":patch})
    assert second["spec"] == {"podSelector":spec["podSelector"],"egress":[],"policyTypes":["Egress"]}
    assert second["metadata"]["uid"] == first["metadata"]["uid"]
    assert second["metadata"]["resourceVersion"] != first["metadata"]["resourceVersion"]
    api.call(path, "PUT", first, (409,))
    assert api.call(path) == second
    second["spec"] = spec
    third = api.call(path, "PUT", second)
    assert third["spec"] == api.call(path)["spec"] == spec
    assert third["metadata"]["creationTimestamp"] == first["metadata"]["creationTimestamp"]
    api.call(path, "DELETE")
    api.call(path, status=(404,))


def data_writes(api, ns, db, *, interleave):
    for resource in ("configmaps", "secrets"):
        secret = resource == "secrets"
        endpoint = "/api/v1/namespaces/"+ns+"/"+resource
        path = endpoint+"/write"
        encode = lambda s: base64.b64encode(s.encode()).decode() if secret else s
        body = {"metadata":{"name":"write"}, "data":{"keep":encode("alpha"),"drop":encode("beta")}}
        if secret:
            body["stringData"] = {"keep":"override"}
        first = api.call(endpoint,"POST",body,(201,))
        def stored_version(obj):
            row = db.execute(f"SELECT version,rv FROM k3s_{resource} WHERE id=? AND namespace=? AND name='write'",
                             (obj["metadata"]["uid"], ns)).fetchone()
            assert row and int(obj["metadata"]["resourceVersion"]) == row[1], row
            return row
        version, revision = stored_version(first)
        api.call(endpoint,"POST",body,(409,))
        assert api.call(path) == first
        assert first["data"]["keep"] == encode("override" if secret else "alpha")
        for bad in ({"metadata":{"uid":"stale"}},{"metadata":{"resourceVersion":"0"}}):
            api.call(path,"PATCH",bad,(409,))
        for bad in ({"metadata":{"name":"wrong"}},{"metadata":{"namespace":"wrong"}},
                    {"metadata":{"resourceVersion":1}}, {"data":{"invalid/key":"x"}},
                    {"data":{"x":True}}, {"data":[]}, {"binaryData":{"bad":"a"}}):
            api.call(path,"PATCH",bad,(422,))
        for invalid in ({"spec":{}},{"immutable":"true"},{"kind":"Pod"},{"apiVersion":"v2"}):
            api.call(path,"PATCH",invalid,(422,))
        if secret:
            api.call(endpoint,"POST",{**body,"immutable":True},(409,))
            immutable = {**body, "metadata": {"name": "locked"}, "immutable": True}
            locked = api.call(endpoint, "POST", immutable, (201,))
            assert locked["immutable"] is True
            api.call(endpoint+"/locked", "PATCH", {"data": {"keep": encode("modified")}}, (422,))
            api.call(endpoint+"/locked", "PATCH", {"immutable": False}, (422,))
            assert api.call(endpoint+"/locked") == locked
            api.call(endpoint+"/locked", "DELETE")
            api.call(path,"PATCH",{"data":{"x":"bad!"}},(422,))
            api.call(path,"PATCH",{"type":"kubernetes.io/tls"},(422,))
        assert api.call(path) == first
        patch = {"metadata":{"resourceVersion":first["metadata"]["resourceVersion"]},
                 "data":{"drop":None,"added":encode("one")}}
        if interleave and not secret:
            other = api.create(endpoint, "interleaved", data={"key":"value"})
            assert int(other["metadata"]["resourceVersion"]) > revision
        second = api.call(path,"PATCH",patch)
        assert second["data"] == {"keep":first["data"]["keep"],"added":encode("one")}
        assert second == api.call(path)
        assert second["metadata"]["uid"] == first["metadata"]["uid"]
        assert second["metadata"]["creationTimestamp"] == first["metadata"]["creationTimestamp"]
        updated_version, updated_revision = stored_version(second)
        assert updated_version == version + 1 and updated_revision > revision
        if interleave and not secret:
            assert updated_revision > int(other["metadata"]["resourceVersion"])
            api.call(endpoint+"/interleaved", "DELETE")
        elif secret:
            assert int(second["metadata"]["resourceVersion"]) > int(first["metadata"]["resourceVersion"])
        else:
            assert int(second["metadata"]["resourceVersion"]) == int(first["metadata"]["resourceVersion"])+1
        api.call(path,"PUT",first,(409,))
        second["data"] = {"only":encode("replacement")}
        third = api.call(path,"PUT",second)
        assert third["data"] == second["data"] and api.call(path) == third
        assert third in api.call(endpoint)["items"]
        assert api.call(path,"PATCH",{"data":None})["data"] == {}
        api.call(path,"DELETE")
        api.call(path,"PUT",third,(404,))
        fresh = api.call(endpoint,"POST",body,(201,))
        api.call(path,"PATCH",{"metadata":{"uid":first["metadata"]["uid"]},"data":None},(409,))
        assert api.call(path) == fresh
        api.call(path,"DELETE")


def namespace_lifecycle(api, db_path):
    root = "/api/v1/namespaces"
    ns = "lifetime"
    path = root+"/"+ns
    widgets = "/apis/apps.k3s.io/v1/namespaces/"+ns+"/widgets"
    start = int(time.time())
    created = api.create(root, ns)["metadata"]
    before = created["uid"]
    stamp = created["creationTimestamp"]
    assert start <= datetime.fromisoformat(stamp.replace("Z","+00:00")).timestamp() <= time.time()
    assert api.call(path)["metadata"]["creationTimestamp"] == stamp
    default = path+"/serviceaccounts/default"
    account = api.call(default)["metadata"]["uid"]
    assert api.call(path)["status"]["phase"] == "Active"
    assert ns in {v["metadata"]["name"] for v in api.call(root)["items"]}
    api.call(root, "POST", {"metadata":{"name":ns}}, (409,))
    api.call(root+"/default", "DELETE", status=(403,))
    policies(api, ns)
    with closing(sqlite3.connect(db_path)) as db:
        data_writes(api, ns, db, interleave=True)
    api.create(widgets, "old", apiVersion="apps.k3s.io/v1", kind="Widget", spec={"tier":"red"})
    api.create(path+"/configmaps", "old", data={"key":"before"})
    api.create(path+"/serviceaccounts", "old")
    secret = base64.b64encode(b"value").decode()
    api.create(path+"/secrets", "old", data={"key":secret})
    api.call(path, "DELETE")
    api.call(path, status=(404,))
    after = api.create(root, ns)["metadata"]
    assert after["uid"] != before
    assert api.call(default)["metadata"]["uid"] != account
    api.call(path, "DELETE", {"preconditions":{"uid":before}}, (409,))
    api.call(path, "DELETE", {"preconditions":{"resourceVersion":"0"}}, (409,))
    for bad in ("invalid", {"uid":""}, {"resourceVersion":1}):
        api.call(path, "DELETE", {"preconditions":bad}, (422,))
    for endpoint in (widgets, path+"/configmaps", path+"/serviceaccounts", path+"/secrets", path+"/events"):
        assert not any(v["metadata"]["name"] == "old" for v in api.call(endpoint)["items"]), endpoint
    for resource, fields in (("secrets", {"stringData":{"key":"value"}}),
                             ("configmaps", {"data":{"key":"value"}}), ("serviceaccounts", {})):
        endpoint = path+"/"+resource
        api.create(endpoint, "record", **fields)
        value = api.call(endpoint+"/record")
        if resource == "configmaps":
            target = endpoint+"/record"
            updated = api.call(target,"PUT",{"data":{"key":"updated"},"immutable":True})
            assert updated["metadata"]["uid"] == value["metadata"]["uid"]
            assert updated["metadata"]["resourceVersion"] != value["metadata"]["resourceVersion"]
            assert updated["immutable"] and updated["data"]["key"] == "updated"
            api.call(target,"PUT",{"data":{"key":"rejected"}},(422,))
            assert api.call(target) == updated
        if resource == "secrets":
            assert base64.b64decode(value["data"]["key"]) == b"value"
        api.call(endpoint+"/record", "DELETE")
        api.call(endpoint+"/record", status=(404,))
    api.call(path, "DELETE", {"preconditions":{k:after[k] for k in ("uid","resourceVersion")}})
    api.call(path, "DELETE", status=(404,))


def enterprise_api_contracts(api):
    """Exercise enterprise K8s v1.37 APIs: PDB, CRD SSA/PUT/PATCH, LimitRange,
    EndpointSlice mirroring, Pod resize/ephemeral/status/logs/finalizers,
    Indexed Job, DaemonSet status, Deployment RS adoption/rollback, RC, Node status."""
    ns = "ent-contracts"
    ns_path = "/api/v1/namespaces/" + ns
    api.create("/api/v1/namespaces", ns)
    try:
        # 1. PodDisruptionBudget full lifecycle (int, %, null, PUT, status subresource)
        pdbs = f"/apis/policy/v1/namespaces/{ns}/poddisruptionbudgets"
        pdb_path = pdbs + "/pdb-1"
        api.call(pdbs, "POST", {
            "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
            "metadata": {"name": "pdb-1", "namespace": ns},
            "spec": {"minAvailable": 1, "selector": {"matchLabels": {"app": "pdb-v1"}}},
        }, (201,))
        assert api.call(pdb_path)["spec"]["minAvailable"] == 1
        patched_pdb = api.call(pdb_path, "PATCH", {
            "spec": {"minAvailable": "50%", "maxUnavailable": None,
                     "selector": {"matchLabels": {"app": "pdb-v2"}}},
        })
        assert patched_pdb["metadata"]["name"] == "pdb-1"
        api.call(pdb_path, "PUT", {
            "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
            "metadata": {"name": "pdb-1", "namespace": ns},
            "spec": {"maxUnavailable": 1, "minAvailable": None,
                     "selector": {"matchLabels": {"app": "pdb-v2"}}},
        })
        api.call(pdb_path + "/status", "PATCH", {
            "status": {"currentHealthy": 2, "desiredHealthy": 1,
                       "disruptionsAllowed": 1, "expectedPods": 2},
        })
        api.call(pdb_path + "/status", "PUT", {
            "apiVersion": "policy/v1", "kind": "PodDisruptionBudget",
            "metadata": {"name": "pdb-1", "namespace": ns},
            "status": {"currentHealthy": 3, "desiredHealthy": 2,
                       "disruptionsAllowed": 1, "expectedPods": 3},
        })
        api.call(pdb_path, "DELETE")

        # 2. Namespaced & Cluster-scoped CRD SSA / merge PATCH / JSON-Patch test / PUT / labelSelector
        widgets = f"/apis/apps.k3s.io/v1/namespaces/{ns}/widgets"
        w_path = widgets + "/ssa-w"
        api.call(w_path + "?fieldManager=k3s-test", "PATCH", {
            "apiVersion": "apps.k3s.io/v1", "kind": "Widget",
            "metadata": {"name": "ssa-w", "namespace": ns,
                         "labels": {"env": "prod", "tier": "high", "a": "x"}},
            "spec": {"tier": "silver"},
        }, content_type="application/apply-patch+yaml")
        merged_w = api.call(w_path, "PATCH", {"spec": {"tier": "gold"}})
        assert merged_w["spec"]["tier"] == "gold"
        jp_w = api.call(w_path, "PATCH", [
            {"op": "test", "path": "/spec/tier", "value": "gold"},
            {"op": "replace", "path": "/spec/tier", "value": "platinum"},
        ], content_type="application/json-patch+json")
        assert jp_w["spec"]["tier"] == "platinum"
        api.call(w_path, "PATCH", [
            {"op": "test", "path": "/spec/tier", "value": "wrong"},
        ], (422,), content_type="application/json-patch+json")
        api.call(w_path, "PUT", {
            "apiVersion": "apps.k3s.io/v1", "kind": "Widget",
            "metadata": {"name": "ssa-w", "namespace": ns,
                         "labels": {"env": "prod", "tier": "high", "a": "x"}},
            "spec": {"tier": "enterprise"},
        })
        # Exercise generic_store labelSelector parser: in, notin, !=, =, !key, key
        lsel = "env%20in%20(prod,staging),tier%20notin%20(low),a!=b,env=prod,!absent,env"
        es_path = f"/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices"
        api.call(es_path, "POST", {
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
            "addressType": "IPv4",
            "metadata": {"name": "sel-es", "namespace": ns,
                         "labels": {"env": "prod", "tier": "high", "a": "x"}},
            "endpoints": [], "ports": [],
        }, (201,))
        matched_es = api.call(es_path + "?labelSelector=" + lsel)["items"]
        assert [i["metadata"]["name"] for i in matched_es] == ["sel-es"]
        api.call(es_path + "/sel-es", "DELETE")
        api.call(w_path, "DELETE")

        crds = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions"
        api.call(crds, "POST", {
            "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
            "metadata": {"name": "clusterwidgets.apps.k3s.io"},
            "spec": {
                "group": "apps.k3s.io", "scope": "Cluster",
                "names": {"plural": "clusterwidgets", "kind": "ClusterWidget"},
                "versions": [{"name": "v1", "served": True, "storage": True}],
            },
        }, (201,))
        cw_path = "/apis/apps.k3s.io/v1/clusterwidgets/cw-1"
        try:
            api.call(cw_path + "?fieldManager=k3s-test", "PATCH", {
                "apiVersion": "apps.k3s.io/v1", "kind": "ClusterWidget",
                "metadata": {"name": "cw-1"}, "spec": {"mode": "a"},
            }, content_type="application/apply-patch+yaml")
            assert api.call(cw_path, "PATCH", {"spec": {"mode": "b"}})["spec"]["mode"] == "b"
            assert api.call(cw_path, "PUT", {
                "apiVersion": "apps.k3s.io/v1", "kind": "ClusterWidget",
                "metadata": {"name": "cw-1"}, "spec": {"mode": "c"},
            })["spec"]["mode"] == "c"
            assert api.call(cw_path)["spec"]["mode"] == "c"
            api.call(cw_path, "DELETE")
        finally:
            api.call(crds + "/clusterwidgets.apps.k3s.io", "DELETE", status=(200, 404))

        # 3. LimitRange min & max container enforcement
        lrs = ns_path + "/limitranges"
        api.call(lrs, "POST", {
            "apiVersion": "v1", "kind": "LimitRange",
            "metadata": {"name": "bounds", "namespace": ns},
            "spec": {"limits": [{"type": "Container",
                                 "min": {"cpu": "100m", "memory": "32Mi"},
                                 "max": {"cpu": "1", "memory": "256Mi"}}]},
        }, (201,))
        pods = ns_path + "/pods"
        api.call(pods, "POST", {
            "metadata": {"name": "too-small"},
            "spec": {"containers": [{"name": "c", "image": "alpine:3.10",
                                     "resources": {"requests": {"cpu": "50m", "memory": "32Mi"}}}]},
        }, (403,))
        api.call(pods, "POST", {
            "metadata": {"name": "too-big"},
            "spec": {"containers": [{"name": "c", "image": "alpine:3.10",
                                     "resources": {"limits": {"cpu": "2", "memory": "64Mi"}}}]},
        }, (403,))
        api.call(lrs + "/bounds", "DELETE")

        # 4. Endpoints -> EndpointSlice automatic mirroring
        eps = ns_path + "/endpoints"
        api.call(eps, "POST", {
            "apiVersion": "v1", "kind": "Endpoints",
            "metadata": {"name": "ep-mir", "namespace": ns},
            "subsets": [{"addresses": [{"ip": "10.244.0.99"}],
                         "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}]}],
        }, (201,))
        mir1 = api.call(es_path + "/ep-mir-mirror")
        assert mir1["endpoints"][0]["addresses"] == ["10.244.0.99"]
        api.call(eps + "/ep-mir", "PUT", {
            "apiVersion": "v1", "kind": "Endpoints",
            "metadata": {"name": "ep-mir", "namespace": ns},
            "subsets": [{"addresses": [{"ip": "10.244.0.100"}],
                         "ports": [{"name": "http", "port": 8080, "protocol": "TCP"}]}],
        })
        mir2 = api.call(es_path + "/ep-mir-mirror")
        assert mir2["endpoints"][0]["addresses"] == ["10.244.0.100"]
        api.call(eps + "/ep-mir", "DELETE")
        api.call(es_path + "/ep-mir-mirror", "DELETE", status=(200, 404))

        # 5. Multi-container Pod: /logs flags, /portforward, /resize, /ephemeralcontainers, /status, finalizers
        mp_path = pods + "/multi-pod"
        api.call(pods, "POST", {
            "metadata": {"name": "multi-pod", "namespace": ns, "labels": {"app": "multi-pod"}},
            "spec": {
                "restartPolicy": "Never",
                "initContainers": [{
                    "name": "init1", "image": "alpine:3.10",
                    "command": ["/bin/sh", "-c"], "args": ["exit 0"],
                    "resources": {"requests": {"cpu": "50m", "memory": "32Mi"},
                                  "limits": {"cpu": "100m", "memory": "64Mi"}},
                }],
                "containers": [
                    {
                        "name": "main", "image": "alpine:3.10",
                        "command": ["/bin/sh", "-c"],
                        "args": ["printf '2020-01-01T00:00:00Z old\\n2099-01-01T00:00:00Z fresh\\nI0101 00:00:00 klog\\n'; sleep 60"],
                        "resources": {"requests": {"cpu": "100m", "memory": "32Mi"},
                                      "limits": {"cpu": "200m", "memory": "64Mi"}},
                    },
                    {
                        "name": "side", "image": "alpine:3.10",
                        "command": ["/bin/sh", "-c"], "args": ["sleep 60"],
                        "resources": {"requests": {"cpu": "50m", "memory": "32Mi"},
                                      "limits": {"cpu": "100m", "memory": "64Mi"}},
                    },
                ],
            },
        }, (201,))
        wait_for(api, mp_path, "Running")
        # Wait briefly for stdout lines to flush
        for _ in range(20):
            if "fresh" in api.call(mp_path + "/log", raw=True):
                break
            time.sleep(0.05)
        log_ts = api.call(mp_path + "/log?timestamps=true&tailLines=5&limitBytes=1024&sinceSeconds=300", raw=True)
        assert "fresh" in log_ts
        log_st = api.call(mp_path + "/log?sinceTime=2025-01-01T00:00:00Z&tailLines=2", raw=True)
        assert "fresh" in log_st and "old" not in log_st
        assert api.call(mp_path + "/log?tailLines=0", raw=True) == ""
        api.call(mp_path + "/log?container=side", raw=True)
        api.call(mp_path + "/log?container=missing", status=(404,))
        api.call(mp_path + "/log?sinceSeconds=0", status=(422,))
        api.call(mp_path + "/log?tailLines=-1", status=(422,))
        api.call(mp_path + "/log?limitBytes=0", status=(422,))
        api.call(mp_path + "/portforward", "POST", {}, (422,))

        # /resize GET, PATCH (primary + sidecar + initContainer), PUT
        assert api.call(mp_path + "/resize")["metadata"]["name"] == "multi-pod"
        resized = api.call(mp_path + "/resize", "PATCH", {
            "spec": {
                "containers": [
                    {"name": "main", "resources": {"requests": {"cpu": "150m", "memory": "48Mi"},
                                                   "limits": {"cpu": "300m", "memory": "96Mi"}}},
                    {"name": "side", "resources": {"requests": {"cpu": "75m", "memory": "40Mi"},
                                                   "limits": {"cpu": "150m", "memory": "80Mi"}}},
                ],
                "initContainers": [
                    {"name": "init1", "resources": {"requests": {"cpu": "60m", "memory": "36Mi"}}},
                ],
            },
        })
        assert resized["spec"]["containers"][0]["resources"]["limits"]["cpu"] == "300m"
        api.call(mp_path + "/resize", "PUT", {
            "spec": {"containers": [{"name": "main", "resources": {"requests": {"cpu": "120m"},
                                                                   "limits": {"cpu": "250m"}}}]},
        })

        # /ephemeralcontainers GET, PATCH, PUT
        assert api.call(mp_path + "/ephemeralcontainers")["metadata"]["name"] == "multi-pod"
        ephem = api.call(mp_path + "/ephemeralcontainers", "PATCH", {
            "spec": {"ephemeralContainers": [{"name": "dbg", "image": "alpine:3.10"}]},
        })
        assert ephem["spec"]["ephemeralContainers"][0]["name"] == "dbg"
        api.call(mp_path + "/ephemeralcontainers", "PUT", {
            "spec": {"ephemeralContainers": [{"name": "dbg2", "image": "alpine:3.10"}]},
        })

        # /status PATCH with custom conditions, Ready toggle, and reason
        st_pod = api.call(mp_path + "/status", "PATCH", {
            "status": {
                "reason": "MaintenanceCheck",
                "conditions": [
                    {"type": "Ready", "status": "False"},
                    {"type": "CustomGate", "status": "True", "reason": "GateOpen"},
                ],
            },
        })
        assert any(c.get("type") == "CustomGate" for c in st_pod["status"].get("conditions", []))
        api.call(mp_path + "/status", "PATCH", {
            "status": {"reason": "", "conditions": [{"type": "Ready", "status": "True"}]},
        })

        # Pod finalizers + ownerReferences via JSON-Patch with test op, stale-RV guard, then clear via PUT
        cur_mp = api.call(mp_path)
        api.call(mp_path, "PATCH", {
            "metadata": {"resourceVersion": "0", "finalizers": ["example.com/stale"]},
        }, (409,))
        assert "example.com/stale" not in api.call(mp_path)["metadata"].get("finalizers", [])
        api.call(mp_path, "PATCH", [
            {"op": "test", "path": "/metadata/name", "value": "multi-pod"},
            {"op": "add", "path": "/metadata/finalizers", "value": ["example.com/hold"]},
            {"op": "add", "path": "/metadata/ownerReferences", "value": [
                {"apiVersion": "v1", "kind": "ConfigMap", "name": "owner-cm", "uid": "11111111-1111-1111-1111-111111111111"},
            ]},
        ], content_type="application/json-patch+json")
        cur_mp2 = api.call(mp_path)
        assert "example.com/hold" in cur_mp2["metadata"].get("finalizers", [])
        assert cur_mp2["metadata"].get("labels", {}).get("app") == "multi-pod"
        cur_mp2["metadata"]["finalizers"] = []
        cur_mp2["metadata"].pop("labels", None)
        api.call(mp_path, "PUT", cur_mp2)
        cur_mp3 = api.call(mp_path)
        assert "example.com/hold" not in cur_mp3["metadata"].get("finalizers", [])
        assert not cur_mp3["metadata"].get("labels"), cur_mp3["metadata"]
        api.call(mp_path, "DELETE")
        wait_for(api, mp_path, None)

        # 6. Indexed Job + PATCH (suspend/parallelism/completions/labels) + /status
        jobs = f"/apis/batch/v1/namespaces/{ns}/jobs"
        job_path = jobs + "/idx-job"
        api.call(jobs, "POST", {
            "apiVersion": "batch/v1", "kind": "Job",
            "metadata": {"name": "idx-job", "namespace": ns},
            "spec": {
                "completions": 2, "parallelism": 2, "completionMode": "Indexed",
                "suspend": True,
                "successPolicy": {"rules": [{"succeededIndexes": "0-1", "succeededCount": 2}]},
                "template": {"spec": {"restartPolicy": "Never",
                                      "containers": [{"name": "w", "image": "alpine:3.10",
                                                      "command": ["/bin/sh", "-c"], "args": ["exit 0"]}]}},
            },
        }, (201,))
        api.call(job_path, "PATCH", {
            "metadata": {"labels": {"batch": "v1"}, "annotations": {"note": "cov"}},
            "spec": {"suspend": False, "parallelism": 2, "completions": 2},
        })
        api.call(job_path + "/status", "PATCH", {
            "status": {"conditions": [{"type": "SuccessCriteriaMet", "status": "True"}]},
        })
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            api.call("/k3s/reconcile", "POST")
            jobj = api.call(job_path)
            if jobj.get("status", {}).get("succeeded", 0) >= 2:
                break
            time.sleep(0.15)
        api.call(job_path, "DELETE")
        for p in api.call(pods)["items"]:
            if p["metadata"]["name"].startswith("idx-job"):
                api.call(pods + "/" + p["metadata"]["name"], "DELETE", status=(200, 202, 404))

        # 7. DaemonSet /status GET/PATCH/PUT
        dss = f"/apis/apps/v1/namespaces/{ns}/daemonsets"
        ds_path = dss + "/ds-st"
        api.call(dss, "POST", {
            "apiVersion": "apps/v1", "kind": "DaemonSet",
            "metadata": {"name": "ds-st", "namespace": ns},
            "spec": {
                "selector": {"matchLabels": {"app": "ds-st"}},
                "template": {"metadata": {"labels": {"app": "ds-st"}},
                             "spec": {"nodeSelector": {"nonexistent-cov": "true"},
                                      "containers": [{"name": "c", "image": "alpine:3.10"}]}},
            },
        }, (201,))
        assert api.call(ds_path + "/status")["metadata"]["name"] == "ds-st"
        api.call(ds_path + "/status", "PATCH", {"status": {"numberReady": 0, "desiredNumberScheduled": 0}})
        api.call(ds_path + "/status", "PUT", {
            "apiVersion": "apps/v1", "kind": "DaemonSet",
            "metadata": {"name": "ds-st", "namespace": ns},
            "status": {"numberReady": 0, "desiredNumberScheduled": 0},
        })
        # Verify atomic DaemonSet update + rollback restores exact initial templateHash
        crs_ep = f"/apis/apps/v1/namespaces/{ns}/controllerrevisions"
        h1_ds = next(
            c["metadata"]["labels"]["controller-revision-hash"]
            for c in api.call(crs_ep)["items"]
            if c["metadata"]["name"].startswith("ds-st-") and c["revision"] == 1
        )
        ds_cur = api.call(ds_path)
        ds_cur["spec"]["template"]["spec"]["containers"][0]["image"] = "foo:non-existent"
        ds_u = api.call(ds_path, "PUT", ds_cur)
        ds_u["spec"]["template"]["spec"]["containers"][0]["image"] = "alpine:3.10"
        api.call(ds_path, "PUT", ds_u)
        ds_revs = {
            c["revision"]: c["metadata"]["labels"]["controller-revision-hash"]
            for c in api.call(crs_ep)["items"]
            if c["metadata"]["name"].startswith("ds-st-")
        }
        assert ds_revs.get(2) and ds_revs[2] != h1_ds, ds_revs
        assert ds_revs.get(3) == h1_ds, (h1_ds, ds_revs)
        # Deleting the current ControllerRevision and patching the DaemonSet recreates it (controller_revision.go:234)
        api.call(f"{crs_ep}/ds-st-{h1_ds}", "DELETE")
        api.call(ds_path, "PATCH", {"spec": {"template": {"spec": {"terminationGracePeriodSeconds": 15}}}})
        ds_revs2 = [c for c in api.call(crs_ep)["items"] if c["metadata"]["name"].startswith("ds-st-")]
        assert len(ds_revs2) >= 2, ds_revs2
        api.call(ds_path, "DELETE")

        # 8. Deployment orphan RS adoption + /revisions + /rollback
        rss = f"/apis/apps/v1/namespaces/{ns}/replicasets"
        api.call(rss, "POST", {
            "apiVersion": "apps/v1", "kind": "ReplicaSet",
            "metadata": {"name": "adopt-rs-1", "namespace": ns,
                         "labels": {"app": "adopt-demo"},
                         "annotations": {"deployment.kubernetes.io/revision": "2"}},
            "spec": {"replicas": 0, "selector": {"matchLabels": {"app": "adopt-demo"}},
                     "template": {"metadata": {"labels": {"app": "adopt-demo"}},
                                  "spec": {"containers": [{"name": "c", "image": "alpine:3.10"}]}}},
        }, (201,))
        deps = f"/apis/apps/v1/namespaces/{ns}/deployments"
        dep_path = deps + "/adopt-dep"
        api.call(deps, "POST", {
            "apiVersion": "apps/v1", "kind": "Deployment",
            "metadata": {"name": "adopt-dep", "namespace": ns},
            "spec": {"replicas": 0, "selector": {"matchLabels": {"app": "adopt-demo"}},
                     "template": {"metadata": {"labels": {"app": "adopt-demo"}},
                                  "spec": {"containers": [{"name": "c", "image": "alpine:3.10"}]}}},
        }, (201,))
        api.call(dep_path + "/revisions")
        api.call(dep_path + "/rollback", "POST", {"revision": 1})
        api.call(dep_path, "DELETE")
        api.call(rss + "/adopt-rs-1", "DELETE", status=(200, 404))

        # 9. ReplicationController lifecycle + /scale
        rcs = ns_path + "/replicationcontrollers"
        rc_path = rcs + "/rc-demo"
        api.call(rcs, "POST", {
            "apiVersion": "v1", "kind": "ReplicationController",
            "metadata": {"name": "rc-demo", "namespace": ns},
            "spec": {
                "replicas": 1, "selector": {"app": "rc-demo"},
                "template": {"metadata": {"labels": {"app": "rc-demo"}},
                             "spec": {"containers": [{"name": "c", "image": "alpine:3.10",
                                                      "command": ["/bin/sh", "-c"], "args": ["sleep 60"]}]}},
            },
        }, (201,))
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            api.call("/k3s/reconcile", "POST")
            if any(p["metadata"]["name"].startswith("rc-demo-") for p in api.call(pods)["items"]):
                break
            time.sleep(0.15)
        assert api.call(rc_path + "/scale")["spec"]["replicas"] == 1
        api.call(rc_path + "/scale", "PATCH", {"spec": {"replicas": 0}})
        api.call(rc_path, "DELETE")
        # ReplicationController deletion is background garbage collection. A
        # temporary Ready node registered immediately afterwards must not race
        # the controller's orphan cleanup and inherit the terminating Pod.
        cleanup_deadline = time.monotonic() + 10
        while time.monotonic() < cleanup_deadline:
            api.call("/k3s/reconcile", "POST")
            remaining_rc_pods = [
                p for p in api.call(pods)["items"]
                if p["metadata"]["name"].startswith("rc-demo-")
            ]
            if not remaining_rc_pods:
                break
            time.sleep(0.15)
        assert not [
            p for p in api.call(pods)["items"]
            if p["metadata"]["name"].startswith("rc-demo-")
        ]

        # 10. Node registration validation + /status GET/PATCH + relay header + DELETE
        api.call("/api/v1/nodes", "POST", {
            "metadata": {"name": "tmp-node-cov"}, "ip": "10.254.0.9",
        }, (422,))
        reg = api.call("/api/v1/nodes", "POST", {
            "metadata": {"name": "tmp-node-cov"}, "ip": "10.254.0.9",
            "runtimeVersion": "krun://2.2.0-k", "arch": "amd64", "ready": True,
        }, headers={"X-Agent-Relay": "1"})
        assert reg["metadata"]["name"] == "tmp-node-cov"
        try:
            assert api.call("/api/v1/nodes/tmp-node-cov/status")["metadata"]["name"] == "tmp-node-cov"
            api.call("/api/v1/nodes/tmp-node-cov/status", "PATCH", {
                "status": {"capacity": {"cpu": "4", "memory": "8Gi"}},
            })
            assert api.call("/api/v1/nodes/tmp-node-cov")["metadata"]["name"] == "tmp-node-cov"
        finally:
            api.call("/api/v1/nodes/tmp-node-cov", "DELETE", status=(200, 404))
    finally:
        api.call(ns_path, "DELETE", status=(200, 202, 404))
        wait_for(api, ns_path, None)
    print("  [OK] Enterprise API contracts (PDB, CRD SSA/PUT/PATCH, LimitRange, EndpointSlice mirror, Pod resize/ephemeral/status/logs, Indexed Job, RC, Node status)")


if __name__ == "__main__":
    from enterprise_ecosystem_contracts import run_ecosystem_contracts
    server = Api(int(sys.argv[1]), Path(sys.argv[2]))
    try:
        pipelined_list(server)
        discovery(server)
        node_writes(server,Path(sys.argv[2]).parent/"state.db")
        representations(server)
        namespace_lifecycle(server, Path(sys.argv[2]).parent/"state.db")
        pod_lifecycle(server)
        enterprise_api_contracts(server)
        run_ecosystem_contracts(server)
    finally:
        server.conn.close()
    print("  [OK] API discovery, JSON lists, tables, NetworkPolicy persistence, hostPort reuse, Downward API and stale deletion guards")
