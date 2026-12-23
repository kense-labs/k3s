"""Real TLS Secret collection requests against an isolated server and SQLite."""
from contextlib import closing
from pathlib import Path
import http.client
import ssl
import sqlite3
import tempfile
from urllib.parse import urlencode

from managed_runtime import Api, command, process, serving, until
from write_transactions import reject

ROOT = "/api/v1/namespaces"


def scoped_identity(api, root, port, ns, collection):
    base = f"/apis/rbac.authorization.k8s.io/v1/namespaces/{ns}/"
    accounts = f"{ROOT}/{ns}/serviceaccounts"
    context = ssl.create_default_context(cafile=root/"tls/server-ca.crt")
    with closing(http.client.HTTPSConnection("127.0.0.1",port,context=context,timeout=5)) as conn:
        for name, verbs, expected in (("one", ["get","delete"], (200,403,403)),
                                      ("many", ["list","deletecollection"], (403,200,200))):
            api.create(accounts,name)
            token = api.call(accounts+f"/{name}/token","POST",{"spec":{"expirationSeconds":600}},(201,))
            api.create(base+"roles",name,rules=[{"apiGroups":[""],"resources":["secrets"],"verbs":verbs}])
            api.create(base+"rolebindings",name,subjects=[{"kind":"ServiceAccount","name":name,"namespace":ns}],
                       roleRef={"apiGroup":"rbac.authorization.k8s.io","kind":"Role","name":name})
            for (method,suffix),status in zip((("GET","/keep"),("GET",""),("DELETE","?dryRun=All")),expected):
                conn.request(method,collection+suffix,headers={"Authorization":"Bearer "+token["status"]["token"]})
                reply = conn.getresponse()
                reply.read()
                assert reply.status == status, (name,method,suffix,status,reply.status)
    print("PASS named and collection Secret permissions are independent")


def check(api, db, root, port):
    ns = "secret-scope"
    api.create(ROOT, ns)
    collection = f"{ROOT}/{ns}/secrets"

    def create(name, labels):
        return api.create(collection, name, metadata={"name": name, "labels": labels},
                          stringData={"key": "synthetic-" + name})

    def names(query=""):
        reply = api.call(collection + query)
        return {row["metadata"]["name"] for row in reply["items"]}

    create("keep", {"tier": "prod"})
    create("remove", {"tier": "dev"})
    api.call(collection + "?fieldSelector=metadata.name%3Dremove", "DELETE")
    assert names() == {"keep"}, ("fieldSelector violated", names())
    assert api.call(collection + "/keep")["metadata"]["labels"] == {"tier": "prod"}
    create("remove", {"tier": "dev"})
    create("bare", {})
    selector = "?" + urlencode({"labelSelector": "tier in (dev,qa)", "fieldSelector": "type=Opaque"})
    assert names(selector) == {"remove"}
    scoped_identity(api,root,port,ns,collection)
    api.call(collection, "DELETE", {"dryRun":["All"]})
    api.call(collection + "?fieldSelector=metadata.name%3Dkeep", "DELETE", {"dryRun":["bad"]},(400,422))
    api.call(collection + selector + "&dryRun=All", "DELETE")
    assert names() == {"keep", "remove", "bare"}
    for query in ("fieldSelector=unknown%21%3Dx", "fieldSelector=metadata.name",
                  "labelSelector=%21", "labelSelector=tier+notin+oops",
                  "labelSelector=&labelSelector=tier%3Ddev", "dryRun=bad"):
        api.call(collection + "?" + query, "DELETE", status=(400,422))
    api.call(collection + selector, "DELETE", {"preconditions":{"uid":"stale"}}, (409,))
    with reject(db, "DELETE ON k3s_secrets", "ABORT"):
        api.call(collection + selector, "DELETE", status=(500,))
    assert names() == {"keep", "remove", "bare"}
    with reject(db,"DELETE ON k3s_secrets","ABORT","OLD.name='remove'"):
        api.call(collection,"DELETE",status=(500,))
    assert names() == {"keep", "remove", "bare"}
    with db:
        db.execute("UPDATE k3s_secrets SET labels_json='bad' WHERE namespace=? AND name='remove'",(ns,))
    try:
        api.call(collection,"DELETE",status=(500,))
        assert db.execute("SELECT count(*) FROM k3s_secrets WHERE namespace=?",(ns,)).fetchone() == (3,)
    finally:
        with db:
            db.execute("UPDATE k3s_secrets SET labels_json=? WHERE namespace=? AND name='remove'",('{"tier":"dev"}',ns))
    api.call(collection + selector, "DELETE")
    assert names() == {"keep", "bare"}
    target = collection + "/keep"
    original = api.call(target)
    changed = api.call(target, "PATCH", {"metadata":{"labels":{"owner":"test"}}})
    assert changed["metadata"]["labels"] == {"tier":"prod", "owner":"test"}
    assert changed["data"] == original["data"]
    api.call(collection + "?labelSelector=tier", "DELETE",
             {"preconditions":{"resourceVersion":original["metadata"]["resourceVersion"]}}, (409,))
    api.call(collection + "?labelSelector=%21tier", "DELETE")
    assert names() == {"keep"}
    api.call(collection, "DELETE")
    assert names() == set()
    api.call(ROOT + "/" + ns, "DELETE")
    print("PASS Secret selector isolation, dry run, stale identity and delete rollback")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="sec-",dir="/tmp") as tmp:
        root = Path(tmp)
        args = command(root)
        args[args.index("--tick-ms")+1] = "120000"
        port = int(args[args.index("--https-listen-port")+1])
        with process(args) as server:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root, port), "Secret collection API", server)
            api = Api(port,root/"tls")
            with closing(api.conn), closing(sqlite3.connect(root/"state.db",timeout=5)) as db:
                check(api,db,root,port)
