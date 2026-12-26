"""Inject SQLite failures behind the real HTTPS API in a private server."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
import tempfile
import time

from api_contracts import Api
from managed_runtime import command, process, serving, until


def snapshot(db):
    tables = ("k3s_seq", "_kboot_outbox", "k3s_namespaces", "k3s_service_accounts",
              "k3s_deployments", "k3s_pods", "k3s_configmaps", "k3s_secrets",
              "k3s_nodes", "k3s_services", "k3s_endpoints", "k3s_jobs", "k3s_daemonsets")
    return {name:db.execute(f"SELECT * FROM {name} ORDER BY rowid").fetchall() for name in tables}


@contextmanager
def reject(db, target, action="IGNORE", condition="1"):
    before = snapshot(db)
    failure = "IGNORE" if action=="IGNORE" else "ABORT,'write rejected'"
    db.execute(f"CREATE TRIGGER reject_write BEFORE {target} WHEN {condition} "
               f"BEGIN SELECT RAISE({failure}); END")
    try:
        yield
        after = snapshot(db)
        assert before==after, (target,action,[t for t in before if before[t]!=after[t]])
    finally:
        db.execute("DROP TRIGGER reject_write")


def core_deletes(api,db,ns):
    for resource, fields in (("configmaps",{"data":{"a":"test"}}),
                             ("secrets",{"stringData":{"a":"private"}}),
                             ("services",{"spec":{"type":"NodePort","selector":{"app":"reuse"},"ports":[{"port":80}]}})):
        url = ns+"/"+resource
        path = url+"/reuse"
        obj = api.create(url,"reuse",**fields)
        uid = obj["metadata"]["uid"]
        conditions = {"preconditions":{"uid":uid,"resourceVersion":obj["metadata"]["resourceVersion"]}}
        api.call(path,"DELETE",{"preconditions":{"uid":123}},(422,))
        api.call(path,"DELETE",{"preconditions":{"resourceVersion":"0"}},(409,))
        if resource=="services":
            api.call("/k3s/reconcile","POST")
            ep = ns+"/endpoints/reuse"
            api.call(ep)
            for action in ("ABORT","IGNORE"):
                with reject(db,"DELETE ON k3s_endpoints",action):
                    api.call(path,"DELETE",conditions,(500,))
                api.call(ep)
        for target,action,status in (("DELETE ON k3s_"+resource,"IGNORE",409),
                                     ("DELETE ON k3s_"+resource,"ABORT",500),
                                     ("INSERT ON _kboot_outbox","IGNORE",500)):
            with reject(db,target,action):
                api.call(path,"DELETE",conditions,(status,))
            assert api.call(path)["metadata"]["uid"]==uid
        before = snapshot(db)
        api.call(path,"DELETE",conditions)
        after = snapshot(db)
        assert after["k3s_seq"][0][1]>=before["k3s_seq"][0][1]+1
        assert len(after["_kboot_outbox"])==len(before["_kboot_outbox"])+1
        if resource=="services":
            api.call(ep,status=(404,))
        api.call(path,"DELETE",status=(404,))
        replacement = api.create(url,"reuse",**fields)
        api.call(path,"DELETE",conditions,(409,))
        assert api.call(path)["metadata"]["uid"]==replacement["metadata"]["uid"]!=uid


def commit_failure(api, db, spaces, create):
    # A deferred FK fails at COMMIT, after the resource, revision and outbox writes.
    db.executescript("""
        CREATE TABLE missing_parent(id INTEGER PRIMARY KEY);
        CREATE TABLE deferred_child(id INTEGER REFERENCES missing_parent(id)
                                    DEFERRABLE INITIALLY DEFERRED);
        CREATE TRIGGER reject_commit AFTER INSERT ON _kboot_outbox
        BEGIN INSERT INTO deferred_child VALUES(1); END;
    """)
    try:
        before = snapshot(db)
        api.call(spaces,"POST",create,(500,))
        assert not db.execute("SELECT * FROM deferred_child").fetchall()
        assert snapshot(db) == before
    finally:
        db.executescript("DROP TRIGGER reject_commit; DROP TABLE deferred_child; DROP TABLE missing_parent;")


def key_failures(api, db, ns):
    collection = ns+"/secrets"
    path = collection+"/credentials"
    create = {"metadata":{"name":"another"},"stringData":{"key":"value"}}
    api.call(collection,"POST",{**create,"stringData":{"key":"a"*1100000}},(422,))
    with db:
        db.execute("UPDATE k3s_enc_state SET enabled=0 WHERE id=1")
    api.call(collection,"POST",{**create,"stringData":{"key":"a"*1100000}},(422,))
    with db:
        db.execute("UPDATE k3s_enc_state SET enabled=1 WHERE id=1")
    original = api.call(path)
    before = snapshot(db)
    keys = db.execute("SELECT * FROM k3s_enc_state").fetchone()
    restore = "INSERT OR REPLACE INTO k3s_enc_state VALUES("+",".join("?"*len(keys))+")"
    try:
        for assignment in ("primary_key='short'", "primary_key_id='!'"):
            with db:
                db.execute(restore,keys)
                db.execute("UPDATE k3s_enc_state SET "+assignment)
            api.call(collection,"POST",create,(422,))
            if assignment.startswith("primary_key_id"):
                api.call(path,status=(401,))
            assert snapshot(db) == before
        for sql in ("DELETE FROM k3s_enc_state", "UPDATE k3s_enc_state SET enabled=0"):
            with db:
                db.execute(restore,keys)
                db.execute(sql)
            api.call(path,status=(500,))
            api.call(collection,status=(500,))
            if sql.startswith("DELETE"):
                api.call(collection,"POST",create,(500,))
            assert snapshot(db) == before
    finally:
        with db:
            db.execute(restore,keys)
    assert api.call(path) == original


def lease_expiry(api,db,registration):
    nodes = "/api/v1/nodes"
    path = nodes+"/isolated"
    uid = api.call(nodes,"POST",dict(registration,ready=True,leaseMs=1000))["metadata"]["uid"]

    def record():
        return db.execute("SELECT ready,version,rv,lease_expires_at_ms FROM k3s_nodes WHERE id=?",(uid,)).fetchone()

    def expired():
        return db.execute("SELECT aggregate_version FROM _kboot_outbox WHERE aggregate_id=? "
                          "AND event_type='cluster.node.not_ready'",(uid,)).fetchall()

    initial = record()
    assert initial[0] and not expired()
    time.sleep(max(0,initial[3]/1000-time.time())+.05)
    for target,condition in (("UPDATE ON k3s_nodes","OLD.name='isolated' AND NEW.ready=0"),
                             ("INSERT ON _kboot_outbox","NEW.event_type='cluster.node.not_ready'")):
        db.execute(f"CREATE TRIGGER lease_fault BEFORE {target} WHEN {condition} BEGIN SELECT RAISE(IGNORE); END")
        try:
            api.call("/k3s/reconcile","POST")
            assert record()==initial and not expired()
        finally:
            db.execute("DROP TRIGGER lease_fault")
    api.call("/k3s/reconcile","POST")
    changed = record()
    assert changed[0]==0 and changed[1]==initial[1]+1 and changed[2]>initial[2]
    assert api.call(path)["status"]["conditions"][0]["status"]=="False"
    api.call("/k3s/reconcile","POST")
    assert record()==changed and expired()==[(changed[1],)]
    renewed = api.call(nodes,"POST",dict(registration,ready=True))
    assert renewed["metadata"]["uid"]==uid and record()[0]==1
    api.call(nodes,"POST",registration)
    print("  [OK] node lease expiry, rollback, one durable transition and same-UID renewal")


def quota_and_binding(api,db):
    base = "/api/v1/namespaces"
    ns = base+"/limited"
    api.create(base,"limited")
    template = {"spec":{"containers":[{"name":"main","image":"krun-demo:test"}]}}
    resources = {"secrets":{"stringData":{"k":"one"}}, "configmaps":{"data":{"k":"one"}},
                 "persistentvolumeclaims":{"spec":{"resources":{"requests":{"storage":"1024Ki"}}}},
                 "pods":template}
    hard = dict.fromkeys(resources,"1")
    hard["configmaps"] = "2" # accounts for auto-provisioned kube-root-ca.crt ConfigMap
    api.create(ns+"/resourcequotas","budget",spec={"hard":hard})
    for resource,fields in resources.items():
        collection = ns+"/"+resource
        api.create(collection,"first",**fields)
        api.call(collection,"POST",{"metadata":{"name":"second"},**fields},(403,))
        names = [x["metadata"]["name"] for x in api.call(collection)["items"] if x["metadata"]["name"] != "kube-root-ca.crt"]
        assert names==["first"]
    for group,kind in (("apps","deployments"),("apps","daemonsets"),("batch","jobs")):
        api.create(f"/apis/{group}/v1/namespaces/limited/{kind}",kind,spec={"template":template})
    db.execute("CREATE TRIGGER deny_binding BEFORE UPDATE ON k3s_pods "
               "WHEN OLD.phase='Pending' AND NEW.phase='Scheduled' BEGIN SELECT RAISE(IGNORE); END")
    try:
        api.call("/k3s/reconcile","POST")
        warnings = db.execute("SELECT involved_kind FROM k3s_events "
                              "WHERE namespace='limited' AND reason='FailedCreate'")
        assert {row[0] for row in warnings}=={"Deployment","DaemonSet","Job"}
        events = ns+"/events?fieldSelector=involvedObject.name"
        for separator in ("=","%3D"):
            matched = api.call(events+separator+"jobs&limit=10")["items"]
            assert matched and all(e["involvedObject"]["name"]=="jobs" for e in matched)
            assert not api.call(events+separator+"nonexistent")["items"]
        first, = api.call(ns+"/pods")["items"]
        assert first["status"]["phase"]=="Pending" and not first["spec"].get("nodeName")
    finally:
        db.execute("DROP TRIGGER deny_binding")
    api.call(ns,"DELETE")
    api.call("/k3s/reconcile","POST")
    api.call(ns,status=(404,))
    print("  [OK] ResourceQuota for four resources, controller refusal and failed binding rollback")


def check(api,db):
    spaces = "/api/v1/namespaces"
    ns = spaces+"/atomic"
    create = {"metadata":{"name":"atomic"}}
    for target,status in (("INSERT ON k3s_namespaces",409), ("INSERT ON k3s_service_accounts",500),
                          ("INSERT ON k3s_configmaps",500),
                          ("INSERT ON _kboot_outbox",500), ("UPDATE ON k3s_seq",500)):
        with reject(db,target):
            api.call(spaces,"POST",create,(status,))
        api.call(ns,status=(404,))
    commit_failure(api,db,spaces,create)
    api.create(spaces,"atomic")
    nodes = "/api/v1/nodes"
    registration = {"metadata":{"name":"isolated"},"ip":"10.0.1.4","ready":False,"runtimeVersion":"krun://test"}
    with reject(db,"INSERT ON k3s_nodes"):
        api.call(nodes,"POST",registration,(409,))
    api.call(nodes,"POST",registration)
    with reject(db,"UPDATE ON k3s_nodes"):
        api.call(nodes,"POST",registration,(409,))
    lease_expiry(api,db,registration)
    quota_and_binding(api,db)
    for node in api.call(nodes)["items"]:
        api.call(nodes+"/"+node["metadata"]["name"],"PATCH",{"spec":{"unschedulable":True}})

    deps = "/apis/apps/v1/namespaces/atomic/deployments"
    path = deps+"/owner"
    container = {"name":"main","image":"alpine:3.10","command":["/bin/true"]}
    template = {"spec":{"containers":[container]}}
    spec = {"replicas":0,"template":template}
    bad = {"name":"invalid","annotations":{"tag":123}}
    for url,body in ((ns+"/pods",template["spec"]),
                     (ns+"/services",{"ports":[{"port":8080}]}),
                     (ns+"/persistentvolumeclaims",{"resources":{"requests":{"storage":"32Mi"}}}),
                     ("/apis/apps/v1/namespaces/atomic/daemonsets",{"template":template}),
                     ("/apis/networking.k8s.io/v1/namespaces/atomic/ingresses",{"rules":[]})):
        api.call(url,"POST",{"metadata":bad,"spec":body},(422,))
    api.call("/apis/nonexistent.example/v1",status=(404,))
    api.call("/apis/nonexistent.example/v1/namespaces/atomic/widgets",status=(404,))
    for url,table,fields in (
            (ns+"/configmaps","configmaps",{"data":{"key":"one"}}),
            (ns+"/secrets","secrets",{"stringData":{"key":"one"}}),
            (ns+"/services","services",{"spec":{"ports":[{"port":8080}]}}),
            (ns+"/pods","pods",template),
            ("/apis/batch/v1/namespaces/atomic/jobs","jobs",{"spec":{"template":template}}),
            ("/apis/apps/v1/namespaces/atomic/daemonsets","daemonsets",{"spec":{"template":template}}),
            (deps,"deployments",{"spec":spec})):
        with reject(db,"INSERT ON k3s_"+table):
            api.call(url,"POST",dict(create,**fields),(409,))
        api.call(url+"/atomic",status=(404,))
    cm = ns+"/configmaps"
    api.create(cm,"settings",data={"key":"first"})
    before = snapshot(db)
    # Keep the original 2048-byte serialized payload as a round-trip case.
    oversized = {"data":{"x":"a"*(1048576+1)}}
    api.call(cm,"POST",dict(oversized,metadata={"name":"oversized"}),(422,))
    api.call(cm+"/settings","PATCH",oversized,(422,))
    assert snapshot(db)==before
    former = {"data":{"x":"a"*2040}}
    assert api.create(cm,"former",**former)["data"] == former["data"]
    assert api.call(cm+"/former","PATCH",former)["data"] == former["data"]
    assert api.call(cm+"/former")["data"] == former["data"]
    api.call(cm+"/former","DELETE")
    with reject(db,"UPDATE ON k3s_configmaps"):
        api.call(cm+"/settings","PATCH",{"data":{"key":"next"}},(409,))
    api.create(ns+"/secrets","credentials",stringData={"value":"private"})
    key_failures(api,db,ns)
    api.call(ns+"/services","POST",dict(create,spec={"type":"NodePort","ports":[
        {"port":80,"nodePort":29999}]}),(422,))
    for url,fields in ((deps,{"spec":{"template":{"spec":{"containers":[{"image":"bad image"}]}}}}),
                       ("/apis/apps/v1/namespaces/atomic/daemonsets",
                        {"spec":{"template":{"spec":{"containers":[{"image":"bad image"}]}}}}),
                       ("/apis/apps/v1/namespaces/atomic/daemonsets",
                        {"spec":{"template":{"spec":{"containers":[{"image":"alpine:3.10","ports":[{"containerPort":80,"hostPort":80}]}]}}}}),
                       ("/apis/batch/v1/namespaces/atomic/jobs",
                        {"spec":{"template":{"spec":{"containers":[{"image":"bad image"}]}}}})):
        api.call(url,"POST",dict(create,**fields),(422,))
    core_deletes(api,db,ns)
    container["ports"] = [{"name":"http","containerPort":8080}]
    original = api.create(deps,"owner",spec=spec)
    named = api.create(ns+"/services","named",spec={"selector":{"app":"owner"},
                       "ports":[{"port":80,"targetPort":"http"}]})
    assert named["spec"]["ports"][0]["targetPort"] in ("http", 8080)
    api.call(ns+"/services/named","PATCH",{"metadata":{"labels":{"k":"v"*520}}},(422,))
    uid = original["metadata"]["uid"]
    patch = {"metadata":{"uid":uid,"resourceVersion":"1"},"spec":{"replicas":2,
             "template":{"spec":{"containers":[{"image":"alpine:3.11","args":["check"]}]}}}}
    before = snapshot(db)
    for invalid in ({"spec":{"replicas":"bad"}},
                    {"spec":{"template":{"spec":{"containers":[{"image":"bad image"}]}}}},
                    {"spec":{"template":{"spec":{"containers":[{"image":"alpine:3.11","args":["x"*9000]}]}}}},
                    {"spec":dict(patch["spec"],replicas=10001)}):
        api.call(path,"PATCH",invalid,(422,))
    api.call(path+"/scale","PATCH",{"spec":{"replicas":10001}},(422,))
    assert snapshot(db)==before
    for target,action,status in (("UPDATE ON k3s_deployments","IGNORE",409),
                                 ("UPDATE ON k3s_deployments","ABORT",500),
                                 ("INSERT ON _kboot_outbox","IGNORE",500)):
        with reject(db,target,action):
            api.call(path,"PATCH",patch,(status,))
        assert api.call(path)==original
    changed = api.call(path,"PATCH",patch)
    assert changed==api.call(path) and changed["metadata"]["resourceVersion"]=="2"
    assert changed["spec"]["replicas"]==2
    assert changed["spec"]["template"]["spec"]["containers"][0]["image"]=="alpine:3.11"
    assert snapshot(db)["k3s_seq"][0][1]>=before["k3s_seq"][0][1]+1
    api.call(path,"PATCH",patch,(409,))
    api.call("/k3s/reconcile","POST")
    children = api.call(ns+"/pods")["items"]
    assert len(children)==2 and all(p["status"]["phase"]=="Pending" for p in children)
    child = ns+"/pods/"+children[0]["metadata"]["name"]
    for target,action,status in (("UPDATE ON k3s_pods","IGNORE",409),("UPDATE ON k3s_pods","ABORT",500)):
        with reject(db,target,action):
            api.call(child,"DELETE",status=(status,))
    for target,status in (("UPDATE ON k3s_namespaces",409),("UPDATE ON k3s_pods",500)):
        with reject(db,target,"ABORT"):
            api.call(ns,"DELETE",status=(status,))
    for target in ("UPDATE ON k3s_pods","INSERT ON _kboot_outbox"):
        with reject(db,target):
            api.call(ns,"DELETE",status=(500,))
    api.call(path,"DELETE",{"preconditions":{"uid":False}},(422,))
    api.call(path,"DELETE",{"preconditions":{"resourceVersion":"1"}},(409,))
    pre = {"preconditions":{"uid":uid,"resourceVersion":"2"}}
    for target,action,status,when in (
            ("UPDATE ON k3s_pods","IGNORE",409,
             "OLD.id=(SELECT id FROM k3s_pods ORDER BY created_at_ms DESC,name DESC LIMIT 1)"),
            ("DELETE ON k3s_deployments","IGNORE",409,"1"),
            ("DELETE ON k3s_deployments","ABORT",500,"1"),
            ("INSERT ON _kboot_outbox","IGNORE",500,"NEW.event_type='workload.deployment.deleted'")):
        with reject(db,target,action,when):
            api.call(path,"DELETE",pre,(status,))
        assert api.call(path)==api.call(deps)["items"][0]
        assert api.call(ns+"/pods")["items"]==children
    before = snapshot(db)
    api.call(path,"DELETE",pre)
    api.call(child,"DELETE")
    api.call(path,status=(404,))
    api.call(path,"DELETE",status=(404,))
    after = snapshot(db)
    revision = after["k3s_seq"][0][1]
    assert revision>=before["k3s_seq"][0][1]+1
    assert len(after["_kboot_outbox"])==len(before["_kboot_outbox"])+3
    assert db.execute("SELECT count(*) FROM k3s_pods WHERE owner_uid=? AND rv>? AND phase='Terminating' "
                      "AND deletion_timestamp_ms>0",(uid,before["k3s_seq"][0][1])).fetchone()==(2,)
    replacement = api.create(deps,"owner",spec=spec)
    assert replacement["metadata"]["uid"]!=uid
    api.call(path,"DELETE",pre,(409,))
    api.call(path,"PATCH",patch,(409,))
    assert api.call(path)==replacement
    api.call(ns,"DELETE")
    api.call(ns,"DELETE")
    api.call(ns+"/serviceaccounts","POST",{"metadata":{"name":"late"}},(403,))
    before = snapshot(db)
    for url,fields in (
            (ns+"/configmaps",{"data":{"a":"x"}}),
            (ns+"/secrets",{"stringData":{"a":"x"}}),
            (ns+"/services",{"spec":{"ports":[{"port":80}]}}),
            (ns+"/pods",template),
            (deps,{"spec":spec}),
            ("/apis/apps/v1/namespaces/atomic/daemonsets",{"spec":{"template":template}}),
            ("/apis/batch/v1/namespaces/atomic/jobs",{"spec":{"template":template}})):
        api.call(url,"POST",{"metadata":{"name":"late"},**fields},(403,))
    assert before == snapshot(db)
    api.call("/k3s/reconcile","POST")
    api.call(ns,status=(404,))


def static_service_ips(api,db):
    path = "/api/v1/namespaces/default/services"
    spec = {"ports":[{"port":53}],"clusterIP":"10.43.0.10","clusterIPs":["10.43.0.10"]}
    api.create(path,"static",spec=spec)
    saved = api.call(path+"/static")["spec"]
    assert saved["clusterIP"] == spec["clusterIP"] and saved["clusterIPs"] == spec["clusterIPs"]
    revision = db.execute("SELECT * FROM k3s_seq").fetchall()
    api.call(path,"POST",{"metadata":{"name":"duplicate"},"spec":spec},(422,))
    for ip in (None,"10.43.0.1","10.43.0.9","10.43.1.0","10.43.1.255","10.44.0.10","10.43.00.10"):
        invalid = {"ports":spec["ports"],"clusterIP":ip}
        api.call(path,"POST",{"metadata":{"name":"bad"},"spec":invalid},(422,))
    for ips in ([],"10.43.0.10",["10.43.0.11"],["10.43.0.10","::1"]):
        api.call(path,"POST",{"metadata":{"name":"bad"},"spec":dict(spec,clusterIPs=ips)},(422,))
    assert revision == db.execute("SELECT * FROM k3s_seq").fetchall()
    auto = api.create(path,"auto",spec={"ports":spec["ports"]})
    assert auto["spec"]["clusterIP"] == "10.43.0.11"
    for name in ("static","auto"):
        api.call(path+"/"+name,"DELETE")
    for ip in ("10.43.0.10","10.43.0.254","10.43.1.1","10.43.255.254"):
        obj = api.create(path,"reuse",spec={"ports":spec["ports"],"clusterIP":ip})
        assert obj["spec"]["clusterIP"] == ip
        api.call(path+"/reuse","DELETE")


def address_capacity(api,db):
    path = "/api/v1/namespaces/default/services"
    api.call(path+"/kubernetes","DELETE",status=(403,))
    assert api.call(path+"/kubernetes")["spec"]["clusterIP"] == "10.43.0.1"
    with db:
        db.execute("""WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<65015)
            INSERT INTO k3s_services(id,namespace,name,cluster_slot,port,target_port,created_at_ms,updated_at_ms)
            SELECT 'p'||n,'pressure','p'||n,n,80,80,1,1 FROM seq""")
    revision = db.execute("SELECT * FROM k3s_seq").fetchall()
    spec = {"ports":[{"port":80}]}
    api.call(path,"POST",{"metadata":{"name":"gap"},"spec":spec},(500,))
    assert revision == db.execute("SELECT * FROM k3s_seq").fetchall()
    with db:
        db.execute("DELETE FROM k3s_services WHERE cluster_slot=4096")
    svc = api.create(path,"gap",spec=spec)
    assert svc["spec"]["clusterIP"] == "10.43.16.41"
    assert api.call(path+"/gap")["spec"]["clusterIP"] == "10.43.16.41"
    # Simulate a damaged on-disk slot. Neither GET nor LIST may emit a bogus IP.
    with db:
        db.execute("PRAGMA ignore_check_constraints=ON")
        db.execute("UPDATE k3s_services SET cluster_slot=65016 WHERE name='gap'")
        db.execute("PRAGMA ignore_check_constraints=OFF")
    api.call(path+"/gap",status=(500,))
    api.call(path,status=(500,))
    api.call(path+"/gap","DELETE")
    with db:
        db.execute("DELETE FROM k3s_services WHERE namespace='pressure'")


def mixed_ports(args,root,port):
    base = '/api/v1/namespaces/default/'
    path = base+'services'
    ports = [{'name':'dns','port':53,'protocol':'UDP','targetPort':1053},
             {'name':'dns-tcp','port':53,'protocol':'TCP','targetPort':2053},
             {'name':'metrics','port':9153,'protocol':'TCP','targetPort':9153}]
    for restart in (False, True):
        with process(args) as server:
            until(lambda: (root/'kubeconfig.yaml').exists() and serving(root,port),'mixed API',server)
            api = Api(port,root/'tls')
            with closing(api.conn):
                if not restart:
                    for bad in (dict(ports[1],name='dns'),dict(ports[1],protocol='UDP'),
                                dict(ports[1],targetPort=65536),dict(ports[1],protocol='ICMP')):
                        api.call(path,'POST',{'metadata':{'name':'bad'},'spec':{'ports':[ports[0],bad]}},(422,))
                    obj = api.create(path,'mixed',spec={'clusterIP':'10.43.0.10','selector':{'app':'mixed'},'ports':ports})
                    uid = obj['metadata']['uid']
                    api.call('/k3s/reconcile','POST')
                svc = api.call(path+'/mixed')
                assert svc['metadata']['uid'] == uid and svc['spec']['clusterIP'] == '10.43.0.10'
                assert svc['spec']['ports'] == ports
                row = next(r for r in api.call(path,table=True)['rows'] if r['cells'][0]=='mixed')
                assert row['cells'][-1]=='53/UDP,53/TCP,9153/TCP'
                ep = api.call(base+'endpoints/mixed')['subsets'][0]
                assert ep['ports']==[dict(name=p['name'],protocol=p['protocol'],port=p['targetPort']) for p in ports]
                if restart:
                    api.call(path+'/mixed','DELETE')
                    api.call(base+'endpoints/mixed',status=(404,))
    print('PASS static IP and mixed TCP/UDP Service, Endpoints and restart persistence')


def projected_create(api, db):
    path = "/apis/storage.k8s.io/v1/storageclasses"
    name = "rollback-projection"
    body = {"metadata":{"name":name},"provisioner":"rancher.io/local-path"}
    with reject(db,"INSERT ON k3s_storage_classes","ABORT"):
        api.call(path,"POST",body,(500,))
    api.call(path+"/"+name,status=(404,))
    for table in ("k3s_generic_docs","k3s_watch_events","k3s_storage_classes"):
        assert db.execute(f"SELECT count(*) FROM {table} WHERE name=?",(name,)).fetchone() == (0,), table
    api.call(path,"POST",body,(201,))
    assert api.call(path+"/"+name)["metadata"]["name"] == name
    api.call(path+"/"+name,"DELETE")
    print("PASS StorageClass projection failure rolls back document, event and revision before retry")


def delete_during_status_write(api,db):
    pods = "/api/v1/namespaces/default/pods"
    name = "delete-race"
    path = pods+"/"+name
    pod = api.create(pods,name,spec={"containers":[{"name":"main","image":"krun-demo:test",
                      "args":["retain", "nested"],"ports":[{"containerPort":9090}]}]})
    uid = pod["metadata"]["uid"]
    for field,value in (("uid","other"),("resourceVersion","0")):
        api.call(path,"DELETE",{"preconditions":{field:value}},(409,))
    with reject(db,"UPDATE OF template_extra ON k3s_pods","ABORT"):
        api.call(path,"DELETE",status=(500,))
    with reject(db,"INSERT ON _kboot_outbox"):
        api.call(path,"DELETE",status=(500,))

    # A writer owns the WAL write lock, leaving the previous version visible
    # to readers. Dispatch the request on a warm TLS connection before COMMIT.
    original = api.call(path)
    orig_ver = db.execute("SELECT version FROM k3s_pods WHERE id=?",(uid,)).fetchone()[0]
    assert original["metadata"]["generation"] == 1
    with db:
        db.execute("BEGIN IMMEDIATE")
        assert db.execute("UPDATE k3s_pods SET version=version+1 WHERE id=?",(uid,)).rowcount == 1
        api.conn.request("DELETE",path,headers={"Accept":"application/json"})
        time.sleep(.15)
    response = api.conn.getresponse()
    data = response.read()
    assert response.status == 200,(response.status,data[:200])
    current = api.call(path)
    cur_ver = db.execute("SELECT version FROM k3s_pods WHERE id=?",(uid,)).fetchone()[0]
    assert current["metadata"]["generation"]==2 and current["metadata"]["uid"]==uid
    assert cur_ver == orig_ver + 2 and int(current["metadata"]["resourceVersion"]) > int(original["metadata"]["resourceVersion"])
    assert current["spec"] == original["spec"]
    before = snapshot(db)
    api.call(path,"DELETE")
    assert snapshot(db)==before
    assert api.call(path)["metadata"]["generation"]==2
    assert db.execute("SELECT count(*) FROM _kboot_outbox WHERE aggregate_id=? AND "
                      "event_type='workload.pod.terminating'",(uid,)).fetchone()==(1,)
    print("PASS Pod DELETE waits for status writer, one generation and event, stale preconditions rejected")


def main(root):
    args = command(root)
    port = int(args[args.index("--https-listen-port")+1])
    # Manual reconciliation keeps automatic lease writes out of revision assertions.
    args[args.index("--tick-ms")+1] = "120000"
    mixed_ports(args,root,port)
    with process(args) as server:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"transaction API",server)
        api = Api(port,root/"tls")
        with closing(api.conn), closing(sqlite3.connect(root/"state.db",timeout=5)) as db:
            projected_create(api,db)
            static_service_ips(api,db)
            address_capacity(api,db)
            check(api,db)
            delete_during_status_write(api,db)
    print("PASS atomic revision, outbox, rollout, scale, cascade, finalizers and UID reuse")


if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="txn-",dir="/tmp") as tmp:
        main(Path(tmp))
