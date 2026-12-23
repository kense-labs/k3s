"""Fail one SQLite call at a time behind live TLS requests and CLI commands."""
from contextlib import closing, contextmanager
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import socket
import sqlite3
import struct
import subprocess
import tempfile

from managed_runtime import (Api, BIN, ENV, RUN, command, count, issue, prepare_image, process, registration,
                             serving, until, worker_call)
from api_contracts import wait_for
from cri_inventory import stage_created
from run_cri_e2e import dns_port
from write_transactions import snapshot


def check(root):
    plan, skip = root/"fault", root/"skip"
    gate = root/"gate"
    ENV.update(K3S_SQLITE_FAULT=str(plan), K3S_SQLITE_SKIP=str(skip), K3S_SQLITE_GATE=str(gate))

    @contextmanager
    def inject(operation, after=0):
        if after:
            skip.write_bytes(b"x"*after)
        tmp = root/"next"
        tmp.write_text(operation)
        tmp.replace(plan)
        yield
        assert not plan.exists() and not skip.exists(), operation

    @contextmanager
    def fault(operation, second=False):
        def state():
            with closing(sqlite3.connect(root/"state.db")) as db:
                return snapshot(db), db.execute("SELECT * FROM k3s_join_tokens").fetchall(), \
                    db.execute("SELECT * FROM k3s_enc_state").fetchall()
        before = state()
        with inject(operation,int(second)):
            yield
        assert state() == before, operation

    def cli(*args, error=None):
        p = subprocess.run([BIN,*args,"--data-dir",root],env=ENV,capture_output=True,
                           text=True,timeout=10)
        assert p.returncode == int(error is not None), (args,p.returncode,p.stderr)
        if error:
            assert error in p.stdout+p.stderr, (args,p.stdout,p.stderr)

    def race(api, query, request, change):
        with closing(sqlite3.connect(root/"state.db",timeout=2)) as writer, ThreadPoolExecutor(1) as pool:
            gate.touch()
            try:
                with inject("hold|"+query):
                    response = pool.submit(api.call,*request)
                    until(lambda: not plan.exists() or response.done(),"WAL reader")
                    assert not response.done(), request
                    with writer:
                        assert writer.execute(change).rowcount == 1
                    committed = snapshot(writer)
            finally:
                gate.unlink()
            response.result(timeout=8)
            assert snapshot(writer) == committed, request

    tag = prepare_image(root)
    subprocess.run([RUN,"cri","load",root/"demo.tar","--tag",tag,"--state-dir",root/"krun"],
                   check=True,env=ENV,timeout=10)
    args = command(root)
    args[-1] = "120000"
    dport = dns_port()
    args.extend(["--dns-port", str(dport)])
    port = int(args[args.index("--https-listen-port")+1])
    with process(args) as proc:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",proc)
        api = Api(port,root/"tls")
        with closing(api.conn):
            ns = "/api/v1/namespaces/default/"
            services = ns+"services"
            body = {"metadata":{"name":"sample"},"spec":{"type":"NodePort",
                    "ports":[{"port":80,"nodePort":30096}]}}
            with fault("int|FROM k3s_listeners WHERE listen_port IN"):
                api.call(services,"POST",body,(500,))
            api.call(services,"POST",body,(201,))
            api.call("/k3s/reconcile","POST")
            assert api.call(ns+"endpoints")["items"]
            with fault("text|FROM k3s_endpoints e JOIN k3s_services s USING(namespace,name) WHERE namespace"):
                api.call(ns+"endpoints",status=(500,))
            with fault("step|FROM k3s_endpoints e JOIN k3s_services s USING(namespace,name) ORDER BY",second=True):
                api.call("/api/v1/endpoints",status=(500,))
            with inject("int|AND n.lease_expires_at_ms>=?"):
                api.call("/k3s/reconcile","POST")
            for url, sql in (
                (services, "services WHERE namespace = ? ORDER"),
                (services+"/sample", "services WHERE namespace=? AND name=?"),
                (ns+"persistentvolumeclaims", "pvcs WHERE namespace=?"),
                ("/apis/apps/v1/namespaces/default/daemonsets", "daemonsets WHERE namespace=?"),
                ("/apis/networking.k8s.io/v1/namespaces/default/ingresses", "ingresses WHERE namespace=?"),
            ):
                with fault("text|FROM k3s_"+sql):
                    api.call(url,status=(500,))
                api.call(url)
            with fault("step|UPDATE k3s_seq SET rv=rv+1",second=True):
                api.call("/api/v1/namespaces","POST",{"metadata":{"name":"retry"}},(500,))
            api.create("/api/v1/namespaces","retry")
            listing = "/api/v1/namespaces"
            scan = "FROM k3s_seq s LEFT JOIN k3s_namespaces n"
            baseline = api.call(listing)
            for second in (False,True):
                with fault("step|"+scan,second=second):
                    api.call(listing,status=(500,))
                assert api.call(listing) == baseline
            # Hold the actual SQLite statement after the first row. Another
            # WAL writer advances both the collection and a namespace together.
            with closing(sqlite3.connect(root/"state.db",timeout=2)) as writer, ThreadPoolExecutor(1) as pool:
                gate.touch()
                try:
                    with inject("hold|"+scan):
                        pending = pool.submit(api.call,listing)
                        until(lambda: not plan.exists() or pending.done(),"namespace reader")
                        assert not pending.done()
                        with writer:
                            assert writer.execute("UPDATE k3s_seq SET rv=rv+1 WHERE id=1").rowcount == 1
                            assert writer.execute("UPDATE k3s_namespaces SET version=version+1,"
                                                  "rv=(SELECT rv FROM k3s_seq WHERE id=1),"
                                                  "psa_enforce='restricted' WHERE name='retry'").rowcount == 1
                finally:
                    gate.unlink()
                assert pending.result(timeout=8) == baseline
            after = api.call(listing)
            assert int(after["metadata"]["resourceVersion"]) == int(baseline["metadata"]["resourceVersion"]) + 1
            changed = next(n for n in after["items"] if n["metadata"]["name"]=="retry")
            assert changed["metadata"]["labels"]["pod-security.kubernetes.io/enforce"] == "restricted"
            print("  [OK] NamespaceList refuses partial scans and pins rows and revision across a WAL commit")
            api.create(ns+"secrets","private",stringData={"key":"value"})
            deps = "/apis/apps/v1/namespaces/default/deployments"
            template = {"spec":{"containers":[{"name":"main","image":tag,"command":["/bin/hello"]}]}}
            # A bind or cursor error must never become a zero quota or zero usage.
            api.create(ns+"resourcequotas", "read-fault", apiVersion="v1", kind="ResourceQuota",
                       spec={"hard":{"pods":"8","configmaps":"8"}})
            for resource, query, rows in (
                ("pods","SELECT body_json FROM k3s_generic_docs WHERE gvk_key='v1/resourcequotas'",1),
                ("pods","SELECT template_extra FROM k3s_pods WHERE namespace=?",0),
                ("pods","SELECT hard_pods, hard_secrets, hard_configmaps, hard_pvcs",1),
                ("pods","SELECT COUNT(*) FROM k3s_pods WHERE namespace = ? AND deletion_timestamp_ms",1),
                ("configmaps","SELECT COUNT(*) FROM k3s_configmaps WHERE namespace=?",1),
                ("configmaps","SELECT COUNT(*) FROM k3s_configmaps WHERE namespace = ?",1),
            ):
                path = ns+resource
                request = dict(template if resource == "pods" else {"data":{"k":"v"}},
                               metadata={"name":"quota-fault"})
                for op, second in [("text",False),("step",False)] + [("step",True)]*rows:
                    with fault(op+"|"+query,second=second):
                        api.call(path,"POST",request,(500,))
                    api.call(path+"/quota-fault",status=(404,))
            api.create(ns+"configmaps","quota-retry",data={"k":"v"})
            api.call(ns+"configmaps/quota-retry","DELETE")
            api.call(ns+"resourcequotas/read-fault","DELETE")
            print("  [OK] quota scan and usage errors fail closed and permit retry")
            # No partial binding or webhook scan may authorize a Pod.
            for suffix in ("LIKE ? ORDER BY name ASC","=? ORDER BY name ASC"):
                sql = "SELECT body_json FROM k3s_generic_docs WHERE gvk_key"+(" " if suffix.startswith("LIKE") else "")+suffix
                for op in ("text","step"):
                    for second in (False,True):
                        with fault(op+"|"+sql,second=second):
                            api.call(ns+"pods","POST",dict(template,metadata={"name":"admission-fault"}),(500,))
                        api.call(ns+"pods/admission-fault",status=(404,))
            limits = ns+"limitranges"
            invalid = dict(metadata={"name":"invalid"},spec={"limits":[]})
            namespace_sql = "SELECT EXISTS(SELECT 1 FROM k3s_generic_docs d WHERE d.gvk_key='v1/limitranges' AND d.namespace=n.name AND d.name=?) FROM k3s_namespaces n WHERE n.name=? AND n.phase='Active'"
            for op, second in (("text",False),("text",True),("step",False),("step",True)):
                with fault(op+"|"+namespace_sql,second=second):
                    api.call(limits,"POST",invalid,(500,))
                api.call(limits+"/invalid",status=(404,))
            api.call(limits,"POST",invalid,(422,))
            api.call(limits,"POST",dict(apiVersion="v1",kind="LimitRange",metadata={"name":"memory"},
                     spec={"limits":[{"type":"Container","default":{"memory":"64Mi"}}]}),(201,))
            scan = "SELECT body_json FROM k3s_generic_docs WHERE gvk_key='v1/limitranges' AND namespace=?"
            for op, second in (("text",False),("step",False),("step",True)):
                with fault(op+"|"+scan,second=second):
                    api.call(ns+"pods","POST",dict(template,metadata={"name":"limit-fault"}),(500,))
                api.call(ns+"pods/limit-fault",status=(404,))
            api.call(limits+"/memory","DELETE")
            print("  [OK] incomplete LimitRange reads reject Pod creation")
            # Return a real row, then fail the cursor instead of returning DONE.
            webhooks = "/apis/admissionregistration.k8s.io/v1/mutatingwebhookconfigurations"
            api.call(webhooks,"POST",dict(apiVersion="admissionregistration.k8s.io/v1",
                     kind="MutatingWebhookConfiguration",metadata={"name":"scan-first"},webhooks=[]),(201,))
            with fault("step|SELECT body_json FROM k3s_generic_docs WHERE gvk_key=? ORDER BY name ASC",second=True):
                api.call(ns+"pods","POST",dict(template,metadata={"name":"incomplete-scan"}),(500,))
            api.call(ns+"pods/incomplete-scan",status=(404,))
            api.call(webhooks+"/scan-first","DELETE")
            print("  [OK] incomplete policy and webhook scans reject writes without side effects")
            jobs = "/apis/batch/v1/namespaces/default/jobs"
            daemonsets = "/apis/apps/v1/namespaces/default/daemonsets"
            cm = ns+"configmaps"
            api.create(cm,"race",data={"key":"first"})
            for url, item, single, listing in (
                (cm,"race","FROM k3s_configmaps WHERE namespace = ? AND name = ?",
                 "FROM k3s_configmaps WHERE namespace = ? ORDER"),
                (ns+"secrets","private","WHERE s.namespace=? AND s.name=?",
                 "WHERE s.namespace=? ORDER BY s.name"),
            ):
                with fault("text|"+listing):
                    api.call(url,status=(500,))
                with fault("step|"+listing,second=True):
                    api.call(url,status=(500,))
                for second in (False,True):
                    with fault("text|"+single,second=second):
                        api.call(url+"/"+item,status=(500,))
                with fault("step|"+single):
                    api.call(url+"/"+item,status=(500,))
                assert api.call(url+"/"+item) in api.call(url)["items"]
            api.create(ns+"secrets","second",stringData={"key":"other"})
            for operation, error in (("SELECT rowid FROM k3s_secrets","failed reading secrets"),
                                     ("SELECT encrypted_blob,key_id FROM k3s_secrets","failed reading secret"),
                                     ("UPDATE k3s_secrets SET encrypted_blob","failed updating secret blob")):
                with fault("step|"+operation,second=True):
                    cli("secrets-encrypt","rotate-keys",error=error)
            print("  [OK] second-row rotation faults leave all Secret and key records unchanged")
            race(api,"FROM k3s_configmaps WHERE namespace = ? AND name = ?",
                 (cm+"/race","PATCH",{"data":{"key":"stale"}},(409,)),
                 """UPDATE k3s_configmaps SET version=version+1,data_json='{"key":"winner"}'
                    WHERE namespace='default' AND name='race'""")
            assert api.call(cm+"/race")["data"] == {"key":"winner"}
            creates = [(cm, {"data": {"key": "test"}}, (422,)),
                       (services, {"spec": {"ports": [{"port": 80}]}}, (422,)),
                       (ns+"pods", template, (422,)),
                       ("/apis/apps/v1/namespaces/default/statefulsets", {"spec": {"serviceName": "s", "replicas": 1, "template": template}}, (422,)),
                       ("/apis/autoscaling/v2/namespaces/default/horizontalpodautoscalers", {"spec": {"scaleTargetRef": {"name": "d"}, "minReplicas": 1, "maxReplicas": 2}}, (404,)),
                       ("/apis/policy/v1/namespaces/default/poddisruptionbudgets", {"spec": {"minAvailable": 1}}, (404,)),
                       (ns+"limitranges", {"spec": {"limits": []}}, (404,)),
                       ("/apis/coordination.k8s.io/v1/namespaces/default/leases", {"spec": {"holderIdentity": "h"}}, (404,))]
            creates.extend((url, {"spec": {"template": template}}, (422,)) for url in (deps, daemonsets, jobs))
            for index, (url, fields, expected_st) in enumerate(creates):
                space = f"ending-{index}"
                api.create("/api/v1/namespaces",space)
                request = (url.replace("/default/","/"+space+"/"),"POST",dict(metadata={"name":"late"},**fields),expected_st)
                race(api,"FROM k3s_namespaces WHERE name = ?",request,
                     f"UPDATE k3s_namespaces SET phase='Terminating',version=version+1 WHERE name='{space}'")
            print("  [OK] concurrent ConfigMap update and eleven namespace terminations win over stale writes")
            # Lease & StorageClass write faults + DNS PTR service lookup fault
            # coordination.k8s.io/v1 now stores Leases through the generic API.
            with fault("step|INSERT INTO k3s_generic_docs"):
                api.call("/apis/coordination.k8s.io/v1/namespaces/default/leases", "POST",
                         {"metadata": {"name": "l-fail"}, "spec": {"holderIdentity": "h"}}, (500,))
            assert api.call("/apis/coordination.k8s.io/v1/namespaces/default/leases")["items"] == []
            with fault("step|INSERT INTO k3s_storage_classes"):
                api.call("/apis/storage.k8s.io/v1/storageclasses", "POST",
                         {"metadata": {"name": "sc-fail"}, "provisioner": "rancher.io/local-path"}, (500,))
            assert all(x["metadata"]["name"] != "sc-fail" for x in api.call("/apis/storage.k8s.io/v1/storageclasses")["items"])
            with fault("step|SELECT name, namespace FROM k3s_services WHERE cluster_slot=?"):
                q = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
                for lbl in ("10", "0", "43", "10", "in-addr", "arpa"):
                    q += bytes([len(lbl)]) + lbl.encode()
                q += b"\x00" + struct.pack("!HH", 12, 1)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as us:
                    us.settimeout(3)
                    us.sendto(q, ("127.0.0.1", dport))
                    ans, _ = us.recvfrom(512)
                    assert (ans[3] & 0x0f) == 2, ans.hex()
            for url in (deps,daemonsets,jobs):
                api.create(url,"owner",spec={"replicas":1,"template":template})
                if url==deps:
                    for op in ("text","step"):
                        with fault(op+"|FROM k3s_deployments WHERE namespace = ? ORDER",second=op=="step"):
                            api.call(deps+"?watch=true",status=(500,))
                    assert len(api.call(deps)["items"])==1
                if url==jobs:
                    for operation in ("text|FROM k3s_jobs WHERE","step|FROM k3s_jobs WHERE"):
                        with fault(operation):
                            api.call(jobs,status=(500,))
                    with fault("step|FROM k3s_jobs WHERE",second=True):
                        api.call(jobs+"/owner","DELETE",status=(500,))
                with fault("text| WHERE owner_uid = ? ORDER BY"):
                    api.call(url+"/owner","DELETE",status=(500,))
                api.call(url+"/owner")
                if url == deps:
                    # A persisted template can be damaged independently of HTTP admission.
                    with closing(sqlite3.connect(root/"state.db", isolation_level=None)) as db:
                        for image, container_port in (("bad image", 80), (tag, 65536)):
                            assert db.execute("UPDATE k3s_deployments SET image=?, container_port=? "
                                              "WHERE name='owner'", (image, container_port)).rowcount == 1
                            api.call("/k3s/reconcile","POST")
                            assert not api.call(ns+"pods")["items"], (image, container_port)
                            assert count(str(root/"krun/cri.sock")) == 0
                        db.execute("UPDATE k3s_deployments SET image=?, container_port=0 WHERE name='owner'", (tag,))
                    print("  [OK] damaged Deployment image and port create no Pod or sandbox")
                with inject("step| WHERE owner_uid = ? ORDER BY"):
                    api.call("/k3s/reconcile","POST")
                assert not api.call(ns+"pods")["items"]
                if url != jobs:
                    lookup = ("SELECT 1 FROM k3s_deployments WHERE id=?" if url==deps
                              else "FROM k3s_nodes WHERE name = ?")
                    with inject("step|"+lookup):
                        api.call("/k3s/reconcile","POST")
                    assert not api.call(ns+"pods")["items"]
                api.call(url+"/owner","DELETE")
            pods = ns+"pods"
            api.create(pods,"protected",spec={"containers":[
                {"name":"main","image":tag,"command":["/bin/hello"]}]})
            started = wait_for(api,pods+"/protected","Running")
            endpoint = str(root/"krun/cri.sock")
            assert count(endpoint)==2
            for url,query in (("/api/v1/nodes","FROM k3s_nodes ORDER BY"),
                              (pods,"FROM k3s_pods WHERE namespace = ?")):
                with fault("step|"+query,second=True):
                    api.call(url,status=(500,))
                assert len(api.call(url)["items"])==1
            with fault("text|FROM k3s_pods WHERE namespace = ?"):
                api.call(pods,status=(500,))
            # Keep the controller out of this pass so the inventory is stable.
            with closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
                db.execute("INSERT OR REPLACE INTO _kboot_locks(name,owner_token,expires_at_ms) "
                           "VALUES ('k3s-controller-leader','peer',9223372036854775807)")
                for query in ("FROM k3s_nodes ORDER BY", "FROM k3s_pods ORDER BY namespace ASC"):
                    with inject("step|"+query):
                        api.call("/k3s/reconcile","POST")
                    assert count(endpoint)==2
                node, = db.execute("SELECT node_uid FROM k3s_pods WHERE name='protected'").fetchone()
                # Exercise gaps before and after the only live UID. No deletion
                # is safe until SQLITE_DONE, even if a live row has been read.
                for uid in ("a-orphan","z-orphan"):
                    orphan = dict(started,metadata=dict(started["metadata"],uid=uid,name=uid))
                    stage_created(endpoint,orphan,node,sandbox_attempt="gc")
                query = "SELECT id FROM k3s_pods WHERE node_name=? ORDER BY id"
                for operation,skip_count in (("text",0),("step",0),("step",1)):
                    with inject(operation+"|"+query,after=skip_count):
                        api.call("/k3s/reconcile","POST")
                    assert count(endpoint)==4, "deleted sandbox on incomplete inventory"
                api.call("/k3s/reconcile","POST")
                assert count(endpoint)==2, "orphan GC did not converge"
                db.execute("DELETE FROM _kboot_locks WHERE owner_token='peer'")
            assert wait_for(api,pods+"/protected","Running")==started
            with closing(sqlite3.connect(root/"state.db", isolation_level=None)) as db:
                capacity, = db.execute("SELECT capacity_pods FROM k3s_nodes").fetchone()
                db.execute("UPDATE k3s_nodes SET capacity_pods=1")
                api.create(daemonsets,"pinned",spec={"template":template})
                api.call("/k3s/reconcile","POST")
                assert [p["metadata"]["name"] for p in api.call(pods)["items"]] == ["protected"], "DaemonSet overcommitted node"
                node = api.call("/api/v1/nodes")["items"][0]["status"]
                assert node["capacity"]["pods"] == node["allocatable"]["pods"] == "1", node
                db.execute("UPDATE k3s_nodes SET capacity_pods=?", (capacity,))
                load_query = "step|SELECT COUNT(*) FROM k3s_pods WHERE node_name = ?"
                with inject(load_query):
                    api.call("/k3s/reconcile","POST")
                assert [p["metadata"]["name"] for p in api.call(pods)["items"]] == ["protected"]
                # DaemonSet names carry a generated suffix. Require exactly
                # one owned Pod and check the actual node independently.
                api.call("/k3s/reconcile","POST")
                owner = api.call(daemonsets+"/pinned")["metadata"]["uid"]
                (child,) = [p for p in api.call(pods)["items"]
                            if p["metadata"]["name"].startswith("pinned-")]
                (ref,) = child["metadata"]["ownerReferences"]
                assert ref["uid"] == owner and ref["kind"] == "DaemonSet" and ref["name"] == "pinned"
                pinned = pods+"/"+child["metadata"]["name"]
                running = wait_for(api,pinned,"Running")
                assert running["spec"]["nodeName"] == started["spec"]["nodeName"]
                assert count(endpoint) == 4
                api.call(daemonsets+"/pinned","DELETE")
                wait_for(api,pinned,None)
                assert count(endpoint) == 2
                db.execute("UPDATE k3s_nodes SET capacity_pods=1")
                api.create(pods,"queued",**template)
                api.call("/k3s/reconcile","POST")
                queued = api.call(pods+"/queued")
                assert queued["status"]["phase"] == "Pending" and not queued["spec"].get("nodeName"), queued
                assert count(endpoint) == 2
                db.execute("UPDATE k3s_nodes SET capacity_pods=?", (capacity,))
                with inject(load_query):
                    api.call("/k3s/reconcile","POST")
                assert api.call(pods+"/queued")["status"]["phase"] == "Pending"
                wait_for(api,pods+"/queued","Running")
                assert count(endpoint) == 4
                api.call(pods+"/queued","DELETE")
                wait_for(api,pods+"/queued",None)
                assert count(endpoint) == 2
            print("  [OK] scheduler respects the last occupied slot and retries after capacity increases")
            # Exercise tampered readinessProbe fallback (kubelet_service:164) & corrupted configmap_projection extra (configmap_projection:50)
            with closing(sqlite3.connect(root/"state.db", isolation_level=None)) as db:
                db.execute("UPDATE k3s_pods SET template_extra=? WHERE name='protected'", ('{"readinessProbe":{}}',))
                api.call("/k3s/reconcile", "POST")
                db.execute("UPDATE k3s_pods SET template_extra='' WHERE name='protected'")
            api.create(pods, "bad-cm-extra", spec={"containers": [{"name": "main", "image": tag, "command": ["/bin/hello"]}]})
            with closing(sqlite3.connect(root/"state.db", isolation_level=None)) as db:
                db.execute("UPDATE k3s_pods SET template_extra=? WHERE name='bad-cm-extra'",
                           ('{"volumes":[{"name":"v","configMap":{"name":"c","extraBad":1}}],"volumeMounts":[{"name":"v","mountPath":"/m"}]}',))
                api.call("/k3s/reconcile", "POST")
                db.execute("UPDATE k3s_pods SET template_extra='' WHERE name='bad-cm-extra'")
            api.call(pods+"/bad-cm-extra", "DELETE")
            wait_for(api, pods+"/bad-cm-extra", None)
            # Exercise refresh_deployment_ready SQLite fault (apiserver_service:875)
            api.create(deps, "dep-rdy-fault", spec={"replicas": 1, "template": template})
            api.call("/k3s/reconcile", "POST")
            dpods = [p for p in api.call(pods)["items"] if p["metadata"]["name"].startswith("dep-rdy-fault-")]
            assert len(dpods) == 1
            dpod = dpods[0]
            wait_for(api, pods+"/"+dpod["metadata"]["name"], "Running")
            dpod = api.call(pods+"/"+dpod["metadata"]["name"])
            node_d = api.call("/api/v1/nodes")["items"][0]
            raw_cid = dpod["status"]["containerStatuses"][0]["containerID"].removeprefix("krun://")
            with fault("step|UPDATE k3s_deployments SET ready_replicas="):
                api.call(pods+"/"+dpod["metadata"]["name"]+"/status", "PUT", {
                    "uid": dpod["metadata"]["uid"],
                    "expectedVersion": int(dpod["metadata"]["resourceVersion"]),
                    "nodeName": node_d["metadata"]["name"],
                    "nodeUID": node_d["metadata"]["uid"],
                    "phase": "Succeeded",
                    "containerID": raw_cid,
                    "podIP": "",
                    "exitCode": 0,
                }, (500,))
            api.call(deps+"/dep-rdy-fault", "DELETE")
            wait_for(api, pods+"/"+dpod["metadata"]["name"], None)
            api.call(pods+"/protected","DELETE")
            wait_for(api,pods+"/protected",None)
            assert count(endpoint)==0
            # Verify pod_observe / pod_mark_running validation on a real Scheduled pod,
            # and pod_schedule guards against damaged Pending rows.
            api.create(pods,"staged",spec={"restartPolicy":"Never","containers":[{"name":"main","image":tag,
                "command":["/bin/hello"],"envFrom":[{"configMapRef":{"name":"missing-cm"}}]}]})
            api.call("/k3s/reconcile","POST")
            staged = api.call(pods+"/staged")
            # The API maps internal Scheduled to Kubernetes Pending.
            with closing(sqlite3.connect(root/"state.db")) as db:
                phase, node_name = db.execute("SELECT phase,node_name FROM k3s_pods WHERE id=?",
                                              (staged["metadata"]["uid"],)).fetchone()
                assert phase == "Scheduled" and node_name == staged["spec"]["nodeName"]
            assert staged["status"]["phase"] == "Pending"
            node_obj = api.call("/api/v1/nodes")["items"][0]
            base_st = {"uid": staged["metadata"]["uid"],
                       "expectedVersion": int(staged["metadata"]["resourceVersion"]),
                       "nodeName": node_obj["metadata"]["name"],
                       "nodeUID": node_obj["metadata"]["uid"]}
            api.call(pods+"/staged/status","PUT",
                     dict(base_st,phase="Running",containerID="",exitCode=0),(422,))
            # A short task may exit before its first observation. Missing IDs
            # and inconsistent exit codes must leave the assignment untouched.
            cid = "0123456789abcdef"*2
            for phase,container,code in (("Failed","",1),("Failed",cid,0),("Succeeded",cid,7)):
                api.call(pods+"/staged/status","PUT",
                         dict(base_st,phase=phase,containerID=container,exitCode=code),(422,))
            assert api.call(pods+"/staged") == staged
            terminal = dict(base_st,phase="Failed",containerID=cid,exitCode=1)
            api.call(pods+"/staged/status","PUT",terminal)
            finished = api.call(pods+"/staged")
            assert finished["status"]["phase"] == "Failed"
            assert finished["status"]["containerStatuses"][0]["state"]["terminated"]["exitCode"] == 1
            api.call(pods+"/staged/status","PUT",terminal,(409,))
            base_st["expectedVersion"] = int(finished["metadata"]["resourceVersion"])
            api.call(pods+"/staged/status","PUT",
                     dict(base_st,phase="Running",containerID=cid,exitCode=0),(422,))
            assert api.call(pods+"/staged") == finished
            api.call(pods+"/staged","DELETE")
            wait_for(api,pods+"/staged",None)
            api.create(pods,"bad-del",spec={"containers":[{"name":"main","image":tag,"command":["/bin/hello"]}]})
            api.create(pods,"bad-node",spec={"containers":[{"name":"main","image":tag,"command":["/bin/hello"]}]})
            with closing(sqlite3.connect(root/"state.db", isolation_level=None)) as db:
                db.execute("UPDATE k3s_pods SET deletion_timestamp_ms=1 WHERE name='bad-del'")
                db.execute("UPDATE k3s_pods SET node_name='other-node', node_uid='other-uid' WHERE name='bad-node'")
                api.call("/k3s/reconcile","POST")
                assert db.execute("SELECT name,phase FROM k3s_pods WHERE name IN ('bad-del','bad-node')").fetchall() == [("bad-node","Pending")]
                assert count(endpoint) == 0
                db.execute("DELETE FROM k3s_pods WHERE name IN ('bad-del','bad-node')")
            token = issue(root)

            def register(status):
                worker_call(root,port,token,"/api/v1/nodes","POST",registration(),status)

            # An unbound grant with a malformed node name must fail authentication
            # before the worker can register or consume it.
            with closing(sqlite3.connect(root/"state.db", isolation_level=None)) as db:
                grant, name = db.execute("SELECT id,node_name FROM k3s_join_tokens "
                                         "WHERE role='system:nodes' AND node_uid=''").fetchone()
                db.execute("UPDATE k3s_join_tokens SET node_name='invalid.name' WHERE id=?", (grant,))
                before = snapshot(db)
                register(401)
                assert snapshot(db) == before
                assert db.execute("SELECT node_uid FROM k3s_join_tokens WHERE id=?", (grant,)).fetchone() == ("",)
                db.execute("UPDATE k3s_join_tokens SET node_name=? WHERE id=?", (name,grant))
            with fault("int|UPDATE k3s_join_tokens SET node_uid"):
                register(403)
            register(200)
            with fault("int|SELECT 1 FROM k3s_join_tokens WHERE id=?1 AND node_name=?2"):
                register(403)
            register(200)
            with fault("text| WHERE node_uid = ?1"):
                worker_call(root,port,token,"/api/v1/pods",status=500)
            worker_call(root,port,token,"/api/v1/pods")
            with fault("open|:memory:"):
                cli("check-config",error="[FAIL] sqlite3 WAL engine")

    with fault("open|state.db"):
        cli("etcd-snapshot","save",error="failed to open source sqlite database")
    target = root/"offline.db"
    target.write_bytes(b"preserve")
    with fault("wal-denied|SELECT count(*) FROM sqlite_master"):
        cli("etcd-snapshot","save","--name",target,error="failed opening SQLite WAL sidecars")
    assert target.read_bytes() == b"preserve" and not list(root.glob("offline.db.*.tmp"))
    with fault("wal|SELECT count(*) FROM sqlite_master"):
        cli("etcd-snapshot","save","--name",target)
    with closing(sqlite3.connect(target)) as saved:
        assert saved.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert saved.execute("SELECT count(*) FROM k3s_enc_state").fetchone()[0]>0
    with fault("step|FROM k3s_enc_state",second=True):
        cli("secrets-encrypt","rotate-keys",error="missing encryption state")
    with fault("step|SELECT rowid FROM k3s_secrets",second=True):
        cli("secrets-encrypt","rotate-keys",error="failed reading secrets")
    with fault("step|SELECT encrypted_blob,key_id FROM k3s_secrets"):
        cli("secrets-encrypt","rotate-keys",error="failed reading secret")
    cli("secrets-encrypt","rotate-keys")
    print("  [OK] no partial inventories, duplicate replicas or live sandbox removal on SQLite I/O error")
    print("  [OK] SQLite open, bind and cursor failures preserve cluster state and allow retry")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="db-") as tmpdir:
        check(Path(tmpdir))
