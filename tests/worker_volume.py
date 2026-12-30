"""Real worker assignment, mounted-key authorization and live projection refresh."""
import base64
import json
import os
import signal
import sqlite3
from contextlib import closing
from pathlib import Path
import subprocess
import tempfile

from managed_runtime import (Api, BIN, ENV, RUN, UNREACHABLE_TOLERATION, command, count, doctor, free_port, issue,
                             prepare_image, process, registration, stale_worker, until, wait_for, worker_call)


def runtime_drained(state):
    # A zero CRI inventory can precede supervisor exit. Keep the private
    # directory alive until the runtime has finished reaping its children.
    for exe in Path("/proc").glob("[0-9]*/exe"):
        try:
            if os.readlink(exe).startswith(str(state)+"/bin-"):
                return False
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    return True


def exercise(api, root, port):
    worker = root/"worker"
    tag = prepare_image(root)
    subprocess.run([RUN,"cri","load",root/"demo.tar","--tag",tag,"--state-dir",worker/"krun"],
                   check=True,env=ENV,timeout=10)
    token = issue(root)
    other = issue(root,"other-worker")
    agent = [BIN,"agent","--server",f"https://127.0.0.1:{port}","--data-dir",worker,
             "--node","managed-worker","--token",token,"--ca-cert",root/"tls/server-ca.crt","--tick-ms","200"]
    base = "/api/v1/namespaces/default/"
    pods = base+"pods"
    path = pods+"/mounted"
    api.create(base+"configmaps","setting",data={"value":"before","core":"projection-test\n","host":"k3s-node-1","private":"not-mounted"})
    api.create(base+"secrets","credential",stringData={"value":"scoped","private":"not-mounted"})
    with process(agent) as node:
        until(lambda: doctor(worker),"worker gateway",node)
        # Registration precedes the first healthy runtime heartbeat. A bound
        # Pod requires a live lease, even when the gateway already answers.
        until(lambda: any(n["metadata"]["name"]=="managed-worker" and
                          any(c["type"]=="Ready" and c["status"]=="True"
                              for c in n["status"]["conditions"])
                          for n in api.call("/api/v1/nodes")["items"]),"worker Ready",node)
        bundles = "/apis/certificates.k8s.io/v1/clustertrustbundles"
        signer = "tests.example.org/worker"
        ca = (root/"tls/server-ca.crt").read_text()
        for suffix, state in (("one","live"),("two","old")):
            api.call(bundles,"POST",dict(apiVersion="certificates.k8s.io/v1",kind="ClusterTrustBundle",
                metadata=dict(name="tests.example.org:worker:"+suffix,labels=dict(state=state)),
                spec=dict(signerName=signer,trustBundle=ca)),status=(201,))
        worker_call(root,port,token,bundles,status=403)
        projection = dict(path="trust.crt",signerName=signer,labelSelector=dict(matchLabels=dict(state="live")))
        volume = dict(name="trust",projected=dict(sources=[dict(clusterTrustBundle=projection)]))
        guest = dict(name="main",image=tag,command=["/bin/hello"],
                     volumeMounts=[dict(name="trust",mountPath="/trust",readOnly=True)])
        api.create(pods,"trusted",spec=dict(nodeName="managed-worker",volumes=[volume],containers=[guest]))
        trust_path = pods+"/trusted"
        live = wait_for(api,trust_path,"Running")
        uid = live["metadata"]["uid"]
        directory, = worker.rglob(".k3s-agent-vol-"+uid)
        assert (directory/"m_0/trust.crt").read_text()==ca
        req = dict(nodeName="managed-worker",nodeUID=api.call("/api/v1/nodes/managed-worker")["metadata"]["uid"],
                   uid=uid,expectedVersion=int(live["metadata"]["resourceVersion"]),volume="trust",
                   sourceKind="clusterTrustBundle",sourceName="trust.crt")
        url = trust_path+"/volume-source"
        assert worker_call(root,port,token,url,"POST",req)=={"data":{"trust.crt":ca}}
        for change in (dict(sourceName="other.crt"),dict(uid="stale"),dict(volume="other")):
            worker_call(root,port,token,url,"POST",dict(req,**change),403)
        worker_call(root,port,other,url,"POST",req,403)
        # Change the set of matching objects without changing the Pod spec.
        second = subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt",
            "ec_paramgen_curve:prime256v1","-nodes","-subj","/CN=projected-second",
            "-days","1","-keyout",root/"second.key"],check=True,capture_output=True,
            text=True,timeout=10).stdout
        selected_name = "tests.example.org:worker:three"
        api.call(bundles,"POST",dict(apiVersion="certificates.k8s.io/v1",kind="ClusterTrustBundle",
            metadata=dict(name=selected_name,labels=dict(state="live")),
            spec=dict(signerName=signer,trustBundle=second)),status=(201,))
        bundle_file = directory/"m_0/trust.crt"
        until(lambda: bundle_file.read_text()==ca.rstrip()+"\n"+second,"trust bundle addition",node)
        api.call(bundles+"/"+selected_name,"DELETE")
        until(lambda: bundle_file.read_text()==ca,"trust bundle removal",node)
        api.call(trust_path,"DELETE")
        wait_for(api,trust_path,None)
        worker_call(root,port,token,url,"POST",req,403)
        for suffix in ("one","two"):
            api.call(bundles+"/tests.example.org:worker:"+suffix,"DELETE")
        print("PASS assigned trust bundle selection, denied listing and revoked projection")
        items = [{"key":"value","path":"path/to/value"}]
        config_items = items + [{"key":"core","path":"Corefile"},{"key":"host","path":"NodeHosts"}]
        volumes = [{"name":"settings","configMap":{"name":"setting","items":config_items}},
                   {"name":"password","projected":{"sources":[{"secret":{"name":"credential","items":items}}]}},
                   {"name":"unused","secret":{"secretName":"credential"}},
                   {"name":"later","configMap":{"name":"later","optional":True}}]
        mounts = [{"name":name,"mountPath":"/etc/coredns" if name=="settings" else "/password","readOnly":True} for name in ("settings","password")]
        mounts.append({"name":"later","mountPath":"/later","readOnly":True})
        api.create(pods,"mounted",spec={"nodeName":"managed-worker","volumes":volumes,
            "tolerations":[UNREACHABLE_TOLERATION],
            "containers":[{"name":"guest","image":tag,"command":["/bin/hello","projection"],"securityContext":{"runAsUser":405,"runAsGroup":100},"volumeMounts":mounts}]})
        try:
            pod = wait_for(api,path,"Running")
            assert pod["spec"]["nodeName"]=="managed-worker"
            until(lambda: any(b"projection-ok" in f.read_bytes() for f in (worker/"krun/logs").glob("*.log")),
                  "non-root guest read mounted files and rejected writes",node)
            uid = pod["metadata"]["uid"]
            node_uid = api.call("/api/v1/nodes/managed-worker")["metadata"]["uid"]
            binding = dict(nodeName="managed-worker",nodeUID=node_uid,uid=uid,
                           expectedVersion=int(pod["metadata"]["resourceVersion"]),
                           volume="settings",sourceKind="configMap",sourceName="setting")
            collection = "/apis/certificates.k8s.io/v1/namespaces/default/podcertificaterequests"
            worker_call(root,port,token,collection,"POST",{"metadata":{"generateName":"unbound-"}},403)
            worker_call(root,port,token,collection,"GET",None,403)
            print("PASS node denied direct certificate creation and listing")
            identity = path + "/identity"
            request = {key: binding[key] for key in ("nodeName","nodeUID","uid","expectedVersion")}
            sa_dir, = worker.rglob(".k3s-agent-sa-"+uid)
            assert sa_dir.parent.name == ".k3s-identities"
            assert sa_dir.parent.stat().st_mode & 0o777 == 0o700
            assert (sa_dir/"token").stat().st_mode & 0o777 == 0o644
            projected = (sa_dir/"token").read_text()
            assert projected and (sa_dir/"namespace").read_text() == "default"
            assert (sa_dir/"ca.crt").read_bytes() == (root/"tls/server-ca.crt").read_bytes()
            review = "/apis/authentication.k8s.io/v1/tokenreviews"
            def authenticate(value):
                return api.call(review,"POST",{"spec":{"token":value}},status=(201,))["status"]
            status = authenticate(projected)
            assert status["authenticated"] and status["user"]["username"] == "system:serviceaccount:default:default"
            assert status["user"]["extra"]["authentication.kubernetes.io/pod-uid"] == [uid]
            for change in (dict(nodeName="other-worker"),dict(nodeUID="wrong"),dict(uid="wrong"),
                           dict(expectedVersion=0),dict(serviceAccountName="default"),dict(audiences=["other"]),
                           dict(expirationSeconds=999999)):
                worker_call(root,port,token,identity,"POST",dict(request,**change),403)
            worker_call(root,port,other,identity,"POST",request,403)
            worker_call(root,port,token,base+"serviceaccounts/default/token","POST",{},403)
            assert worker_call(root,port,token,identity,"POST",request)["mounted"]
            os.utime(sa_dir/"token",(1,1))
            until(lambda: (sa_dir/"token").stat().st_mtime>1,"credential refresh",node)
            assert authenticate((sa_dir/"token").read_text())["authenticated"]
            endpoint = path+"/volume-source"
            later = dict(binding,volume="later",sourceName="later")
            assert worker_call(root,port,token,endpoint,"POST",later,404)["reason"]=="NotFound"
            worker_call(root,port,other,"/api/v1/nodes","POST",registration("other-worker"))
            for obj in ("secrets/credential","configmaps/setting"):
                worker_call(root,port,token,base+obj,status=403)
            worker_call(root,port,other,endpoint,"POST",binding,403)
            for change in (dict(uid="old"),dict(nodeUID="old"),dict(expectedVersion=1),
                           dict(sourceName="other"),dict(sourceKind="secret"),
                           dict(volume="unused",sourceKind="secret",sourceName="credential")):
                worker_call(root,port,token,endpoint,"POST",dict(binding,**change),403)
            assert worker_call(root,port,token,endpoint,"POST",binding)=={
                "data":{"value":"before","core":"projection-test\n","host":"k3s-node-1"}}
            secret = dict(binding,volume="password",sourceName="credential",sourceKind="secret")
            assert worker_call(root,port,token,endpoint,"POST",secret)=={
                "data":{"value":base64.b64encode(b"scoped").decode()}}
            node.send_signal(signal.SIGSTOP)
            try:
                assert os.WIFSTOPPED(os.waitpid(node.pid,os.WUNTRACED)[1])
                def ready_lease():
                    with closing(sqlite3.connect(root/"state.db")) as db:
                        ready, expires = db.execute(
                            "SELECT ready,lease_expires_at_ms FROM k3s_nodes WHERE id=?",
                            (node_uid,)).fetchone()
                        return expires if ready else 0

                paused_lease = ready_lease()
                for column in ("lease_expires_at_ms","ready"):
                    with stale_worker(root,node_uid,column):
                        worker_call(root,port,token,endpoint,"POST",secret,403)
                        worker_call(root,port,token,endpoint,"POST",binding,403)
            finally:
                node.send_signal(signal.SIGCONT)
            # SIGCONT resumes the process before it has sent another heartbeat.
            # Observe a real renewal for this UID before testing recovery.
            until(lambda: ready_lease() > paused_lease,"worker heartbeat after resume",node)
            assert worker_call(root,port,token,endpoint,"POST",secret)=={
                "data":{"value":base64.b64encode(b"scoped").decode()}}
            print("PASS stale worker denied Secret and ConfigMap until recovery")
            folder, = worker.rglob(".k3s-agent-vol-"+uid)
            assert (folder/"m_0/path/to/value").read_text()=="before"
            assert (folder/"m_1/path/to/value").read_text()=="scoped"
            api.call(base+"configmaps/setting","PATCH",{"data":{"value":"after"}})
            until(lambda: (folder/"m_0/path/to/value").read_text()=="after","refresh",node)
            api.create(base+"configmaps","later",data={"key":"arrived"})
            late = folder/"m_2/key"
            until(lambda: late.exists() and late.read_text()=="arrived","optional source added",node)
            large = "projected-" + "v"*8192
            api.call(base+"configmaps/later","PATCH",{"data":{"key":large}})
            until(lambda: late.exists() and late.read_text()==large,"large ConfigMap projection",node)
            print("PASS large ConfigMap refresh on assigned worker")
        finally:
            api.call(path,"DELETE")
            wait_for(api,path,None)
        assert not authenticate(projected)["authenticated"]
        assert not sa_dir.exists()
        worker_call(root,port,token,identity,"POST",request,403)
        print("PASS assigned identity, denied substitution, token revocation and credential cleanup")
        worker_call(root,port,token,endpoint,"POST",binding,403)
        off_path = pods + "/disabled"
        api.create(pods,"disabled",spec={"nodeName":"managed-worker","automountServiceAccountToken":False,
            "containers":[{"name":"guest","image":tag,"command":["/bin/hello","web","disabled"]}]})
        try:
            off = wait_for(api,off_path,"Running")
            off_uid = off["metadata"]["uid"]
            denied = dict(request,uid=off_uid,expectedVersion=int(off["metadata"]["resourceVersion"]))
            assert worker_call(root,port,token,off_path+"/identity","POST",denied)=={"mounted":False}
            assert not list(worker.rglob(".k3s-agent-sa-"+off_uid))
        finally:
            api.call(off_path,"DELETE")
            wait_for(api,off_path,None)
        print("PASS automatic token renewal and explicit mount opt-out")
        # No user-defined volumes. Exercise renewal even with a long DNS label
        # and a non-default service account that is replaced under the same name.
        account = "reader"
        accounts = base+"serviceaccounts"
        api.create(accounts,account)
        long_name = "remote-"+"a"*56
        plain = pods+"/"+long_name
        api.create(pods,long_name,spec={"nodeName":"managed-worker","serviceAccountName":account,
            "containers":[{"name":"guest","image":tag,"command":["/bin/hello","web","plain"]}]})
        try:
            current = wait_for(api,plain,"Running")
            current_uid = current["metadata"]["uid"]
            leaf, = worker.rglob(".k3s-agent-sa-"+current_uid)
            credential = leaf/"token"
            assert len("Bearer "+credential.read_text()) <= 511
            os.utime(credential,(1,1))
            until(lambda: credential.stat().st_mtime>1,"renewal without user volumes",node)
            prior = credential.read_text()
            check = authenticate(prior)
            assert check["authenticated"] and check["user"]["username"] == "system:serviceaccount:default:reader"
            assert check["user"]["extra"]["authentication.kubernetes.io/pod-name"] == [long_name]
            api.call(accounts+"/"+account,"DELETE")
            assert not authenticate(prior)["authenticated"]
            api.create(accounts,account)
            assert not authenticate(prior)["authenticated"]
        finally:
            api.call(plain,"DELETE")
            wait_for(api,plain,None)
            api.call(accounts+"/"+account,"DELETE")
        assert not leaf.exists()
        print("PASS renewal without user volumes and account replacement revocation")
        # Explicit projections still apply when automatic mounting is disabled.
        projected_path = pods+"/tokens"
        sources = [{"serviceAccountToken":{"path":"nested/api","expirationSeconds":600}},
                   {"serviceAccountToken":{"path":"external","audience":"external.test","expirationSeconds":1200}}]
        api.create(pods,"tokens",spec={"nodeName":"managed-worker","automountServiceAccountToken":False,
            "volumes":[{"name":name,"projected":{"sources":sources}} for name in ("tokens","unused")],
            "containers":[{"name":"guest","image":tag,"command":["/bin/hello","web","tokens"],
                           "volumeMounts":[{"name":"tokens","mountPath":"/tokens","readOnly":True}]}]})
        try:
            current = wait_for(api,projected_path,"Running")
            current_uid = current["metadata"]["uid"]
            assert not list(worker.rglob(".k3s-agent-sa-"+current_uid))
            directory, = worker.rglob(".k3s-agent-vol-"+current_uid)
            assert directory.parent.stat().st_mode & 0o777 == 0o700
            internal = directory/"m_0/nested/api"
            external = directory/"m_0/external"
            def claims(value):
                return json.loads(base64.urlsafe_b64decode(value.split(".")[1]+"==="))
            signed = internal.read_text()
            assert authenticate(signed)["authenticated"]
            assert claims(signed)["exp"]-claims(signed)["iat"] == 600
            outside = external.read_text()
            assert not authenticate(outside)["authenticated"]
            detail = claims(outside)
            assert detail["aud"] == ["external.test"] and detail["exp"]-detail["iat"] == 1200
            assert detail["kubernetes.io"]["pod"]["uid"] == current_uid
            target = dict(request,uid=current_uid,expectedVersion=int(current["metadata"]["resourceVersion"]),
                          volume="tokens",path="nested/api")
            url = projected_path+"/identity"
            assert worker_call(root,port,token,url,"POST",target)["mounted"]
            for invalid in (dict(volume="unused"),dict(path="unknown"),dict(path="../api"),
                            dict(expirationSeconds=86400),dict(audiences=["other"])):
                worker_call(root,port,token,url,"POST",dict(target,**invalid),403)
            os.utime(internal,(1,1))
            until(lambda: internal.stat().st_mtime>1,"explicit token refresh",node)
        finally:
            api.call(projected_path,"DELETE")
            wait_for(api,projected_path,None)
        assert not directory.exists() and not authenticate(signed)["authenticated"]
        print("PASS explicit API and OIDC projections, audience isolation, renewal and revocation")
        cert_path = pods+"/certificate"
        source = {"podCertificate":{"signerName":"test.example.com/worker","keyType":"ECDSAP256",
                                    "credentialBundlePath":"identity.pem"}}
        api.create(pods,"certificate",spec={"nodeName":"managed-worker","automountServiceAccountToken":False,
            "volumes":[{"name":n,"projected":{"sources":[source]}} for n in ("cert","unused")],
            "containers":[{"name":"guest","image":tag,"command":["/bin/hello","web","cert"],
                           "volumeMounts":[{"name":"cert","mountPath":"/cert","readOnly":True}]}]})
        try:
            until(lambda: api.call(collection)["items"],"worker certificate request",node)
            item, = api.call(collection)["items"]
            spec = item["spec"]
            assert spec["serviceAccountUID"] == api.call(accounts+"/default")["metadata"]["uid"]
            assert spec["nodeUID"] == node_uid and spec["podUID"] == api.call(cert_path)["metadata"]["uid"]
            assert spec["signerName"] == "test.example.com/worker" and spec["maxExpirationSeconds"] == 86400
            csr = base64.b64decode(spec["stubPKCS10Request"],validate=True)
            cert_result = subprocess.run(["openssl","x509","-req","-inform","DER","-CA",root/"tls/server-ca.crt",
                                          "-CAkey",root/"tls/server-ca.key","-set_serial","345","-days","1"],
                                         input=csr,capture_output=True,text=False,timeout=5)
            assert cert_result.returncode == 0, (
                f"openssl x509 certificate signing failed: stdout={cert_result.stdout!r} "
                f"stderr={cert_result.stderr!r}"
            )
            cert = cert_result.stdout.decode()
            record = collection+"/"+item["metadata"]["name"]
            item["status"] = {"certificateChain":cert}
            api.call(record+"/status","PUT",item)
            current = wait_for(api,cert_path,"Running")
            cert_uid = current["metadata"]["uid"]
            directory, = worker.rglob(".k3s-agent-vol-"+cert_uid)
            bundle, = directory.rglob("identity.pem")
            assert bundle.read_text().endswith(cert)
            public = subprocess.run(["openssl","pkey","-in",bundle,"-pubout","-outform","DER"],
                                    check=True,capture_output=True,timeout=5).stdout
            assert public == base64.b64decode(spec["pkixPublicKey"],validate=True)
            url = cert_path+"/certificate"
            target = dict(request,uid=cert_uid,expectedVersion=int(current["metadata"]["resourceVersion"]),
                          volume="cert",path="identity.pem",stubPKCS10Request=spec["stubPKCS10Request"])
            poll = dict(target,requestName=item["metadata"]["name"])
            assert worker_call(root,port,token,url,"POST",poll)=={"certificateChain":cert}
            bad = base64.b64encode(csr[:-1]+bytes([csr[-1]^1])).decode()
            for change in (dict(volume="unused"),dict(path="other"),dict(uid="other"),dict(nodeUID="other"),
                           dict(expectedVersion=0),dict(signerName="other"),dict(maxExpirationSeconds=4000),
                           dict(serviceAccountName="other"),dict(stubPKCS10Request=bad)):
                worker_call(root,port,token,url,"POST",dict(target,**change),403)
            worker_call(root,port,other,url,"POST",poll,403)
            assert len(api.call(collection)["items"])==1
        finally:
            api.call(cert_path,"DELETE")
            wait_for(api,cert_path,None)
        worker_call(root,port,token,url,"POST",poll,403)
        assert not directory.exists()
        print("PASS worker certificate request, matching key, scoped retrieval and deletion")
        assert count(str(worker/"krun/cri.sock"))==0
    if Path("/proc/self/exe").exists():
        until(lambda: runtime_drained(worker/"krun"),"private runtime descendants")
    print("PASS assigned worker projected keys, refresh, wrong node/UID/version/source, deletion and CRI drain")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="vol-") as tmp:
        root = Path(tmp).resolve()
        args = command(root,"--disable-agent","--dns-port",str(free_port()),"--ingress-port","0")
        port = int(args[args.index("--https-listen-port")+1])
        with process(args) as server:
            until(lambda: (root/"kubeconfig.yaml").exists(),"server bootstrap",server)
            api = Api(port,root/"tls")
            with closing(api.conn):
                exercise(api,root,port)
