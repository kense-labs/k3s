"""Real mTLS API reads and writes while a disposable policy store is faulty."""
from contextlib import closing
from pathlib import Path
import sqlite3
import json
from tempfile import TemporaryDirectory

from api_contracts import policies
from managed_runtime import Api, command, process, serving, until

ROOT = "/apis/networking.k8s.io/v1"
ALL = ROOT+"/networkpolicies"
BASE = ROOT+"/namespaces/default/networkpolicies"


def overlay(api, expected):
    api.conn.request("POST","/_k3s/overlay/allow",
                     b'{"dstUid":"policy-destination","port":8080,"srcIp":"192.0.2.2"}',
                     {"Content-Type":"application/json"})
    response = api.conn.getresponse()
    result = json.loads(response.read())
    assert response.status == (200 if expected else 403) and result == {"allowed":expected}, (response.status,result)


def exercise(root):
    args = command(root,"--container-runtime-endpoint",root/"absent.sock")
    port = int(args[args.index("--https-listen-port")+1])
    with process(args) as proc:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"mTLS",proc)
        api = Api(port,root/"tls")
        with closing(api.conn), closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
            policies(api,"default")
            for spec in ({"podSelector":{},"ingress":[None]},
                         {"podSelector":{},"policyTypes":["invalid"]}):
                api.call(BASE,"POST",{"metadata":{"name":"bad"},"spec":spec},(422,))
            db.execute("INSERT INTO k3s_pods(id,namespace,name,image,run_uid,run_gid,non_root,deny_escalation,"
                       "read_only_root,created_at_ms,updated_at_ms,phase,pod_ip) VALUES "
                       "('policy-destination','default','policy-target','test',1,1,1,1,1,1,1,'Running','192.0.2.3')")
            overlay(api,True)
            for name in ("a-valid","z-deny"):
                api.create(BASE,name,spec={"podSelector":{},"ingress":[{}] if name=="a-valid" else []})
            overlay(api,True)
            before = api.call(BASE)["items"]
            assert len(before)==2
            set_spec = "UPDATE k3s_network_policies SET spec_json=? WHERE name='z-deny'"
            spec, = db.execute("SELECT spec_json FROM k3s_network_policies WHERE name='z-deny'").fetchone()
            for invalid in ("{","{}",'{"podSelector":{},"ingress":[false]}'):
                db.execute(set_spec,(invalid,))
                try:
                    overlay(api,False)
                    for route in (ALL,BASE,BASE+"/a-valid"):
                        api.call(route,status=(500,))
                finally:
                    db.execute(set_spec,(spec,))
            db.execute("ALTER TABLE k3s_network_policies RENAME TO offline_policies")
            try:
                overlay(api,False)
                for route in (ALL,BASE):
                    api.call(route,status=(500,))
            finally:
                db.execute("ALTER TABLE offline_policies RENAME TO k3s_network_policies")
            assert api.call(BASE)["items"]==before
            overlay(api,True)
            api.call(BASE+"/a-valid","DELETE")
            overlay(api,False)
    print("PASS policy scan denies partial reads and missing tables, restores access and enforces isolation")


if __name__=="__main__":
    with TemporaryDirectory(dir="/tmp") as tmp:
        exercise(Path(tmp))
