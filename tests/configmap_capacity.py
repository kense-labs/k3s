"""Verify ConfigMap sizes and ownership through a real TLS server and SQLite."""
from contextlib import closing
from pathlib import Path
import sqlite3
import subprocess
import tempfile

from api_contracts import Api
from managed_runtime import ENV, command, process, serving, until


def check(root):
    args = command(root, "--disable-agent")
    port = int(args[args.index("--https-listen-port")+1])
    path = "/api/v1/namespaces/default/configmaps"
    name = "segment-"+"a"*52+"."+"b"*60
    data = {"text":"x"*4096, "utf":"中文\n"*128}
    url = path+"/"+name
    with process(args) as server:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"ConfigMap API",server)
        api = Api(port,root/"tls")
        with closing(api.conn):
            api.create(path,"first",data={"other":"y"*3000})
            obj = api.create(path,name,data=data)
            assert obj["data"] == data and api.call(url) == obj
            uid = obj["metadata"]["uid"]
            data["new"] = "q"*8192
            obj = api.call(url,"PATCH",{"data":{"new":data["new"]}})
            assert obj["data"] == data and obj["metadata"]["uid"] == uid
            assert api.call(path+"?fieldSelector=metadata.name%3D"+name)["items"] == [obj]
            items = {}
            page = path+"?limit=1"
            for _ in range(20):
                response = api.call(page)
                for item in response["items"]:
                    key = item["metadata"]["name"]
                    assert key not in items
                    items[key] = item["data"]
                token = response["metadata"].get("continue")
                if not token:
                    break
                page = path+"?limit=1&continue="+token
            assert items[name] == data and items["first"] == {"other":"y"*3000}
            print("PASS large ConfigMap name, values, PATCH, filtered and paginated list")
            limit = {"left":"L"*524288,"right":"R"*524288}
            exact = api.create(path,"boundary",data=limit)
            assert exact["data"] == limit and api.call(path+"/boundary") == exact
            api.call(path+"/boundary","PATCH",{"data":{"extra":"x"}},(422,))
            assert api.call(path+"/boundary") == exact
            api.call(path,"POST",{"metadata":{"name":"excess"},"data":dict(limit,extra="x")},(422,))
            api.call(path+"/excess",status=(404,))
            print("PASS exactly 1 MiB, excessive CREATE and merged PATCH rejected atomically")
    # One ignored update must roll back publication in every namespace.
    with closing(sqlite3.connect(root/"state.db")) as db:
        with db:
            db.execute("""UPDATE k3s_configmaps SET data_json='{"ca.crt":"obsolete"}'
                          WHERE name='kube-root-ca.crt'""")
            db.execute("""CREATE TRIGGER skip_ca BEFORE UPDATE ON k3s_configmaps
                          WHEN OLD.name='kube-root-ca.crt' AND OLD.namespace='kube-system'
                          BEGIN SELECT RAISE(IGNORE); END""")
        read_ca = "SELECT namespace,data_json FROM k3s_configmaps WHERE name='kube-root-ca.crt' ORDER BY namespace"
        before = db.execute(read_ca).fetchall()
        assert len(before) >= 2 and "kube-system" in dict(before)
        rejected = subprocess.run(args,env=ENV,capture_output=True,timeout=15)
        assert rejected.returncode == 1 and b"cannot publish root CA ConfigMaps" in rejected.stderr
        assert db.execute(read_ca).fetchall() == before
        with db:
            db.execute("DROP TRIGGER skip_ca")
    with process(args) as server:
        until(lambda: serving(root,port),"ConfigMap restart",server)
        api = Api(port,root/"tls")
        with closing(api.conn), closing(sqlite3.connect(root/"state.db")) as db:
            ca = (root/"tls/server-ca.crt").read_text()
            assert api.call(path+"/kube-root-ca.crt")["data"] == {"ca.crt":ca}
            api.create("/api/v1/namespaces","fresh")
            assert api.call("/api/v1/namespaces/fresh/configmaps/kube-root-ca.crt")["data"] == {"ca.crt":ca}
            print("PASS blocked partial CA publication, retry and new namespace")
            assert api.call(url) == obj and api.call(path+"/boundary") == exact
            assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            for invalid in ('{"key":42}', '{"key":"'+('x'*1048577)+'"}'):
                with db:
                    assert db.execute("UPDATE k3s_configmaps SET data_json=? WHERE namespace='default' AND name='first'",
                                      (invalid,)).rowcount == 1
                api.call(path+"/first",status=(500,))
                api.call(path,status=(500,))
            print("PASS restart and corrupt rows fail closed on GET and LIST")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="configmap-",dir="/tmp") as tmp:
        check(Path(tmp))
