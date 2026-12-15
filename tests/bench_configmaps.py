"""Compare ConfigMap reads on identically populated stores using persistent TLS."""
import hashlib
import json
from contextlib import closing
from pathlib import Path
import sys
import tempfile
import time

from managed_runtime import Api, command, process, serving, until

PATH = "/api/v1/namespaces/default/configmaps"


def sample(root, binary):
    args = command(root,"--container-runtime-endpoint",root/"absent.sock")
    args[0] = binary
    port = int(args[args.index("--https-listen-port")+1])
    with process(args) as server:
        until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",server)
        api = Api(port,root/"tls")
        with closing(api.conn):
            items = {}
            for i in range(100):
                name = f"bench-{i:03}"
                items[name] = api.create(PATH,name,data={"value":str(i),"pad":"x"*128})
            assert api.call(PATH)["items"] == list(items.values())
            for name in items:
                assert api.call(PATH+"/"+name) == items[name]
            def measure(paths):
                start = time.perf_counter()
                for path in paths:
                    api.conn.request("GET",path)
                    reply = api.conn.getresponse()
                    data = reply.read()
                    if reply.status != 200 or not data:
                        raise RuntimeError(path)
                return round(len(paths)/(time.perf_counter()-start),1)
            get = measure([PATH+"/"+n for n in items]*20)
            listing = measure([PATH]*200)
            assert api.call(PATH)["items"] == list(items.values())
    return dict(get_qps=get,list_qps=listing,sha256=hashlib.sha256(binary.read_bytes()).hexdigest())


if __name__ == "__main__":
    a,b = (Path(arg).resolve() for arg in sys.argv[1:])
    for i in range(8):
        for binary in ((a,b) if i%2==0 else (b,a)):
            with tempfile.TemporaryDirectory(dir="/tmp",prefix="k3-read-") as tmp:
                print(json.dumps(dict(round=i+1,**sample(Path(tmp),binary))),flush=True)
