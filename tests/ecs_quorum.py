"""Three disposable systemd servers. Run from the management host via an SSH relay."""
import argparse
import base64
import concurrent.futures
import ipaddress
import json
import re
import secrets
import subprocess
import time


def remote(node, script):
    # Pass shell and credentials over stdin, including through a Windows OpenSSH relay.
    cmd = ["ssh", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=8",
           relay, f'ssh -oBatchMode=yes -oStrictHostKeyChecking=yes -oConnectTimeout=8 {node} "bash -s"']
    result = subprocess.run(cmd, input="set -eu\numask 077\n"+script+"\n", text=True,
                            capture_output=True, timeout=55)
    if result.returncode:
        raise RuntimeError(f"{node}: remote exit {result.returncode}: {result.stderr[-400:]}")
    return result.stdout.strip()


def parallel(nodes, function):
    with concurrent.futures.ThreadPoolExecutor(len(nodes)) as pool:
        return dict(zip(nodes, pool.map(function, nodes)))


def preflight(node):
    result = remote(node, f"""cd {root}
test -x k3s/build/k3s
test -z "$(ss -Hlt 'sport = :{port}')"
sha256sum k3s/build/k3s | cut -d' ' -f1
ip -4 -o addr show scope global dev eth0 | awk '{{print $4}}'""")
    digest, address = result.splitlines()
    addr = ipaddress.IPv4Interface(address).ip
    if digest != expected or not addr.is_private:
        raise ValueError("wrong candidate or network")
    return str(addr)


def start(node, ca):
    join = "--cluster-init" if not ca else f"--server {url(nodes[0])} --ca-cert {folder}/ca.crt"
    payload = base64.b64encode(ca.encode()).decode()
    remote(node, f"""mkdir {folder}
cd {folder}
echo {payload} | base64 -d >ca.crt
printf '%s\\n' K3S_TOKEN={token} >token.env
systemd-run --quiet --unit={unit} --property=RuntimeMaxSec=300 --property=UMask=0077 \
 --property=EnvironmentFile={folder}/token.env --working-directory={folder} \
 {root}/k3s/build/k3s server --disable-agent --node {node} --node-ip {ips[node]} \
 --bind-address {ips[node]} --https-listen-port {port} --data-dir {folder}/db --tick-ms 250 {join}
for attempt in {{1..80}}; do
 if test -s db/tls/server-ca.crt && curl --noproxy '*' -fsS --max-time 2 --cacert db/tls/server-ca.crt {url(node)}/healthz 2>/dev/null |grep -q ok; then exit 0; fi
 sleep .25
done
exit 1""")


def url(node):
    return f"https://{ips[node]}:{port}"


def request(node, action, name=""):
    path = "/_k3s/raft/status" if action == "status" else "/api/v1/namespaces/default/configmaps"
    extra = ""
    if action == "get":
        path += "/"+name
    if action == "create":
        doc = json.dumps(dict(apiVersion="v1",kind="ConfigMap",
                              metadata=dict(name=name, namespace="default"), data=dict(run=unit)))
        extra = f"-H 'Content-Type: application/json' --data '{doc}'"
    if action == "reject_join":
        path = "/_k3s/raft/join"
        doc = json.dumps(dict(name="rejected", url="https://127.0.0.1:1"))
        extra = f"-H 'Content-Type: application/json' --data '{doc}'"
    out = remote(node, f"""cd {folder}
. ./token.env
printf 'Authorization: Bearer %s\\n' "$K3S_TOKEN" | curl --noproxy '*' -sS --max-time 30 \
 --cacert db/tls/server-ca.crt -H @- {extra} -w '\\n%{{http_code}}' {url(node)}{path}""")
    body, code = out.rsplit("\n", 1)
    return int(code), json.loads(body)


def status(node):
    code, result = request(node, "status")
    if code != 200:
        raise ValueError(f"status HTTP {code}")
    return {k: result[k] for k in ("role","term","leaderName","commitIndex","peersCsv")}


def clean(node):
    remote(node, f"""if test -d {folder}; then
 if systemctl is-active --quiet {unit}; then systemctl stop {unit}; fi
 test "$(systemctl show -p MainPID --value {unit})" = 0
 rm -rf --one-file-system -- {folder}
fi""")


def stop(node):
    remote(node, f"systemctl stop {unit}; test $(systemctl show -p MainPID --value {unit}) = 0")


def run():
    ca = ""
    for node in nodes:
        start(node, ca)
        if not ca:
            ca = remote(node, f"cat {folder}/db/tls/server-ca.crt")+"\n"
    for _ in range(10):
        states = parallel(nodes,status)
        leaders = [n for n in nodes if states[n]["role"] == "leader"]
        if (len(leaders)==1 and len({s["term"] for s in states.values()})==1 and
                all(s["leaderName"]==leaders[0] and
                    set(s["peersCsv"].split(","))=={n+"="+url(n) for n in nodes}
                    for s in states.values())):
            break
        time.sleep(.5)
    else:
        print(states)
        raise RuntimeError("three voting members and one leader required")
    leader, = leaders
    followers = [n for n in nodes if n != leader]
    print("leader", leader, "term", states[leader]["term"], flush=True)
    name = "before-"+unit
    code, obj = request(leader,"create",name)
    if code!=201 or obj["data"]["run"]!=unit:
        raise RuntimeError(f"baseline write HTTP {code}")
    for n in nodes:
        code, obj = request(n,"get",name)
        if code!=200 or obj["data"]["run"]!=unit:
            raise RuntimeError(f"baseline missing on {n}")
    print("PASS write read on all three", flush=True)
    remote(leader, f"mkdir {folder}/db/.raft-join.db")
    try:
        code, body = request(leader, "reject_join")
        if code != 500 or body.get("error") != "snapshot backup failed":
            raise RuntimeError(f"expected failed snapshot, got HTTP {code}")
    finally:
        remote(leader, f"rmdir {folder}/db/.raft-join.db")
    if set(status(leader)["peersCsv"].split(",")) != {n+"="+url(n) for n in nodes}:
        raise RuntimeError("failed join modified membership")
    print("PASS failed join kept three voters", flush=True)
    stop(followers[0])
    name = "majority-" + unit
    code, obj = request(leader, "create", name)
    if code != 201 or obj["data"]["run"] != unit:
        raise RuntimeError(f"majority write HTTP {code}")
    code, obj = request(followers[1], "get", name)
    if code != 200 or obj["data"]["run"] != unit:
        raise RuntimeError("majority write not replicated")
    print("PASS two of three remain writable", flush=True)
    stop(followers[1])
    before = status(leader)
    if before["role"] != "leader" or before["term"] != states[leader]["term"]:
        raise RuntimeError("lost initial leadership before minority write")
    code, _ = request(leader,"create","minority-"+unit)
    read, _ = request(leader,"get","minority-"+unit)
    print(f"minority write HTTP {code}, read HTTP {read}",flush=True)
    if code != 503 or read not in (404, 503):
        raise RuntimeError("unconfirmed write acknowledged or visible")


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("relay")
    parser.add_argument("directory")
    parser.add_argument("sha256")
    parser.add_argument("nodes",nargs=3)
    args=parser.parse_args()
    relay, root, expected, nodes=args.relay,args.directory,args.sha256,args.nodes
    if (not all(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9.-]*", n) for n in [relay,*nodes])
            or not re.fullmatch("/work/k3s-ga-[a-z0-9-]+", root)
            or not re.fullmatch("[0-9a-f]{64}", expected) or len(set(nodes))!=3):
        parser.error("invalid relay, aliases, directory or digest")
    unit="k3s-q-"+secrets.token_hex(6)
    folder=root+"/"+unit
    port=26443
    token=secrets.token_hex(24)
    ips=parallel(nodes,preflight)
    if len(set(ips.values()))!=3:
        raise ValueError("duplicate instances")
    print(unit, expected, flush=True)
    try:
        run()
    finally:
        parallel(nodes,clean)
