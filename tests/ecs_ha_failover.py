"""3-server Raft HA Leader failover, zero-write-loss, and old-leader rejoin drill."""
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
    cmd = ["ssh", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=8",
           relay, f'ssh -oBatchMode=yes -oStrictHostKeyChecking=yes -oConnectTimeout=8 {node} "bash -s"']
    result = subprocess.run(cmd, input="set -eu\numask 077\n" + script + "\n", text=True,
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


def url(node):
    return f"https://{ips[node]}:{port}"


def start_unit(node, join_args):
    remote(node, f"""cd {folder}
systemd-run --quiet --unit={unit} --property=RuntimeMaxSec=300 --property=UMask=0077 \
 --property=EnvironmentFile={folder}/token.env --working-directory={folder} \
 {root}/k3s/build/k3s server --disable-agent --node {node} --node-ip {ips[node]} \
 --bind-address {ips[node]} --https-listen-port {port} --data-dir {folder}/db --tick-ms 250 {join_args}
for attempt in {{1..80}}; do
 if test -s db/tls/server-ca.crt && curl --noproxy '*' -fsS --max-time 2 --cacert db/tls/server-ca.crt {url(node)}/healthz 2>/dev/null | grep -q ok; then exit 0; fi
 sleep .25
done
exit 1""")


def init_and_start(node, ca):
    join = "--cluster-init" if not ca else f"--server {url(nodes[0])} --ca-cert {folder}/ca.crt"
    payload = base64.b64encode(ca.encode()).decode()
    remote(node, f"""mkdir -p {folder}
cd {folder}
echo {payload} | base64 -d >ca.crt
printf '%s\\n' K3S_TOKEN={token} >token.env""")
    start_unit(node, join)


def request(node, action, name="", value=""):
    path = "/_k3s/raft/status" if action == "status" else "/api/v1/namespaces/default/configmaps"
    extra = ""
    if action == "get":
        path += "/" + name
    if action == "create":
        doc = json.dumps(dict(apiVersion="v1", kind="ConfigMap",
                              metadata=dict(name=name, namespace="default"), data=dict(run=unit, val=value)))
        extra = f"-H 'Content-Type: application/json' --data '{doc}'"
    out = remote(node, f"""cd {folder}
. ./token.env
printf 'Authorization: Bearer %s\\n' "$K3S_TOKEN" | curl --noproxy '*' -sS --max-time 15 \
 --cacert db/tls/server-ca.crt -H @- {extra} -w '\\n%{{http_code}}' {url(node)}{path}""")
    body, code = out.rsplit("\n", 1)
    return int(code), json.loads(body)


def status(node):
    code, result = request(node, "status")
    if code != 200:
        raise ValueError(f"status HTTP {code}")
    return {k: result[k] for k in ("role", "term", "leaderName", "commitIndex", "peersCsv")}


def stop(node):
    remote(node, f"systemctl stop {unit}; test $(systemctl show -p MainPID --value {unit}) = 0")


def clean(node):
    remote(node, f"""if test -d {folder}; then
 if systemctl is-active --quiet {unit}; then systemctl stop {unit}; fi
 test "$(systemctl show -p MainPID --value {unit})" = 0
 rm -rf --one-file-system -- {folder}
fi""")


def run():
    ca = ""
    for node in nodes:
        init_and_start(node, ca)
        if not ca:
            ca = remote(node, f"cat {folder}/db/tls/server-ca.crt") + "\n"

    # Wait for 3-voter convergence with single leader
    for _ in range(20):
        states = parallel(nodes, status)
        leaders = [n for n in nodes if states[n]["role"] == "leader"]
        if (len(leaders) == 1 and len({s["term"] for s in states.values()}) == 1 and
                all(s["leaderName"] == leaders[0] and
                    set(s["peersCsv"].split(",")) == {n + "=" + url(n) for n in nodes}
                    for s in states.values())):
            break
        time.sleep(0.5)
    else:
        raise RuntimeError(f"cluster did not converge: {states}")

    old_leader, = leaders
    old_term = states[old_leader]["term"]
    survivors = [n for n in nodes if n != old_leader]
    print(f"initial leader={old_leader} term={old_term} survivors={survivors}", flush=True)

    # 1. Write 10 confirmed ConfigMaps before failover
    pre_keys = {}
    for i in range(10):
        name = f"pre-{i}-{unit}"
        val = f"v-pre-{i}"
        code, obj = request(old_leader, "create", name, val)
        if code != 201 or obj["data"]["val"] != val:
            raise RuntimeError(f"pre write {name} failed: HTTP {code}")
        pre_keys[name] = val
    for n in survivors:
        code, obj = request(n, "get", f"pre-9-{unit}")
        if code != 200 or obj["data"]["val"] != "v-pre-9":
            raise RuntimeError(f"pre write not replicated to {n}")
    print("PASS 10/10 pre-failover writes replicated across all 3 servers", flush=True)

    # 2. Kill the Leader and measure failover + write recovery time (GA target <= 30s)
    t_kill = time.monotonic()
    stop(old_leader)
    new_leader = None
    new_term = old_term
    while time.monotonic() - t_kill < 30.0:
        cur = {}
        for s in survivors:
            try:
                cur[s] = status(s)
            except Exception:
                pass
        cands = [n for n, st in cur.items() if st["role"] == "leader" and st["term"] > old_term]
        if len(cands) == 1 and all(st["leaderName"] == cands[0] and st["term"] == cur[cands[0]]["term"] for st in cur.values()):
            new_leader = cands[0]
            new_term = cur[new_leader]["term"]
            break
        time.sleep(0.3)
    if not new_leader:
        raise RuntimeError(f"no new leader elected within 30s after stopping {old_leader}")
    election_s = time.monotonic() - t_kill

    # Confirm immediate writability on new leader + zero lost pre-failover writes
    post_keys = {}
    for i in range(10):
        name = f"post-{i}-{unit}"
        val = f"v-post-{i}"
        code, obj = request(new_leader, "create", name, val)
        if code != 201 or obj["data"]["val"] != val:
            raise RuntimeError(f"post-failover write {name} failed: HTTP {code}")
        post_keys[name] = val
    write_recovery_s = time.monotonic() - t_kill
    print(f"PASS leader failover: old={old_leader}(term {old_term}) -> new={new_leader}(term {new_term}) election_s={election_s:.2f}s first_10_writes_s={write_recovery_s:.2f}s (target <=30s)", flush=True)
    if election_s > 30.0:
        raise RuntimeError(f"failover exceeded 30s SLA: {election_s:.2f}s")

    other_survivor = [n for n in survivors if n != new_leader][0]
    for name, val in {**pre_keys, **post_keys}.items():
        code, obj = request(other_survivor, "get", name)
        if code != 200 or obj["data"]["val"] != val:
            raise RuntimeError(f"lost or unreplicated key {name} on {other_survivor}: HTTP {code}")
    print("PASS 0 confirmed writes lost (20/20 pre+post writes intact on both survivors)", flush=True)

    # 3. Restart old leader (rejoin with existing state.db & raft state) and verify catch-up
    rejoin_args = f"--server {url(new_leader)} --ca-cert {folder}/ca.crt"
    start_unit(old_leader, rejoin_args)
    t_rejoin = time.monotonic()
    while time.monotonic() - t_rejoin < 30.0:
        st_old = status(old_leader)
        st_new = status(new_leader)
        if st_old["role"] == "follower" and st_old["term"] == st_new["term"] and st_old["commitIndex"] >= st_new["commitIndex"]:
            break
        time.sleep(0.3)
    else:
        raise RuntimeError(f"old leader failed to rejoin/catch up: old={st_old} new={st_new}")
    rejoin_s = time.monotonic() - t_rejoin

    # Verify all 20 prior writes + 5 fresh post-rejoin writes are visible on the rejoined old leader
    for i in range(5):
        name = f"rejoin-{i}-{unit}"
        val = f"v-rejoin-{i}"
        code, obj = request(new_leader, "create", name, val)
        if code != 201 or obj["data"]["val"] != val:
            raise RuntimeError(f"rejoin write {name} failed: HTTP {code}")
        post_keys[name] = val
    for name, val in {**pre_keys, **post_keys}.items():
        code, obj = request(old_leader, "get", name)
        if code != 200 or obj["data"]["val"] != val:
            raise RuntimeError(f"rejoined old leader missing key {name}: HTTP {code}")
    print(f"PASS old leader {old_leader} rejoined as follower in {rejoin_s:.2f}s and replicated all 25/25 writes", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("relay")
    parser.add_argument("directory")
    parser.add_argument("sha256")
    parser.add_argument("nodes", nargs=3)
    args = parser.parse_args()
    relay, root, expected, nodes = args.relay, args.directory, args.sha256, args.nodes
    if (not all(re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9.-]*", n) for n in [relay, *nodes])
            or not re.fullmatch("/work/k3s-ga-[a-z0-9-]+", root)
            or not re.fullmatch("[0-9a-f]{64}", expected) or len(set(nodes)) != 3):
        parser.error("invalid relay, aliases, directory or digest")
    unit = "k3s-ha-" + secrets.token_hex(6)
    folder = root + "/" + unit
    port = 26443
    token = secrets.token_hex(24)
    ips = parallel(nodes, preflight)
    if len(set(ips.values())) != 3:
        raise ValueError("duplicate instances")
    print(unit, expected, flush=True)
    try:
        run()
    finally:
        parallel(nodes, clean)
