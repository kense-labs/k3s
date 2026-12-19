"""Run the pinned upstream CoreDNS manifest in a fresh, private K cluster."""
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

from managed_runtime import command, process, serving, until


# Execute inside a Pod, not on the host or against K's built-in DNS server.
DNS_CLIENT = r'''
import socket, struct, sys
query = bytes.fromhex('5aab01000001000000000000')
query += b''.join(bytes([len(s)])+s for s in b'kubernetes.default.svc.cluster.local'.split(b'.'))
query += bytes.fromhex('0000010001')
addr = ('10.43.0.10', 53)
def resolve(kind):
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.settimeout(5)
        sock.connect(addr)
        if kind == socket.SOCK_STREAM:
            sock.sendall(struct.pack('!H', len(query))+query)
            with sock.makefile('rb') as stream:
                size, = struct.unpack('!H',stream.read(2))
                data = stream.read(size)
                assert len(data) == size
        else:
            sock.sendall(query)
            data = sock.recv(4096)
        ident, flags, questions, answers = struct.unpack('!4H',data[:8])
        assert ident == 0x5aab and flags & 0x800f == 0x8000 and questions == 1 and answers == 1
        assert data[12:len(query)] == query[12:]
        offset = len(query)
        if data[offset:offset+2] == b'\xc0\x0c':
            offset += 2
        else:
            assert data[offset:offset+len(query)-16] == query[12:-4]
            offset += len(query)-16
        typ, cls, ttl, length = struct.unpack('!HHIH',data[offset:offset+10])
        assert (typ,cls,length)==(1,1,4) and data[offset+10:offset+14]==socket.inet_aton('10.43.0.1')
        print('DNS OK',kind.name)
resolve({'UDP': socket.SOCK_DGRAM, 'TCP': socket.SOCK_STREAM}[sys.argv[1]])
'''

METRICS_CLIENT = r'''
import http.client
conn = http.client.HTTPConnection('10.43.0.10',9153,timeout=5)
conn.request('GET','/metrics')
response = conn.getresponse()
assert response.status == 200 and b'coredns_dns_requests_total' in response.read()
print('CoreDNS metrics OK')
'''


def check_traffic(ctl):
    failures = []
    for endpoint, script, args, expected in (
        ('53/UDP', DNS_CLIENT, ('UDP',), 'DNS OK SOCK_DGRAM'),
        ('53/TCP', DNS_CLIENT, ('TCP',), 'DNS OK SOCK_STREAM'),
        ('9153/TCP', METRICS_CLIENT, (), 'CoreDNS metrics OK'),
    ):
        client = 'dns-client-' + endpoint.lower().replace('/', '-')
        try:
            ctl('run',client,'--image=python:3.12-alpine','--restart=Never','--command','--','sleep','120')
            ctl('wait','--for=condition=Ready','pod/'+client,'--timeout=40s')
            result = ctl('exec',client,'--','python','-c',script,*args)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            failures.append(f'{endpoint}: {type(exc).__name__}')
            continue
        if expected not in result.splitlines():
            failures.append(f'{endpoint}: missing {expected}')
        else:
            print(endpoint, expected, flush=True)
    if failures:
        raise AssertionError('; '.join(failures))


def sample_exits(root, seconds):
    # The controller can replace a failed Pod between two API samples.
    # Observe krun's short-lived records before the client Pod is created.
    exits = set()
    deadline = time.monotonic() + seconds
    while (remaining := deadline - time.monotonic()) > 0:
        time.sleep(min(.2, remaining))
        for path in (root/'krun'/'containers').glob('*/exit'):
            try:
                with path.open('rb') as record:
                    value = record.read(32).strip()
            except FileNotFoundError:
                continue  # concurrent container retirement
            if value.isdigit() or value == b'137 OOMKilled':
                exits.add(value.decode('ascii'))
    return sorted(exits)


def run(root, manifest):
    args = command(root, '--bind-address', '127.0.0.1', '--dns-port', '0')
    port = int(args[args.index('--https-listen-port')+1])
    config = root/'kubeconfig.yaml'
    # As in probe_go_addons.sh, isolate preloaded images from runtime writes.
    images = os.environ.get('K3S_ADDON_IMAGE_STORE')
    if images:
        shutil.copytree(images,root/'krun'/'images',symlinks=True)

    def ctl(*argv, body=None):
        return subprocess.run(['kubectl','--kubeconfig',config,'-n','kube-system',*argv],
                              input=body,text=True,stdout=subprocess.PIPE,check=True,timeout=45).stdout

    with process(args, shutdown_timeout=135, private_group=True) as server:
        until(lambda: config.exists() and serving(root,port),'TLS API',server)
        applied = subprocess.run(['kubectl','--kubeconfig',config,'apply','-f','-'],
                                 input=manifest,text=True,timeout=45)
        svc = json.loads(ctl('get','svc','kube-dns','-o','json'))['spec']
        assert svc['clusterIP'] == '10.43.0.10'
        assert [(p['name'],p['port'],p['protocol'],p['targetPort']) for p in svc['ports']] == [
            ('dns',53,'UDP',53),('dns-tcp',53,'TCP',53),('metrics',9153,'TCP',9153)]
        print('Service IP and all three ports verified',flush=True)
        applied.check_returncode()
        ctl('rollout','status','deployment/coredns','--timeout=40s')
        node, = json.loads(ctl('get','nodes','-o','json'))['items']
        # The SHA-pinned manifest contains a single literal block ending at ---.
        block = manifest.split('  Corefile: |\n',1)[1].split('\n---',1)[0]
        corefile = ''.join(line[4:]+'\n' for line in block.splitlines()).encode()
        check_stability(root, ctl, node, corefile)
        check_traffic(ctl)


def projected_config(root, node, pod, corefile):
    # Match configmap_projection::private_dir; never accept a retired Pod's files.
    node_id = node['metadata']['uid'].encode()
    key = str(len(node_id)).encode() + b'-' + node_id + pod['metadata']['uid'].encode()
    snapshot = root/('.k3s-configmap-' + hashlib.sha256(key).hexdigest())/'snapshot'
    name = node['metadata']['name']
    expected = [a['address']+' '+name for a in node['status']['addresses'] if a['type']=='InternalIP']
    try:
        return (pod['spec'].get('nodeName') == name and bool(expected)
                and (snapshot/'Corefile').read_bytes() == corefile
                and (snapshot/'NodeHosts').read_text().splitlines() == expected
                and (snapshot/'custom').is_dir())
    except FileNotFoundError:
        return False  # the Pod may have been retired during this sample


def check_stability(root, ctl, node, corefile):
    uid = None
    failures = []
    for sample in range(1,7):
        exits = sample_exits(root, 3)
        if exits:
            print(sample,'observed krun exits:',exits,flush=True)
        dep = json.loads(ctl('get','deployment','coredns','-o','json'))
        pods = json.loads(ctl('get','pods','-l','k8s-app=kube-dns','-o','json'))['items']
        subsets = json.loads(ctl('get','endpoints','kube-dns','-o','json'))['subsets']
        ready = dep['status']['readyReplicas']
        identities = [(p['metadata']['uid'],p['status']['phase'],
                       [c.get('restartCount') for c in p['status'].get('containerStatuses',[])])
                      for p in pods]
        addresses = [(a['ip'],a.get('targetRef',{}).get('uid'))
                     for ep in subsets for a in ep.get('addresses',[])]
        ports = sorted((p['port'],p['protocol']) for ep in subsets for p in ep.get('ports',[]))
        projected = len(pods) == 1 and projected_config(root,node,pods[0],corefile)
        print(sample,'ready',ready,'pods(uid,phase,restarts)',identities,'endpoints',addresses,ports,
              'projection',projected,flush=True)
        # Only CoreDNS runs in this private cluster until the client Pods start.
        # A replacement may already be Running when the API is sampled.
        if exits or not projected or len(subsets) != 1:
            failures.append(sample)
            continue
        pod = pods[0]
        if uid is None:
            uid = pod['metadata']['uid']
        status = pod['status']
        containers = status.get('containerStatuses',[])
        if not (ready == dep['spec']['replicas'] == 1 and uid == pod['metadata']['uid']
                and status['phase']=='Running' and len(containers)==1 and containers[0].get('restartCount')==0
                and any(c['type']=='Ready' and c['status']=='True' for c in status['conditions'])
                and status['podIP'] and addresses == [(status['podIP'],uid)]
                and ports == [(53,'TCP'),(53,'UDP'),(9153,'TCP')]):
            failures.append(sample)
    if failures:
        raise AssertionError(f'CoreDNS exit, projection, readiness, identity or Endpoints failed samples: {failures}')


if __name__ == '__main__':
    raw = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != '3dfde43eab19718e98e76fed1f599275ddf6fa5de18e86434d71a2af66061718':
        sys.exit('Unexpected upstream CoreDNS manifest')
    manifest = raw.decode()
    for key,value in {'SYSTEM_DEFAULT_REGISTRY':'','CLUSTER_DOMAIN':'cluster.local',
                      'CLUSTER_DNS':'10.43.0.10','CLUSTER_DNS_LIST':'[10.43.0.10]',
                      'CLUSTER_DNS_IPFAMILYPOLICY':'SingleStack'}.items():
        manifest = manifest.replace('%{'+key+'}%',value)
    root = Path(tempfile.mkdtemp(dir='/tmp',prefix='coredns-'))
    try:
        run(root,manifest)
    finally:
        # A retiring krun worker may publish its exit record during removal.
        for attempt in range(6):
            try:
                shutil.rmtree(root)
                break
            except OSError as exc:
                if exc.errno not in (errno.ENOTEMPTY,errno.ENOENT) or attempt == 5:
                    raise
                if not root.exists():
                    break
                time.sleep(.2)
