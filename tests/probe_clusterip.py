"""Exercise real Service traffic independently of the CoreDNS executable."""
from contextlib import closing
from pathlib import Path
import hashlib
import socket
import sys
import time
import subprocess
import tempfile

from cri_inventory import count
from managed_runtime import Api, ENV, RUN, command, prepare_image, process, serving, until

BASE = '/api/v1/namespaces/default/'
PORTS = [('udp', 'UDP', 53, 1053, 'A'), ('tcp', 'TCP', 53, 2053, 'B'),
         ('metrics', 'TCP', 9153, 9153, 'C')]


def udp_routes(root, port):
    manifest = root/'krun/overlay-routes.txt'
    if not manifest.exists():
        return
    for row in map(str.split, manifest.read_text().splitlines()):
        if len(row) == 5 and row[1] == str(port) and row[4] == 'udpsrc':
            assert row[2] == '127.0.0.1' and 0 < int(row[3]) < 65536
            yield row


def check_udp_route(root, server):
    # Keep the exact listener selected by the readiness check.
    dest = None
    def destination():
        nonlocal dest
        matches = [r for r in udp_routes(root,53) if r[0] == '10.43.0.10']
        if not matches:
            return False
        entry, = matches
        dest = entry[2], int(entry[3])
        return True

    until(destination, 'published ClusterIP UDP route', server)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.connect(dest)
        assert client.send(b'?') == 1
        assert client.recv(4096) == b'A'
    print('PASS published UDP route to mixed guest on port 1053', flush=True)


def withdraw_busy_udp(api, root, server):
    # The CLI used to import the guest must match the managed gateway.
    children = Path(f'/proc/{server.pid}/task/{server.pid}/children')
    gateways = [Path(f'/proc/{pid}/exe') for pid in children.read_text().split()
                if Path(f'/proc/{pid}/exe').resolve().name == 'krun']
    gateway, = gateways
    assert gateway.resolve().parent.parent == (root/'krun').resolve()
    digest = hashlib.sha256(gateway.read_bytes()).hexdigest()
    assert digest == hashlib.sha256(RUN.read_bytes()).hexdigest()
    print('PASS running embedded krun SHA256', digest, flush=True)
    # Local ClusterIPs can be direct Pod symlinks. A NodePort on the
    # node address exercises the live relay without altering that fast path.
    api.create(BASE+'services', 'relay', spec={'type': 'NodePort',
               'selector': {'app': 'backend'}, 'ports': [
                   dict(name='udp', protocol='UDP', port=5353, targetPort=1053, nodePort=30531)]})
    api.call('/k3s/reconcile', 'POST')
    relay_ip = None
    def published():
        nonlocal relay_ip
        relay_ip = next((r[0] for r in udp_routes(root,30531)), None)
        return relay_ip is not None
    until(published, 'published UDP NodePort', server)
    network = (root/'krun/network_id').read_text().strip()
    assert len(network) == 24 and all(c in '0123456789abcdef' for c in network)
    vip = Path('/tmp/knix-pod-' + network) / socket.inet_aton(relay_ip).hex()
    peer = vip / 'u30531'
    until(peer.is_socket, 'UDP VIP relay', server)
    assert not peer.is_symlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as guest:
        guest.settimeout(3)
        guest.bind(str(root/'udp-client'))
        guest.connect(str(peer))
        assert guest.send(b'?') == 1
        assert guest.recv(4096) == b'A'
        # The mixed guest intentionally does not answer these requests.
        for _ in range(8):
            assert guest.send(b'!') == 1
        started = time.monotonic()
        api.call(BASE+'services/relay', 'DELETE', status=(200, 202, 204))
        api.call('/k3s/reconcile', 'POST')
        until(lambda: not peer.exists(), 'busy UDP VIP removal', server)
        elapsed = time.monotonic() - started
        assert elapsed < 1.5, elapsed
        try:
            guest.send(b'?')
        except (BrokenPipeError, ConnectionRefusedError, ConnectionResetError):
            pass
        else:
            raise AssertionError('removed VIP still accepts guest datagrams')
    assert api.call(BASE+'pods/backend')['status']['phase'] == 'Running'
    print('PASS busy UDP VIP removal with backend running, seconds', elapsed, flush=True)


def check(api, tag, server, root):
    def pod(name, args):
        return api.call(BASE+'pods', 'POST', {
            'metadata': {'name': name, 'labels': {'app': name}},
            'spec': {'restartPolicy': 'Never', 'containers': [{'name': name, 'image': tag,
                       'command': ['/bin/hello'], 'args': args}]}}, (201,))

    backend = pod('backend', ['mixed-backend'])
    def listening():
        api.conn.request('GET', BASE+'pods/backend/log')
        reply = api.conn.getresponse()
        return reply.read().strip() == b'LISTENING' and reply.status == 200
    until(listening, 'mixed listener startup', server)
    ports = [dict(name=name, protocol=proto, port=port, targetPort=target)
             for name, proto, port, target, _ in PORTS]
    api.create(BASE+'services', 'mixed', spec={'clusterIP': '10.43.0.10',
               'selector': {'app': 'backend'}, 'ports': ports})
    api.call('/k3s/reconcile', 'POST')
    subset, = api.call(BASE+'endpoints/mixed')['subsets']
    address, = subset['addresses']
    assert address['targetRef']['uid'] == backend['metadata']['uid']
    assert address['ip'] == api.call(BASE+'pods/backend')['status']['podIP']
    assert {(p['port'], p['protocol']) for p in subset['ports']} == {(p['targetPort'], p['protocol']) for p in ports}
    print('Backend listening with matching Endpoint', address['ip'], flush=True)
    for name, _, _, _, marker in PORTS:
        pod('client-'+name, ['mixed-client', marker])
    results = {}
    def finished():
        for name, proto, port, target, _ in PORTS:
            if name in results:
                continue
            status = api.call(BASE+'pods/client-'+name)['status']
            if status['phase'] in ('Failed', 'Succeeded'):
                code = status['containerStatuses'][0]['state']['terminated']['exitCode']
                results[name] = (status['phase'], code)
                print(f'10.43.0.10:{port}/{proto} -> {target}: {results[name]}', flush=True)
                if code == 46:
                    api.conn.request('GET', BASE+'pods/client-'+name+'/log')
                    reply = api.conn.getresponse()
                    for line in reply.read().splitlines():
                        if reply.status == 200 and line.startswith(b'connect: errno='):
                            print(name, line.decode('ascii', 'replace'), flush=True)
        return len(results) == len(PORTS)
    until(finished, 'mixed client completion', server)
    assert all(result == ('Succeeded', 0) for result in results.values()), results
    check_udp_route(root, server)
    if sys.platform == "linux":
        withdraw_busy_udp(api, root, server)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='clusterip-', dir='/tmp') as tmp:
        root = Path(tmp)
        tag = prepare_image(root)
        subprocess.run([RUN, 'cri', 'load', root/'demo.tar', '--tag', tag, '--state-dir', root/'krun'],
                       env=ENV, timeout=15, check=True)
        args = command(root, '--bind-address', '127.0.0.1', '--dns-port', '0')
        port = int(args[args.index('--https-listen-port')+1])
        with process(args, private_group=True) as server:
            until(lambda: (root/'kubeconfig.yaml').exists() and serving(root, port), 'TLS API', server)
            api = Api(port, root/'tls')
            with closing(api.conn):
                try:
                    check(api, tag, server, root)
                finally:
                    failure = sys.exc_info()[1]
                    errors = []
                    for name in ['backend'] + ['client-'+port[0] for port in PORTS]:
                        try:
                            status = (200, 202, 204, 404) if failure else (200, 202, 204)
                            api.call(BASE+'pods/'+name, 'DELETE', status=status)
                        except Exception as exc:
                            errors.append(exc)
                    try:
                        until(lambda: count(str(root/'krun/cri.sock')) == 0, 'mixed Pod cleanup', server)
                    except Exception as exc:
                        errors.append(exc)
                    if errors:
                        if failure is None:
                            raise errors[0]
                        print('Additional cleanup errors:', errors, file=sys.stderr)
