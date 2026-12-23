"""Exercise real Service traffic independently of the CoreDNS executable."""
from contextlib import closing
from pathlib import Path
import socket
import subprocess
import tempfile

from cri_inventory import count
from managed_runtime import Api, ENV, RUN, command, prepare_image, process, serving, until

BASE = '/api/v1/namespaces/default/'
PORTS = [('udp', 'UDP', 53, 1053, 'A'), ('tcp', 'TCP', 53, 2053, 'B'),
         ('metrics', 'TCP', 9153, 9153, 'C')]


def check_udp_route(root, server):
    # A local guest can take a shortcut. Exercise the published UDP relay
    # separately while the live backend still owns the verified Endpoint.
    routes = root/'krun/overlay-routes.txt'

    def destination():
        if not routes.exists():
            return None
        matches = [r for r in map(str.split, routes.read_text().splitlines())
                   if r[:2] == ['10.43.0.10', '53'] and r[-1] == 'udp']
        if not matches:
            return None
        entry, = matches
        assert len(entry) == 5 and entry[2] == '127.0.0.1' and 0 < int(entry[3]) < 65536
        return entry[2], int(entry[3])

    until(destination, 'published ClusterIP UDP route', server)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(3)
        client.connect(destination())
        assert client.send(b'?') == 1
        assert client.recv(4096) == b'A'
    print('PASS published UDP route to mixed guest on port 1053', flush=True)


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
                check(api, tag, server, root)
                for name in ['backend'] + ['client-'+port[0] for port in PORTS]:
                    api.call(BASE+'pods/'+name, 'DELETE', status=(200, 202, 204))
                until(lambda: count(str(root/'krun/cri.sock')) == 0, 'mixed Pod cleanup', server)
