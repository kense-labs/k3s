"""Exercise Deployment propagation and read-only ConfigMap data inside an actual krun guest."""
from contextlib import closing
from pathlib import Path
import subprocess
import tempfile

from managed_runtime import Api, ENV, RUN, command, prepare_image, process, serving, until


def check(root):
    tag = prepare_image(root)
    subprocess.run([RUN, 'cri', 'load', root/'demo.tar', '--tag', tag, '--state-dir', root/'krun'],
                   env=ENV, timeout=15, check=True)
    args = command(root)
    # Isolate one reconciliation pass: a later tick must not repair stale status.
    args[args.index('--tick-ms')+1] = '120000'
    port = int(args[args.index('--https-listen-port')+1])
    base = '/api/v1/namespaces/kube-system/'
    deployments = '/apis/apps/v1/namespaces/kube-system/deployments'
    ports = [{'name':name,'containerPort':number,'protocol':proto} for name,number,proto in
             [('dns',53,'UDP'),('dns-tcp',53,'TCP'),('metrics',9153,'TCP')]]
    resources = {'requests':{'memory':'70Mi','cpu':'100m'},'limits':{'memory':'170Mi'}}
    volumes = [{'name':'config','configMap':{'name':'coredns','items':[
        {'key':key,'path':key} for key in ('Corefile','NodeHosts')]}},
        {'name':'custom','configMap':{'name':'coredns-custom','optional':True}}]
    mounts = [{'name':name,'mountPath':path,'readOnly':True} for name,path in
              [('config','/etc/coredns'),('custom','/etc/coredns/custom')]]
    container = {'name':'reader','image':tag,'command':['/bin/hello'],'args':['projection'],
                 'resources':resources,'ports':ports,'volumeMounts':mounts,
                 'securityContext':{'allowPrivilegeEscalation':False,'readOnlyRootFilesystem':True,
                                    'capabilities':{'add':['NET_BIND_SERVICE'],'drop':['all']}}}
    spec = {'containers':[container],'volumes':volumes}
    with process(args) as proc:
        until(lambda: (root/'kubeconfig.yaml').exists() and serving(root,port),'TLS API',proc)
        api = Api(port,root/'tls')
        with closing(api.conn):
            api.create(base+'configmaps','coredns',data={'Corefile':'projection-test\n'})
            for invalid in (dict(container,ports=[ports[0],dict(ports[0],name='duplicate')]),
                            dict(container,resources={'limits':{'memory':'-1Mi'}})):
                bad = dict(spec,containers=[invalid])
                api.call(deployments,'POST',{'metadata':{'name':'invalid'},'spec':{'template':{'spec':bad}}},(422,))
            api.create(deployments,'reader',spec={'template':{'spec':spec}})
            saved = api.call(deployments+'/reader')['spec']['template']['spec']
            assert saved['containers'][0]['ports']==ports and saved['volumes']==volumes
            assert saved['containers'][0]['resources']==resources
            api.call('/k3s/reconcile','POST')
            def observed():
                pods = api.call(base+'pods')['items']
                if not pods:
                    return False
                pod, = pods
                child = pod['spec']['containers'][0]
                assert child['volumeMounts']==mounts and child['ports']==ports and child['resources']==resources
                if pod['status']['phase'] != 'Running':
                    return False
                api.conn.request('GET',base+'pods/'+pod['metadata']['name']+'/log')
                reply = api.conn.getresponse()
                data = reply.read()
                return reply.status==200 and b'projection-ok' in data
            until(observed,'guest read Corefile, NodeHosts and rejected write',proc)
            assert api.call(deployments+'/reader')['status']['readyReplicas'] == 1
            pod, = api.call(base+'pods')['items']
            api.call(base+'pods/'+pod['metadata']['name'],'DELETE')
            assert api.call(deployments+'/reader')['status']['readyReplicas'] == 0
            print('PASS Deployment readiness follows Pod start and termination without another tick')
            api.call(deployments+'/reader','DELETE')
            api.call('/k3s/reconcile','POST')
    print('PASS Deployment resources, protocol-specific container ports, read-only ConfigMap in krun guest')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='projection-',dir='/tmp') as tmp:
        check(Path(tmp))
