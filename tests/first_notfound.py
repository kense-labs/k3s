"""Run from k3s after make runtime: K=... python3 -B tests/first_notfound.py.
Instrument only a disposable source copy; use the real sleeping guest and CRI.
"""
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing, contextmanager

from managed_runtime import ROOT, command, doctor, free_port, issue, prepare_image, until
from cri_inventory import count, cleanup_test_sandboxes


def instrument(work):
    project = work / 'k3s'
    project.mkdir()
    shutil.copytree(ROOT.parent/'knix/src', work/'knix/src')
    for name in ('main.k', 'k.kcl', 'k.lock'):
        shutil.copyfile(ROOT/name, project/name)
    for name in ('src', 'build/runtime'):
        shutil.copytree(ROOT/name, project/name)
    path = project/'src/infrastructure/cri_runtime.k'
    src = path.read_text()
    start = '    let exists, failure = inspect_container(rt,cid,pod.meta.id[..],pod.node_name[..],st,pod.node_uid[..]);'
    missing = '    if code == 5 { return false,kboot_ddd::ok_err(); }'
    assert src.count(start) == src.count(missing) == 1
    src = src.replace(start, '''    let begin = clock_ns();
    write_stderr(str("TEST begin ",cid,"\\n"));
    if !remove_sandbox(rt,sid) { return -1; }
    write_stderr(str("TEST removed ",cid," ",clock_ns()-begin,"\\n"));
''' + start)
    path.write_text(src.replace(missing, '''    if code == 5 {
        write_stderr(str("TEST missing ",cid,"\\n"));
        return false,kboot_ddd::ok_err();
    }'''))
    k = shutil.which(os.getenv('K', 'k'))
    assert k
    subprocess.run([str(Path(k).resolve()), 'build', '--locked', '--offline', 'main.k', '-O2', '-o', 'build/k3s'], cwd=project, check=True)
    return project/'build/k3s'


@contextmanager
def service(root, args, archive, tag):
    sock = str(root/'krun/cri.sock')
    subprocess.run([ROOT/'build/runtime/krun', 'cri', 'load', archive, '--tag', tag,
                    '--state-dir', root/'krun'], check=True, timeout=10)
    log = root/'events'
    with log.open('w') as out, subprocess.Popen(args, stderr=out) as proc:
        try:
            until(lambda: doctor(root), 'gateway', proc)
            yield sock, log
        finally:
            try:
                if Path(sock).exists() and count(sock):
                    cleanup_test_sandboxes(sock)
            finally:
                proc.terminate()
                proc.wait(12)
                assert proc.returncode == 0


def run(root, binary):
    tag = prepare_image(root)
    archive = root/'demo.tar'
    args = command(root, '--dns-port', str(free_port()), '--ingress-port', str(free_port()))
    args[0] = binary
    port = args[args.index('--https-listen-port')+1]
    kc = root/'kubeconfig.yaml'

    def kubectl(*args, body=None):
        return subprocess.check_output(['kubectl', '--kubeconfig', kc, '--cache-dir', root/'cache',
                                        '--request-timeout=4s', *args], text=True, timeout=8,
                                       input=json.dumps(body) if body else None)

    def exercise(sock, log, node, name):
        def events(kind):
            return [line.split()[2:] for line in log.read_text().splitlines() if line.startswith('TEST '+kind+' ')]
        manifest = {'apiVersion':'v1', 'kind':'Pod', 'metadata':{'name':name},
                    'spec':{'restartPolicy':'Never', 'containers':[
                        {'name':'main', 'image':tag, 'command':['/bin/hello']}]}}
        start = time.monotonic()
        kubectl('apply', '-f', '-', body=manifest)
        until(lambda: events('begin'), 'start')
        before = time.monotonic()
        try:
            p = json.loads(kubectl('get', 'pod', name, '-o', 'json'))
        except subprocess.CalledProcessError:
            until(lambda: events('removed'), 'stop completion')
            print('stop+remove ms at timeout:', int(events('removed')[0][1])/1e6)
            raise
        elapsed = time.monotonic()-before
        print(node, 'GET seconds', round(elapsed,3), 'removals', events('removed'), flush=True)
        assert elapsed < 4 and p['spec']['nodeName'] == node
        assert p['status']['phase']=='Pending'
        with closing(sqlite3.connect(root/'state.db')) as db:
            rv, = db.execute("SELECT rv FROM k3s_pods WHERE id=? AND version=2",
                             (p['metadata']['uid'],)).fetchone()
            assert rv > 0 and p['metadata']['resourceVersion']==str(rv)
        assert [c['status'] for c in p['status']['conditions'] if c['type']=='PodScheduled']==['True']
        until(lambda: len(events('missing')) >= 2, 'retry')
        total = time.monotonic()-start
        removed = events('removed')[:2]
        print(node, 'two attempts seconds', round(total,3), 'stop+remove ms', [int(t)/1e6 for _,t in removed])
        assert total < 12 and len({cid for cid,_ in removed}) == 2
        assert [cid for cid,_ in removed] == [cid for cid, in events('missing')[:2]]
        assert all(int(t) < 4_000_000_000 for _,t in removed)
        with closing(sqlite3.connect(root/'state.db')) as db:
            assert db.execute('SELECT phase,version,runtime_container_id FROM k3s_pods WHERE id=?',
                              (p['metadata']['uid'],)).fetchone() == ('Scheduled',2,'')
        kubectl('delete','pod',name,'--wait=false')
        until(lambda: count(sock)==0 and not json.loads(kubectl('get','pods','-o','json'))['items'], 'cleanup')

    with service(root,args,archive,tag) as local:
        until(kc.exists, 'bootstrap')
        exercise(*local,'k3s-node-1','local')
        kubectl('cordon','k3s-node-1')
        worker = root/'worker'
        worker.mkdir()
        agent = [binary,'agent','--server',f'https://127.0.0.1:{port}','--data-dir',worker,
                 '--node','managed-worker','--token',issue(root),'--ca-cert',root/'tls/server-ca.crt','--tick-ms','200']
        with service(worker,agent,archive,tag) as remote:
            exercise(*remote,'managed-worker','remote')
            assert count(local[0]) == 0


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(dir='/tmp', prefix='nf-') as tmp:
        work = Path(tmp)
        binary = instrument(work)
        import managed_runtime
        managed_runtime.BIN = binary  # doctor and token creation use this same build
        run(work, binary)
