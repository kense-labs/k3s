"""Crash a disposable server before its first status write, keeping the CRI live.
Run after make build: K=... python3 -B tests/local_start_recovery.py
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, ExitStack
from threading import Barrier
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import time

from managed_runtime import ROOT, command, damaged_record, free_port, prepare_image, process, until
from cri_inventory import H2GrpcClient, pb_bytes, pb_fields
from cri_inventory import count, cleanup_test_sandboxes, stage_created, remove_staged


# Compiled only into the disposable server. Each worker owns a DB connection.
WORKER = '''
    var base: u8[>..] = [];
    if env("TEST_WORKER",base) {
        var dbpath: u8[>..] = []; var endpoint: u8[>..] = [];
        if !env("TEST_DB",dbpath) || !env("TEST_SOCKET",endpoint) { return 91; }
        var store, err = kboot_orm::db_open_sqlite(dbpath[..]);
        if kboot_ddd::is_err(err) { return 92; }
        defer kboot_orm::db_close(store);
        let client, failure = cri_runtime::connect(endpoint[..],10000);
        if kboot_ddd::is_err(failure) { return 93; }
        var wake = kboot_realtime::WakeHub { .. };
        let ops = kubelet_service::sync_node_at(store,client,wake,"k3s-node-1","127.0.0.1",kboot_ddd::now_ms());
        if !write_file_atomic(str(base[..],".ops")[..],str(ops)[..]) { return 94; }
        return 0;
    }
'''

GATE = '''
fn test_gate(point: const u8[:], cid: const u8[:]) -> bool {
    var base: u8[>..] = [];
    if !env("TEST_WORKER",base) { return false; }
    var target: u8[>..] = [];
    if !env("TEST_POINT",target) { exit(95); }
    if point != target[..] { return true; }
    if !write_file_atomic(str(base[..],".ready")[..],cid) { exit(96); }
    let deadline = clock_ns() + 12000000000;
    var release: u8[>..] = [];
    if !env("TEST_RELEASE",release) { exit(98); }
    while !file_exists(release[..]) {
        if clock_ns() >= deadline { exit(97); }
        sleep_ms(5);
    }
    return true;
}
'''


def crash_binary(work, instrument_rpc=None):
    project = work/'k3s'
    project.mkdir()
    shutil.copytree(ROOT.parent/'knix/src', work/'knix/src')
    for name in ('main.k', 'k.kcl', 'k.lock'):
        shutil.copyfile(ROOT/name, project/name)
    for name in ('src', 'build/runtime'):
        shutil.copytree(ROOT/name, project/name)
    path = project/'src/interfaces/cli.k'
    entry = 'fn main_cli(runtime: const u8[:][:]) -> i64 {'
    src = path.read_text()
    assert src.count(entry)==1
    path.write_text(src.replace(entry,entry+WORKER))
    path = project/'src/application/kubelet_service.k'
    src = path.read_text()
    anchor = '    return commit_pod_start(db,rt,hub,pod,cid[..],state,corr,false,cluster_cidr6,local_node,relay_secret);'
    assert src.count(anchor) == 1
    assert src.count('    return commit_pod_start(db,rt,hub,pod,cid[..],state,corr);') == 1
    src = src.replace('import std;', 'import std;\nimport os;', 1).replace(anchor, '    exit(86);', 1)
    before = '    let phase,code,obs_msg = runtime_ctx::observation(true,state,"",true);'
    after = '    pod = saved;'
    assert src.count(before)==1 and after in src
    src = src.replace(before, '    if recovered && !cri_runtime::test_gate("bind",cid) && pod.name[..] != "committed" { exit(87); }\n'+before)
    path.write_text(src.replace(after, '    if recovered && pod.name[..] == "committed" { exit(88); }\n'+after, 1))
    path = project/'src/infrastructure/cri_runtime.k'
    src = path.read_text()
    anchor = '    if launch_container(rt,pod,sid[..],cid[..],st,cleanup) != 0 {'
    assert src.count(anchor) == 1
    created = '    if st.status[..] == "created" {'
    assert src.count(created)==1
    src = src.replace(created,created+'\n        let _ = test_gate("start",record.cid[..]);')
    path.write_text(src.replace(anchor, '    if pod.name[..] == "created" || pod.name[..] == "recreate" || pod.name[..] == "dualstart" || pod.name[..] == "dualburst" { exit(85); }\n'+anchor)+GATE)
    if instrument_rpc:
        instrument_rpc(path)
    compiler = shutil.which(os.getenv('K', 'k'))
    assert compiler
    subprocess.run([str(Path(compiler).resolve()), 'build', '--locked', '--offline', 'main.k', '-O2', '-o', 'build/crash'], cwd=project, check=True)
    return project/'build/crash'


def cri(sock, method, body=b''):
    with closing(H2GrpcClient(sock)) as client:
        return client.call('/runtime.v1.RuntimeService/'+method,body)


def container_state(sock,cid):
    status,data = cri(sock,'ContainerStatus',pb_bytes(1,cid.encode()))
    assert status == 0
    fields = {k:v for k,_,v in pb_fields(next(v for k,_,v in pb_fields(data) if k==1))}
    assert fields[1].decode()==cid
    return fields.get(3,0),fields.get(7,0)


def race(root, crash, sock, case, cid, check_pending, delete, worker_count):
    point = 'start' if case in ('dualstart','dualburst') else 'bind'
    simultaneous = case in ('dualburst','dualwrite')
    workers = []
    with ExitStack() as stack:
        for index in range(worker_count):
            base = root/f'worker-{index}'
            env = dict(os.environ, TEST_DB=str(root/'server-data/state.db'), TEST_SOCKET=sock,
                       TEST_WORKER=str(base), TEST_POINT=point,
                       TEST_RELEASE=str(root/'all.go' if simultaneous else base.with_suffix('.go')))
            proc = stack.enter_context(subprocess.Popen([crash],env=env))
            stack.callback(lambda p=proc: p.kill() if p.poll() is None else None)
            ready = base.with_suffix('.ready')
            until(ready.exists,point,proc)
            assert ready.read_text()==cid
            workers.append((proc,base))
            print(case,point,'ready',proc.pid,time.monotonic_ns())
        assert all(p.poll() is None for p,_ in workers)
        check_pending()
        if case=='dualdelete':
            delete()
        results = []
        if simultaneous:
            (root/'all.go').touch()
        for proc,base in workers:
            if not simultaneous:
                base.with_suffix('.go').touch()
            assert proc.wait(6)==0
            results.append(int(base.with_suffix('.ops').read_text()))
        print(case,'shared' if simultaneous else 'ordered','release ops',results)
        if simultaneous:
            assert sorted(results)==[0]*(worker_count-1)+[1]
        else:
            assert results==([0,0] if case=='dualdelete' else [1,0])


def run(root, crash, case, exit_code=None, *, worker_count=2, runtime=ROOT/'build/runtime/krun', log_prefix=''):
    assert worker_count==2 or (worker_count>2 and case=='dualburst')
    created = case in ('created','recreate','dualstart','dualburst')
    root.mkdir()
    state = root/'cri'
    sock = str(state/'cri.sock')
    server = root/'server-data'
    tag = prepare_image(root)
    subprocess.run([runtime, 'cri', 'load', root/'demo.tar', '--tag', tag, '--state-dir', state], check=True, timeout=10)
    args = command(server, '--dns-port', str(free_port()), '--container-runtime-endpoint', 'unix://'+sock)
    kc = server/'kubeconfig.yaml'
    port = int(args[args.index('--https-listen-port')+1])

    def listening():
        with socket.socket() as probe:
            return probe.connect_ex(('127.0.0.1', port)) == 0

    def kubectl(*argv, body=None):
        return subprocess.check_output(['kubectl', '--kubeconfig', kc, '--cache-dir', root/'cache', '--request-timeout=4s', *argv],
                                       text=True, input=json.dumps(body) if body else None, timeout=8)

    def audit(event):
        records = [json.loads(line) for line in (state/'audit.jsonl').read_bytes().splitlines(True) if line.endswith(b'\n')]
        return [r['resource_id'] for r in records if r['event']==event]

    manifest = {'apiVersion':'v1','kind':'Pod','metadata':{'name':'recover'},'spec':{'restartPolicy':'Never','containers':[
        {'name':'main','image':tag,'command':['/bin/hello'],'env':[{'name':'GREET','value':'local'},{'name':'TOKEN','value':'fixture'}]}]}}
    manifest['metadata']['name'] = case
    if exit_code is not None:
        manifest['spec']['containers'][0]['command'].append('exec' if exit_code==7 else f'exit-{exit_code}')
    with process([runtime,'cri','serve','--socket',sock,'--state-dir',state]) as gateway:
        until(lambda: Path(sock).is_socket(), 'CRI startup', gateway)
        try:
            with process([crash,*args[1:]]) as first:
                until(lambda: kc.exists() and listening(), 'bootstrap', first)
                kubectl('apply','-f','-',body=manifest)
                assert first.wait(12)==(85 if created else 86)
            cid, = audit('CreateContainer')
            starts = [] if created else [cid]
            assert audit('StartContainer')==starts
            expected = (2,exit_code) if exit_code is not None else (0 if created else 1,0)
            observed = []
            def ready_to_restart():
                current = container_state(sock,cid)
                if not observed or current != observed[-1]:
                    observed.append(current)
                return current == expected
            try:
                until(ready_to_restart, 'pre-restart CRI state', gateway)
            except AssertionError:
                print(case, cid, 'expected', expected, 'observed CRI transitions', observed)
                raise
            sid, = audit('RunPodSandbox')
            assert count(sock)==2
            with closing(sqlite3.connect(server/'state.db', isolation_level=None)) as db:
                def record():
                    return db.execute("SELECT id,node_uid,node_name,phase,version,runtime_container_id FROM k3s_pods WHERE name=?",(case,)).fetchone()
                pending = record()
                uid,node_uid,node = pending[:3]
                assert pending[3:]==('Scheduled',2,'')
                manifest['metadata'].update(uid=uid,namespace='default')
                manifest['spec']['nodeName']=node
                def tick():
                    kubectl('create','--raw','/k3s/reconcile','-f','-',body={})

                if case != 'recover':
                    def events():
                        return db.execute('SELECT event_type,aggregate_version FROM _kboot_outbox WHERE aggregate_id=? ORDER BY rowid',(uid,)).fetchall()
                    baseline = events()
                    if case.startswith('dual'):
                        def pending_check():
                            assert record()==pending and events()==baseline
                            assert audit('StartContainer')==starts
                            assert container_state(sock,cid)==expected

                        def delete():
                            slow = args.copy()
                            slow[slow.index('--tick-ms')+1] = '120000'
                            with process(slow) as deleter:
                                until(listening,'delete server',deleter)
                                pending_check()
                                kubectl('delete','pod',case,'--wait=false')
                                tick(); tick()
                                until(lambda:record() is None and count(sock)==0,'purge',deleter)

                        race(root,crash,sock,case,cid,pending_check,delete,worker_count)
                        if case=='dualdelete':
                            assert record() is None and count(sock)==0
                            assert audit('CreateContainer')==[cid] and audit('StartContainer')==[cid]
                            assert not any(e=='workload.pod.running' for e,_ in events())
                            print('PASS: two stale recovery writes after deletion; no resurrection')
                            return
                        assert record()==(*pending[:3],'Running' if exit_code is None else 'Failed',3,cid)
                        assert len(events())==len(baseline)+1
                    if case in ('recreate','rerun','reexit','committed'):
                        committed = case=='committed'
                        with process([crash,*args[1:]]) as second:
                            assert second.wait(12)==(88 if committed else 87)
                        assert audit('StartContainer')==[cid] and count(sock)==2
                        assert container_state(sock,cid)==((1,0) if created else expected)
                        if committed:
                            assert record()==(*pending[:3],'Running',3,cid)
                            assert events()==baseline+[('workload.pod.running',3)]
                        else:
                            assert record()==pending and events()==baseline
                    if case=='inventory':
                        # Corrupt only this disposable gateway's record, not the CRI response.
                        meta = state/'containers_meta'/(cid+'.json')
                        with damaged_record(meta,b'{',b'!'):
                            assert cri(sock,'ListContainers')[0]==13
                            with process(args) as unavailable:
                                until(listening,'inventory restart',unavailable)
                                tick(); tick()
                                assert record()==pending and events()==baseline
                                assert audit('StartContainer')==starts and not audit('RemovePodSandbox')
                        assert container_state(sock,cid)==expected
                    phase = 'Running' if exit_code is None else ('Failed' if exit_code else 'Succeeded')
                    if case=='retry':
                        db.execute("CREATE TRIGGER fail_binding BEFORE UPDATE OF phase ON k3s_pods "
                                   "WHEN NEW.name='retry' AND NEW.phase='Running' "
                                   "BEGIN SELECT RAISE(ABORT,'test binding failure'); END")
                        args[args.index('--tick-ms')+1] = '120000'
                    with process(args) as restarted:
                        until(listening,'restart',restarted)
                        if case=='retry':
                            for _ in range(4):
                                tick()
                                assert record()==pending and events()==baseline
                                assert count(sock)==2 and audit('StartContainer')==[cid]
                            db.execute('DROP TRIGGER fail_binding')
                            # Concurrent callers, not necessarily parallel server workers.
                            gate = Barrier(8,timeout=5)
                            def reconcile():
                                gate.wait()
                                tick()
                            with ThreadPoolExecutor(max_workers=8) as pool:
                                jobs = [pool.submit(reconcile) for _ in range(8)]
                                for job in jobs:
                                    job.result()
                            assert record()==(*pending[:3],'Running',3,cid)
                        tick(); tick()
                        assert record()==(*pending[:3],phase,3,cid),record()
                        event = 'running' if exit_code is None else 'exited'
                        assert events()==baseline+[('workload.pod.'+event,3)],events()
                        pod = json.loads(kubectl('get','pod',case,'-o','json'))
                        cs = pod['status']['containerStatuses'][0]
                        # Aggregate version 3 is checked above. The wire cursor is the global RV.
                        rv, = db.execute("SELECT rv FROM k3s_pods WHERE id=? AND version=3", (uid,)).fetchone()
                        assert cs['containerID']=='krun://'+cid and pod['metadata']['uid']==uid
                        assert rv > 0 and pod['metadata']['resourceVersion']==str(rv)
                        assert pod['status']['phase']==phase
                        output = 'LIVE:local:fixture'
                        if exit_code is not None:
                            assert cs['state']['terminated']['exitCode']==exit_code
                            output = 'guest-exec' if exit_code==7 else f'exit-{exit_code}'
                        assert kubectl('logs',case).strip()==log_prefix+output
                        assert audit('RunPodSandbox')==[sid] and audit('CreateContainer')==[cid]
                        assert audit('StartContainer')==[cid] and count(sock)==2
                        assert not audit('RemoveContainer') and not audit('RemovePodSandbox')
                        kubectl('delete','pod',case,'--wait=false')
                        if case=='retry':
                            tick(); tick()
                        until(lambda:record() is None and count(sock)==0,'cleanup',restarted)
                        print('PASS:',case,phase,'V3; original CID; one start; one event; CRI empty')
                    return
                duplicate,_ = stage_created(sock,manifest,node_uid)
                db.execute("CREATE TRIGGER reject_recovery BEFORE UPDATE OF phase ON k3s_pods "
                           "WHEN NEW.phase='Running' BEGIN SELECT RAISE(IGNORE); END")
                with process(args) as restarted:
                    until(listening,'restart',restarted)
                    tick()
                    assert record()==pending and count(sock)==4 and audit('StartContainer')==[cid]
                    remove_staged(sock,duplicate)
                    tick()
                    assert record()==pending and count(sock)==2 and sid not in audit('RemovePodSandbox')
                    db.execute('DROP TRIGGER reject_recovery')
                    until(lambda:record()[3:] == ('Running',3,cid), 'rebind original container',restarted)
                    assert record()[:3]==pending[:3] and audit('StartContainer')==[cid]
                    assert audit('RunPodSandbox')==[sid,duplicate] and count(sock)==2
                    assert kubectl('logs','recover').strip()=='LIVE:local:fixture'
                    kubectl('delete','pod','recover','--wait=false')
                    until(lambda:record() is None and count(sock)==0,'cleanup',restarted)
                    print('PASS: ambiguous inventory deferred; original CID rebound once; one start; CRI empty')
        finally:
            if count(sock):
                cleanup_test_sandboxes(sock)


if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='recover-') as tmp:
        work = Path(tmp)
        crash = crash_binary(work)
        for case in ('dualburst','dualwrite','dualstart','dualbind','dualexit','dualdelete'):
            run(work/case,crash,case,7 if case=='dualexit' else None)
        run(work/'reexit',crash,'reexit',7)
        for case in ('recreate','rerun','committed','retry','inventory','created','recover'):
            run(work/case,crash,case)
        for code in (0,7,137):
            run(work/f'exit-{code}',crash,f'exit-{code}',code)
