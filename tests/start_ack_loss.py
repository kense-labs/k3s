"""Lose the CRI StartContainer reply after real Guest execution.
K=../kcl/build-fix/k python3 -Bu tests/start_ack_loss.py
"""
from contextlib import closing, contextmanager
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import time
from unittest.mock import patch

from cri_inventory import cleanup_test_sandboxes, count
from local_start_recovery import container_state, crash_binary
from managed_runtime import ROOT, ENV, command, free_port, prepare_image, process, until
from start_counts import build_gateway, build_guest, check_execution, inject, instrument_rpc


def instrument_caller(path):
    instrument_rpc(path)
    # Leave a Scheduled Pod with no CRI objects so the worker takes start_pod,
    # not recover_start. Only the bootstrap server exits here.
    create = '    if create_pod_container(rt,pod,cm,secret,bind,node_ip,false,sid,cid) != 0 { return false; }'
    inject(path,create,'''    var pause: u8[>..] = [];
    if env("TEST_BEFORE_CREATE",pause) && pause[..] == "yes" { exit(85); }
'''+create)
    inject(path,'    if pod.name[..] == "created" ||',
           '    var worker: u8[>..] = [];\n    if !env("TEST_WORKER",worker) && pod.name[..] == "created" ||')
    start = '    let started = rpc(rt,"StartContainer",req[..],resp,err);'
    inject(path,start,r'''    var name: u8[>..] = [];
    if !env("TEST_WORKER",name) { exit(89); }
    let trace = str(name[..],".rpc");
    if !append_file(trace[..],str(cid," ",getpid()," ",clock_ns()," send\n")) { exit(90); }
'''+start+r'''
    if !append_file(trace[..],str(cid," ",getpid()," ",clock_ns()," ",started,"\n")) { exit(91); }''')


def gates(path):
    status = '    if path == "/runtime.v1.RuntimeService/ContainerStatus" {'
    inject(path,status,status+'''
        var status_fault: u8[>..] = [];
        if env("LOSS_POINT",status_fault) && status_fault[..] == "fresh-status" {
            krun_cri_store::append_audit_event(gw.state_dir[..],"StatusFault","test","unavailable");
            return 13;
        }''')
    # Pause after the child check, then hold the first published reply stable
    # until the test has consumed it. Only the disposable supervisor is gated.
    session = path.parent.parent/'infrastructure/knix_session.k'
    # Keep the pipe open but suppress its byte while the real child runs.
    ack = '    if !krun_posix::write_all_fd(ack, "1") { let _ = krun_posix::c_proc_signal(jid, 9); }\n    let _ = krun_posix::c_close(ack);'
    inject(session,ack,'''    var fault: u8[>..] = [];
    if !env("LOSS_POINT",fault) || fault[..] != "timeout" {
    '''+ack+'''
    }''')
    before = '    if !krun_knix::start(gw.state_dir[..], c,'
    inject(path,before,'    hold_reply("prepared",c.id[..]);\n'+before)
    checked = '    if krun_posix::c_job_live(jid) != 1 { return; }'
    inject(session, checked, checked+'''
    var scenario: u8[>..] = [];
    let gated = env("PROBE_CASE",scenario) && scenario.len > 0 && !file_exists(str(dir,"/resume"));
    if gated && scenario[..] == "stale" { sleep_ms(1800); }''')
    published = '    let _ = os::write_file_atomic(str(dir,"/live"),reply[..]);'
    inject(session, published, published+'''
    if gated {
        let limit = clock_ns() + 5000000000;
        while !file_exists(str(dir,"/resume")) && clock_ns() < limit { sleep_ms(5); }
    }''')
    running = '    c.state = next_st;\n    c.started_at_ns = krun_cri_store::wall_now_ns();'
    audit = '    krun_cri_store::append_audit_event(gw.state_dir[..], "StartContainer", c.id[..], "knix");'
    inject(path, running, '    hold_reply("intent",c.id[..]);\n'+running)
    inject(path, audit, '    hold_reply("saved",c.id[..]);\n'+audit+'\n    hold_reply("audited",c.id[..]);')
    with path.open('a') as stream:
        stream.write('''
fn hold_reply(point: const u8[:], id: const u8[:]) {
    var target: u8[>..] = []; var base: u8[>..] = [];
    if !env("LOSS_POINT",target) || point != target[..] { return; }
    if !env("START_TRACE",base) || !write_file_atomic(str(base[..],"/held"),id) { exit(96); }
    let end = clock_ns() + 15000000000;
    while clock_ns() < end { sleep_ms(10); }
    exit(97);
}
''')


def trial(root, runtime, binary):
    root.mkdir()
    state = root/'cri'
    server = root/'server'
    sock = state/'cri.sock'
    gateway = [runtime,'cri','serve','--socket',sock,'--state-dir',state]
    args = command(server,'--dns-port',str(free_port()),'--container-runtime-endpoint','unix://'+str(sock))
    tag = prepare_image(root)
    subprocess.run([runtime,'cri','load',root/'demo.tar','--tag',tag,'--state-dir',state],check=True,timeout=10)
    kc = server/'kubeconfig.yaml'
    port = int(args[args.index('--https-listen-port')+1])

    def listening():
        with socket.socket() as probe:
            return probe.connect_ex(('127.0.0.1',port)) == 0

    def kubectl(*args, body=None):
        return subprocess.check_output(['kubectl','--kubeconfig',kc,'--cache-dir',root/'cache','--request-timeout=4s',*args],
                                       input=json.dumps(body) if body else None,text=True,timeout=8)
    def ids(event):
        rows = map(json.loads,(state/'audit.jsonl').read_bytes().splitlines())
        return [r['resource_id'] for r in rows if r['event']==event]
    def pod():
        return db.execute('SELECT id,node_uid,phase,version,runtime_container_id FROM k3s_pods WHERE name=\'created\'').fetchone()
    def events():
        return db.execute('SELECT event_type,aggregate_version FROM _kboot_outbox WHERE aggregate_id=? ORDER BY rowid',(pending[0],)).fetchall()

    mismatch = root.name=='mismatch'
    gated = root.name in ('stale','stopping')
    status_fault = root.name=='fresh-status'
    fresh = root.name=='fresh-timeout' or status_fault
    point = 'timeout' if root.name=='fresh-timeout' else ('intent' if mismatch or gated else root.name)
    with patch.dict(ENV,LOSS_POINT=point,PROBE_CASE=root.name if gated else ''), process(gateway) as gw:
        until(sock.is_socket,'gateway',gw)
        with patch.dict(ENV,TEST_BEFORE_CREATE='yes' if fresh else 'no'), process([binary,*args[1:]]) as first:
            until(lambda: kc.exists() and listening(),'bootstrap',first)
            kubectl('apply','-f','-',body={'apiVersion':'v1','kind':'Pod','metadata':{'name':'created'},
                'spec':{'restartPolicy':'Never','containers':[{'name':'main','image':tag,'command':['/bin/hello'],
                'env':[{'name':'GREET','value':'ack'},{'name':'TOKEN','value':'fixture'}]}]}})
            assert first.wait(12)==85
        if fresh:
            assert count(str(sock))==0
        else:
            cid, = ids('CreateContainer')
            assert container_state(str(sock),cid)==(0,0)
        with closing(sqlite3.connect(server/'state.db')) as db:
            pending = pod()
            assert pending[2:]==('Scheduled',2,'')
            baseline = events()
        env = dict(os.environ,TEST_DB=str(server/'state.db'),TEST_SOCKET=str(sock),
                   TEST_WORKER=str(root/'caller'),TEST_POINT='none')
        prepared = point=='prepared'
        expected = 1 if point in ('saved','audited','fresh-status') else 3
        kill_gateway = point!='timeout' and not status_fault
        with process_worker(binary,env) as worker:
            if fresh:
                until((root/'caller.rpc').exists,'fresh StartContainer',gw)
                cid, = ids('CreateContainer')
            meta = state/'containers_meta'/(cid+'.json')
            if kill_gateway:
                until((root/'held').exists,'gateway before reply',gw)
                assert (root/'held').read_text()==cid
            if prepared:
                assert not any(root.glob('*.fork')) and not any(root.glob('*.main'))
                child = None
            else:
                until(lambda:any(b'MAIN_MARK\n' in p.read_bytes() for p in root.glob('*.main')),'guest entered',gw)
                child = check_execution(root,cid)
            original = json.loads(meta.read_bytes())
            assert original['state']==expected
            if not status_fault:
                assert worker.poll() is None and len((root/'caller.rpc').read_text().splitlines())==1
            if kill_gateway:
                gw.kill()
                assert gw.wait(5)==-9
            assert worker.wait(12)==0
            send,reply = (root/'caller.rpc').read_text().splitlines()
            assert send.split()[0]==reply.split()[0]==cid
            assert (int(reply.split()[-1])==0)==status_fault
            if status_fault:
                assert ids('StatusFault')==['test'],ids('StatusFault')
            assert (root/'caller.ops').read_text()=='0'
            assert not ids('RemovePodSandbox'), (root.name,'unexpected compensation',ids('RemovePodSandbox'))
            print(root.name,'initial RPC',reply,'child',child,'state after RPC',json.loads(meta.read_bytes())['state'])
            if point=='timeout':
                assert gw.poll() is None and int(reply.split()[-1])==13
                assert int(reply.split()[2])-int(send.split()[2])>=5_000_000_000
                assert json.loads(meta.read_bytes())['state']==3, 'ambiguous ACK reset to Created'

    if mismatch:
        # An unrelated supervisor must not be able to bind a new launch.
        old = json.loads(meta.read_bytes())['launch_id']
        assert len(old)==32 and old!='0'*32
        meta.write_bytes(meta.read_bytes().replace(old.encode(),b'0'*32))
    sock.unlink(missing_ok=True)  # stale socket of this trial's killed gateway
    with process(gateway) as gw, closing(sqlite3.connect(server/'state.db')) as db:
        until(sock.is_socket,'gateway restart',gw)
        try:
            observed = container_state(str(sock),cid)
            if prepared:
                print('prepared restart',observed,'fork files',list(root.glob('*.fork')))
                assert observed==(0,0), 'unclaimed launch not retryable'
                assert not any(root.glob('*.fork'))
            else:
                assert observed==(expected,0)
            assert pod()==pending and events()==baseline
            if gated:
                directory = state/'containers'/cid
                try:
                    until((directory/'live').exists,'held supervisor response',gw)
                    if root.name=='stopping':
                        # Same stop request as knix_session.stop; supervisor is paused.
                        (directory/'stop').write_text('1')
                    observed = container_state(str(sock),cid)
                    assert observed==(3,0),(root.name,observed)
                    assert json.loads(meta.read_bytes())['state']==3
                    print(root.name,'response rejected; still Unknown')
                finally:
                    (directory/'resume').touch()
                if root.name=='stopping':
                    until((directory/'exit').exists,'real stop completion',gw)
                    stopped,code = container_state(str(sock),cid)
                    assert stopped==2 and code!=0,(stopped,code)
            with process(args) as restored:
                until(listening,'API restart',restored)
                assert json.loads(kubectl('get','--raw','/version'))['gitVersion']
                for _ in range(3):
                    kubectl('create','--raw','/k3s/reconcile','-f','-',body={})
                if mismatch:
                    until((state/'containers'/cid/'live').exists,'supervisor reply',gw)
                    assert container_state(str(sock),cid)==(3,0)
                    assert pod()==pending and events()==baseline
                    print('Unknown retained; waiting for natural 30s Guest exit')
                    deadline = time.monotonic()+35
                    while time.monotonic()<deadline and pod()==pending:
                        time.sleep(.2)
                    phase,event = 'Succeeded','exited'
                elif root.name=='stopping':
                    phase,event = 'Failed','exited'
                else:
                    until(lambda:pod()!=pending,'live recovery',restored)
                    assert container_state(str(sock),cid)==(1,0)
                    persisted = json.loads(meta.read_bytes())
                    assert persisted['state']==1 and persisted['started_at_ns']>0
                    if prepared:
                        assert persisted['launch_id']!=original['launch_id']
                        child = check_execution(root,cid)
                    phase,event = 'Running','running'
                assert pod()==(*pending[:2],phase,3,cid),pod()
                assert events()==baseline+[('workload.pod.'+event,3)],events()
                assert kubectl('logs','created').strip()=='MAIN_MARK\nLIVE:ack:fixture'
                assert count(str(sock))==2 and not ids('RemovePodSandbox')
                kubectl('delete','pod','created','--wait=false')
                until(lambda:pod() is None and count(str(sock))==0,'cleanup',restored)
            attempts = 2 if prepared else 1
            assert ids('CreateContainer')==[cid]
            assert ids('received')==ids('accepted')==[cid]*attempts
            assert ids('StartContainer')==([cid] if prepared or status_fault or root.name=='audited' else [])
            assert check_execution(root,cid)==child
            print('PASS',root.name,phase,f'V3; RPC={attempts}, one fork, one main, one event; CRI empty')
        finally:
            if count(str(sock)):
                cleanup_test_sandboxes(str(sock))


@contextmanager
def process_worker(binary,env):
    with subprocess.Popen([binary],env=env) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()


if __name__=='__main__':
    with tempfile.TemporaryDirectory(dir='/tmp',prefix='ack-') as tmp:
        work = Path(tmp)
        runtime = build_gateway(work,gates)
        guest = build_guest(work)
        project = work/'server'
        project.mkdir()
        binary = crash_binary(project,instrument_caller)
        for point in ('fresh-status','fresh-timeout','prepared','timeout','stale','stopping','intent','saved','audited','mismatch'):
            env = dict(START_TRACE=str(work/point),KRUN_KNIX_BIN=str(ROOT/'build/runtime/knix'),
                       KRUN_BIN=str(runtime),K3S_GUEST_ELF=str(guest))
            with patch.dict(ENV,env), patch.dict(os.environ,env):
                trial(work/point,runtime,binary)
