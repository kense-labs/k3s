import signal,subprocess,sys,tempfile,time
from pathlib import Path
from bench_vs_go_k3s import start_k3s_k, stop_proc, https_one
from tls_dispatch import ports
with tempfile.TemporaryDirectory() as temp:
 api,http,dns,ing,sup=ports()
 proc,log,ctx,_=start_k3s_k(str(Path(sys.argv[1]).resolve()),temp,api,http,dns,ing,
    ["--disable-agent","--bind-address","127.0.0.1","--supervisor-port",str(sup)])
 try:
  profile=subprocess.Popen(["perf","record","-o","tls.data","-e","cpu-clock:u","-F","997","-p",str(proc.pid)])
  try:
   time.sleep(.3)
   assert profile.poll() is None
   for i in range(1500):
    status,_,_=https_one(api,ctx,"GET","/api/v1/namespaces")
    assert status==200
  finally:
   profile.send_signal(signal.SIGINT)
   status=profile.wait(timeout=15)
   print("SIGINT shutdown",status)
   assert status in (0,-signal.SIGINT,128+signal.SIGINT)
  print("PASS 1500 fresh mTLS namespace reads")
 finally:
  stop_proc(proc)
  log.close()
