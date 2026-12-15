"""Verify managed CRI shutdown when the group leader also receives SIGTERM."""
import os
from pathlib import Path
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def repeated_stop(binary, attempts):
    with tempfile.TemporaryDirectory(prefix="cri-stop-", dir="/tmp") as state:
        sock = Path(state)/"cri.sock"
        for attempt in range(attempts):
            with subprocess.Popen([binary, "cri", "serve", "--socket", sock, "--state-dir", state],
                                  env=dict(os.environ, KRUN_CRI_PARENT=str(os.getpid())),
                                  start_new_session=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                try:
                    assert select.select([proc.stdout], [], [], 8)[0]
                    assert proc.stdout.readline()==b"krun-cri-v1\n"
                    assert sock.is_socket()
                    os.killpg(proc.pid, signal.SIGTERM)
                    # A process that has already exited will remain a zombie until wait().
                    try:
                        os.kill(proc.pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    status = proc.wait(4)
                    assert status==0 and not sock.exists(), (attempt, status, sock.exists())
                finally:
                    if proc.poll() is None:
                        proc.kill()


def failed_start(binary):
    with tempfile.TemporaryDirectory(prefix="gateway-",dir="/tmp") as folder:
        sock = Path(folder)/"krun/cri.sock"
        for fault, message in (("TEST_BAD_GREETING", "managed krun failed to start"),
                               ("TEST_REFUSED_CRI", "managed krun failed CRI v1 readiness checks")):
            result = subprocess.run([binary,"server","--data-dir",folder,"--bind-address","127.0.0.1"],
                                    env=dict(os.environ, **{fault:str(sock)}), capture_output=True,
                                    text=True, timeout=15)
            assert result.returncode == 1 and message in result.stderr, result
            assert "krun cri serve listening" in result.stderr and not sock.exists(), result
        subprocess.run([binary,"certificate","rotate-ca","--data-dir",folder],check=True,timeout=10,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(Path(folder)/"tls/serving.crt", Path(folder)/"tls/serving.key")
        ctx.num_tickets = 0
        reached = threading.Event()
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            port = listener.getsockname()[1]
            def accept_once():
                listener.settimeout(5)
                try:
                    raw, _ = listener.accept()
                    with raw, ctx.wrap_socket(raw, server_side=True) as tls_conn:
                        reached.set()
                        tls_conn.settimeout(0.5)
                        try:
                            tls_conn.recv(1)
                        except OSError:
                            pass
                except OSError:
                    pass
            peer = threading.Thread(target=accept_once)
            peer.start()
            with subprocess.Popen([binary,"agent","--server",f"https://127.0.0.1:{port}",
                                   "--ca-cert",Path(folder)/"tls/server-ca.crt","--token","test-token",
                                   "--node","send-fault","--data-dir",folder,"--tick-ms","100"],
                                  env=dict(os.environ, TEST_FAIL_TLS_SEND="1"),
                                  stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as agent:
                assert reached.wait(5), "TLS handshake did not complete"
                peer.join(timeout=5)
                listener.close()
                time.sleep(0.2)
                agent.terminate()
                agent.wait(8)
        print("PASS managed gateway released after malformed greeting, refused CRI connection and TLS send fault")


if __name__=="__main__":
    if len(sys.argv)==2:
        failed_start(sys.argv[1])
    else:
        repeated_stop(os.environ["KRUN_BIN"], 100)
        print("PASS 100 managed CRI shutdowns with group and leader SIGTERM")
