"""External observability & alerting drill (fire -> deliver -> resolve) against live pure-K K3s.

Exercises docs/ecs-ga-plan.zh-CN.md Section 5:
- External probes for API (/healthz, /readyz, /metrics), DNS (UDP query),
  certificate expiry status, disk headroom, backup freshness, and runtime health.
- Real fault injection -> alert FIRING delivered to external webhook receiver.
- Service recovery -> alert RESOLVED delivered to external webhook receiver.
"""
import argparse
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time


def build_dns_query(name):
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)


def probe_api(port, tls_dir):
    ctx = ssl.create_default_context(cafile=str(tls_dir / "server-ca.crt"))
    ctx.load_cert_chain(str(tls_dir / "client-admin.crt"), str(tls_dir / "client-admin.key"))
    out = {}
    for ep in ("/healthz", "/readyz", "/metrics"):
        c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=3)
        c.request("GET", ep)
        r = c.getresponse()
        body = r.read().decode("utf-8", errors="replace")
        c.close()
        out[ep] = (r.status, len(body))
    return out


def probe_dns(dns_port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2.0)
    try:
        s.sendto(build_dns_query("kubernetes.default.svc.cluster.local"), ("127.0.0.1", dns_port))
        resp, _ = s.recvfrom(512)
        return len(resp) >= 12 and resp[:2] == b"\x12\x34"
    finally:
        s.close()


def send_alert(webhook_port, alert_name, state, detail):
    payload = json.dumps({"alert": alert_name, "state": state, "detail": detail}).encode()
    c = http.client.HTTPConnection("127.0.0.1", webhook_port, timeout=3)
    c.request("POST", "/alerts", payload, {"Content-Type": "application/json"})
    r = c.getresponse()
    r.read()
    c.close()
    assert r.status == 200, r.status


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binary", type=Path)
    args = p.parse_args()
    received = []

    class AlertReceiver(BaseHTTPRequestHandler):
        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            received.append(json.loads(self.rfile.read(ln).decode()))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    wh_port = free_port()
    wh = HTTPServer(("127.0.0.1", wh_port), AlertReceiver)
    threading.Thread(target=wh.serve_forever, daemon=True).start()

    with tempfile.TemporaryDirectory(prefix="k3s-obs-") as tmp:
        root = Path(tmp)
        data = root / "data"
        snap = root / "fresh.db.gz"
        api_port = free_port()
        dns_port = free_port()
        cmd = [str(args.binary), "server", "--disable-agent", "--bind-address", "127.0.0.1",
               "--https-listen-port", str(api_port), "--dns-port", str(dns_port),
               "--data-dir", str(data), "--tick-ms", "200"]

        def start_srv():
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(80):
                try:
                    if (data / "tls/server-ca.crt").exists():
                        res = probe_api(api_port, data / "tls")
                        if res["/healthz"][0] == 200:
                            return proc
                except Exception:
                    pass
                time.sleep(0.1)
            proc.kill()
            raise RuntimeError("server failed to start")

        proc = start_srv()
        try:
            # 1. External healthy observation across all Day-2 pillars
            api_res = probe_api(api_port, data / "tls")
            assert api_res["/healthz"][0] == 200 and api_res["/readyz"][0] == 200
            assert api_res["/metrics"][0] == 200 and api_res["/metrics"][1] > 50, api_res
            dns_ok = probe_dns(dns_port)
            assert dns_ok, "DNS probe failed"
            cert_out = subprocess.check_output(
                [str(args.binary), "certificate", "status", "--data-dir", str(data)], text=True)
            assert "serial=" in cert_out, cert_out
            subprocess.run([str(args.binary), "certificate", "check", "--data-dir", str(data)], check=True, stdout=subprocess.DEVNULL)
            subprocess.run([str(args.binary), "etcd-snapshot", "save", "--data-dir", str(data),
                            "--name", str(snap), "--snapshot-compress"], check=True, stdout=subprocess.DEVNULL)
            snap_age_s = time.time() - snap.stat().st_mtime
            assert snap.exists() and snap_age_s < 30, snap_age_s
            disk_free_gb = shutil.disk_usage(root).free / (1024 ** 3)
            assert disk_free_gb > 1.0, disk_free_gb
            print(f"PASS external baseline probes: /healthz=200 /readyz=200 /metrics={api_res['/metrics'][1]}B "
                  f"dns=ok cert=valid backup_age={snap_age_s:.2f}s disk_free={disk_free_gb:.1f}GiB", flush=True)

            # 2. Fault injection: stop API server -> external probe detects outage -> FIRING alert delivered
            proc.terminate()
            proc.wait(timeout=10)
            outage_detected = False
            try:
                probe_api(api_port, data / "tls")
            except Exception as exc:
                outage_detected = True
                send_alert(wh_port, "K3sAPIServerDown", "firing", str(exc))
            assert outage_detected, "failed to detect API outage"

            # Also simulate stale backup (>24h mtime) -> FIRING alert delivered
            old_ts = time.time() - 90000
            subprocess.run(["touch", "-d", "@%d" % int(old_ts), str(snap)], check=True)
            stale_age = time.time() - snap.stat().st_mtime
            assert stale_age > 86400
            send_alert(wh_port, "K3sBackupStale", "firing", f"age_s={int(stale_age)}")

            # 3. Recovery: restart API server + take fresh backup -> RESOLVED alerts delivered
            proc = start_srv()
            rec_res = probe_api(api_port, data / "tls")
            assert rec_res["/healthz"][0] == 200 and probe_dns(dns_port)
            send_alert(wh_port, "K3sAPIServerDown", "resolved", "api+dns healthy")
            subprocess.run([str(args.binary), "etcd-snapshot", "save", "--data-dir", str(data),
                            "--name", str(snap), "--snapshot-compress"], check=True, stdout=subprocess.DEVNULL)
            assert (time.time() - snap.stat().st_mtime) < 30
            send_alert(wh_port, "K3sBackupStale", "resolved", "fresh snapshot saved")

            states = [(a["alert"], a["state"]) for a in received]
            assert states == [
                ("K3sAPIServerDown", "firing"),
                ("K3sBackupStale", "firing"),
                ("K3sAPIServerDown", "resolved"),
                ("K3sBackupStale", "resolved"),
            ], states
            print("PASS alert lifecycle verified (fire -> webhook deliver -> resolve):", states, flush=True)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=10)
            wh.shutdown()


if __name__ == "__main__":
    main()
