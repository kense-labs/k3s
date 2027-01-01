#!/usr/bin/env python3
"""Live Unix Domain Socket E2E for K3s KMS v2 & CSI v1 pure-K clients."""
import json, os, socket, subprocess, tempfile, threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KBIN = os.environ.get("K", "/Volumes/GXF-Q-8T/kense/klang/build/k")

def serve_unix(sock_path: Path, handler, stop_evt: threading.Event):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(8)
    srv.settimeout(0.2)
    try:
        while not stop_evt.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            with conn:
                data = conn.recv(8192).decode("utf-8", errors="replace").strip()
                if not data:
                    continue
                resp = handler(json.loads(data))
                conn.sendall((json.dumps(resp) + "\n").encode("utf-8"))
    finally:
        srv.close()

def main():
    calls = {"kms_enc": 0, "kms_dec": 0, "csi_pub": 0}
    def kms_handler(req):
        if req.get("kind") == "EncryptRequest":
            calls["kms_enc"] += 1
            return {"ok": True, "keyId": req["keyId"], "ciphertext": f"enc:{req['keyId']}:{req['plaintext']}"}
        calls["kms_dec"] += 1
        return {"ok": True, "keyId": req["keyId"], "plaintext": req["ciphertext"]}

    def csi_handler(req):
        calls["csi_pub"] += 1
        return {"published": True, "volumeId": req["volumeId"], "targetPath": req["targetPath"]}

    stop_evt = threading.Event()
    with tempfile.TemporaryDirectory(prefix="k3s-kms-csi-") as td:
        kms_sock = Path(td) / "kms.sock"
        csi_sock = Path(td) / "csi.sock"
        t1 = threading.Thread(target=serve_unix, args=(kms_sock, kms_handler, stop_evt), daemon=True)
        t2 = threading.Thread(target=serve_unix, args=(csi_sock, csi_handler, stop_evt), daemon=True)
        t1.start(); t2.start()
        try:
            env = dict(os.environ, KMS_SOCK=str(kms_sock), CSI_SOCK=str(csi_sock))
            res = subprocess.run([KBIN, "run", "verify_kms_csi.k"], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
            if res.returncode != 0 or "KMS_CSI_LIVE_E2E_PASS" not in res.stdout:
                raise SystemExit(f"KMS/CSI E2E FAILED rc={res.returncode}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
        finally:
            stop_evt.set()
            t1.join(timeout=2); t2.join(timeout=2)
    assert calls == {"kms_enc": 1, "kms_dec": 1, "csi_pub": 1}, f"unexpected RPC counts: {calls}"
    print(f"PASS KMS v2 + CSI v1 Live Unix Socket E2E: {calls}")

if __name__ == "__main__":
    main()
