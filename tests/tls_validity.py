"""Check the lifetime of independently signed client certificates on both listeners."""
from datetime import datetime, timedelta, timezone
import http.client
import os
from pathlib import Path
import ssl
import subprocess
import tempfile

from bench_vs_go_k3s import start_k3s_k, stop_proc, https_one, make_ssl_ctx
from tls_dispatch import ports


def check(directory, listeners):
    def run(*args):
        subprocess.run([os.environ.get("OPENSSL", "openssl"), *args], cwd=directory,
                       check=True, capture_output=True, timeout=15)

    (directory / "index").touch()
    (directory / "serial").write_text("1000\n")
    (directory / "ca.cnf").write_text("""[ca]
default_ca = local
[local]
database = index
serial = serial
new_certs_dir = .
certificate = server-ca.crt
private_key = server-ca.key
default_md = sha256
unique_subject = no
policy = names
x509_extensions = client
[names]
commonName = supplied
organizationName = supplied
[client]
basicConstraints = critical,CA:FALSE
extendedKeyUsage = clientAuth
keyUsage = critical,digitalSignature
""")
    run("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", "probe.key", "-out", "probe.csr",
        "-subj", "/CN=system:admin/O=system:masters")
    now = datetime.now(timezone.utc)

    def stamp(days):
        return (now + timedelta(days=days)).strftime("%Y%m%d%H%M%SZ")

    for case, start, end in [("valid", -1, 1), ("expired", -2, -1), ("future", 1, 2),
                             ("renewed", -1, 2)]:
        run("ca", "-batch", "-notext", "-config", "ca.cnf", "-in", "probe.csr",
            "-out", "probe.pem", "-startdate", stamp(start), "-enddate", stamp(end))
        ctx = make_ssl_ctx(str(directory/"server-ca.crt"), str(directory/"probe.pem"),
                           str(directory/"probe.key"))
        for port in listeners:
            try:
                status, _, _ = https_one(port, ctx, "GET", "/api/v1/namespaces")
            except (ConnectionResetError, http.client.RemoteDisconnected, ssl.SSLEOFError):
                if case in ("expired", "future"):
                    continue
                raise
            if case in ("expired", "future") or status != 200:
                raise AssertionError(f"{case} client got HTTP {status}")


def main():
    binary = os.environ.get("K3S_BIN", str(Path(__file__).resolve().parents[1]/"build/k3s"))
    with tempfile.TemporaryDirectory() as data:
        api, http, dns, ingress, supervisor = ports()
        proc, log, _, _ = start_k3s_k(binary, data, api, http, dns, ingress, [
            "--supervisor-port", str(supervisor),
            "--container-runtime-endpoint", os.path.join(data, "absent.sock")])
        try:
            check(Path(data)/"tls", (api, supervisor))
        finally:
            stop_proc(proc)
            log.close()
    print("PASS client validity on API and supervisor")


if __name__ == "__main__":
    main()
