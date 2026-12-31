"""Check Helm's real release secrets and PVC wire format on a disposable cluster."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import uuid


def check():
    assert os.environ.get("KUBECONFIG"), "set KUBECONFIG to a disposable cluster"
    release = "claims-" + uuid.uuid4().hex[:10]
    with tempfile.TemporaryDirectory() as folder:
        chart = Path(folder)
        (chart / "Chart.yaml").write_text("apiVersion: v2\nname: claims\nversion: 0.1.0\n")
        (chart / "templates").mkdir()
        (chart / "templates/deployment.yaml").write_text("""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: {{ .Release.Name }}
spec:
  replicas: 0
  selector:
    matchLabels: {app: {{ .Release.Name }}}
  template:
    metadata:
      labels: {app: {{ .Release.Name }}}
    spec:
      containers:
      - name: test
        image: localhost/claims:test
        imagePullPolicy: Never
        command: ["/bin/echo", "{{ repeat 512 "a" }}"]
        volumeMounts:
        - {name: store, mountPath: /store}
        - {name: settings, mountPath: /settings}
      volumes:
      - name: store
        persistentVolumeClaim:
          claimName: {{ .Values.claim }}
      - name: settings
        secret: {secretName: settings}
""")
        try:
            for revision, action in enumerate(("install", "upgrade"), 1):
                claim = f"store-{revision}"
                subprocess.run(["helm", action, release, folder, "--disable-openapi-validation",
                                "--set", "claim=" + claim], check=True)
                secret = f"sh.helm.release.v1.{release}.v{revision}"
                subprocess.run(["kubectl", "get", "secret", secret, "-o", "name"], check=True)
                result = subprocess.check_output(["kubectl", "get", "deployment", release, "-o", "json"])
                spec = json.loads(result)["spec"]["template"]["spec"]
                assert spec["containers"][0]["command"] == ["/bin/echo", "a" * 512]
                volumes = spec["volumes"]
                assert volumes[0]["persistentVolumeClaim"]["claimName"] == claim
                assert volumes[1]["secret"]["secretName"] == "settings"
        finally:
            subprocess.run(["helm", "uninstall", release, "--ignore-not-found"], check=True)


if __name__ == "__main__":
    check()
