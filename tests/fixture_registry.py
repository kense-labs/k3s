"""Read-only loopback Registry v2 fixture for digest-checked Docker save archives."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import tarfile

from conformance_images import SHA256


def digest(data):
    return hashlib.sha256(data).hexdigest()


def fixture(folder, reference):
    index = Path(__file__).with_name("conformance-images-linux-amd64.json").read_bytes()
    if digest(index) != SHA256:
        raise ValueError("fixture list changed")
    entry = json.loads(index)[reference]
    host, tag = reference.split("/", 1)
    repo, version = tag.rsplit(":", 1)
    if host != "registry.k8s.io":
        raise ValueError("unexpected registry")
    base = "/v2/" + repo
    routes = {}
    with (folder / entry["file"]).open("rb") as archive:
        if hashlib.file_digest(archive, "sha256").hexdigest() != entry["archive_sha256"]:
            raise ValueError("archive identity")
        archive.seek(0)
        with tarfile.open(fileobj=archive) as image:
            row, = json.load(image.extractfile("manifest.json"))
            if reference not in row["RepoTags"]:
                raise ValueError("tag mismatch")

            def descriptor(name, media):
                data = image.extractfile(name).read()
                sha = digest(data)
                if name != "blobs/sha256/" + sha:
                    raise ValueError("blob identity")
                if media.endswith("gzip") and not data.startswith(b"\x1f\x8b"):
                    raise ValueError("layer encoding")
                key = "sha256:" + sha
                routes[base+"/blobs/"+key] = (media, data, key)
                return dict(mediaType=media, size=len(data), digest=key)

            config = descriptor(row["Config"], "application/vnd.docker.container.image.v1+json")
            if config["digest"] != "sha256:"+entry["krun_id"]:
                raise ValueError("config identity")
            layers = [descriptor(name, "application/vnd.docker.image.rootfs.diff.tar.gzip")
                      for name in row["Layers"]]
    media = "application/vnd.docker.distribution.manifest.v2+json"
    manifest = json.dumps(dict(schemaVersion=2, mediaType=media, config=config, layers=layers),
                          separators=(",", ":")).encode()
    key = "sha256:"+digest(manifest)
    for name in (version, key):
        routes[base+"/manifests/"+name] = (media, manifest, key)
    print(reference, key, config["digest"], len(layers), flush=True)
    return routes


class Registry(BaseHTTPRequestHandler):
    def do_GET(self):
        entry = self.server.routes.get(self.path.split("?", 1)[0])
        if not entry:
            self.send_error(404)
            return
        media, data, sha = entry
        self.send_response(200)
        self.send_header("Docker-Distribution-Api-Version", "registry/2.0")
        self.send_header("Content-Type", media)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Docker-Content-Digest", sha)
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(data)

    do_HEAD = do_GET


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("archives", type=Path)
    args.add_argument("reference")
    args.add_argument("--port", type=int, required=True)
    options = args.parse_args()
    routes = fixture(options.archives, options.reference)
    routes["/v2/"] = ("application/json", b"{}", "sha256:"+digest(b"{}"))
    with ThreadingHTTPServer(("127.0.0.1", options.port), Registry) as server:
        server.routes = routes
        server.serve_forever()
