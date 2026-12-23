"""Check pinned ECS archives and local krun identities before running v1.37.3."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

MANIFEST = Path(__file__).with_name("conformance-images-linux-amd64.json")
SHA256 = "f490546719a672b8aa74a64d5897fa24efea368d93ddac1e15a6e9d37a1fcc4e"


def check(archives, state=None, load=None):
    raw = MANIFEST.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=SHA256:
        raise ValueError("review the changed Conformance fixture inventory")
    images = json.loads(raw)
    for image,row in images.items():
        h = hashlib.sha256()
        with (archives/row["file"]).open("rb") as source:
            for chunk in iter(lambda:source.read(1048576),b""):
                h.update(chunk)
        if h.hexdigest()!=row["archive_sha256"]:
            raise ValueError(f"archive mismatch for {image}")
    if load:
        if not state or state.exists():
            raise ValueError("load requires a fresh krun state directory")
        for image,row in images.items():
            subprocess.run([load,"cri","load",archives/row["file"],"--tag",image,
                            "--state-dir",state],check=True,timeout=120)
    if state:
        tags = json.loads((state/"images/tags.json").read_bytes())
        for image,row in images.items():
            if tags.get(image)!=row["krun_id"]:
                raise ValueError(f"missing or mismatched image {image}")
    print("PASS",len(images),"archives",SHA256,"and krun tags" if state else "")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archives",type=Path)
    parser.add_argument("--state",type=Path)
    parser.add_argument("--load",type=Path,help="krun executable for a new state directory only")
    check(**vars(parser.parse_args()))
