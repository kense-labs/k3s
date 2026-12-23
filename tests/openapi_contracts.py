"""Read served CRD schemas on all discovery transports through live mTLS."""
from contextlib import closing
from pathlib import Path
import os
import subprocess
import tempfile

from managed_runtime import Api, command, process, serving, until

BASE = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions"
GROUP = "discovery.example.io"
GVK = "x-kubernetes-group-version-kind"
GV = "apis/" + GROUP + "/v1"
PREFIX = "io.example.discovery.v1."


def document(kind, scope):
    plural = kind.lower()+"s"
    spec = dict(type="object", required=["size"], properties={
        "size": dict(type="integer", format="int32", default=2, description="Desired size"),
        "mode": dict(type="string", enum=["safe", "fast"], nullable=True),
        "labels": dict(type="object", additionalProperties=dict(type="string")),
        "ports": dict(type="array", items=dict(type="integer", format="int32")),
        "extension": {"type": "object", "x-kubernetes-preserve-unknown-fields": True}})
    schema = dict(openAPIV3Schema=dict(type="object", properties=dict(spec=spec)))
    versions = [dict(name="v1", storage=True, served=True, schema=schema),
                dict(name="v1alpha1", storage=False, served=False, schema=schema)]
    return dict(apiVersion="apiextensions.k8s.io/v1", kind="CustomResourceDefinition",
                metadata=dict(name=plural+"."+GROUP), spec=dict(group=GROUP, scope=scope,
                names=dict(kind=kind, plural=plural, singular=kind.lower()), versions=versions))


def fields(data):
    # The Document, Definitions, NamedSchema and Properties fields used below
    # are length-delimited. Reject malformed or truncated wire values.
    pos = 0

    def varint():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            assert pos < len(data)
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                assert value < 2**64
                return value
        raise ValueError("unterminated varint")

    result = {}
    while pos < len(data):
        tag = varint()
        assert tag >> 3 and tag & 7 == 2
        size = varint()
        assert pos + size <= len(data)
        result.setdefault(tag >> 3, []).append(data[pos:pos+size])
        pos += size
    return result


def named(data):
    result = {}
    for entry in fields(data)[1]:
        pair = fields(entry)
        name, = pair[1]
        value, = pair[2]
        assert name.decode() not in result
        result[name.decode()] = fields(value)
    return result


def protobuf(api):
    api.conn.request("GET", "/openapi/v2",
                     headers={"Accept": "application/com.github.proto-openapi.spec.v2@v1.0+protobuf"})
    response = api.conn.getresponse()
    data = response.read()
    assert response.status == 200
    doc = fields(data)
    assert doc[1] == [b"2.0"]
    defs, = doc[9]
    return named(defs)


def exercise(api, root):
    assert GV not in api.call("/openapi/v3")["paths"]
    for kind, scope in (("Widget","Namespaced"), ("Fleet","Cluster")):
        api.call(BASE, "POST", document(kind, scope), (201,))
    paths = api.call("/openapi/v3")["paths"]
    assert "apis/"+GROUP+"/v1alpha1" not in paths
    url = paths[GV]["serverRelativeURL"]
    assert url.startswith("/openapi/v3/"+GV+"?hash=") and url.split("=")[-1]
    v3 = api.call(url)
    v2 = api.call("/openapi/v2")
    pb = protobuf(api)
    assert v2["swagger"] == "2.0" and v3["openapi"].startswith("3.")
    for kind, suffix in (("Widget","namespaces/{namespace}/widgets"), ("Fleet","fleets")):
        key = PREFIX + kind
        ident = dict(group=GROUP, version="v1", kind=kind)
        assert v3["paths"]["/"+GV+"/"+suffix]["get"][GVK] == ident
        for schemas in (v2["definitions"], v3["components"]["schemas"]):
            assert schemas[key][GVK] == [ident]
            props = schemas[key]["properties"]
            assert {"kind", "apiVersion", "metadata", "spec"} <= props.keys()
            assert props["spec"]["required"] == ["size"]
            nested = props["spec"]["properties"]
            assert nested["size"]["default"] == 2
            assert nested["mode"]["enum"] == ["safe", "fast"]
            assert nested["ports"]["items"]["format"] == "int32"
            assert nested["labels"]["additionalProperties"]["type"] == "string"
        nested = v3["components"]["schemas"][key]["properties"]["spec"]["properties"]
        assert nested["mode"]["nullable"] is True
        assert nested["extension"]["x-kubernetes-preserve-unknown-fields"] is True
        assert "nullable" not in v2["definitions"][key]["properties"]["spec"]["properties"]["mode"]
        props = named(pb[key][25][0])
        assert {"kind", "apiVersion", "metadata", "spec"} <= props.keys()
        assert props["spec"][19] == [b"size"]
        children = named(props["spec"][25][0])
        assert children["size"][2] == [b"int32"]
        assert children["size"][4] == [b"Desired size"]
        for defs in (v2["definitions"], pb):
            assert key.replace(".v1.", ".v1alpha1.") not in defs
    for output in ("plaintext", "plaintext-openapiv2"):
        result = subprocess.run([os.environ.get("KUBECTL", "kubectl"),
            "--kubeconfig", root/"kubeconfig.yaml", "--cache-dir", root/"cache",
            "explain", "widgets.spec.size", "--api-version", GROUP+"/v1",
            "--output", output], text=True, capture_output=True, timeout=20)
        assert result.returncode == 0, result.stderr[:300]
        assert "Desired size" in result.stdout and "integer" in result.stdout, result.stdout[:400]
    api.call(BASE+"/widgets."+GROUP, "DELETE")
    url2 = api.call("/openapi/v3")["paths"][GV]["serverRelativeURL"]
    assert url2 != url
    for schemas in (api.call(url2)["components"]["schemas"], api.call("/openapi/v2")["definitions"], protobuf(api)):
        assert PREFIX+"Widget" not in schemas and PREFIX+"Fleet" in schemas
    api.call(BASE+"/fleets."+GROUP, "DELETE")
    assert GV not in api.call("/openapi/v3")["paths"]
    print("PASS CRD discovery, v2 JSON and protobuf, v3 group paths, served versions and deletion")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        args = command(root, "--disable-agent")
        port = int(args[args.index("--https-listen-port")+1])
        with process(args) as server:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",server)
            api = Api(port,root/"tls")
            with closing(api.conn):
                exercise(api, root)
