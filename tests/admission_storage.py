"""Exercise admission policy authorization and corrupted storage over real mTLS."""
from contextlib import closing, contextmanager
from pathlib import Path
import sqlite3
import tempfile

from managed_runtime import Api, command, process, serving, until

VERSION = "admissionregistration.k8s.io/v1"
BASE = "/apis/" + VERSION + "/"
PODS = "/api/v1/namespaces/default/pods"


@contextmanager
def corrupt(root,resource,invalid="{"):
    key = VERSION+"/"+resource
    query = "UPDATE k3s_generic_docs SET body_json=? WHERE gvk_key=?"
    with closing(sqlite3.connect(root/"state.db",isolation_level=None)) as db:
        original, = db.execute("SELECT body_json FROM k3s_generic_docs WHERE gvk_key=?",(key,)).fetchall()
        try:
            assert db.execute(query,(invalid,key)).rowcount == 1
            yield
        finally:
            assert db.execute(query,(original[0],key)).rowcount == 1


def exercise(api, root):
    policies = BASE+"validatingadmissionpolicies"
    bindings = BASE+"validatingadmissionpolicybindings"
    policy = dict(apiVersion=VERSION,kind="ValidatingAdmissionPolicy",
                  metadata=dict(name="restrict-images"),spec=dict(failurePolicy="Fail",
                  matchConstraints=dict(resourceRules=[dict(apiGroups=[""],apiVersions=["v1"],
                      operations=["CREATE"],resources=["pods"])]),
                  validations=[dict(expression="object.spec.containers[0].image == 'approved:v1'",
                                    message="image not admitted")]))
    api.call(policies,"POST",policy,(201,))
    binding = dict(apiVersion=VERSION,kind="ValidatingAdmissionPolicyBinding",
                   metadata=dict(name="restrict-images-binding"),
                   spec=dict(policyName="restrict-images",validationActions=["Deny"]))
    api.call(bindings,"POST",binding,(201,))

    def submit(name, image, status):
        pod = dict(apiVersion="v1",kind="Pod",metadata=dict(name=name),
                   spec=dict(nodeSelector={"test":"offline"},containers=[dict(name="main",image=image)]))
        result = api.call(PODS,"POST",pod,(status,))
        if status != 201:
            api.call(PODS+"/"+name,status=(404,))
        else:
            assert result["spec"]["containers"][0]["image"]==image
        return result

    assert "image not admitted" in submit("denied","other:v1",422)["message"]
    submit("permitted","approved:v1",201)
    for resource in ("validatingadmissionpolicybindings","validatingadmissionpolicies"):
        for invalid in ("{","{}",'{"spec":{}}'):
            with corrupt(root,resource,invalid):
                submit("corrupt","other:v1",500)
            submit("restored","other:v1",422)
    api.call(bindings+"/restrict-images-binding","DELETE")
    submit("unbound","other:v1",201)
    mutations = BASE+"mutatingadmissionpolicies"
    mb = BASE+"mutatingadmissionpolicybindings"
    patch = '[JSONPatch{op:"add",path:"/metadata/labels",value:{"admitted":"yes"}}]'
    api.call(mutations,"POST",dict(apiVersion=VERSION,kind="MutatingAdmissionPolicy",
             metadata=dict(name="label-pods"),spec=dict(failurePolicy="Fail",reinvocationPolicy="Never",
             matchConstraints=policy["spec"]["matchConstraints"],
             mutations=[dict(patchType="JSONPatch",jsonPatch=dict(expression=patch))])),(201,))
    api.call(mb,"POST",dict(apiVersion=VERSION,kind="MutatingAdmissionPolicyBinding",
             metadata=dict(name="label-binding"),spec=dict(policyName="label-pods")),(201,))
    assert submit("mutated","approved:v1",201)["metadata"]["labels"]["admitted"]=="yes"
    for resource in ("mutatingadmissionpolicybindings","mutatingadmissionpolicies"):
        with corrupt(root,resource):
            submit("corrupt","approved:v1",500)
    assert submit("mutated-again","approved:v1",201)["metadata"]["labels"]["admitted"]=="yes"
    api.call(mb+"/label-binding","DELETE")
    assert "admitted" not in submit("no-label","approved:v1",201)["metadata"].get("labels",{})
    for kind in ("MutatingWebhookConfiguration","ValidatingWebhookConfiguration"):
        resource = kind.lower()+"s"
        api.call(BASE+resource,"POST",dict(apiVersion=VERSION,kind=kind,
                 metadata=dict(name="empty-webhooks"),webhooks=[]),(201,))
        with corrupt(root,resource):
            submit("corrupt","approved:v1",500)
        api.call(BASE+resource+"/empty-webhooks","DELETE")
    submit("recovered","approved:v1",201)
    print("PASS image validation, JSON patch, corrupt admission records, restore and unbind")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        args = command(root,"--disable-agent")
        port = int(args[args.index("--https-listen-port")+1])
        with process(args) as server:
            until(lambda: (root/"kubeconfig.yaml").exists() and serving(root,port),"API",server)
            api = Api(port,root/"tls")
            with closing(api.conn):
                exercise(api,root)
