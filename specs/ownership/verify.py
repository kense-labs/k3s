"""Admission for sandbox cleanup after a failed start-status compare-and-swap."""
from pathlib import Path
import hashlib
import json
import os
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def check_tlc(name, text, violation="", module="PodStartOwnership"):
    jar = Path(os.environ.get("TLA2TOOLS_JAR", "~/.cache/model-check-design/tla2tools-1.8.0.jar")).expanduser().resolve()
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        (work / (module+".tla")).write_text(text)
        (work / (module+".cfg")).write_bytes((HERE / (module+".cfg")).read_bytes())
        cmd = ["java", "-cp", str(jar), "tlc2.TLC", "-workers", "1"]
        if violation:
            cmd.append("-continue")
        result = subprocess.run(cmd + [module], cwd=work, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True, timeout=120)
    log = result.stdout
    totals = re.findall(r"^(\d+) states generated, (\d+) distinct states found, 0 states left on queue\.$", log, re.M)
    temporal = "Temporal property" in violation
    errors = set(re.findall(r"^Error: (.*)$", log, re.M))
    if violation:
        trace = "The following behavior constitutes a counter-example:" if temporal else "The behavior up to this point is:"
        expected = {trace, *violation.splitlines()}
        if "Invariant " in violation:
            expected.add("The behavior up to this point is:")
        valid = errors == expected and "State 1:" in log and "State 2:" in log
    else:
        valid = not errors and "No error has been found." in log and "Finished checking temporal properties" in log
    if not valid or result.returncode != (13 if temporal else 0) or len(totals) != 1 or int(totals[0][1]) == 0:
        raise RuntimeError(log)
    print("TLC", module, name, *totals[0], "0 states left on queue", violation or "PASS")


def replace(source, before, after):
    if source.count(before) != 1:
        raise ValueError(before)
    return source.replace(before, after)


def check_smt(label, guard, expected):
    # Bind the actual conditional to a Boolean abstraction of the fresh row.
    predicates = {"found": "present", "!kboot_ddd::is_err(read_err)": "ok",
                  "current.meta.id[..] != pod.meta.id[..]": "replacement",
                  "current.runtime_container_id.len > 0": "bound",
                  "current.runtime_container_id[..] != eff_cid": "different"}
    normalized = " ".join(guard.split())
    for raw, symbol in predicates.items():
        normalized = normalized.replace(raw, symbol)
    match = re.fullmatch(r"(present|true) && (ok|true) && \((replacement|true) \|\| \((bound|true) && (different|true)\)\)", normalized)
    if not match:
        raise ValueError(normalized)
    present, ok, replaced, bound, different = match.groups()
    query = "(set-logic QF_UF)\n" + "".join(f"(declare-const {symbol} Bool)\n" for symbol in predicates.values())
    query += f"""
(define-fun cleanup () Bool (and {present} {ok} (or {replaced} (and {bound} {different}))))
(define-fun evidence () Bool (and present ok (or replacement (and bound different))))
(define-fun violation () Bool (distinct cleanup evidence))
(assert violation)
(check-sat)
"""
    if expected == "sat":
        query += "(get-value (present ok replacement bound different cleanup evidence violation))\n"
    out = subprocess.run(["z3", "-in"], input=query, capture_output=True, text=True, timeout=15, check=True)
    if out.stderr or out.stdout.splitlines()[0] != expected or (
        expected == "sat" and "(violation true)" not in out.stdout):
        raise RuntimeError(out.stdout)
    print("Z3 PodStartOwnership", label, " ".join(out.stdout.splitlines()))


def check_status_commit(source):
    # The status CAS must use the actual row version, even when the
    # assignment lookup accepted a Kubernetes resource version.
    body = source.split("fn cmd_update_pod_status(", 1)[1].split("\n}", 1)[0]
    steps = (
        "!matches_pod_assignment(pod,uid,node,expected_ver,node_uid)",
        "WHERE id=? AND version=? AND node_uid=? AND deletion_timestamp_ms=0",
        "sqlite_bind_text(stmt,12,uid)",
        "sqlite_bind_int(stmt,13,pod.meta.loaded_version)",
        "sqlite_bind_text(stmt,14,node_uid)",
        "sqlite_step(stmt) != kboot_orm::SQLITE_DONE",
        "sqlite_changes(db.handle) != 1 { return kboot_ddd::err_concurrency",
        'let ec = commit_uow(db,events,hub,"pods",own_tx);',
        "if kboot_ddd::is_err(ec) { return ec; }",
        "out = pod;",
    )
    offset = 0
    for step in steps:
        if body.count(step) != 1 or body.find(step) < offset:
            raise ValueError("Review Pod status commit step " + step)
        offset = body.index(step) + len(step)


if __name__ == "__main__":
    for path, digest in json.loads((HERE / "sources.json").read_text()).items():
        if hashlib.sha256((ROOT / path).read_bytes()).hexdigest() != digest:
            raise ValueError("Review changed start ownership source " + path)
    api = (ROOT / "src/application/apiserver_service.k").read_text()
    check_status_commit(api)
    for change in (" AND node_uid=?", " AND deletion_timestamp_ms=0",
                   "if kboot_ddd::is_err(ec) { return ec; }"):
        prefix, status = api.split("fn cmd_update_pod_status(", 1)
        mutated = prefix + "fn cmd_update_pod_status(" + status.replace(change, "", 1)
        try:
            check_status_commit(mutated)
        except ValueError:
            print("CAUGHT missing status guard", change)
        else:
            raise AssertionError(change)
    code = (ROOT / "src/application/kubelet_service.k").read_text().split("fn commit_pod_start(", 1)[1].split("pod = saved;", 1)[0]
    guard, = re.findall(r"if (found && [^{]+)\{\s*let _ = cri_runtime::remove_sandbox", code)
    check_smt("guard", guard, "unsat")
    for predicate in ("found", "current.runtime_container_id.len > 0", "current.runtime_container_id[..] != eff_cid"):
        check_smt(predicate, replace(guard, predicate, "true"), "sat")
    model = (HERE / "PodStartOwnership.tla").read_text()
    check_tlc("base", model)
    for state, invariant in (("adopted", "KeepAdopted"), ("none", "RequireEvidence")):
        check_tlc(state, replace(model, '{"replacement", "other"}', '{"replacement", "other", "' + state + '"}'),
                  f"Invariant {invariant} is violated.")
    check_tlc("leak", replace(model, 'read = "privateCreator")\n           /\\ phase', 'FALSE)\n           /\\ phase'),
              "Invariant RetireAborted is violated.")
    check_tlc("unfair", replace(model, "WF_vars(Next)", "TRUE"), "Temporal property Settles was violated.")

    # Bind the abstract send to both the successful commit and replay paths.
    source = (ROOT / "src/application/kubelet_service.k").read_text()
    commit = source.split("fn commit_pod_start(",1)[1].split("\n}",1)[0]
    steps = ["let err = apiserver_service::cmd_update_pod_status(", "if kboot_ddd::is_err(err) {",
             "return false;\n    }\n    pod = saved;", "cri_runtime::publish_host_ports(rt,pod,state)"]
    positions = [commit.index(x) for x in steps]
    if positions != sorted(positions) or source.count("cri_runtime::publish_host_ports(") != 2:
        raise ValueError("Review status commit and publication order")
    replay = source.split("fn inspect_running_pod(",1)[1].split("\n}",1)[0]
    if replay.index("runtime_ctx::live_identity(") >= replay.index("cri_runtime::publish_host_ports(rt,pod,st)"):
        raise ValueError("Review replay ownership")
    module = "HostPortPublication"
    spec = (HERE / (module+".tla")).read_text()
    check_tlc("base",spec,module=module)
    check_tlc("early",replace(spec,'Send == /\\ phase = "Running"','Send == /\\ TRUE'),
              "Invariant Committed is violated.",module)
    check_tlc("stale",replace(spec,'/\\ g = generation','/\\ phase = "Running"'),
              "Invariant Current is violated.\nTemporal property Recovers was violated.",module)
    check_tlc("retained",replace(spec,"route' = 0","route' = route"),
              "Invariant Committed is violated.\nInvariant Current is violated.",module)
    check_tlc("unfair",replace(spec,"WF_vars(Forward)","TRUE"),
              "Temporal property Recovers was violated.",module)
