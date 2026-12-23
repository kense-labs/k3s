"""Check both quorum boundaries independently; reject a missing counterexample."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MODEL = ROOT / "specs/tla/RaftWriteAdmission.tla"


def run(label, source, config, violation=None):
    jar = Path(os.getenv("TLA2TOOLS_JAR", ROOT.parent/"kact/build/tla2tools.jar")).resolve()
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp)/MODEL.name).write_text(source)
        (Path(tmp)/MODEL.with_suffix(".cfg").name).write_text(config)
        result = subprocess.run(["java", "-cp", str(jar), "tlc2.TLC", "-workers", "1", MODEL.stem],
                                cwd=tmp, timeout=120, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, text=True)
    text = result.stdout
    if violation:
        valid = (result.returncode == 12 and "State 2:" in text and
                 f"Error: Invariant {violation} is violated." in text)
    else:
        valid = (result.returncode == 0 and "Model checking completed. No error" in text
                 and "Finished checking temporal properties" in text
                 and re.search(r"[1-9]\d* distinct states found, 0 states left on queue", text))
    if not valid:
        raise RuntimeError(text[-1800:])
    print("RaftWriteAdmission", label, "CAUGHT" if violation else "PASS")


if __name__ == "__main__":
    source = MODEL.read_text()
    cfg = MODEL.with_suffix(".cfg").read_text()
    run("three", source, cfg)
    run("four", source, cfg.replace("s2,s3}", "s2,s3,s4}"))
    for label, before, after, violation in (
        ("no probe", "IF Majority(probes')", "IF TRUE", "Admission"),
        ("count HTTP replies", "leader /\\ Majority(matching)", "leader /\\ Majority(replies)", "Confirmed"),
        ("use old majority", "leader /\\ Majority(matching)", "leader /\\ Majority(probes)", "Confirmed"),
        ("ignore step down", "leader /\\ Majority(matching)", "Majority(matching)", "Leadership"),
    ):
        if source.count(before) != 1:
            raise ValueError(before)
        run(label, source.replace(before, after), cfg, violation)
