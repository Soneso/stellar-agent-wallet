#!/usr/bin/env python3
"""Exercise the aggregate's success paths and every fail-closed decision."""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

SCRIPT = Path(__file__).with_name("ci-result.py")
spec = importlib.util.spec_from_file_location("ci_result", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
DOCS_REQUIRED = {"changes", "docs-tests", "feature-discipline", "release-contracts"}
RUST_JOBS = {
    "fmt", "clippy", "doc", "test", "test-extra", "feature-on-clippy",
    "feature-on-doc", "feature-on-test", "feature-on-test-extra",
    "windows-storage", "platform-keyring", "machete",
}
CLASSIFIER = SCRIPT.with_name("classify-docs-only.py")


def dispatch_docs_only():
    """The DOCS_ONLY value classify-docs-only.py prints for a ci.yml dispatch
    on main, which passes empty pull request and push fields."""
    env = dict(os.environ, EVENT_NAME="workflow_dispatch", BASE_REF="", BASE_SHA="", HEAD_SHA="",
               REF="refs/heads/main", BEFORE_SHA="", AFTER_SHA="", FORCED="")
    output = subprocess.run([sys.executable, str(CLASSIFIER)], capture_output=True, text=True, env=env,
                            cwd=SCRIPT.parents[2], check=True).stdout
    if output != "docs_only=false\nrust_inputs=true\n":
        raise SystemExit(f"FAIL classifier output {output!r}")
    return output.splitlines()[0].removeprefix("docs_only=")


def main():
    sharded = {"test", "test-extra", "feature-on-test", "feature-on-test-extra"}
    assert module.EXPECTED_JOBS == {
        "changes", "fmt", "clippy", "doc", "test", "test-extra", "feature-on-clippy",
        "feature-on-doc", "feature-on-test", "feature-on-test-extra", "docs-tests",
        "feature-discipline", "release-shape", "inbox-js", "mpp-interop", "sdk-v17-interop",
        "release-contracts", "windows-storage", "platform-keyring", "deploy-scripts", "machete", "deny",
    }, "final jobs differ from aggregate"
    full = {job: {"result": "skipped" if job == "docs-tests" else "success"}
            for job in module.EXPECTED_JOBS}
    docs = {job: {"result": "success" if job in DOCS_REQUIRED else "skipped"}
            for job in module.EXPECTED_JOBS}
    no_rust = {job: {"result": "skipped" if job in RUST_JOBS else "success"}
               for job in module.EXPECTED_JOBS}
    cases = [("docs-only success", docs, "true", 0), ("full success", full, "false", 0)]
    for job in sorted(sharded):
        for result in ("failure", "cancelled", "skipped"):
            cases.append((f"sharded {job} {result}", dict(full, **{job: {"result": result}}), "false", 1))
    for job in sorted(DOCS_REQUIRED):
        cases.append((f"docs required {job} skipped", dict(docs, **{job: {"result": "skipped"}}), "true", 1))
    for label, base, mode, job, result in [
        ("docs job ran", docs, "true", "fmt", "success"),
        ("full required job skipped", full, "false", "fmt", "skipped"),
        ("docs-tests ran in full", full, "false", "docs-tests", "success"),
        ("cancelled job", full, "false", "test", "cancelled"),
        ("failed job", full, "false", "test", "failure"),
        ("changes failed", full, "false", "changes", "failure"),
        ("unknown job", full, "false", "unknown", "success"),
        ("invalid result", full, "false", "fmt", "pending"),
    ]:
        cases.append((label, dict(base, **{job: {"result": result}}), mode, 1))
    cases.extend([
        ("missing job", {job: value for job, value in full.items() if job != "fmt"}, "false", 1),
        ("empty DOCS_ONLY", full, "", 1),
        ("invalid DOCS_ONLY", full, "yes", 1),
        ("non-object needs", [], "false", 1),
        ("invalid job record", dict(full, fmt=None), "false", 1),
    ])
    # A dispatch is a full run: the classifier's real result requires every full job.
    dispatch = dispatch_docs_only()
    cases.extend([
        ("dispatch full success", full, dispatch, 0),
        ("dispatch required job failed", dict(full, **{"windows-storage": {"result": "failure"}}), dispatch, 1),
        ("dispatch required job skipped", dict(full, test={"result": "skipped"}), dispatch, 1),
        ("dispatch runs docs-tests", dict(full, **{"docs-tests": {"result": "success"}}), dispatch, 1),
    ])
    cases = [(label, needs, mode, "false" if mode == "true" else "true", expected)
             for label, needs, mode, expected in cases]
    cases.extend([
        ("no Rust success", no_rust, "false", "false", 0),
        ("docs precedence", docs, "true", "false", 0),
        ("invalid RUST_INPUTS", full, "false", "yes", 1),
        ("empty RUST_INPUTS", full, "false", "", 1),
        ("missing RUST_INPUTS", full, "false", None, 1),
        ("invalid RUST_INPUTS with docs", docs, "true", "yes", 1),
    ])
    for job in sorted(module.EXPECTED_JOBS):
        wrong = "success" if no_rust[job]["result"] == "skipped" else "skipped"
        cases.append((f"no Rust wrong {job}", dict(no_rust, **{job: {"result": wrong}}), "false", "false", 1))
    if len(sys.argv) == 3 and sys.argv[1] == "--case":
        cases = [case for case in cases if case[0] == sys.argv[2]]
        assert len(cases) == 1, f"unknown case: {sys.argv[2]}"
    failures = []
    for label, needs, mode, rust, expected in cases:
        env = dict(os.environ, NEEDS_JSON=json.dumps(needs), DOCS_ONLY=mode)
        env.pop("RUST_INPUTS", None)
        if rust is not None:
            env["RUST_INPUTS"] = rust
        result = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True,
                                env=env)
        if result.returncode != expected or (expected == 1 and "FAIL" not in result.stdout):
            failures.append(f"{label}: exit {result.returncode}, expected {expected}: {result.stdout}{result.stderr}")
        elif isinstance(needs, dict) and any(f"{job}:" not in result.stdout
                                           for job in module.EXPECTED_JOBS | needs.keys()):
            failures.append(f"{label}: missing per-job explanation")
        else:
            if expected == 0:
                assert "FAIL" not in result.stdout, result.stdout
            if label in ("docs-only success", "docs precedence"):
                for job in module.EXPECTED_JOBS - {"changes"}:
                    state = "success" if job in DOCS_REQUIRED else "skipped"
                    assert f"{job}: {state}: ok: docs_only=true requires {state}" in result.stdout, result.stdout
            if label == "docs precedence":
                # With the same Rust output, changing DOCS_ONLY selects the other reduced class.
                other = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True,
                                       env=dict(env, DOCS_ONLY="false", NEEDS_JSON=json.dumps(no_rust)))
                assert other.returncode == 0, other.stdout + other.stderr
            if label == "no Rust success":
                for job in RUST_JOBS:
                    assert f"{job}: skipped: ok: no Rust input in this change" in result.stdout, result.stdout
                for job in module.EXPECTED_JOBS - RUST_JOBS - {"changes"}:
                    assert (f"{job}: success: ok: docs_only=false, rust_inputs=false requires success"
                            in result.stdout), result.stdout
            if label == "full success":
                for job in module.EXPECTED_JOBS - {"changes"}:
                    state = "skipped" if job == "docs-tests" else "success"
                    assert (f"{job}: {state}: ok: docs_only=false, rust_inputs=true requires {state}"
                            in result.stdout), result.stdout
            if rust not in ("true", "false"):
                assert f"FAIL: RUST_INPUTS must be true or false, got {rust or ''!r}" in result.stdout, result.stdout
                assert "cannot select a rule with invalid DOCS_ONLY or RUST_INPUTS" in result.stdout
            print(f"ok   {label}")
    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    return int(bool(failures))


if __name__ == "__main__":
    sys.exit(main())
