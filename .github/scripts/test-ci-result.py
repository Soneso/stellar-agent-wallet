#!/usr/bin/env python3
"""Exercise the aggregate's success paths and every fail-closed decision.

Usage: test-ci-result.py [--case LABEL | --mutations [CONTROL]]

With --mutations, run named controls instead of the default suite. A control
edits one verdict in a temporary copy of ci-result.py, then requires its pinning
case to pass on the original and to break on the copy. An unknown control exits 2.
"""

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

SCRIPT = Path(__file__).with_name("ci-result.py")
spec = importlib.util.spec_from_file_location("ci_result", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
DOCS_REQUIRED = {"changes", "docs-tests", "feature-discipline", "release-contracts", "workflow-selftests"}
RUST_JOBS = {
    "fmt", "clippy", "doc", "test", "test-extra", "feature-on-clippy",
    "feature-on-doc", "feature-on-test", "feature-on-test-extra",
    "windows-storage", "windows-libraries", "windows-console", "platform-keyring", "machete",
}
WINDOWS_JOBS = ("windows-storage", "windows-libraries", "windows-console")
WINDOWS_GATES_JOBS = ("windows-gates", "windows-gates-extra", "windows-gates-consolidate", "windows-gates-invariants")
CLASSIFIER = SCRIPT.with_name("classify-docs-only.py")
# Each control replaces one needle, found once in ci-result.py, and pins the
# named case. The mutant must exit 0, so the case's refusal assertion fails.
CONTROLS = {
    "contradictory-mode": (
        "contradictory mode",
        'if docs_only == "true" and rust_inputs == "true":',
        'if False:',
    ),
    "unknown-job": ("unknown job", 'ok, rule = False, "unknown job"', 'ok, rule = True, "unknown job"'),
    "missing-job": (
        "missing job",
        'ok, rule = False, "expected job is missing"',
        'ok, rule = True, "expected job is missing"',
    ),
    "result-state": (
        "failed job",
        'ok, rule = False, "result must be success or skipped"',
        'ok, rule = True, "result must be success or skipped"',
    ),
    "required-state": ("full required job skipped", "ok = result == expected", "ok = True"),
    "windows-lane-set": (
        "windows windows-libraries missing",
        '"windows-storage", "windows-libraries", "windows-console",\n    "platform-keyring"',
        '"windows-storage", "windows-console",\n    "platform-keyring"',
    ),
    "windows-gates-state": (
        "windows-gates required but skipped",
        'ok, rule = result == expected, f"windows_gates={windows_gates} requires {expected}"',
        'ok, rule = True, f"windows_gates={windows_gates} requires {expected}"',
    ),
}


def dispatch_docs_only():
    """The DOCS_ONLY value classify-docs-only.py prints for a ci.yml dispatch
    on main, which passes empty pull request and push fields."""
    env = dict(os.environ, EVENT_NAME="workflow_dispatch", BASE_REF="", BASE_SHA="", HEAD_SHA="",
               REF="refs/heads/main", BEFORE_SHA="", AFTER_SHA="", FORCED="", PYTHONIOENCODING="utf-8")
    output = subprocess.run([sys.executable, str(CLASSIFIER)], capture_output=True, text=True, encoding="utf-8", env=env,
                            cwd=SCRIPT.parents[2], check=True).stdout
    if output != "docs_only=false\nrust_inputs=true\n":
        raise SystemExit(f"FAIL classifier output {output!r}")
    return output.splitlines()[0].removeprefix("docs_only=")


def no_rust_needs(windows_gates="false"):
    return {job: {"result": ("success" if windows_gates == "true" else "skipped") if job in WINDOWS_GATES_JOBS
                  else "skipped" if job in RUST_JOBS else "success"}
            for job in module.EXPECTED_JOBS}


def build_cases():
    sharded = {"test", "test-extra", "feature-on-test", "feature-on-test-extra"}
    assert module.EXPECTED_JOBS == {
        "changes", "fmt", "clippy", "doc", "test", "test-extra", "feature-on-clippy",
        "feature-on-doc", "feature-on-test", "feature-on-test-extra", "docs-tests",
        "feature-discipline", "release-shape", "inbox-js", "mpp-interop", "sdk-v17-interop",
        "release-contracts", "workflow-selftests", "windows-storage", "windows-libraries", "windows-console",
        "windows-gates", "windows-gates-extra", "windows-gates-consolidate", "windows-gates-invariants",
        "platform-keyring", "deploy-scripts", "machete", "deny",
    }, "final jobs differ from aggregate"
    full = {job: {"result": "skipped" if job == "docs-tests" else "success"}
            for job in module.EXPECTED_JOBS}
    docs = {job: {"result": "success" if job in DOCS_REQUIRED else "skipped"}
            for job in module.EXPECTED_JOBS}
    no_rust = no_rust_needs()
    cases = [("docs-only success", docs, "true", 0), ("full success", full, "false", 0)]
    for job in sorted(sharded):
        for result in ("failure", "cancelled", "skipped"):
            cases.append((f"sharded {job} {result}", dict(full, **{job: {"result": result}}), "false", 1))
    for job in WINDOWS_JOBS:
        for result in ("failure", "cancelled", "skipped"):
            cases.append((f"windows {job} {result}", dict(full, **{job: {"result": result}}), "false", 1))
        cases.append((f"windows {job} missing", {name: value for name, value in full.items() if name != job},
                      "false", 1))
        cases.append((f"windows {job} docs ran", dict(docs, **{job: {"result": "success"}}), "true", 1))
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
        *((f"dispatch windows {job} failed", dict(full, **{job: {"result": "failure"}}), dispatch, 1)
          for job in WINDOWS_JOBS),
        ("dispatch required job skipped", dict(full, test={"result": "skipped"}), dispatch, 1),
        ("dispatch runs docs-tests", dict(full, **{"docs-tests": {"result": "success"}}), dispatch, 1),
    ])
    cases = [(label, needs, mode, "false" if mode == "true" else "true",
              "false" if mode == "true" else "true", expected)
             for label, needs, mode, expected in cases]
    cases.extend([
        ("no Rust success", no_rust, "false", "false", "false", 0),
        ("no Rust with windows-gates success", no_rust_needs("true"), "false", "false", "true", 0),
        ("full without windows-gates success", dict(full, **{job: {"result": "skipped"} for job in WINDOWS_GATES_JOBS}), "false", "true", "false", 0),
        *((f"{job} required but skipped", dict(full, **{job: {"result": "skipped"}}), "false", "true", "true", 1)
          for job in WINDOWS_GATES_JOBS),
        ("windows-gates skipped but ran", full, "false", "true", "false", 1),
        *((f"{job} failed", dict(full, **{job: {"result": "failure"}}), "false", "true", "true", 1)
          for job in WINDOWS_GATES_JOBS),
        *((f"{job} missing", {name: value for name, value in full.items() if name != job}, "false", "true", "true", 1)
          for job in WINDOWS_GATES_JOBS),
        ("invalid WINDOWS_GATES", full, "false", "true", "yes", 1),
        ("empty WINDOWS_GATES", full, "false", "true", "", 1),
        ("missing WINDOWS_GATES", full, "false", "true", None, 1),
        ("contradictory mode", docs, "true", "true", "false", 1),
        ("docs precedence", docs, "true", "false", "false", 0),
        ("invalid RUST_INPUTS", full, "false", "yes", "true", 1),
        ("empty RUST_INPUTS", full, "false", "", "true", 1),
        ("missing RUST_INPUTS", full, "false", None, "true", 1),
        ("invalid RUST_INPUTS with docs", docs, "true", "yes", "false", 1),
    ])
    for job in sorted(module.EXPECTED_JOBS):
        wrong = "success" if no_rust[job]["result"] == "skipped" else "skipped"
        cases.append((f"no Rust wrong {job}", dict(no_rust, **{job: {"result": wrong}}), "false", "false", "false", 1))
    return cases


def run_case(script, case):
    """Run CASE against SCRIPT. Return the process result and a failure message or None."""
    label, needs, mode, rust, windows_gates, expected = case
    env = dict(os.environ, NEEDS_JSON=json.dumps(needs), DOCS_ONLY=mode, PYTHONIOENCODING="utf-8")
    env.pop("RUST_INPUTS", None)
    if rust is not None:
        env["RUST_INPUTS"] = rust
    env.pop("WINDOWS_GATES", None)
    if windows_gates is not None:
        env["WINDOWS_GATES"] = windows_gates
    result = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, encoding="utf-8",
                            env=env)
    if result.returncode != expected or (expected == 1 and "FAIL" not in result.stdout):
        return result, f"{label}: exit {result.returncode}, expected {expected}: {result.stdout}{result.stderr}"
    elif isinstance(needs, dict) and any(f"{job}:" not in result.stdout
                                       for job in module.EXPECTED_JOBS | needs.keys()):
        return result, f"{label}: missing per-job explanation"
    else:
        if expected == 0:
            assert "FAIL" not in result.stdout, result.stdout
        if label == "contradictory mode":
            assert "contradictory DOCS_ONLY=true and RUST_INPUTS=true" in result.stdout, result.stdout
            assert result.stdout.count("cannot select a rule with invalid DOCS_ONLY or RUST_INPUTS") == len(module.EXPECTED_JOBS - {"changes"}), result.stdout
        if label in ("docs-only success", "docs precedence"):
            for job in module.EXPECTED_JOBS - {"changes"} - set(WINDOWS_GATES_JOBS):
                state = "success" if job in DOCS_REQUIRED else "skipped"
                assert f"{job}: {state}: ok: docs_only=true requires {state}" in result.stdout, result.stdout
            for job in WINDOWS_GATES_JOBS:
                assert f"{job}: skipped: ok: windows_gates=false requires skipped" in result.stdout, result.stdout
        if label == "docs precedence":
            # With the same Rust output, changing DOCS_ONLY selects the other reduced class.
            other = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, encoding="utf-8",
                                   env=dict(env, DOCS_ONLY="false", NEEDS_JSON=json.dumps(no_rust_needs())))
            assert other.returncode == 0, other.stdout + other.stderr
        if label == "no Rust success":
            for job in RUST_JOBS:
                assert f"{job}: skipped: ok: no Rust input in this change" in result.stdout, result.stdout
            for job in module.EXPECTED_JOBS - RUST_JOBS - {"changes"} - set(WINDOWS_GATES_JOBS):
                assert (f"{job}: success: ok: docs_only=false, rust_inputs=false requires success"
                        in result.stdout), result.stdout
            for job in WINDOWS_GATES_JOBS:
                assert f"{job}: skipped: ok: windows_gates=false requires skipped" in result.stdout, result.stdout
        if label == "full success":
            for job in module.EXPECTED_JOBS - {"changes"} - set(WINDOWS_GATES_JOBS):
                state = "skipped" if job == "docs-tests" else "success"
                assert (f"{job}: {state}: ok: docs_only=false, rust_inputs=true requires {state}"
                        in result.stdout), result.stdout
            for job in WINDOWS_GATES_JOBS:
                assert f"{job}: success: ok: windows_gates=true requires success" in result.stdout, result.stdout
        if rust not in ("true", "false"):
            assert f"FAIL: RUST_INPUTS must be true or false, got {rust or ''!r}" in result.stdout, result.stdout
            assert "cannot select a rule with invalid DOCS_ONLY or RUST_INPUTS" in result.stdout
        if windows_gates not in ("true", "false"):
            assert f"FAIL: WINDOWS_GATES must be true or false, got {windows_gates or ''!r}" in result.stdout, result.stdout
            assert "cannot select a rule with invalid DOCS_ONLY or RUST_INPUTS" in result.stdout
    return result, None


def mutant_source(control):
    _, old, new = CONTROLS[control]
    source = SCRIPT.read_text(encoding="utf-8")
    found = source.count(old)
    if found != 1:
        raise ValueError(f"pattern found {found} times, want 1")
    return source.replace(old, new, 1)


def run_control(name, cases, scratch):
    pin = CONTROLS[name][0]
    case = next((item for item in cases if item[0] == pin), None)
    if case is None:
        return False, f"FAIL  control {name}: pinning case {pin} is missing"
    _, failure = run_case(SCRIPT, case)
    if failure:
        return False, f"FAIL  control {name}: pinning case fails on the original checker: {failure}"
    try:
        mutant = Path(scratch) / f"ci-result-{name}.py"
        mutant.write_text(mutant_source(name), encoding="utf-8", newline="\n")
    except (OSError, ValueError) as error:
        return False, f"FAIL  control {name}: {error}"
    result, failure = run_case(mutant, case)
    if failure is None or result.returncode != 0:
        return False, f"FAIL  control {name}: mutant did not fail as predicted: {failure or 'case passed'}"
    return True, f"ok    control {name}: exit {result.returncode}; {pin} broke"


def run_mutations(selected):
    if selected is not None and selected not in CONTROLS:
        print(f"test-ci-result: unknown mutation control: {selected}", file=sys.stderr)
        return 2
    wanted = [selected] if selected is not None else list(CONTROLS)
    cases = build_cases()
    failed = []
    with tempfile.TemporaryDirectory(prefix="ci-result-mutations-") as scratch:
        for name in wanted:
            ok, line = run_control(name, cases, scratch)
            print(line)
            if not ok:
                failed.append(name)
    print(f"CI result mutation controls: {len(wanted) - len(failed)} of {len(wanted)} passed")
    if failed:
        print(f"failed controls: {', '.join(failed)}", file=sys.stderr)
        return 1
    return 0


def main():
    cases = build_cases()
    if len(sys.argv) == 3 and sys.argv[1] == "--case":
        cases = [case for case in cases if case[0] == sys.argv[2]]
        assert len(cases) == 1, f"unknown case: {sys.argv[2]}"
    failures = []
    for case in cases:
        _, failure = run_case(SCRIPT, case)
        if failure:
            failures.append(failure)
        else:
            print(f"ok   {case[0]}")
    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    return int(bool(failures))


if __name__ == "__main__":
    if len(sys.argv) in (2, 3) and sys.argv[1] == "--mutations":
        sys.exit(run_mutations(sys.argv[2] if len(sys.argv) == 3 else None))
    sys.exit(main())
