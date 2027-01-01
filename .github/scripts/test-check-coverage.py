#!/usr/bin/env python3
"""Offline regression checks for check-coverage.py.

Each case writes a coverage document with the given file entries, runs the
gate on it, and checks the exit status and the message.

Usage: test-check-coverage.py [--mutations [CONTROL]]

With --mutations, run named controls instead of the default suite. A control
edits one check in a temporary copy of check-coverage.py, then requires its
pinning case to pass on the original and to return 0 and fail its refusal
assertion on the copy. An unknown control exits 2.
"""

import contextlib
import importlib.util
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile

SCRIPT = pathlib.Path(__file__).resolve().parent / "check-coverage.py"
ROOT = "/work/stellar-agent-wallet"
EXEMPT = "stellar-agent-smart-account-acceptance"


def workspace(root, members, sources=None):
    (root / "Cargo.toml").write_text('[workspace]\nmembers = ' +
                                    json.dumps([f"crates/{name}" for name in members]) + '\n',
                                    encoding="utf-8", newline="\n")
    for name in members:
        (root / "crates" / name / "src").mkdir(parents=True, exist_ok=True)
        (root / "crates" / name / "Cargo.toml").write_text(
            f'[package]\nname = "{name}"\nversion = "0.1.0"\n', encoding="utf-8", newline="\n")
    for relative, text in (sources or {}).items():
        path = root / "crates" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")


def entry(filename, covered, count):
    return {"filename": filename, "summary": {"lines": {"covered": covered, "count": count}}}


# The floor of stellar-agent-cli is 42 and the floor of stellar-agent-core is 91.
CASES = [
    (
        "clone under a directory named crates",
        [entry("/home/dev/crates/stellar-agent-wallet/crates/stellar-agent-cli/src/main.rs", 50, 100)],
        0,
        ["stellar-agent-cli ", "all crates meet their coverage floor"],
    ),
    (
        "files under tests/src and examples/src add no lines",
        [
            entry(f"{ROOT}/crates/stellar-agent-core/src/lib.rs", 91, 100),
            entry(f"{ROOT}/crates/stellar-agent-core/tests/src/fixture.rs", 0, 100),
            entry(f"{ROOT}/crates/stellar-agent-core/examples/src/main.rs", 0, 100),
        ],
        0,
        ["91/100", "all crates meet their coverage floor"],
    ),
    (
        "crate at its floor",
        [entry(f"{ROOT}/crates/stellar-agent-core/src/lib.rs", 91, 100)],
        0,
        ["all crates meet their coverage floor"],
    ),
    (
        "crate short of its floor",
        [entry(f"{ROOT}/crates/stellar-agent-core/src/lib.rs", 90, 100)],
        1,
        ["stellar-agent-core: 90.00% < floor 91%"],
    ),
]

GLOB_CASES = [
    ("glob ignores directories without manifests", ["alpha"], ["crates/*"], [], 0, "all crates meet"),
    ("glob includes missing report member", ["alpha", "beta"], ["crates/*"], [], 1, "beta: missing from report"),
    ("glob honors exclusions", ["alpha", "beta"], ["crates/*"], ["crates/b*"], 0, "all crates meet"),
    ("empty member list", [], [], [], 1, "workspace has no members"),
    ("all members excluded", ["alpha"], ["crates/*"], ["crates/*"], 1, "workspace has no members"),
    ("glob without manifests", ["alpha"], ["crates/notes*"], [], 1, "workspace has no members"),
]

MEMBER_CASES = [
    ("missing member", ["alpha", "beta"], [entry(f"{ROOT}/crates/alpha/src/lib.rs", 100, 100)],
     {}, 1, "beta: missing from report"),
    ("zero-line crate", ["alpha"], [entry(f"{ROOT}/crates/alpha/src/lib.rs", 0, 0)],
     {}, 1, "zero lines in report"),
    ("unknown zero-line crate", ["alpha"], [entry(f"{ROOT}/crates/alpha/src/lib.rs", 100, 100),
                                            entry(f"{ROOT}/crates/extra/src/lib.rs", 0, 0)],
     {}, 1, "extra: zero lines in report"),
    ("exemption omitted", [EXEMPT], [], {f"{EXEMPT}/src/lib.rs": "//! Documentation\n\n// comment\n/// doc\n"},
     0, "exempt while src"),
    ("exemption zero lines", [EXEMPT], [entry(f"{ROOT}/crates/{EXEMPT}/src/lib.rs", 0, 0)],
     {f"{EXEMPT}/src/lib.rs": "// comment\n"}, 0, "exempt while src"),
    ("exemption ends with function", [EXEMPT], [], {f"{EXEMPT}/src/lib.rs": "pub fn f() {}\n"},
     1, "exemption ends"),
    ("exemption zero lines with code", [EXEMPT], [entry(f"{ROOT}/crates/{EXEMPT}/src/lib.rs", 0, 0)],
     {f"{EXEMPT}/src/lib.rs": "pub fn f() {}\n"}, 1, "exemption ends"),
    ("exemption empty src", [EXEMPT], [], {}, 1, "exemption ends"),
    ("exemption bin code", [EXEMPT], [], {f"{EXEMPT}/src/lib.rs": "// comment\n",
                                          f"{EXEMPT}/src/bin/tool.rs": "fn main() {}\n"},
     1, "exemption ends"),
]

# Each control replaces one needle, found once in check-coverage.py, and pins
# the named refusal case. The mutant must exit 0 and break that assertion.
CONTROLS = {
    "floor": ("crate short of its floor", "ok = pct >= floor - 0.05", "ok = True"),
    "missing-member": (
        "missing member",
        "for crate in sorted(members.keys() | per_crate.keys()):",
        "for crate in sorted(per_crate.keys()):",
    ),
    "zero-lines": (
        "zero-line crate",
        '            failures.append(f"{crate}: {reason}")\n',
        "",
    ),
    "exemption-code": (
        "exemption ends with function",
        " and comment_only(members[EXEMPT_CRATE])",
        "",
    ),
    "glob-member": (
        "glob includes missing report member",
        "for path in sorted(root.glob(member)):",
        "for path in sorted(root.glob(member))[:1]:",
    ),
}


def run_floor_case(script, case):
    label, files, want_rc, fragments = case
    with tempfile.TemporaryDirectory() as tmp:
        cov_path = pathlib.Path(tmp) / "cov.json"
        cov_path.write_text(json.dumps({"data": [{"files": files}]}), encoding="utf-8", newline="\n")
        members = {file["filename"].split("/crates/")[-1].split("/")[0] for file in files}
        workspace(pathlib.Path(tmp), members)
        result = subprocess.run(
            [sys.executable, str(script), str(cov_path), "--configuration", "feature-off", "--root", tmp],
            capture_output=True, text=True, encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"}, check=False,
        )
        output = result.stdout + result.stderr
        missing = [fragment for fragment in fragments if fragment not in output]
        if result.returncode != want_rc or missing:
            return result.returncode, (
                f"{label}: exit {result.returncode} (expected {want_rc}), "
                f"missing {missing!r}: {output.strip()}"
            )
        return result.returncode, None


def run_glob_case(script, case):
    label, members, patterns, excluded, expected, fragment = case
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        workspace(root, members)
        (root / "crates" / "notes").mkdir(parents=True)
        (root / "Cargo.toml").write_text('[workspace]\nmembers = ' + json.dumps(patterns) +
                                        '\nexclude = ' + json.dumps(excluded) + '\n',
                                        encoding="utf-8", newline="\n")
        cov = root / "cov.json"
        files = [] if expected == 1 and "no members" in fragment else [
            entry(f"{ROOT}/crates/alpha/src/lib.rs", 100, 100)]
        cov.write_text(json.dumps({"data": [{"files": files}]}), encoding="utf-8", newline="\n")
        result = subprocess.run([sys.executable, str(script), str(cov), "--configuration", "feature-off",
                                 "--root", tmp], capture_output=True, text=True, encoding="utf-8",
                                env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        output = result.stdout + result.stderr
        if result.returncode != expected or fragment not in output:
            return result.returncode, f"{label}: expected exit {expected} and {fragment!r}: {output}"
        return result.returncode, None


def run_member_case(script, case):
    label, members, files, sources, expected, fragment = case
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        workspace(root, members, sources)
        cov = root / "cov.json"
        cov.write_text(json.dumps({"data": [{"files": files}]}), encoding="utf-8", newline="\n")
        result = subprocess.run([sys.executable, str(script), str(cov), "--configuration", "feature-off",
                                 "--root", tmp], capture_output=True, text=True, encoding="utf-8",
                                env={**os.environ, "PYTHONIOENCODING": "utf-8"})
        output = result.stdout + result.stderr
        if result.returncode != expected or fragment not in output:
            return result.returncode, f"{label}: expected exit {expected} and {fragment!r}: {output}"
        return result.returncode, None


def find_pin_runner(pin):
    for case in CASES:
        if case[0] == pin:
            return run_floor_case, case
    for case in GLOB_CASES:
        if case[0] == pin:
            return run_glob_case, case
    for case in MEMBER_CASES:
        if case[0] == pin:
            return run_member_case, case
    return None, None


def mutant_source(control):
    _, old, new = CONTROLS[control]
    source = SCRIPT.read_text(encoding="utf-8")
    found = source.count(old)
    if found != 1:
        raise ValueError(f"pattern found {found} times, want 1")
    return source.replace(old, new, 1)


def run_control(name, scratch):
    pin = CONTROLS[name][0]
    runner, case = find_pin_runner(pin)
    if runner is None:
        return False, f"FAIL  control {name}: pinning case {pin} is missing"
    try:
        _, failure = runner(SCRIPT, case)
    except OSError as error:
        return False, f"FAIL  control {name}: {error}"
    if failure:
        return False, f"FAIL  control {name}: pinning case fails on the original checker: {failure}"
    try:
        mutant = pathlib.Path(scratch) / f"check-coverage-{name}.py"
        mutant.write_text(mutant_source(name), encoding="utf-8", newline="\n")
        rc, failure = runner(mutant, case)
    except (OSError, ValueError) as error:
        return False, f"FAIL  control {name}: {error}"
    if failure is None or rc != 0:
        return False, f"FAIL  control {name}: mutant did not fail as predicted: {failure or 'case passed'}"
    return True, f"ok    control {name}: exit {rc}; {pin} broke"


def run_mutations(selected):
    if selected is not None and selected not in CONTROLS:
        print(f"test-check-coverage: unknown mutation control: {selected}", file=sys.stderr)
        return 2
    wanted = [selected] if selected is not None else list(CONTROLS)
    failed = []
    with tempfile.TemporaryDirectory(prefix="check-coverage-mutations-") as scratch:
        for name in wanted:
            ok, line = run_control(name, scratch)
            print(line)
            if not ok:
                failed.append(name)
    print(f"coverage floor mutation controls: {len(wanted) - len(failed)} of {len(wanted)} passed")
    if failed:
        print(f"failed controls: {', '.join(failed)}", file=sys.stderr)
        return 1
    return 0


def main():
    failures = []
    failure = test_dispatch()
    if failure:
        failures.append(failure)
    else:
        print("ok   argument dispatch")
    for case in CASES:
        _, failure = run_floor_case(SCRIPT, case)
        if failure:
            failures.append(failure)
        else:
            print(f"ok   {case[0]}")
    spec = importlib.util.spec_from_file_location("coverage_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    for case in GLOB_CASES:
        _, failure = run_glob_case(SCRIPT, case)
        if failure:
            failures.append(failure)
        else:
            print(f"ok   {case[0]}")
    for case in MEMBER_CASES:
        _, failure = run_member_case(SCRIPT, case)
        if failure:
            failures.append(failure)
        else:
            print(f"ok   {case[0]}")
    failure = summary_only_equivalent()
    if failure:
        failures.append(failure)
    else:
        print("ok   summary-only-equivalent")
    module.FLOORS = {"feature-off": {"stellar-agent-core": 40},
                     "feature-on": {"stellar-agent-core": 60}}
    with tempfile.TemporaryDirectory() as tmp:
        path = pathlib.Path(tmp) / "cov.json"
        path.write_text(json.dumps({"data": [{"files": [entry(f"{ROOT}/crates/stellar-agent-core/src/lib.rs", 50, 100)]}]}), encoding="utf-8", newline="\n")
        workspace(pathlib.Path(tmp), ["stellar-agent-core"])
        for configuration, expected in (("feature-off", 0), ("feature-on", 1)):
            with contextlib.redirect_stdout(io.StringIO()):
                rc = module.main(str(path), configuration, tmp)
            if rc != expected:
                failures.append(f"configuration-selection-{configuration}: exit {rc}, expected {expected}")
        for args in ([], ["--configuration", "unknown"]):
            result = subprocess.run([sys.executable, str(SCRIPT), str(path), *args], capture_output=True)
            if result.returncode != 2:
                failures.append("configuration-required: invalid configuration accepted")
    if failures:
        for failure in failures:
            print(f"FAIL {failure}", file=sys.stderr)
        print(f"{len(failures)} check-coverage case(s) failed", file=sys.stderr)
        return 1
    print("check-coverage tests passed")
    return 0


def detailed(filename, covered, count):
    """A file entry as a detailed export writes it, with the arrays that
    --summary-only drops beside the same summary."""
    return {"filename": filename,
            "segments": [[1, 1, 3, True, True, False], [2, 5, 0, True, False, False]],
            "branches": [], "mcdc_records": [], "expansions": [],
            "summary": {"lines": {"covered": covered, "count": count, "percent": 100.0 * covered / count},
                        "functions": {"count": 2, "covered": 1, "percent": 50.0},
                        "regions": {"count": 4, "covered": 3, "notcovered": 1, "percent": 75.0}}}


def summary_only_equivalent():
    """A summary report and a detailed report of the same profiles give the
    gate the same per-crate covered/count table and verdict, in both
    configurations."""
    files = [(f"{ROOT}/crates/stellar-agent-core/src/lib.rs", 80, 100),
             (f"{ROOT}/crates/stellar-agent-core/src/policy.rs", 19, 20),
             (f"{ROOT}/crates/stellar-agent-cli/src/main.rs", 30, 50),
             (f"{ROOT}/crates/stellar-agent-cli/src/args.rs", 20, 25),
             (f"{ROOT}/crates/stellar-agent-cli/tests/src/fixture.rs", 0, 10)]
    documents = {
        "detailed": {"type": "llvm.coverage.json.export", "version": "3.0.1",
                     "data": [{"files": [detailed(*file) for file in files],
                               "functions": [{"name": "f", "count": 1, "regions": [], "filenames": [files[0][0]]}],
                               "totals": {}}]},
        "summary": {"type": "llvm.coverage.json.export", "version": "3.0.1",
                    "data": [{"files": [entry(*file) for file in files], "totals": {}}]},
    }
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        workspace(root, ["stellar-agent-core", "stellar-agent-cli"])
        for configuration in ("feature-off", "feature-on"):
            results = {}
            for form, document in documents.items():
                path = root / f"{form}.json"
                path.write_text(json.dumps(document), encoding="utf-8", newline="\n")
                result = subprocess.run([sys.executable, str(SCRIPT), str(path), "--configuration", configuration,
                                         "--root", tmp], capture_output=True, text=True, encoding="utf-8",
                                        env={**os.environ, "PYTHONIOENCODING": "utf-8"})
                results[form] = (result.returncode, result.stdout, result.stderr)
            if results["detailed"] != results["summary"]:
                return f"summary-only-equivalent {configuration}: {results!r}"
            for crate, cell in (("stellar-agent-core", "99/120"), ("stellar-agent-cli", "50/75")):
                if not any(line.startswith(crate + " ") and cell in line for line in results["summary"][1].splitlines()):
                    return f"summary-only-equivalent {configuration}: no {crate} row with {cell}: {results['summary'][1]}"
    return None


def dispatch(args, default_runner, mutation_runner):
    if not args:
        return default_runner()
    if args[0] == "--mutations" and len(args) in (1, 2):
        return mutation_runner(args[1] if len(args) == 2 else None)
    print("usage: test-check-coverage.py [--mutations [CONTROL]]", file=sys.stderr)
    return 2


def test_dispatch():
    calls = []

    def default_runner():
        calls.append(("default",))
        return 17

    def mutation_runner(control):
        calls.append(("mutations", control))
        return 18

    cases = (
        ([], 17, [("default",)]),
        (["--mutations"], 18, [("mutations", None)]),
        (["--mutations", "floor"], 18, [("mutations", "floor")]),
        (["--mutation"], 2, []),
        (["--mutations", "floor", "extra"], 2, []),
        (["extra"], 2, []),
    )
    for args, expected, expected_calls in cases:
        calls.clear()
        with contextlib.redirect_stderr(io.StringIO()) as stderr:
            result = dispatch(args, default_runner, mutation_runner)
        if result != expected or calls != expected_calls:
            return f"dispatch-{args!r}: exit {result}, calls {calls!r}"
        if expected == 2 and "usage:" not in stderr.getvalue():
            return f"dispatch-{args!r}: missing usage line"
    return None


if __name__ == "__main__":
    sys.exit(dispatch(sys.argv[1:], main, run_mutations))
