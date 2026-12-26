#!/usr/bin/env python3
"""Exercise Cargo result identities and filter families through the public checker."""

import contextlib
import io
from pathlib import Path
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest.mock import patch
import importlib.util

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/check-test-results.py"
VALID_OUTPUT = "test results: 1 named targets passed every required filter family\n"


def result(binary="demo", target="lib", tests=("first::works", "second::works"), passed=2):
    header = "unittests src/lib.rs" if target == "lib" else f"tests/{target[5:]}.rs"
    return (f"     Running {header} (target/debug/deps/{binary}-abcd1234)\n"
            + "".join(f"test {test} ... ok\n" for test in tests)
            + f"test result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n")


def run_checker(log, options=None):
    with tempfile.TemporaryDirectory() as temporary:
        path = Path(temporary) / "results.log"
        path.write_text(log, encoding="utf-8", newline="\n")
        return subprocess.run([sys.executable, str(SCRIPT), str(path),
                               *(options or ["--results", "1", "--expect", "demo=lib",
                                             "--require-prefix", "demo=lib=first::",
                                             "--require-prefix", "demo=lib=second::"])],
                              capture_output=True, text=True, encoding="utf-8",
                              env={**os.environ, "PYTHONIOENCODING": "utf-8"})


class TestResults(unittest.TestCase):
    def check(self, log, status=0, options=None, message=None):
        process = run_checker(log, options)
        self.assertEqual(process.returncode, status, process.stdout + process.stderr)
        if message:
            self.assertIn(message, process.stdout + process.stderr)

    def test_valid(self):
        self.check(result())

    def test_binary_unit_target(self):
        self.check(result().replace("src/lib.rs", "src/main.rs"), 1, message="unexpected target")

    def test_unknown_unit_target(self):
        self.check(result().replace("src/lib.rs", "src/other.rs"), 1, message="unexpected target")

    def test_library_requires_unittests(self):
        self.check(result().replace("unittests ", ""), 1, message="unexpected target")

    def test_integration_requires_test_header(self):
        self.check(result(target="test:demo").replace("Running tests/", "Running unittests tests/"), 1,
                   ["--results", "1", "--expect", "demo=test:demo"], "unexpected target")

    def test_integration_target(self):
        self.check(result(target="test:demo"), options=["--results", "1", "--expect", "demo=test:demo"])

    def test_should_panic(self):
        self.check(result().replace("first::works ... ok", "first::works - should panic ... ok"))

    def test_utf8_log(self):
        spec = importlib.util.spec_from_file_location("test_results", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        read_text = Path.read_text

        def read_log(path, *args, **kwargs):
            self.assertEqual(kwargs.get("encoding"), "utf-8")
            return read_text(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "results.log"
            path.write_text(result(tests=("first::café", "second::works")), encoding="utf-8", newline="\n")
            with patch.object(Path, "read_text", read_log), patch.object(sys, "argv", [
                    str(SCRIPT), str(path), "--results", "1", "--expect", "demo=lib",
                    "--require-prefix", "demo=lib=first::café"]):
                self.assertEqual(module.main(), 0)

    def test_zero(self):
        self.check(result(passed=0), 1, message="positive passed")

    def test_missing_family(self):
        self.check(result(tests=("first::works",)), 1, message="second::")

    def test_wrong_identity(self):
        self.check(result(binary="wrong"), 1, message="unexpected target")
        self.check(result(target="test:demo"), 1, message="unexpected target")

    def test_duplicate(self):
        self.check(result() + result(), 1, message="duplicate")

    def test_missing(self):
        self.check("", 1, message="missing")

    def test_failed(self):
        self.check(result().replace("ok. 2 passed; 0 failed", "FAILED. 1 passed; 1 failed"), 1,
                   message="positive passed")

    def test_failed_status(self):
        self.check(result().replace("result: ok.", "result: FAILED."), 1, message="positive passed")

    def test_failed_count(self):
        self.check(result().replace("0 failed", "1 failed"), 1, message="positive passed")

    def test_empty_inventory(self):
        self.check("", 1, ["--results", "0"], "invalid expected result inventory")

    def test_summary_without_header(self):
        self.check("test result:" + result().split("test result:", 1)[1], 1, message="without a target")

    def test_unfinished_target(self):
        self.check(result().split("test result:", 1)[0] + result(), 1, message="missing summary")

    def test_malformed(self):
        self.check(result().replace("2 passed", "many passed"), 1, message="malformed summary")

    def test_no_header(self):
        self.check(result().split("\n", 1)[1], 1, message="without a target")

    def test_header_without_summary(self):
        self.check(result().split("test result:", 1)[0], 1, message="missing summary")

    def test_summary_like_output(self):
        self.check(result().replace("test result:", "test output: test result:"), 1, message="missing summary")

    def test_color_windows(self):
        self.check("\x1b[32m" + result().replace("abcd1234)", "abcd1234.exe)").replace("/", "\\") + "\x1b[0m")

    def test_one_zero_of_two(self):
        options = ["--results", "2", "--expect", "demo=lib", "--expect", "integration=test:integration"]
        self.check(result() + result("integration", "test:integration", passed=0), 1, options, "positive passed")
        self.check(result() + result("integration", "test:integration"), options=options)

    def test_foreign_family(self):
        self.check(result(tests=("first::works",)) + result("integration", "test:integration"), 1,
                   ["--results", "2", "--expect", "demo=lib", "--expect", "integration=test:integration",
                    "--require-prefix", "demo=lib=second::"], "second::")

    def test_bad_inventory(self):
        for options in (["--results", "0"], ["--results", "2", "--expect", "demo=lib"],
                        ["--results", "1", "--expect", "demo=wrong"],
                        ["--results", "1", "--expect", "demo"],
                        ["--results", "1", "--expect", "=lib"],
                        ["--results", "1", "--expect", "demo=lib", "--require-prefix", "demo=lib"],
                        ["--results", "1", "--expect", "demo=lib", "--require-prefix", "demo=lib="],
                        ["--results", "2", "--expect", "demo=lib", "--expect", "demo=lib"],
                        ["--results", "1", "--expect", "demo=lib", "--require-prefix", "other=lib=x"]):
            with self.subTest(options=options):
                self.check(result(), 1, options, "invalid required prefix inventory" if "--require-prefix" in options
                           else "invalid expected result inventory")

    def test_workflow_read_encoding(self):
        read_text = Path.read_text

        def utf8_read(path, *, encoding=None):
            self.assertEqual(encoding, "utf-8")
            return read_text(path, encoding=encoding)

        with patch.object(Path, "read_text", utf8_read):
            self.test_workflow_guards()
            self.test_workflow_execution()

    def test_workflow_guards(self):
        expected = {"ci.yml": 11, "release-rehearsal.yml": 1}
        for filename, count in expected.items():
            source = (ROOT / ".github/workflows" / filename).read_text(encoding="utf-8")
            self.assertEqual(source.count("python3 .github/scripts/check-test-results.py "), count, filename)
            for block in source.split("      - "):
                if "python3 .github/scripts/check-test-results.py " in block:
                    self.assertIn("set -euo pipefail", block)
                    self.assertIn("2>&1 | tee ", block)
                    self.assertIn("--expect ", block)

    def test_workflow_execution(self):
        blocks = []
        for filename in ("ci.yml", "release-rehearsal.yml"):
            source = (ROOT / ".github/workflows" / filename).read_text(encoding="utf-8")
            for name, body in re.findall(r"^      - name: ([^\n]+)\n(.*?)(?=^      - |^  [a-z]|\Z)", source, re.M | re.S):
                if "python3 .github/scripts/check-test-results.py " not in body:
                    continue
                run = body.split("        run: |\n", 1)[1]
                lines = []
                for line in run.splitlines():
                    if line.strip() and not line.startswith("          "):
                        break
                    lines.append(line)
                blocks.append((name, textwrap.dedent("\n".join(lines))))
        self.assertEqual(len(blocks), 12)
        for name, block in blocks:
            command = next(line for line in block.splitlines() if line.startswith("python3 "))
            args = shlex.split(command)
            expected = [args[i + 1] for i, word in enumerate(args) if word == "--expect"]
            prefixes = [args[i + 1] for i, word in enumerate(args) if word == "--require-prefix"]
            logs = []
            for identity in expected:
                binary, target = identity.split("=")
                tests = tuple(value.split("=", 2)[2] + "passes" for value in prefixes if value.startswith(identity + "=")) or ("unfiltered_pass",)
                logs.append(result(binary, target, tests, len(tests)))
            variants = [("positive", "".join(logs), 0, 0),
                        ("zero", "".join(logs).replace(
                            logs[0], re.sub(r"\d+ passed;", "0 passed;", logs[0])), 0, 1),
                        ("missing", "", 0, 1),
                        ("failed command", "".join(logs), 42, 42),
                        ("timeout", "".join(logs), 0 if "timeout 600 " in block else 124, 124),
                        ("wrong target", re.sub(r"Running [^\n]+? \(", "Running tests/foreign.rs (",
                                                "".join(logs)), 0, 1),
                        ("malformed", "".join(logs).replace(" failed;", " failures;"), 0, 1)]
            if prefixes:
                prefix = prefixes[0].split("=", 2)[2]
                variants.append(("missing family", "".join(logs).replace(f"test {prefix}passes ... ok\n", ""), 0, 1))
            for mode, log, cargo_status, expected_status in variants:
                with self.subTest(step=name, mode=mode), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    scripts = root / ".github/scripts"
                    scripts.mkdir(parents=True)
                    shutil.copyfile(SCRIPT, scripts / SCRIPT.name)
                    binary = root / "bin"
                    binary.mkdir()
                    cargo = binary / "cargo"
                    cargo.write_text(f"#!{sys.executable}\nimport sys\nsys.stderr.write({log!r})\nsys.exit({cargo_status})\n", encoding="utf-8", newline="\n")
                    cargo.chmod(0o755)
                    timeout = binary / "timeout"
                    timeout.write_text(f"#!{sys.executable}\nimport subprocess,sys\n" +
                                       (f"sys.stderr.write({log!r})\nsys.exit(124)\n" if mode == "timeout" else
                                        "sys.exit(subprocess.run(sys.argv[2:]).returncode)\n"), encoding="utf-8", newline="\n")
                    timeout.chmod(0o755)
                    process = subprocess.run(["bash", "-c", block], cwd=root, capture_output=True, text=True, encoding="utf-8",
                                             env={**os.environ, "PATH": str(binary) + os.pathsep + os.environ["PATH"]})
                    self.assertEqual(process.returncode, expected_status, process.stdout + process.stderr)

    @staticmethod
    def windows_jobs():
        source = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        return {name: body for name, body in re.findall(r"^  (windows-[a-z]+):\n(.*?)(?=^  [a-z]|\Z)", source, re.M | re.S)
                if name != "windows-gates"}

    def test_windows_lane_inventory(self):
        """Each Windows job times its own commands after prebuilding their configuration."""
        lanes = {"windows-storage": (4, 8), "windows-libraries": (3, 4), "windows-console": (2, 9)}
        jobs = self.windows_jobs()
        self.assertEqual(set(jobs), set(lanes))
        owners = {}
        for lane, (build_count, timed_count) in lanes.items():
            builds, timed = [], []
            for line in jobs[lane].splitlines():
                line = line.strip()
                if line.startswith(("run: cargo test ", "cargo test ")) and line.endswith(" --no-run"):
                    builds.append(line.removeprefix("run: ").removesuffix(" --no-run"))
                elif line.startswith("timeout 600 cargo test "):
                    command = line.removeprefix("timeout 600 ").split(" 2>&1")[0]
                    # The configuration is the packages and features before the target and filter.
                    configuration = re.split(r" --lib| --test | --bin ", command)[0]
                    self.assertTrue(any(build.startswith(configuration) for build in builds),
                                    f"{lane}: {command} has no earlier prebuild in its job")
                    timed.append(command)
                    owners.setdefault(command, []).append(lane)
            self.assertEqual((len(builds), len(timed)), (build_count, timed_count), lane)
        self.assertEqual(len(owners), 21)
        self.assertTrue(all(len(lanes) == 1 for lanes in owners.values()), owners)

    def test_windows_grep_guards_stop_on_failure(self):
        """A timed run that prints a passing summary and then fails stops its grep-guarded step."""
        steps = []
        for body in self.windows_jobs().values():
            for name, step in re.findall(r"^      - name: ([^\n]+)\n(.*?)(?=^      - |\Z)", body, re.M | re.S):
                if "timeout 600 cargo test " in step and "check-test-results.py" not in step:
                    run = step.split("        run: |\n", 1)[1]
                    lines = []
                    for line in run.splitlines():
                        if line.strip() and not line.startswith("          "):
                            break
                        lines.append(line)
                    steps.append((name, textwrap.dedent("\n".join(lines))))
        self.assertEqual(len(steps), 7)
        log = "".join(f"test common::child_process::{family}::case{n} ... ok\n"
                      for family, count in (("windows_tests", 1), ("pseudo_console::tests", 3)) for n in range(count))
        log += "".join(f"test result: ok. {n} passed; 0 failed\n" for n in (1, 3, 4, 7, 9, 39))
        for name, block in steps:
            for status in (0, 7):
                with self.subTest(step=name, status=status), tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    binary = root / "bin"
                    binary.mkdir()
                    cargo = binary / "cargo"
                    cargo.write_text(f"#!{sys.executable}\nimport sys\nsys.stdout.write({log!r})\nsys.exit({status})\n", encoding="utf-8", newline="\n")
                    cargo.chmod(0o755)
                    timeout = binary / "timeout"
                    timeout.write_text(f"#!{sys.executable}\nimport subprocess,sys\n"
                                       "sys.exit(subprocess.run(sys.argv[2:]).returncode)\n", encoding="utf-8", newline="\n")
                    timeout.chmod(0o755)
                    process = subprocess.run(["bash", "-c", block], cwd=root, capture_output=True, text=True, encoding="utf-8",
                                             env={**os.environ, "PATH": str(binary) + os.pathsep + os.environ["PATH"]})
                    self.assertEqual(process.returncode, status, process.stdout + process.stderr)


# Each control names the TestResults test that must fail when the replacement weakens the checker.
MUTATIONS = {
    "library-header": ("test_library_requires_unittests",
                       'header[1] and source == "src/lib.rs"', 'source == "src/lib.rs"'),
    "duplicate": ("test_duplicate", "if current in seen:", "if False:"),
    "zero-passed": ("test_zero", " or int(summary[2]) <= 0", ""),
    "failed-count": ("test_failed_count", " or int(summary[3]) != 0", ""),
    "missing-family": ("test_missing_family", "not any(name.startswith(prefix) for name in tests)", "False"),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def require_valid_accepted(checker):
    process = run_checker(result())
    require((process.returncode, process.stdout) == (0, VALID_OUTPUT),
            f"{checker} does not accept the valid log: {process.stdout}{process.stderr}")


def run_mutations(mutations):
    """Run each control on a scratch checker. Return 1 at the first failed control, else 0."""
    original = SCRIPT.read_bytes()
    with tempfile.TemporaryDirectory() as temporary:
        scratch = Path(temporary) / SCRIPT.name
        scratch.write_bytes(original)
        with patch.dict(globals(), SCRIPT=scratch):
            try:
                require_valid_accepted("the original checker")
                for name, (test, old, new) in mutations.items():
                    count = original.count(old.encode())
                    require(count == 1, f"{name}: the anchor occurs {count} times, expected once")
                    scratch.write_bytes(original.replace(old.encode(), new.encode()))
                    require_valid_accepted(f"{name}: the mutant")
                    mutant = TestResults(test).run()
                    require(mutant.failures and not mutant.errors,
                            f"{name}: {test} has no assertion failure against the mutant")
                    scratch.write_bytes(original)
                    require(TestResults(test).run().wasSuccessful(),
                            f"{name}: {test} fails against the restored checker")
                    print(f"ok mutation {name}: red, restored behavior green")
            except ValueError as error:
                print(f"mutation controls: {error}", file=sys.stderr)
                return 1
    return 0


class MutationRunner(unittest.TestCase):
    def check_refused(self, mutation, message):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            self.assertEqual(run_mutations({"control": mutation}), 1)
        self.assertIn(message, errors.getvalue())

    def test_surviving_mutant(self):
        self.check_refused(("test_zero", " or int(summary[3]) != 0", ""), "no assertion failure against the mutant")

    def test_anchor_must_occur_once(self):
        self.check_refused(("test_zero", "absent anchor", ""), "the anchor occurs 0 times")
        self.check_refused(("test_zero", "seen", ""), "times, expected once")

    def test_broken_mutant(self):
        self.check_refused(("test_zero", "import argparse", "import absent_module"), "does not accept the valid log")

    def test_failed_restored_control(self):
        with patch.object(TestResults, "test_zero", lambda test: test.fail()):
            self.check_refused(MUTATIONS["zero-passed"], "fails against the restored checker")


if __name__ == "__main__":
    if sys.argv[1:] == ["--mutations"]:
        sys.exit(run_mutations(MUTATIONS))
    unittest.main()
