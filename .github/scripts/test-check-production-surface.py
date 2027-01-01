#!/usr/bin/env python3
"""Exercise artifact selection and metadata consumers with local PATH tools."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).with_name("check-production-surface.py")
PACKAGES = ("stellar-agent-core", "stellar-agent-smart-account")


class ProductionSurface(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="production surface ")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name).resolve()
        scripts = self.root / ".github/scripts"
        scripts.mkdir(parents=True)
        self.script = scripts / SCRIPT.name
        shutil.copyfile(SCRIPT, self.script)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.records = []
        for package in PACKAGES:
            crate = package.replace("-", "_")
            directory = self.root / "crates" / package
            directory.mkdir(parents=True)
            manifest = directory / "Cargo.toml"
            manifest.write_text("", encoding="utf-8", newline="\n")
            artifact = self.root / "target/debug/deps" / f"lib{crate}-123.rlib"
            artifact.parent.mkdir(parents=True, exist_ok=True)
            artifact.touch()
            self.records.append({
                "reason": "compiler-artifact", "package_id": directory.as_uri().replace("file:", "path+file:") + "#0.1.0",
                "manifest_path": str(manifest),
                "target": {"name": crate, "kind": ["lib"]},
                "profile": {"test": False}, "features": [],
                "filenames": [str(artifact)], "fresh": False,
            })
        self.cargo_status = 0
        self.compiler = "normal"

    def run_gate(self, inherited=None, malformed=False):
        (self.root / "records.jsonl").write_text(
            "broken json\n" if malformed else "\n".join(map(json.dumps, self.records)) + "\n",
            encoding="utf-8", newline="\n")
        cargo = self.bin / "cargo"
        cargo.write_text(f'''#!{sys.executable}
import json, os, pathlib, sys
root = pathlib.Path(__file__).parent.parent
(root / "cargo-call.json").write_text(json.dumps([sys.argv[1:], os.environ.get("CARGO_PROFILE_DEV_DEBUG")]))
print((root / "records.jsonl").read_text())
sys.exit({self.cargo_status})
''', encoding="utf-8", newline="\n")
        rustc = self.bin / "rustc"
        rustc.write_text(f'''#!{sys.executable}
import json, pathlib, sys
root = pathlib.Path(__file__).parent.parent
source = next(pathlib.Path(a) for a in sys.argv[1:] if a.endswith(".rs"))
with (root / "rustc-calls.jsonl").open("a") as out:
    out.write(json.dumps(sys.argv[1:]) + "\\n")
mode = {self.compiler!r}
verifier = "const _: ()" in source.read_text()
if mode == "writer-success" or (verifier and mode not in ("verifier-error", "fixture")):
    sys.exit(0)
code = "E0080" if verifier else "E0432"
message = "test verifier fixture is present" if verifier else "unresolved import `stellar_agent_core::policy::pin::write_for_test`"
if mode == "wrong-code": code = "E0463"
if mode == "wrong-import": message = "unresolved import `other::write_for_test`"
if mode == "wrong-span": source = source.with_name("other.rs")
diagnostic = {{"level": "error", "code": {{"code": code}}, "message": message,
    "spans": [{{"file_name": str(source), "line_start": 1, "line_end": 1, "is_primary": True,
                "byte_start": 4, "byte_end": 51}}]}}
if mode in ("line_start", "line_end", "byte_start", "byte_end", "is_primary"):
    diagnostic["spans"][0][mode] = 0
if mode == "malformed-diagnostic":
    print("not JSON", file=sys.stderr)
else:
    print(json.dumps(diagnostic), file=sys.stderr)
if mode == "extra-error":
    print(json.dumps({{"level": "error", "code": {{"code": "E0463"}}, "message": "missing dependency", "spans": []}}), file=sys.stderr)
sys.exit(1)
''', encoding="utf-8", newline="\n")
        cargo.chmod(0o755)
        rustc.chmod(0o755)
        env = {**os.environ, "PATH": str(self.bin) + os.pathsep + os.environ["PATH"],
               "PYTHONIOENCODING": "utf-8"}
        env.pop("CARGO_PROFILE_DEV_DEBUG", None)
        if inherited is not None:
            env["CARGO_PROFILE_DEV_DEBUG"] = inherited
        return subprocess.run([sys.executable, str(self.script)], cwd=self.root, env=env,
                              capture_output=True, text=True, encoding="utf-8")

    def refused(self, fragment, **kwargs):
        result = self.run_gate(**kwargs)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertTrue(result.stderr.startswith("production surface:"), result.stderr)
        self.assertIn(fragment, result.stdout + result.stderr)

    def test_build_and_consumers(self):
        for inherited in (None, "2"):
            with self.subTest(inherited=inherited):
                result = self.run_gate(inherited)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                argv, debug = json.loads((self.root / "cargo-call.json").read_text(encoding="utf-8"))
                self.assertEqual(debug, "0")
                self.assertEqual(argv, ["build", "--locked", "--no-default-features", "--lib",
                                       "-p", PACKAGES[0], "-p", PACKAGES[1], "--message-format=json"])
                calls = [json.loads(line) for line in (self.root / "rustc-calls.jsonl").read_text(encoding="utf-8").splitlines()]
                self.assertIn("--crate-type=lib", calls[-2])
                for call in calls[-2:]:
                    self.assertIn("--emit=metadata", call)
                    self.assertIn("--edition=2024", call)
                    self.assertIn("--error-format=json", call)
                    self.assertIn("dependency=" + str(self.root / "target/debug/deps"), call)
                for call, package in zip(calls[-2:], reversed(PACKAGES)):
                    crate = package.replace("-", "_")
                    self.assertEqual(call[call.index("--extern") + 1],
                                     f"{crate}={self.root}/target/debug/deps/lib{crate}-123.rlib")

    def test_warm_records(self):
        for record in self.records:
            record["fresh"] = True
        self.assertEqual(self.run_gate().returncode, 0)

    def test_symlinked_target(self):
        target = self.root / "target"
        actual = self.root / "build-artifacts"
        target.rename(actual)
        target.symlink_to(actual, target_is_directory=True)
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_scratch_cleanup_success(self):
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(list((self.root / "target/tmp/production-surface").iterdir()), [])

    def test_scratch_location(self):
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = [json.loads(line) for line in (self.root / "rustc-calls.jsonl").read_text(encoding="utf-8").splitlines()]
        for call in calls:
            source = Path(call[-1])
            self.assertEqual(source.parent.parent, self.root / "target/tmp/production-surface")

    def test_scratch_cleanup_failure(self):
        self.compiler = "verifier-error"
        self.refused("verifier consumer failed")
        self.assertEqual(list((self.root / "target/tmp/production-surface").iterdir()), [])

    def test_build_failure(self):
        self.cargo_status = 2
        self.refused("library build failed")

    def test_scratch_directory_error(self):
        parent = self.root / "target/tmp"
        parent.mkdir()
        (parent / "production-surface").write_text("blocked directory", encoding="utf-8", newline="\n")
        self.refused("File exists")

    def test_dependency_directories(self):
        dependency = self.root / "other-dependencies/libdependency.rlib"
        self.records.append({"reason": "compiler-artifact", "target": {"name": "dependency"},
                             "filenames": [str(dependency)]})
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for line in (self.root / "rustc-calls.jsonl").read_text(encoding="utf-8").splitlines():
            self.assertIn("dependency=" + str(dependency.parent), json.loads(line))

    def test_malformed_records(self):
        self.refused("artifact records", malformed=True)

    def test_malformed_filenames(self):
        for value in ("file.rlib", [None]):
            with self.subTest(value=value):
                self.records[0]["filenames"] = value
                self.refused("filenames must be arrays of strings")

    def test_each_artifact(self):
        original = json.dumps(self.records)
        for index, package in enumerate(PACKAGES):
            for defect in ("missing", "ambiguous", "helpers", "test", "foreign", "wrong", "absent",
                           "features-type", "feature-entry", "target-kind", "manifest", "scheme", "authority",
                           "missing-file", "multiple-files", "foreign-path"):
                with self.subTest(package=package, defect=defect):
                    self.records = json.loads(original)
                    record = self.records[index]
                    if defect == "missing":
                        self.records.pop(index)
                    elif defect == "ambiguous":
                        self.records.append(record.copy())
                    elif defect == "helpers":
                        record["features"] = ["test-helpers"]
                    elif defect == "test":
                        record["profile"]["test"] = True
                    elif defect == "foreign":
                        record["package_id"] = "registry+https://example.invalid#index#0.1.0"
                    elif defect == "scheme":
                        record["package_id"] = record["package_id"].replace("path+file:", "https:")
                    elif defect == "authority":
                        record["package_id"] = record["package_id"].replace(":///", "://foreign/")
                    elif defect == "foreign-path":
                        record["package_id"] = self.root.as_uri().replace("file:", "path+file:") + "#0.1.0"
                    elif defect == "wrong":
                        wrong = self.root / "libother.rlib"
                        wrong.touch()
                        record["filenames"] = [str(wrong)]
                    elif defect == "missing-file":
                        record["filenames"] = [str(self.root / f"lib{package.replace('-', '_')}.rlib")]
                    elif defect == "multiple-files":
                        record["filenames"] *= 2
                    elif defect == "features-type":
                        record["features"] = ""
                    elif defect == "feature-entry":
                        record["features"] = [None]
                    elif defect == "target-kind":
                        record["target"]["kind"] = ["test"]
                    elif defect == "manifest":
                        record["manifest_path"] = str(self.root / "Cargo.toml")
                    else:
                        record["filenames"] = []
                    self.refused(package)

    def test_writer_success(self):
        self.compiler = "writer-success"
        self.refused("writer import compiled")

    def test_writer_diagnostic(self):
        for mode in ("wrong-code", "wrong-import", "wrong-span", "extra-error", "line_start", "line_end",
                     "byte_start", "byte_end", "is_primary", "malformed-diagnostic"):
            with self.subTest(mode=mode):
                self.compiler = mode
                self.refused("exact writer import")

    def test_verifier_failure(self):
        for mode in ("verifier-error", "fixture"):
            with self.subTest(mode=mode):
                self.compiler = mode
                self.refused("verifier consumer failed")


class SymlinkedTemporaryDirectory(unittest.TestCase):
    def test_scratch_location(self):
        with tempfile.TemporaryDirectory() as temporary:
            alias = Path(temporary) / "alias"
            alias.symlink_to(temporary, target_is_directory=True)
            with patch.object(tempfile, "tempdir", str(alias)):
                result = unittest.TestResult()
                ProductionSurface("test_scratch_location").run(result)
            self.assertTrue(result.wasSuccessful(), result.errors + result.failures)


if __name__ == "__main__":
    unittest.main()
