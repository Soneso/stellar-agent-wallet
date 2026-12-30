#!/usr/bin/env python3
"""Exercise release notices offline in a scratch checkout."""

import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = Path(".github/scripts/release/licenses.py")
LICENSES = runpy.run_path(str(ROOT / SCRIPT))
# Use one external crate beyond the required native and source notices.
EXTRA = "example 1.0.0"


class Licenses(unittest.TestCase):
    def test_policy(self):
        deny = tomllib.loads((ROOT / "deny.toml").read_text())
        config = tomllib.loads(LICENSES["CONFIG"].read_text())
        self.assertCountEqual(config["accepted"], deny["licenses"]["allow"])

        # Signing and verification repeat targets in their own matrices.
        release = (ROOT / ".github/workflows/release.yml").read_text()
        build = release.split("\n  build:\n", 1)[1].split("\n    steps:", 1)[0]
        targets = [line.split()[2] for line in build.splitlines() if line.lstrip().startswith("- target:")]
        self.assertCountEqual(config["targets"], targets)

    def test_pin(self):
        action = ROOT / ".github/actions/third-party-licenses/action.yml"
        self.assertIn(f"tool: cargo-about@{LICENSES['ABOUT_VERSION']}",
                      [line.strip() for line in action.read_text().splitlines()])

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.cwd = Path(scratch.name)
        self.repo = self.cwd / "checkout"
        release = self.repo / SCRIPT.parent
        release.mkdir(parents=True)
        for path in (ROOT / SCRIPT, LICENSES["CONFIG"], LICENSES["TEMPLATE"]):
            shutil.copy(path, release)
        for folder in (LICENSES["WEBAUTHN"], LICENSES["WASM"]):
            shutil.copytree(ROOT / folder, self.repo / folder)
        self.required = sorted(LICENSES["NATIVE"] | {LICENSES["OPTION_EXT"]})
        self.tree = self.required + [EXTRA]
        self.manual = "".join(f"Covers {name}\n" for name in sorted(LICENSES["NATIVE"]))
        self.group = f"\n@@license MIT local\n{EXTRA}\n@@text\nCopyright Example"
        self.version = LICENSES["ABOUT_VERSION"]
        # Keep installed tools out of the missing-program case.
        (self.cwd / "cat").symlink_to(shutil.which("cat"))
        for tool, body in {
            "cargo": 'test "$1" = tree && cat tree',
            "cargo-about": 'case "$1" in --version) cat version;; generate) cat notices;; *) exit 2;; esac',
        }.items():
            stub = self.cwd / tool
            stub.write_text(f"#!/bin/sh\n{body}\n")
            stub.chmod(0o755)

    def generate(self, error=None):
        (self.repo / "tree").write_text("".join(name.replace(" ", " v") + "\n" for name in self.tree))
        (self.repo / "version").write_text(f"cargo-about {self.version}")
        (self.repo / "notices").write_text(
            self.manual + "\n@@license MIT local\n" + "\n".join(self.required)
            + "\n@@text\nRequired text" + self.group)
        output = Path("outside/notices")
        result = subprocess.run(
            [sys.executable, self.repo / SCRIPT, output], cwd=self.cwd, capture_output=True, text=True,
            env={**os.environ, "PATH": str(self.cwd)},
        )
        self.assertEqual(result.returncode, 1 if error else 0, result.stderr)
        if error:
            self.assertIn(error, result.stderr)
            self.assertNotIn("Traceback", result.stderr)
            self.assertEqual(len(result.stderr.splitlines()), 1, result.stderr)
            self.assertFalse((self.cwd / output).exists())
        else:
            return (self.cwd / output).read_text()

    def test_relative_output(self):
        self.assertIn(f"MIT\n{EXTRA}\n\nCopyright Example", self.generate())

    def test_missing_text(self):
        self.group = self.group.replace("local", "canonical")
        self.generate(f"Add MIT notices for ['{EXTRA}'] in about.hbs with a 'Covers <name> <version>' line")

    def test_empty_text(self):
        self.group = self.group.replace("Copyright Example", " ")
        self.generate(f"empty MIT text from cargo-about for ['{EXTRA}']")

    def test_omitted(self):
        self.group = ""
        self.generate(f"missing crates ['{EXTRA}']")

    def test_stale(self):
        self.manual += "Covers gone 1.0.0\n"
        self.generate("stale notices from about.hbs for ['gone 1.0.0']")

    def test_vendor(self):
        for kind in ("WEBAUTHN", "WASM"):
            with self.subTest(kind=kind):
                path = LICENSES[kind] / next(iter(LICENSES[kind + "_DIGESTS"]))
                (self.repo / path).write_bytes(b"changed")
                try:
                    self.generate(f"{path}: check the license of the new file, correct its notice in about.hbs, "
                                  "then replace the digest in licenses.py")
                finally:
                    shutil.copy(ROOT / path, self.repo / path)

    def test_unlisted_vendor_file(self):
        path = LICENSES["WEBAUTHN"] / "nested/new.js"
        (self.repo / path).parent.mkdir()
        (self.repo / path).write_text("new vendor code")
        self.generate(str(path))

    def test_pinned_version(self):
        native = sorted(LICENSES["NATIVE"])[0]
        option = LICENSES["OPTION_EXT"]
        for pin, old, advice in (
            ("NATIVE", native, f"notices for ['{native}'] and update each 'Covers <name> <version>' line"),
            ("OPTION_EXT", option, f"source link for {option}"),
        ):
            with self.subTest(pin=pin):
                self.tree = self.required + [EXTRA]
                self.tree[self.tree.index(old)] = old.split()[0] + " 99.0.0"
                self.generate(f"{advice} in about.hbs, then update {pin} in licenses.py")

    def test_missing_native_notice(self):
        old = sorted(LICENSES["NATIVE"])[0]
        self.manual = self.manual.replace(f"Covers {old}\n", "")
        self.generate(f"Check the native notices for ['{old}'] in about.hbs and add or correct "
                      "the 'Covers <name> <version>' line")

    def test_failed_cargo(self):
        (self.cwd / "cargo").write_text("#!/bin/sh\nexit 1\n")
        self.generate("cargo failed with status 1")

    def test_missing_cargo_about(self):
        (self.cwd / "cargo-about").unlink()
        self.generate("cargo-about")

    def test_about_version(self):
        self.version = "0.0.1"
        self.generate(f"Install cargo-about {LICENSES['ABOUT_VERSION']}, found 'cargo-about {self.version}'")

    def test_apache(self):
        self.group = f"\n@@license Apache-2.0 canonical\n{EXTRA}\n@@text\nApache text"
        self.assertIn(f"Apache-2.0\n{EXTRA}\n\nApache text", self.generate())


if __name__ == "__main__":
    unittest.main()
