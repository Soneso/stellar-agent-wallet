#!/usr/bin/env python3
"""Check bounded package attempts with local tools and workflow text."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / ".github/scripts/install-packages.sh"


class PackageInstallation(unittest.TestCase):
    def run_helper(self, failures=(), packages=("libudev-dev", "pkg-config")):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "failures.json").write_text(json.dumps(failures), encoding="utf-8", newline="\n")
            for name in ("sudo", "timeout", "apt-get", "sleep"):
                tool = root / name
                tool.write_text(f'''#!{sys.executable}
import json, os, pathlib, subprocess, sys
root = pathlib.Path(__file__).parent
name = pathlib.Path(__file__).name
with (root / "calls.jsonl").open("a") as out:
    out.write(json.dumps([name, *sys.argv[1:]]) + "\\n")
failures = json.loads((root / "failures.json").read_text())
if failures and failures[0][0] == name:
    _, status = failures.pop(0)
    (root / "failures.json").write_text(json.dumps(failures))
    if status: sys.exit(status)
if name == "sudo":
    sys.exit(subprocess.run(sys.argv[1:]).returncode)
if name == "timeout":
    sys.exit(subprocess.run(sys.argv[4:]).returncode)
''', encoding="utf-8", newline="\n")
                tool.chmod(0o755)
            result = subprocess.run(["bash", str(SCRIPT), *packages], capture_output=True, text=True, encoding="utf-8",
                                    env={**os.environ, "PATH": str(root) + os.pathsep + os.environ["PATH"]})
            log = root / "calls.jsonl"
            calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
        return result, calls

    def test_success_and_privilege(self):
        result, calls = self.run_helper()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([call[0] for call in calls], ["sudo", "timeout", "apt-get", "apt-get"])
        self.assertEqual(calls[0][1:5], ["timeout", "--signal=TERM", "--kill-after=5s", "120s"])
        self.assertEqual(calls[1][4:8], ["bash", "-euo", "pipefail", "-c"])
        options = ["apt-get", "-o", "Acquire::Retries=3", "-o", "Acquire::http::Timeout=30",
                   "-o", "Acquire::https::Timeout=30"]
        self.assertEqual(calls[2], options + ["update"])
        self.assertEqual(calls[3], options + ["install", "-y", "libudev-dev", "pkg-config"])

    def test_update_failure(self):
        result, calls = self.run_helper([("apt-get", 31), ("apt-get", 32)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([call[-1] for call in calls if call[0] == "apt-get"], ["update", "update"])
        self.assertIn("package mirror wait", result.stderr)
        self.assertIn("2", result.stderr)
        self.assertIn("32", result.stderr)

    def test_install_failure(self):
        result, calls = self.run_helper([("apt-get", 0), ("apt-get", 41), ("apt-get", 0), ("apt-get", 42)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len([call for call in calls if call[0] == "apt-get"]), 4)
        self.assertIn("42", result.stderr)

    def test_timeout_exhaustion(self):
        result, calls = self.run_helper([("timeout", 124), ("timeout", 137)])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([call[0] for call in calls], ["sudo", "timeout", "sleep", "sudo", "timeout"])
        self.assertEqual(calls[2], ["sleep", "5"])
        self.assertIn("137", result.stderr)

    def test_retry_success(self):
        result, calls = self.run_helper([("timeout", 124)])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([call[0] for call in calls], ["sudo", "timeout", "sleep", "sudo", "timeout", "apt-get", "apt-get"])

    def test_missing_arguments(self):
        result, calls = self.run_helper(packages=())
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage", result.stderr.lower())
        self.assertEqual(calls, [])

    def test_merged_arguments(self):
        packages = ("libudev-dev", "pkg-config", "libnss3-tools", "gnome-keyring", "dbus")
        result, calls = self.run_helper(packages=packages)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls[-1][-5:], list(packages))

    def test_workflow_bounds(self):
        expected = {"ci.yml": 12, "coverage.yml": 2, "release.yml": 1,
                    "release-rehearsal.yml": 2, "publish.yml": 2, "testnet.yml": 8}
        for filename, count in expected.items():
            with self.subTest(workflow=filename):
                source = (ROOT / ".github/workflows" / filename).read_text(encoding="utf-8")
                lines = [line for line in source.splitlines() if not line.lstrip().startswith("#")]
                self.assertFalse(any("apt-get" in line for line in lines), filename)
                calls = [(index, line) for index, line in enumerate(lines) if "run: bash " in line and "install-packages.sh" in line]
                self.assertEqual(len(calls), count, filename)
                for index, line in calls:
                    start = max(i for i in range(index) if lines[i].startswith("      - "))
                    self.assertIn("        timeout-minutes: 5", lines[start:index])
                    helper = ('"$GITHUB_WORKSPACE/wf/.github/scripts/install-packages.sh"'
                              if filename == "publish.yml" else ".github/scripts/install-packages.sh")
                    job = next(candidate.strip()[:-1] for candidate in reversed(lines[:index])
                               if re.fullmatch(r"  [A-Za-z0-9_-]+:", candidate))
                    if filename == "ci.yml" and job == "deploy-scripts":
                        self.assertEqual(line, "        run: bash .github/scripts/install-packages.sh acl")
                    elif filename != "testnet.yml":
                        self.assertTrue(line.startswith(f"        run: bash {helper} libudev-dev pkg-config"), line)
                if filename == "testnet.yml":
                    calls_by_job = {}
                    for index, line in calls:
                        job = next(candidate.strip()[:-1] for candidate in reversed(lines[:index])
                                   if re.fullmatch(r"  [A-Za-z0-9_-]+:", candidate))
                        calls_by_job.setdefault(job, []).append(line)
                    build_call = "        run: bash .github/scripts/install-packages.sh libudev-dev pkg-config"
                    acceptance_call = build_call + " libnss3-tools gnome-keyring dbus"
                    self.assertEqual(calls_by_job, {
                        "acceptance-1": [acceptance_call],
                        "acceptance-2": [acceptance_call],
                        "provider-build": [build_call],
                        "oracle-build": [build_call],
                        "platform-build": [build_call],
                        "platform-execution": ["        run: bash .github/scripts/install-packages.sh gnome-keyring dbus"],
                        "browser-build": [build_call],
                        "browser-execution": ["        run: bash .github/scripts/install-packages.sh libnss3-tools gnome-keyring dbus"],
                    })
                if filename == "ci.yml":
                    self.assertEqual(sum(line.endswith("libudev-dev pkg-config gnome-keyring dbus") for _, line in calls), 1)


if __name__ == "__main__":
    unittest.main()
