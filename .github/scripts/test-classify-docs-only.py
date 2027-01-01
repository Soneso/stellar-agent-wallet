#!/usr/bin/env python3
"""Run classify-docs-only.py against scratch Git histories and check each result."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import importlib.util
from unittest.mock import patch
import io
from contextlib import redirect_stdout, redirect_stderr

SCRIPT = Path(__file__).with_name("classify-docs-only.py")
BASE_FILES = {
    "README.md": "readme\n",
    "Cargo.toml": "[workspace]\n",
    "docs/guide.md": "guide\n",
    "changelog.d/README.md": "fragments\n",
    "skills/stellar-agent-wallet/references/trading.md": "reference\n",
    "skills/stellar-agent-wallet.zip": "archive\n",
    "crates/core/src/lib.rs": "pub fn f() {}\n",
    ".github/workflows/ci.yml": "name: CI\n",
    ".github/scripts/tool.py": "tool\n",
}
# label, base ref, files written in the head commit, renames (old, new), expected output.
CASES = [
    ("maintainer script", "next", {".github/scripts/check-consolidation.py": "edit\n"}, [], "false"),
    ("consolidation donors", "next", {".github/scripts/consolidation-donors.toml": "edit\n"}, [], "false"),
    ("non-markdown fragment", "next", {"changelog.d/data.txt": "edit\n"}, [], "false"),
    ("Cargo.lock", "next", {"Cargo.lock": "edit\n"}, [], "false"),
    ("unknown path", "next", {"unknown.txt": "edit\n"}, [], "false"),
    ("source deletion", "next", {"crates/core/src/lib.rs": None, "docs/new.md": "new\n"}, [], "false"),
    ("mixed docs and script", "next",
     {"docs/guide.md": "edit\n", ".github/scripts/tool.py": "edit\n"}, [], "false"),
    ("script renamed into source", "next", {},
     [(".github/scripts/tool.py", "crates/core/src/guide.rs")], "false"),
    *((f"Rust input {name}", "next", {f".github/scripts/{name}": "edit\n"}, [], "false")
      for name in ("check-proof-matrix.py", "proof-matrix.toml", "rebuild-vendored-wasm.sh",
                   "classify-docs-only.py", "changed_paths.py", "docs_paths.py", "ci-result.py")),
    ("docs only", "next", {"docs/guide.md": "edit\n", "docs/new.md": "new\n"}, [], "true"),
    ("root README.md only", "next", {"README.md": "edit\n"}, [], "true"),
    ("PR template only", "next", {".github/PULL_REQUEST_TEMPLATE.md": "edit\n"}, [], "true"),
    ("PR template and doc", "next",
     {".github/PULL_REQUEST_TEMPLATE.md": "edit\n", "CONTRIBUTING.md": "edit\n"}, [], "true"),
    ("issue template", "next", {".github/ISSUE_TEMPLATE/x.md": "edit\n"}, [], "false"),
    ("lowercase PR template", "next", {".github/pull_request_template.md": "edit\n"}, [], "false"),
    ("PR template directory", "next", {".github/PULL_REQUEST_TEMPLATE/x.md": "edit\n"}, [], "false"),
    ("other workflow", "next", {".github/workflows/x.yml": "name: x\n"}, [], "false"),
    ("changelog.d only", "next", {"changelog.d/topic.changed.md": "- Entry.\n"}, [], "true"),
    ("skill reference only", "next",
     {"skills/stellar-agent-wallet/references/trading.md": "edit\n"}, [], "true"),
    ("one .rs file", "next", {"docs/new.md": "new\n", "crates/core/src/lib.rs": "pub fn g() {}\n"}, [],
     "false"),
    ("workflow file", "next", {".github/workflows/ci.yml": "name: CI2\n"}, [], "false"),
    ("skill archive", "next", {"skills/stellar-agent-wallet.zip": "archive2\n"}, [], "false"),
    ("Cargo.toml", "next", {"Cargo.toml": "[workspace]\nmembers = []\n"}, [], "false"),
    ("empty list", "next", {}, [], "false"),
    ("base of main", "main", {"docs/new.md": "new\n"}, [], "false"),
    ("source renamed into docs", "next", {}, [("crates/core/src/lib.rs", "docs/lib.md")], "false"),
    ("docs renamed into source", "next", {}, [("README.md", "crates/core/src/guide.rs")], "false"),
    ("nested changelog.d path", "next", {"changelog.d/sub/entry.md": "- Entry.\n"}, [], "false"),
    ("skills overview", "next", {"skills/README.md": "edit\n"}, [], "true"),
    ("maintainer skill", "next", {".agents/skills/maintaining/SKILL.md": "new\n"}, [], "true"),
    ("other agent file", "next", {".agents/notes.md": "new\n"}, [], "false"),
]


def git(root, *args):
    env = dict(os.environ, GIT_AUTHOR_NAME="Fixture", GIT_COMMITTER_NAME="Fixture",
               GIT_AUTHOR_EMAIL="fixture", GIT_COMMITTER_EMAIL="fixture",
               GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    return subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True, text=True, encoding="utf-8",
                          env=env).stdout.strip()


def write(root, files):
    for relative, body in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if body is None:
            path.unlink()
        else:
            path.write_text(body, encoding="utf-8", newline="\n")


def classify(root, environ):
    env = {key: value for key, value in os.environ.items()
           if key not in ("EVENT_NAME", "BASE_REF", "BASE_SHA", "HEAD_SHA", "REF",
                          "BEFORE_SHA", "AFTER_SHA", "FORCED")}
    env.update(environ)
    env["PYTHONIOENCODING"] = "utf-8"
    result = subprocess.run([sys.executable, str(SCRIPT.resolve())], cwd=root, capture_output=True, text=True, encoding="utf-8",
                            env=env, check=False)
    return result.returncode, result.stdout


def push_checks(base, head, code_head, rename_head):
    push = {"EVENT_NAME": "push", "REF": "refs/heads/next", "BEFORE_SHA": base,
            "AFTER_SHA": head, "FORCED": "false"}
    checks = [("docs-only push into next", push, "true")]
    for label, edits in [
        ("code push", {"AFTER_SHA": code_head}),
        ("docs push into main", {"REF": "refs/heads/main"}),
        ("empty push", {"AFTER_SHA": base}),
        ("missing before", {"BEFORE_SHA": ""}),
        ("zero before", {"BEFORE_SHA": "0" * 40}),
        ("malformed before", {"BEFORE_SHA": "HEAD"}),
        ("short SHAs in docs push", {"BEFORE_SHA": base[:12], "AFTER_SHA": head[:12]}),
        ("absent before", {"BEFORE_SHA": "e" * 40}),
        ("zero after", {"AFTER_SHA": "0" * 40}),
        ("missing after", {"AFTER_SHA": ""}),
        ("malformed after", {"AFTER_SHA": "HEAD"}),
        ("forced push", {"FORCED": "true"}),
        ("empty FORCED", {"FORCED": ""}),
        ("malformed FORCED", {"FORCED": "False"}),
        ("push to another ref", {"REF": "refs/tags/next"}),
        ("push rename docs to code", {"AFTER_SHA": rename_head}),
    ]:
        checks.append((label, dict(push, **edits), "false"))
    checks.append(("unset FORCED", {key: value for key, value in push.items() if key != "FORCED"}, "false"))
    return checks


def main():
    selected = sys.argv[2] if len(sys.argv) == 3 and sys.argv[1] == "--case" else None
    unit_cases = ("unexpected exception", "one shared collection", "mixed reason", "unreadable diff",
                  "protected inputs")
    if selected is None or selected in unit_cases:
        spec = importlib.util.spec_from_file_location("classifier", SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        if selected in (None, "protected inputs"):
            for name in ("classify-self-tests.py", "install-packages.sh",
                         "check-production-surface.py", "check-test-results.py"):
                path = f".github/scripts/{name}"
                for paths in ([path], [path, "docs/guide.md"]):
                    with patch.object(module, "collect", return_value=(paths, "fixture")):
                        assert module.classify({})[:2] == (False, True), paths
                print(f"ok   protected {name}")
            for paths, expected in (([".github/scripts/tool.py"], (False, False)),
                                    (["src/guide.md"], (False, True)),
                                    (["docs/code.rs"], (False, True)),
                                    (["docs/../code.md"], (False, True))):
                with patch.object(module, "collect", return_value=(paths, "fixture")):
                    assert module.classify({})[:2] == expected, paths
        if selected in (None, "unexpected exception"):
            output, error = io.StringIO(), io.StringIO()
            with patch.object(module, "collect", side_effect=RuntimeError("broken diff")), \
                    redirect_stdout(output), redirect_stderr(error):
                assert module.main() == 0
            assert output.getvalue() == "docs_only=false\nrust_inputs=true\n", output.getvalue()
            assert "unexpected error: broken diff" in error.getvalue(), error.getvalue()
        if selected in (None, "one shared collection"):
            with patch.object(module, "collect", return_value=(["docs/a.md"], "ok")) as collect:
                assert module.classify({}) == (True, False, "all 1 changed files are documentation")
                collect.assert_called_once_with({})
        if selected in (None, "mixed reason"):
            with patch.object(module, "collect", return_value=(["docs/a.md", ".github/scripts/tool.py"], "ok")):
                assert module.classify({}) == (
                    False, False, "1 of 2 changed files are not documentation, first .github/scripts/tool.py")
        if selected in (None, "unreadable diff"):
            with patch.object(module, "collect", return_value=(None, "git diff failed")):
                assert module.classify({}) == (False, True, "git diff failed")
        if selected:
            return 0
    scratch = Path(os.environ.get("TMPDIR") or SCRIPT.resolve().parents[2] / "target" / "tmp")
    scratch.mkdir(parents=True, exist_ok=True)
    failures = []
    with tempfile.TemporaryDirectory(prefix="classify-docs-only-", dir=scratch) as tmp:
        root = Path(tmp)
        git(root, "init", "--quiet", "--initial-branch=next")
        write(root, BASE_FILES)
        git(root, "add", "--all")
        git(root, "commit", "--quiet", "-m", "base")
        base = git(root, "rev-parse", "HEAD")
        checks = []
        for label, base_ref, files, renames, expected in CASES:
            git(root, "checkout", "--quiet", "--detach", base)
            write(root, files)
            for old, new in renames:
                git(root, "mv", old, new)
            git(root, "add", "--all")
            git(root, "commit", "--quiet", "--allow-empty", "-m", label)
            head = git(root, "rev-parse", "HEAD")
            environ = {"EVENT_NAME": "pull_request", "BASE_REF": base_ref, "BASE_SHA": base, "HEAD_SHA": head}
            checks.append((label, environ, expected))
        by_label = {label: env["HEAD_SHA"] for label, env, _ in checks}
        head = by_label["docs only"]
        checks.extend(push_checks(base, head, by_label["one .rs file"], by_label["docs renamed into source"]))
        checks.append(("maintainer push", {
            "EVENT_NAME": "push", "REF": "refs/heads/next", "BEFORE_SHA": base,
            "AFTER_SHA": by_label["maintainer script"], "FORCED": "false"}, "false"))
        checks += [
            ("push event", {"EVENT_NAME": "push", "BASE_REF": "", "BASE_SHA": base, "HEAD_SHA": head}, "false"),
            ("unknown event", {}, "false"),
            ("schedule", {"EVENT_NAME": "schedule", "BASE_REF": "next", "BASE_SHA": base,
                          "HEAD_SHA": head, "REF": "refs/heads/next", "BEFORE_SHA": base,
                          "AFTER_SHA": head, "FORCED": "false"}, "false"),
            # ci.yml passes a dispatch empty pull request and push fields; any ref runs the full suite.
            *((f"workflow dispatch on {ref}", {"EVENT_NAME": "workflow_dispatch", "BASE_REF": "", "BASE_SHA": "",
                                               "HEAD_SHA": "", "REF": ref, "BEFORE_SHA": "", "AFTER_SHA": "",
                                               "FORCED": ""}, "false")
              for ref in ("refs/heads/main", "refs/tags/v1.2.3", "refs/heads/next")),
            ("git error on an absent commit", {"EVENT_NAME": "pull_request", "BASE_REF": "next",
                                               "BASE_SHA": "0" * 40, "HEAD_SHA": head}, "false"),
            ("malformed head", {"EVENT_NAME": "pull_request", "BASE_REF": "next",
                                "BASE_SHA": base, "HEAD_SHA": "HEAD"}, "false"),
        ]
        if selected:
            checks = [check for check in checks if check[0] == selected]
            assert len(checks) == 1, f"unknown case: {selected}"
        for label, environ, expected in checks:
            rc, output = classify(root, environ)
            no_rust = expected == "true" or label in {
                "maintainer script", "maintainer push", "consolidation donors", "non-markdown fragment",
                "nested changelog.d path", "mixed docs and script"}
            rust_inputs = "false" if no_rust else "true"
            wanted = f"docs_only={expected}\nrust_inputs={rust_inputs}\n"
            if rc != 0 or output != wanted:
                failures.append(f"{label}: exit {rc}, output {output!r}, expected {wanted!r}")
            else:
                print(f"ok   {label}: docs_only={expected}")
    for failure in failures:
        print(f"FAIL {failure}", file=sys.stderr)
    if failures:
        return 1
    print("docs-only classifier tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
