#!/usr/bin/env python3
"""Classify documentation and Rust inputs from one next-branch diff.

The script reads the event from the environment: EVENT_NAME, BASE_REF,
BASE_SHA, HEAD_SHA, REF, BEFORE_SHA, AFTER_SHA, and FORCED. Pull requests use
the merge-base diff; pushes compare BEFORE_SHA to AFTER_SHA directly.
It runs ``git diff --name-only --no-renames`` and prints ``docs_only`` and
``rust_inputs`` as true or false for ``$GITHUB_OUTPUT``.

A documentation path is one of:

- ``docs/**/*.md``
- ``*.md`` at the repository root
- ``changelog.d/*.md``
- ``skills/stellar-agent-wallet/**/*.md``
- exactly ``.github/PULL_REQUEST_TEMPLATE.md``

The documentation result is true only for a pull request or unforced push into next
whose changed files are all documentation paths. Every other case prints
false: another event or base, a missing or malformed commit, a git error, an
empty file list, and any other path. ``--no-renames`` lists both sides of a
rename, so moving a source file under ``docs/`` counts as a source change.

Rust inputs are absent only when every path is documentation, under
``changelog.d/``, or under ``.github/scripts/`` outside RUST_INPUT_SCRIPTS.
Every uncertain diff requires Rust jobs, including an empty diff.
"""

import os
import sys

from changed_paths import collect
from docs_paths import is_docs_only_path

# These scripts and data must retain the jobs that consume or classify them.
RUST_INPUT_SCRIPTS = {
    ".github/scripts/classify-self-tests.py",  # changes: self-test selection
    ".github/scripts/install-packages.sh",  # native build dependencies
    ".github/scripts/check-production-surface.py",  # test-extra
    ".github/scripts/check-test-results.py",  # windows-storage, windows-libraries and rehearsal
    ".github/scripts/check-proof-matrix.py",  # test-extra, feature-on-test-extra
    ".github/scripts/proof-matrix.toml",  # Those jobs; crates/stellar-agent-cli/src/main.rs
    # crates/stellar-agent-smart-account/vendor/oz-ed25519-verifier/v0.7.2/build.sh
    ".github/scripts/rebuild-vendored-wasm.sh",
    ".github/scripts/classify-docs-only.py",  # changes
    ".github/scripts/changed_paths.py",  # changes: classifier diff collection
    ".github/scripts/docs_paths.py",  # changes: classifier documentation paths
    ".github/scripts/ci-result.py",  # ci-result
}


def is_non_rust_path(path):
    """Whether a path qualifies for the reduced no-Rust CI class."""
    return (is_docs_only_path(path) or path.startswith("changelog.d/")
            or (path.startswith(".github/scripts/") and path not in RUST_INPUT_SCRIPTS))


def classify(environ):
    """Return (docs_only, rust_inputs, reason) from the same collected paths."""
    files, reason = collect(environ)
    if files is None:
        return False, True, reason
    rust_inputs = not all(is_non_rust_path(path) for path in files)
    others = [path for path in files if not is_docs_only_path(path)]
    if others:
        return False, rust_inputs, f"{len(others)} of {len(files)} changed files are not documentation, first {others[0]}"
    return True, rust_inputs, f"all {len(files)} changed files are documentation"


def main():
    try:
        docs_only, rust_inputs, reason = classify(os.environ)
    except Exception as err:  # Any failure requires the full CI jobs.
        docs_only, rust_inputs, reason = False, True, f"unexpected error: {err}"
    print(f"classify-docs-only: {reason}", file=sys.stderr)
    print(f"docs_only={'true' if docs_only else 'false'}")
    print(f"rust_inputs={'true' if rust_inputs else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
