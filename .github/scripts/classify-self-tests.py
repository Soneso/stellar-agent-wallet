#!/usr/bin/env python3
"""Select self-test groups by their inputs; only proven next diffs can skip them.

deploy_macos is false only for a proven pull request into next without changed
or deleted deploy inputs.
"""

import fnmatch
import os
import sys

from changed_paths import collect

BASE = (".github/**", "Cargo.toml", "**/Cargo.toml", "Cargo.lock", "**/Cargo.lock",
        "rust-toolchain.toml", "Cross.toml", "deny.toml", "scripts/**", "contracts/**")
GROUPS = {
    "scripts": (".config/nextest.toml",),  # Workflow invariants check the nextest profile; deletions check CODEOWNERS.
    "rust": ("crates/**", "build.rs", "**/build.rs", "docs/maintainers/building.md"),
    "docs": ("*.md", "skills/**", ".claude-plugin/**",
             "crates/stellar-agent-mcp/src/tools/transaction_status.rs",
             "crates/stellar-agent-approval-remote/Cargo.toml"),
    "preflight": ("changelog.d/**", "CHANGELOG.md", "CONTRIBUTING.md",
                  "docs/maintainers/building.md", "skills/**",
                  "crates/stellar-agent-smart-account/vendor/cap85-beacon/v0.1.0/REFERENCE.md",
                  "crates/stellar-agent-sep7/src/lib.rs", "crates/stellar-agent-sep5/src/lib.rs",
                  "crates/stellar-agent-windows-identity/src/lib.rs",
                  "crates/stellar-agent-test-support/src/lib.rs",
                  "crates/stellar-agent-mpp/src/lib.rs", "crates/stellar-agent-x402/src/lib.rs"),
}
DEPLOY_INPUTS = ("scripts/deploy/**", ".github/workflows/ci.yml",
                 ".github/scripts/classify-self-tests.py", ".github/scripts/changed_paths.py")
WINDOWS_GATES_INPUTS = (".github/scripts/**", ".gitattributes", "rustfmt.toml", ".github/workflows/ci.yml")


def deploy_macos(environ, files, deleted):
    """Skip macOS only for proven pull request diffs without deploy inputs."""
    if environ.get("EVENT_NAME") != "pull_request" or files is None or deleted is None:
        return True
    return any(fnmatch.fnmatchcase(path, pattern)
               for path in files + deleted for pattern in DEPLOY_INPUTS)


def windows_gates(files, deleted):
    """Run Windows preflight gates when their inputs change or the diff is uncertain."""
    if files is None or deleted is None:
        return True
    return any(fnmatch.fnmatchcase(path, pattern)
               for path in files + deleted for pattern in WINDOWS_GATES_INPUTS)


def classify(environ):
    files, reason = collect(environ)
    if files is None:
        return dict.fromkeys(GROUPS, True), reason, True, True
    deleted, deleted_reason = collect(environ, deleted=True)
    macos = deploy_macos(environ, files, deleted)
    windows = windows_gates(files, deleted)
    if deleted is None:
        return dict.fromkeys(GROUPS, True), deleted_reason, macos, windows
    selected = {
        group: any(fnmatch.fnmatchcase(path, pattern)
                   for path in files for pattern in BASE + extra)
        or (group == "scripts" and bool(deleted))
        for group, extra in GROUPS.items()
    }
    return selected, "selected self-tests from changed inputs", macos, windows


def main():
    selected, reason, macos, windows = classify(os.environ)
    print(f"classify-self-tests: {reason}", file=sys.stderr)
    for group, enabled in selected.items():
        print(f"selftest_{group}={'true' if enabled else 'false'}")
    print(f"deploy_macos={'true' if macos else 'false'}")
    print(f"windows_gates={'true' if windows else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
