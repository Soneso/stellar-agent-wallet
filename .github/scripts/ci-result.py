#!/usr/bin/env python3
"""Fail unless every CI job reports the result required by the classifier."""

import json
import os
import sys

EXPECTED_JOBS = {
    "changes", "fmt", "clippy", "doc", "test", "test-extra", "feature-on-clippy",
    "feature-on-doc", "feature-on-test", "docs-tests", "feature-discipline",
    "release-shape", "inbox-js", "mpp-interop", "sdk-v17-interop",
    "release-contracts", "workflow-selftests", "windows-storage", "windows-libraries", "windows-console",
    "platform-keyring", "deploy-scripts",
    "machete", "deny",
    "feature-on-test-extra", "windows-gates", "windows-gates-extra",
    "windows-gates-consolidate", "windows-gates-invariants",
}
DOCS_REQUIRED = {"changes", "docs-tests", "feature-discipline", "release-contracts", "workflow-selftests"}
WINDOWS_GATES_JOBS = {
    "windows-gates", "windows-gates-extra", "windows-gates-consolidate", "windows-gates-invariants",
}
RUST_JOBS = {
    "fmt", "clippy", "doc", "test", "test-extra", "feature-on-clippy",
    "feature-on-doc", "feature-on-test", "feature-on-test-extra",
    "windows-storage", "windows-libraries", "windows-console", "platform-keyring", "machete",
}


def main():
    try:
        needs = json.loads(os.environ.get("NEEDS_JSON", ""))
        if not isinstance(needs, dict):
            raise ValueError("NEEDS_JSON must be an object")
    except (ValueError, TypeError) as error:
        print(f"FAIL: invalid NEEDS_JSON: {error}")
        return 1
    docs_only = os.environ.get("DOCS_ONLY", "")
    rust_inputs = os.environ.get("RUST_INPUTS", "")
    windows_gates = os.environ.get("WINDOWS_GATES", "")
    valid_mode = (docs_only in ("true", "false") and rust_inputs in ("true", "false")
                  and windows_gates in ("true", "false"))
    if docs_only == "true" and rust_inputs == "true":
        print("FAIL: contradictory DOCS_ONLY=true and RUST_INPUTS=true")
        valid_mode = False
    failed = not valid_mode
    if docs_only not in ("true", "false"):
        print(f"FAIL: DOCS_ONLY must be true or false, got {docs_only!r}")
    if rust_inputs not in ("true", "false"):
        print(f"FAIL: RUST_INPUTS must be true or false, got {rust_inputs!r}")
    if windows_gates not in ("true", "false"):
        print(f"FAIL: WINDOWS_GATES must be true or false, got {windows_gates!r}")
    for job in sorted(EXPECTED_JOBS | needs.keys()):
        entry = needs.get(job)
        result = entry.get("result") if isinstance(entry, dict) else None
        if job not in EXPECTED_JOBS:
            ok, rule = False, "unknown job"
        elif job not in needs:
            ok, rule = False, "expected job is missing"
        elif result not in ("success", "skipped"):
            ok, rule = False, "result must be success or skipped"
        elif job == "changes":
            ok, rule = result == "success", "changes must succeed"
        elif not valid_mode:
            ok, rule = False, "cannot select a rule with invalid DOCS_ONLY or RUST_INPUTS"
        elif job in WINDOWS_GATES_JOBS:
            expected = "success" if windows_gates == "true" else "skipped"
            ok, rule = result == expected, f"windows_gates={windows_gates} requires {expected}"
        elif docs_only == "false" and rust_inputs == "false" and job in RUST_JOBS:
            ok, rule = result == "skipped", "no Rust input in this change"
        else:
            required = (job in DOCS_REQUIRED if docs_only == "true"
                        else rust_inputs == "false" or job != "docs-tests")
            expected = "success" if required else "skipped"
            ok = result == expected
            rule = f"docs_only={docs_only}"
            if docs_only == "false":
                rule += f", rust_inputs={rust_inputs}"
            rule += f" requires {expected}"
        print(f"{job}: {result or '(missing)'}: {'ok' if ok else 'FAIL'}: {rule}")
        failed |= not ok
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
