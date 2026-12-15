#!/usr/bin/env python3
"""Prove that normal library artifacts exclude the test verifier and pin writer."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = ("stellar-agent-core", "stellar-agent-smart-account")
WRITER = "use stellar_agent_core::policy::pin::write_for_test;\nfn main() {}\n"
VERIFIER = '''const _: () = {
    let entries = stellar_agent_smart_account::VERIFIER_ALLOWLIST;
    let mut entry = 0;
    while entry < entries.len() {
        let mut byte = 0;
        let mut matches = true;
        while byte < 32 {
            if entries[entry].wasm_hash[byte] != 0xee { matches = false; }
            byte += 1;
        }
        assert!(!matches, "test verifier fixture is present");
        entry += 1;
    }
};
'''


def build():
    result = subprocess.run(
        ["cargo", "build", "--locked", "--no-default-features", "--lib",
         "-p", "stellar-agent-core", "-p", "stellar-agent-smart-account", "--message-format=json"],
        cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
        env={**os.environ, "CARGO_PROFILE_DEV_DEBUG": "0"},
    )
    if result.returncode:
        raise ValueError(f"library build failed ({result.returncode}): {result.stderr}")
    try:
        records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
        artifacts = [row for row in records if row.get("reason") == "compiler-artifact"]
        if any(not isinstance(row["filenames"], list)
               or not all(isinstance(name, str) for name in row["filenames"]) for row in artifacts):
            raise ValueError("filenames must be arrays of strings")
        dependencies = sorted({str(Path(filename).resolve().parent)
                               for row in artifacts for filename in row["filenames"]})
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        raise ValueError(f"invalid artifact records: {error}") from error
    libraries = {}
    for package in PACKAGES:
        crate = package.replace("-", "_")
        try:
            matches = [row for row in artifacts if row["target"]["name"] == crate]
            if len(matches) != 1:
                raise ValueError(f"expected one library artifact, found {len(matches)}")
            row = matches[0]
            directory = (ROOT / "crates" / package).resolve()
            identity = urlsplit(row["package_id"])
            if (identity.scheme != "path+file" or identity.netloc
                    or Path(unquote(identity.path)).resolve() != directory
                    or Path(row["manifest_path"]).resolve() != directory / "Cargo.toml"):
                raise ValueError("artifact package ID does not resolve to this checkout")
            if row["target"]["kind"] != ["lib"] or row["profile"]["test"] is not False:
                raise ValueError("artifact is not a normal library build")
            if (not isinstance(row["features"], list)
                    or not all(isinstance(feature, str) for feature in row["features"])
                    or "test-helpers" in row["features"]):
                raise ValueError("artifact enables test-helpers or has invalid features")
            files = [Path(name) for name in row["filenames"] if name.endswith(".rlib")]
            if (len(files) != 1 or not files[0].is_file()
                    or not (files[0].name == f"lib{crate}.rlib"
                            or files[0].name.startswith(f"lib{crate}-"))):
                raise ValueError("missing, ambiguous, or wrong rlib artifact")
            libraries[crate] = files[0]
            print(f"{package}: normal library, features={row['features']}")
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            raise ValueError(f"{package}: {error}") from error
    return libraries, dependencies


def compile_consumer(source, crate, libraries, dependencies, library=False):
    command = ["rustc", "--edition=2024", "--emit=metadata", "--error-format=json",
               "--extern", f"{crate}={libraries[crate]}", "--out-dir", str(source.parent)]
    if library:
        command.append("--crate-type=lib")
    for directory in dependencies:
        command.extend(["-L", f"dependency={directory}"])
    return subprocess.run([*command, str(source)], cwd=ROOT, capture_output=True, text=True, encoding="utf-8")


def check():
    libraries, dependencies = build()
    parent = ROOT / "target/tmp/production-surface"
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=parent) as temporary:
        scratch = Path(temporary)
        verifier = scratch / "verifier.rs"
        verifier.write_text(VERIFIER, encoding="utf-8", newline="\n")
        result = compile_consumer(verifier, "stellar_agent_smart_account", libraries, dependencies, True)
        if result.returncode:
            raise ValueError(f"verifier consumer failed ({result.returncode}): {result.stderr}")
        writer = scratch / "writer.rs"
        writer.write_text(WRITER, encoding="utf-8", newline="\n")
        result = compile_consumer(writer, "stellar_agent_core", libraries, dependencies)
        if result.returncode == 0:
            raise ValueError("writer import compiled: production exposes write_for_test")
        try:
            diagnostics = [json.loads(line) for line in result.stderr.splitlines() if line.strip()]
            errors = [item for item in diagnostics if item.get("level") == "error"
                      and not item.get("message", "").startswith("aborting due to ")]
            exact = (len(errors) == 1 and errors[0].get("code", {}).get("code") == "E0432"
                     and errors[0]["message"] == "unresolved import `stellar_agent_core::policy::pin::write_for_test`"
                     and any(span["is_primary"] and Path(span["file_name"]).resolve() == writer.resolve()
                             and span["line_start"] == span["line_end"] == 1
                             and span["byte_start"] == 4 and span["byte_end"] == 51
                             for span in errors[0]["spans"]))
        except (ValueError, KeyError, TypeError, AttributeError):
            exact = False
        if not exact:
            raise ValueError(f"compiler did not reject the exact writer import: {result.stderr}")
        print("production surface: verifier fixture absent; writer import rejected with E0432")


def main():
    try:
        check()
    except (OSError, ValueError) as error:
        print(f"production surface: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
