#!/usr/bin/env python3
"""Generate release notices from the locked graph after cargo fetch --locked."""

import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tomllib

HERE = Path(__file__).resolve().parent
# Resolve the release inputs relative to the checkout, independent of the caller.
CONFIG = HERE / "about.toml"
TEMPLATE = HERE / "about.hbs"
# The template uses the license source information from this release.
ABOUT_VERSION = "0.9.3"
# Manual notices need this line to match a crate in the locked graph.
COVERS_LINE = "Covers <name> <version>"
# These crates bring native code whose notices Cargo cannot supply.
NATIVE = {"hidapi 1.5.0", "libdbus-sys 0.2.7", "libsodium-sys-stable 1.24.6"}
# The MPL source download in the template must match the shipped version.
OPTION_EXT = "option-ext 0.2.0"
# These standard texts need no crate-specific copyright line.
STANDARD = {"Apache-2.0", "CC0-1.0"}
# Cargo does not track the files covered by the manual vendor notices.
WEBAUTHN = Path("crates/stellar-agent-webauthn-bridge/src/web/vendor")
WEBAUTHN_DIGESTS = {
    "simplewebauthn-browser-13.3.0.LICENSE":
        "bd9e3f45696472076c7160c7f66e54b2d62d38bc2646c812d19be83ee4400c63",
    "simplewebauthn-browser-13.3.0.min.js":
        "cf4469953efcb5617a870ae3f022b3ad48aee8c06012ccdafcabc73058f123a0",
    "simplewebauthn-browser-13.3.0.sha256.txt":
        "3313edfe233593a0aebf85f54e47d0fcc95c64ac878d2ec990d00fc6800b18b6",
    "simplewebauthn-browser-13.3.0.src.js":
        "f3c60d2fa0045b421d05c24031497ece8879c8115d8c95f76b0d4d108f19a5b7",
}
WASM = Path("crates/stellar-agent-smart-account/vendor")
WASM_DIGESTS = {
    "cap85-beacon/v0.1.0/cap85_beacon.wasm":
        "b3495f664a6c6a3bf52daf0089f3790670b2033d78e02a53f0fa765521e51813",
    "multicall-router/v0.1.0/multicall_router.wasm":
        "2bf863ffdeba3315e1d9ca4fc2a970b2f16fe72ca92a7fdef0166eb3699db69d",
    "oz-ed25519-verifier/v0.7.2/multisig_ed25519_verifier_example.wasm":
        "ea13b07083a8275e7bade954e4ccc1827495f253c18dc06edcc49104c11fb725",
    "oz-smart-account-multisig/v0.7.1/multisig_account_example.wasm":
        "06186e938a0ba1585a5d8a6d2ec802f3d184aaf9ec298d8c8aece50ca56cb239",
    "oz-smart-account-multisig/v0.7.2/multisig_account_example.wasm":
        "5bc710da20f401665f0b48ceb008c4cd313c933dbb4aeb7b54d2aacd5646e286",
    "oz-spending-limit-policy/v0.7.2/multisig_spending_limit_policy_example.wasm":
        "0e8da0ccff5c444520085ac1973d3c8023fdd04f727ee11ae7290a49dffbbaf5",
    "oz-stellar-accounts/v0.7.1/stellar_accounts.wasm":
        "5603378c6039b5ccd4038d04a261d5f08467d5f68046e863b40ca85e4d779322",
    "oz-stellar-accounts/v0.7.2/stellar_accounts.wasm":
        "b0ac8ad7156957757de89ea3dc00ed4d7d0148d273c12af52dfaa15252240c83",
    "oz-threshold-policy/v0.7.1/multisig_threshold_policy_example.wasm":
        "43c48790b83fbe283e139f881aa091198c4df554022aa10c12d9ca484edf0702",
    "oz-threshold-policy/v0.7.2/multisig_threshold_policy_example.wasm":
        "4c14f402df29675d4155283698c436ee588aacb39adc313845010a565c07567d",
    "oz-timelock-controller/v0.7.1/timelock_controller_example.wasm":
        "36299255cf77678a59d7fdfe9823d803be2bdddb9cc375be3130daed265295eb",
    "oz-timelock-controller/v0.7.2/timelock_controller_example.wasm":
        "ef360d61a44648176f0aae923b9884c6ac5e5a9229af5eb8ab120e81cc4cc1f4",
    "oz-webauthn-verifier/v0.7.1/multisig_webauthn_verifier_example.wasm":
        "678006909b50c6c365c033f137197e910d8396a2c68e9281327a2ed7dbf4b27a",
    "oz-webauthn-verifier/v0.7.2/multisig_webauthn_verifier_example.wasm":
        "9427e3dd71fb29115c6f0efdf2f703b32fec566b151421f991c3b4e248ebb1f7",
    "oz-weighted-threshold-policy/v0.7.2/multisig_weighted_threshold_policy_example.wasm":
        "e3d8cc5ab9668526d5cf2bab17ee42e84ee4b972ba7cca8d3a37b2ed8d9baee3",
}


def guard(folder, pattern, expected):
    files = {path.relative_to(folder).as_posix() for path in folder.rglob(pattern)
             if path.is_file() or path.is_symlink()}
    for name in sorted(files | expected.keys()):
        path = folder / name
        digest = (hashlib.sha256(path.read_bytes()).hexdigest()
                  if name in files and not path.is_symlink() else None)
        if digest is None or digest != expected.get(name):
            raise SystemExit(
                f"{path}: check the license of the new file, correct its notice in about.hbs, "
                f"then replace the digest in licenses.py ({digest or 'missing or symbolic link'})"
            )


def packages():
    result = set()
    for target in tomllib.loads(CONFIG.read_text())["targets"]:
        tree = subprocess.check_output([
            "cargo", "tree", "--frozen", "-p", "stellar-agent-cli", "--target", target,
            "-e", "normal", "--prefix", "none", "--format", "{p}",
        ], encoding="utf-8")
        for line in tree.splitlines():
            name, version, *suffix = line.split()
            if set(suffix) <= {"(*)", "(proc-macro)"}:
                result.add(f"{name} {version.removeprefix('v')}")
    return result


def generate():
    actual = subprocess.check_output(["cargo-about", "--version"], encoding="utf-8").strip()
    if actual != f"cargo-about {ABOUT_VERSION}":
        raise SystemExit(f"Install cargo-about {ABOUT_VERSION}, found {actual!r}")
    guard(WEBAUTHN, "*", WEBAUTHN_DIGESTS)
    guard(WASM, "*.wasm", WASM_DIGESTS)
    wanted = packages()
    raw = subprocess.check_output([
        "cargo-about", "generate", "--manifest-path", "crates/stellar-agent-cli/Cargo.toml",
        "--frozen", "--fail", "-c", CONFIG, TEMPLATE,
    ], encoding="utf-8")
    manual, *groups = raw.split("\n@@license ")
    covered = set(re.findall(r"^Covers (.+)$", manual, re.M))
    if changed := NATIVE - wanted:
        raise SystemExit(
            f"Review the notices for {sorted(changed)} and update each '{COVERS_LINE}' line "
            "in about.hbs, then update NATIVE in licenses.py"
        )
    if OPTION_EXT not in wanted:
        raise SystemExit(f"Review the source link for {OPTION_EXT} in about.hbs, then update OPTION_EXT in licenses.py")
    if missing := NATIVE - covered:
        raise SystemExit(
            f"Check the native notices for {sorted(missing)} in about.hbs and add or correct "
            f"the '{COVERS_LINE}' line for each crate"
        )
    seen = set()
    sections = []
    for group in groups:
        header, body = group.split("@@text\n", 1)
        title, *users = header.splitlines()
        names = wanted.intersection(users)
        if not names:
            continue
        seen.update(names)
        license_id, origin = title.rsplit(" ", 1)
        if origin == "canonical":
            print(f"{license_id} fallback for {len(names)} packages")
            if license_id not in STANDARD:
                if missing := names - covered:
                    raise SystemExit(
                        f"Add {license_id} notices for {sorted(missing)} in about.hbs "
                        f"with a '{COVERS_LINE}' line for each crate"
                    )
                continue
        if not body.strip():
            raise SystemExit(f"Check empty {license_id} text from cargo-about for {sorted(names)}")
        sections.append(license_id + "\n" + "\n".join(sorted(names)) + "\n\n" + body.strip())
    if missing := wanted - seen:
        raise SystemExit(f"Check cargo-about output for missing crates {sorted(missing)}")
    if stale := covered - wanted:
        raise SystemExit(f"Remove stale notices from about.hbs for {sorted(stale)}")
    print(f"{len(wanted)} external packages")
    return ("\n\n".join([manual.rstrip(), *sorted(sections)]) + "\n").encode()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        output = args.output.resolve()
        os.chdir(HERE.parents[2])
        data = generate()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(data)
    except subprocess.CalledProcessError as error:
        raise SystemExit(f"{error.cmd[0]} failed with status {error.returncode}, check its diagnostics above")
    except (OSError, ValueError) as error:
        raise SystemExit(f"Cannot generate {args.output}: {error}")
