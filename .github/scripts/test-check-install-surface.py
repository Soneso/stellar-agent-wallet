#!/usr/bin/env python3
"""Self-test for check-install-surface.py.

Usage: test-check-install-surface.py [ROOT] [--mutations [CONTROL]]

Writes small Markdown pages into a temporary git work tree and copies the
manifests that the check reads from ROOT (default: this repository) beside them.
The pages stand in this file, so an edit of a real page breaks no case. Three
trees must pass: the clean copy, the clean copy
plus near-miss text the check must accept, and the clean copy plus tracked
files the check excludes, each holding an unlocked install. Each named case then
injects one violation into a fresh copy and requires the check to exit 1 with a
violation of the expected rule on the expected file. Every injection asserts
that it changed the copy, so a case cannot pass on an unmodified tree.

With --mutations, run named controls instead of the default suite.
A control mutates one checker copy, then requires its pinning case to break.
An unknown control exits 2.
"""

from __future__ import annotations

import argparse
import sys

if sys.version_info < (3, 11):
    print(
        "test-check-install-surface.py needs Python 3.11 or later for tomllib; "
        f"this is Python {sys.version.split()[0]}",
        file=sys.stderr,
    )
    sys.exit(2)

import importlib.util
import os
import pathlib
import shutil
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass
from typing import Callable

HERE = pathlib.Path(__file__).resolve().parent
CHECK = HERE / "check-install-surface.py"
CLI_MANIFEST = "crates/stellar-agent-cli/Cargo.toml"
MCP_MANIFEST = "crates/stellar-agent-mcp/Cargo.toml"

# Paths in the fixture tree that several cases use.
ROOT_MANIFEST = "Cargo.toml"
ROOT_README = "README.md"
CLI_README = "crates/stellar-agent-cli/README.md"
GETTING_STARTED = "docs/getting-started.md"
CLIENT_PAGE = "docs/client.md"
SOURCE_BUILD = "docs/source-build.md"
KEYS_PAGE = "docs/keys.md"
REFERENCE_INDEX = "docs/reference/index.md"
REFERENCE_COMMANDS = "docs/reference/commands.md"
REFERENCE_SIGNERS = "docs/reference/signers.md"
SKILLS_README = "skills/README.md"
WALLET_SKILL = "skills/stellar-agent-wallet/SKILL.md"
COMMAND_LINE = "skills/stellar-agent-wallet/references/command-line.md"
SETUP_SKILL = "skills/stellar-agent-wallet-setup/SKILL.md"

# Each control replaces one needle in a temporary checker copy and pins the
# named case. The original case must pass. The mutant must exit 0 so the case
# refusal assertion fails.
CONTROLS: dict[str, tuple[str, str, str]] = {
    "library-package": (
        "rule 1: install of the MCP package",
        "if (CARGO_INSTALL.search(command) or CARGO_BINSTALL.search(command))"
        " and LIBRARY_PACKAGE.search(command):",
        "if False:",
    ),
    "install-locked": (
        "rule 1: unlocked install",
        "if CARGO_INSTALL.search(command) and not LOCKED.search(command):",
        "if False:",
    ),
    "binstall-locked": (
        "rule 1: unlocked binstall",
        "if not LOCKED.search(command):\n"
        '                message = f"`cargo binstall` of a wallet crate without --locked: {command}"',
        "if False:\n"
        '                message = f"`cargo binstall` of a wallet crate without --locked: {command}"',
    ),
    "binstall-strategies": (
        "rule 1: binstall without --disable-strategies",
        "if not REQUIRED_DISABLED_STRATEGIES <= disabled_strategies(command):",
        "if False:",
    ),
    "build-locked": (
        "rule 1: clone block cargo build without --locked",
        "if CARGO_BUILD.search(command) and not LOCKED.search(command):",
        "if False:",
    ),
    "version-pins": (
        "rule 2: doc pin differs",
        "        check_rule_2(document, version, report)\n",
        "",
    ),
    "seed-literals": (
        "rule 3: quoted export",
        "        check_rule_3(document, report)\n",
        "",
    ),
    "seed-unset": (
        "rule 3b: missing unset",
        "        check_rule_3b(document, report)\n",
        "",
    ),
    "package-metadata": (
        "rule 4: changed pkg-url",
        "    check_rule_4(root, workspace, report)\n",
        "",
    ),
}


def load_check():
    # Importing the check must not leave a __pycache__ directory in the tree.
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location("check_install_surface", CHECK)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def replace(tree: pathlib.Path, relative: str, old: str, new: str) -> None:
    path = tree / relative
    text = path.read_text(encoding="utf-8")
    count = text.count(old)
    if count != 1:
        raise AssertionError(
            f"injection into {relative} expected one match of {old!r}, found {count}"
        )
    path.write_text(text.replace(old, new), encoding="utf-8", newline="\n")


def append(tree: pathlib.Path, relative: str, addition: str) -> None:
    path = tree / relative
    text = path.read_text(encoding="utf-8")
    path.write_text(text.rstrip("\n") + "\n\n" + addition, encoding="utf-8", newline="\n")


def add_tracked(tree: pathlib.Path, relative: str, text: str) -> None:
    path = tree / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    subprocess.run(["git", "add", "--", relative], cwd=tree, check=True)


def remove_binstall(tree: pathlib.Path, relative: str) -> None:
    """Remove the binstall table and its override from a manifest."""
    path = tree / relative
    text = path.read_text(encoding="utf-8")
    start = text.index("[package.metadata.binstall]")
    end = text.index("[dependencies]", start)
    path.write_text(text[:start] + text[end:], encoding="utf-8", newline="\n")


def implicit_executable(tree: pathlib.Path, relative: str) -> None:
    """Turn automatic executable discovery on in the MCP manifest and add a
    source file Cargo would build as an executable."""
    replace(tree, MCP_MANIFEST, "autobins = false\n", "")
    path = tree / pathlib.PurePosixPath(MCP_MANIFEST).parent / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("fn main() {}\n", encoding="utf-8", newline="\n")


def fenced(language: str, body: str) -> str:
    return f"```{language}\n{body}\n```\n"


def pages(version: str) -> dict[str, str]:
    """Return the Markdown pages of the clean tree, by path.

    Each kind of path that the check scans has a page. The pages hold the
    commands that the cases below change, and they pass the check.
    """
    binstall = (
        "cargo binstall --locked --disable-strategies quick-install,compile "
        f"stellar-agent-cli@{version}"
    )
    release = f"https://github.com/Soneso/stellar-agent-wallet/releases/download/v{version}"
    archive = f"stellar-agent-{version}-aarch64-apple-darwin.tar.xz"
    return {
        ROOT_README: "# Wallet\n\n"
        + fenced("bash", f"{binstall}\ncargo install --locked stellar-agent-cli@{version}")
        + "\n"
        + fenced(
            "bash",
            "git clone https://github.com/Soneso/stellar-agent-wallet\n"
            "cd stellar-agent-wallet\n"
            "cargo build --release --locked",
        ),
        GETTING_STARTED: "# Getting started\n\n"
        + fenced("bash", binstall)
        + "\n"
        + fenced(
            "bash",
            f"curl -LO {release}/{archive}\n"
            f"curl -LO {release}/SHA256SUMS\n"
            f"tar -xJf {archive}",
        )
        + "\n"
        + fenced("powershell", f"$base = '{release}'")
        + "\n"
        + fenced(
            "bash",
            "read -rs WALLET_SK\n"
            "export WALLET_SK\n"
            'stellar-agent pay GDEST...WXYZ "1 XLM" --secret-env WALLET_SK \\\n'
            + PAY_BLOCK_END.rstrip("\n"),
        ),
        CLIENT_PAGE: "# Client\n\n"
        + fenced("bash", f"{binstall}\ncargo install --locked stellar-agent-cli@{version}"),
        SOURCE_BUILD: "# Build from source\n\n"
        + fenced(
            "bash",
            f"git clone --branch v{version} https://github.com/Soneso/stellar-agent-wallet\n"
            "cd stellar-agent-wallet\n"
            "cargo build --release --locked",
        ),
        KEYS_PAGE: "# Keys\n",
        REFERENCE_INDEX: "# Reference\n",
        REFERENCE_COMMANDS: "# Commands\n\n"
        + fenced(
            "bash",
            "read -rs DEPLOYER_SK\n"
            "stellar-agent accounts deploy-c --secret-env DEPLOYER_SK \\\n"
            "  --salt-random\n"
            "unset DEPLOYER_SK",
        )
        + "\nExample: deploy with a passkey\n\n"
        + fenced(
            "bash",
            "read -rs DEPLOYER_SK\n"
            "stellar-agent accounts deploy-c --secret-env DEPLOYER_SK --passkey NAME\n"
            "unset DEPLOYER_SK",
        ),
        REFERENCE_SIGNERS: "# Signers\n\n"
        + fenced("bash", "read -rs WALLET_SK")
        + "\nAfter the last example, run `unset WALLET_SK`.\n",
        SKILLS_README: "# Skills\n",
        WALLET_SKILL: skill("stellar-agent-wallet"),
        COMMAND_LINE: "# Command line\n\n"
        + fenced("bash", f"cargo install --locked stellar-agent-cli@{version}"),
        SETUP_SKILL: skill("stellar-agent-wallet-setup"),
        CLI_README: "# stellar-agent-cli\n",
    }


def skill(name: str) -> str:
    """A skill page whose frontmatter names the license on line 4."""
    return f"---\nname: {name}\ndescription: Test skill\nlicense: Apache-2.0\n---\n\n# Skill\n"


@dataclass
class Case:
    name: str
    rule: str
    path: str
    mutate: Callable[[pathlib.Path], None]
    line: int | None = None


def run_check(
    tree: pathlib.Path, checker: pathlib.Path = CHECK
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(checker), str(tree)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        check=False,
    )


def evaluate_case(
    checker: pathlib.Path, tree: pathlib.Path, case: Case
) -> tuple[bool, list[str], subprocess.CompletedProcess[str] | None]:
    """Run CASE against CHECKER and share the default-suite refusal assertion."""
    result = None
    try:
        case.mutate(tree)
    except (AssertionError, OSError) as error:
        return False, [f"FAIL  {case.name}: {error}"], None
    result = run_check(tree, checker)
    prefix = f"{case.path}:{case.line}:" if case.line is not None else f"{case.path}:"
    matched = [
        line
        for line in result.stdout.splitlines()
        if line.startswith(prefix) and f": rule {case.rule}: " in line
    ]
    if result.returncode == 1 and matched:
        return True, [f"ok    {case.name}: {matched[0]}"], result
    return (
        False,
        [
            f"FAIL  {case.name}: exit {result.returncode}, "
            f"no rule {case.rule} violation on {prefix}\n{result.stdout}{result.stderr}"
        ],
        result,
    )


def mutant_source(source: str, control: str) -> str:
    _, old, new = CONTROLS[control]
    found = source.count(old)
    if found != 1:
        raise ValueError(f"pattern found {found} times, want 1")
    return source.replace(old, new, 1)


PAY_BLOCK_END = '  --memo-text "invoice-42"\nunset WALLET_SK\n'
PAY_BLOCK_END_WITHOUT_UNSET = '  --memo-text "invoice-42"\n'


def unset_in_later_section(tree: pathlib.Path) -> None:
    replace(tree, GETTING_STARTED, PAY_BLOCK_END, PAY_BLOCK_END_WITHOUT_UNSET)
    append(tree, GETTING_STARTED, "## Clean up\n\n" + fenced("bash", "unset WALLET_SK"))


def cases(version: str) -> list[Case]:
    unlocked_install = fenced("bash", f"cargo install stellar-agent-cli@{version}")
    full_seed = "S" + "A" * 55

    def locate(relative: str) -> Case:
        return Case(
            f"rule 1: unlocked install in {relative}",
            "1",
            relative,
            lambda tree: append(tree, relative, unlocked_install),
        )

    return [
        Case(
            "rule 1: unlocked install",
            "1",
            ROOT_README,
            lambda tree: replace(
                tree,
                ROOT_README,
                "cargo install --locked stellar-agent-cli@",
                "cargo install stellar-agent-cli@",
            ),
        ),
        Case(
            "rule 1: unlocked binstall",
            "1",
            ROOT_README,
            lambda tree: replace(
                tree,
                ROOT_README,
                "cargo binstall --locked --disable-strategies",
                "cargo binstall --disable-strategies",
            ),
        ),
        Case(
            "rule 1: binstall without --disable-strategies",
            "1",
            GETTING_STARTED,
            lambda tree: replace(
                tree,
                GETTING_STARTED,
                "cargo binstall --locked --disable-strategies quick-install,compile "
                "stellar-agent-cli@",
                "cargo binstall --locked stellar-agent-cli@",
            ),
        ),
        Case(
            "rule 1: binstall with quick-install alone",
            "1",
            CLIENT_PAGE,
            lambda tree: replace(
                tree,
                CLIENT_PAGE,
                "--disable-strategies quick-install,compile stellar-agent-cli@",
                "--disable-strategies quick-install stellar-agent-cli@",
            ),
        ),
        Case(
            "rule 1: binstall with compile alone",
            "1",
            CLIENT_PAGE,
            lambda tree: replace(
                tree,
                CLIENT_PAGE,
                "--disable-strategies quick-install,compile stellar-agent-cli@",
                "--disable-strategies compile stellar-agent-cli@",
            ),
        ),
        Case(
            "rule 1: --git form",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced(
                    "bash",
                    f"cargo install --git https://github.com/Soneso/stellar-agent-wallet "
                    f"--tag v{version}",
                ),
            ),
        ),
        Case(
            "rule 1: continued command",
            "1",
            REFERENCE_COMMANDS,
            lambda tree: append(
                tree,
                REFERENCE_COMMANDS,
                fenced("bash", f"cargo install \\\n  stellar-agent-cli@{version}"),
            ),
        ),
        Case(
            "rule 1: wrapped inline span",
            "1",
            CLIENT_PAGE,
            lambda tree: append(
                tree,
                CLIENT_PAGE,
                f"Or run `cargo install\nstellar-agent-cli@{version}` by hand.\n",
            ),
        ),
        Case(
            "rule 1: SKILL.md frontmatter",
            "1",
            SETUP_SKILL,
            lambda tree: replace(
                tree,
                SETUP_SKILL,
                "license: Apache-2.0\n",
                f"license: cargo binstall --disable-strategies stellar-agent-cli@{version}\n",
            ),
            line=4,
        ),
        Case(
            "rule 1: clone block cargo build without --locked",
            "1",
            ROOT_README,
            lambda tree: replace(
                tree,
                ROOT_README,
                "cd stellar-agent-wallet\ncargo build --release --locked",
                "cd stellar-agent-wallet\ncargo build --release",
            ),
        ),
        Case(
            "rule 1: trailing comment names the flag",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced(
                    "bash",
                    f"cargo install stellar-agent-cli@{version}  "
                    "# add --locked for a reproducible build",
                ),
            ),
        ),
        Case(
            "rule 1: unlocked install in a shell comment",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced("bash", f"# or: cargo install stellar-agent-cli@{version}"),
            ),
        ),
        Case(
            "rule 1: clone named in a comment",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced(
                    "bash",
                    "# git clone https://github.com/Soneso/stellar-agent-wallet\n"
                    "cargo build --release",
                ),
            ),
        ),
        Case(
            "rule 1: unlocked install after ||",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced(
                    "bash",
                    "cargo binstall --locked --disable-strategies quick-install,compile "
                    f"stellar-agent-cli@{version} || cargo install stellar-agent-cli@{version}",
                ),
            ),
        ),
        Case(
            "rule 1: unlocked install after ;",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced(
                    "bash",
                    f"cargo install --locked cargo-deny; cargo install stellar-agent-cli@{version}",
                ),
            ),
        ),
        Case(
            "rule 1: two prose commands on one line",
            "1",
            CLIENT_PAGE,
            lambda tree: append(
                tree,
                CLIENT_PAGE,
                f"Run cargo install stellar-agent-cli@{version}, or cargo binstall --locked "
                f"--disable-strategies quick-install,compile stellar-agent-cli@{version}.\n",
            ),
        ),
        Case(
            "rule 1: clone URL on a continuation line",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced(
                    "bash",
                    f"git clone --branch v{version} \\\n"
                    "  https://github.com/Soneso/stellar-agent-wallet\n"
                    "cd stellar-agent-wallet\n"
                    "cargo build --release",
                ),
            ),
        ),
        Case(
            "rule 1: prose install after an inline triple-backtick span",
            "1",
            CLIENT_PAGE,
            lambda tree: append(
                tree,
                CLIENT_PAGE,
                f"```x``` is inline code; run cargo install stellar-agent-cli@{version} by hand.\n",
            ),
        ),
        locate(ROOT_README),
        locate(GETTING_STARTED),
        locate(REFERENCE_INDEX),
        locate(WALLET_SKILL),
        locate(COMMAND_LINE),
        locate(SETUP_SKILL),
        locate(SKILLS_README),
        locate(CLI_README),
        Case(
            "rule 2: doc pin differs",
            "2",
            CLIENT_PAGE,
            lambda tree: replace(
                tree,
                CLIENT_PAGE,
                f"cargo install --locked stellar-agent-cli@{version}",
                "cargo install --locked stellar-agent-cli@0.0.1",
            ),
        ),
        Case(
            "rule 2: root version changed only",
            "2",
            ROOT_README,
            lambda tree: replace(
                tree,
                ROOT_MANIFEST,
                f'[workspace.package]\nversion = "{version}"',
                '[workspace.package]\nversion = "9.9.9"',
            ),
        ),
        Case(
            "rule 2: --branch tag",
            "2",
            SOURCE_BUILD,
            lambda tree: replace(
                tree,
                SOURCE_BUILD,
                f"--branch v{version}",
                "--branch v0.0.1",
            ),
        ),
        Case(
            "rule 2: --branch= tag",
            "2",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced(
                    "bash",
                    "git clone --branch=v0.0.1 https://github.com/Soneso/stellar-agent-wallet",
                ),
            ),
        ),
        Case(
            "rule 2: -b tag",
            "2",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced(
                    "bash",
                    "git clone -b v0.0.1 https://github.com/Soneso/stellar-agent-wallet",
                ),
            ),
        ),
        Case(
            "rule 2: release URL",
            "2",
            GETTING_STARTED,
            lambda tree: replace(
                tree,
                GETTING_STARTED,
                f"releases/download/v{version}/stellar-agent-{version}-",
                "releases/download/v0.0.1/stellar-agent-0.0.1-",
            ),
        ),
        Case(
            "rule 2: release tag",
            "2",
            GETTING_STARTED,
            lambda tree: replace(
                tree,
                GETTING_STARTED,
                f"releases/download/v{version}/stellar-agent-{version}-",
                f"releases/download/v0.0.1/stellar-agent-{version}-",
            ),
        ),
        Case(
            "rule 2: release tag of a SHA256SUMS URL",
            "2",
            GETTING_STARTED,
            lambda tree: replace(
                tree,
                GETTING_STARTED,
                f"releases/download/v{version}/SHA256SUMS",
                "releases/download/v0.0.1/SHA256SUMS",
            ),
        ),
        Case(
            "rule 2: release tag of a PowerShell base URL",
            "2",
            GETTING_STARTED,
            lambda tree: replace(
                tree,
                GETTING_STARTED,
                f"releases/download/v{version}'",
                "releases/download/v0.0.1'",
            ),
        ),
        Case(
            "rule 2: release archive name",
            "2",
            GETTING_STARTED,
            lambda tree: replace(
                tree,
                GETTING_STARTED,
                f"/stellar-agent-{version}-aarch64-apple-darwin.tar.xz\n",
                "/stellar-agent-0.0.1-aarch64-apple-darwin.tar.xz\n",
            ),
        ),
        Case(
            "rule 2: archive name in a tar line",
            "2",
            GETTING_STARTED,
            lambda tree: replace(
                tree,
                GETTING_STARTED,
                f"tar -xJf stellar-agent-{version}-",
                "tar -xJf stellar-agent-0.0.1-",
            ),
        ),
        Case(
            "rule 2: archive name of another version of the same length",
            "2",
            GETTING_STARTED,
            lambda tree: replace(
                tree,
                GETTING_STARTED,
                f"tar -xJf stellar-agent-{version}-",
                f"tar -xJf stellar-agent-{version[:-1]}{'1' if version[-1] == '0' else '0'}-",
            ),
        ),
        Case(
            "rule 2: prerelease archive name at the version",
            "2",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced(
                    "bash",
                    f"tar -xJf stellar-agent-{version}-rc.1-aarch64-apple-darwin.tar.xz",
                ),
            ),
        ),
        Case(
            "rule 3: quoted export",
            "3",
            REFERENCE_COMMANDS,
            lambda tree: append(
                tree,
                REFERENCE_COMMANDS,
                fenced("bash", 'export SPONSOR_SK="S..."'),
            ),
        ),
        Case(
            "rule 3: unquoted export",
            "3",
            KEYS_PAGE,
            lambda tree: append(
                tree,
                KEYS_PAGE,
                fenced("bash", "export WALLET_SK=S...signer-secret..."),
            ),
        ),
        Case(
            "rule 3: full-length seed",
            "3",
            KEYS_PAGE,
            lambda tree: append(
                tree,
                KEYS_PAGE,
                fenced("bash", f"export WALLET_SK={full_seed}"),
            ),
        ),
        Case(
            "rule 3: prefix assignment in a fenced line",
            "3",
            COMMAND_LINE,
            lambda tree: append(
                tree,
                COMMAND_LINE,
                fenced(
                    "bash",
                    'WALLET_SK=SABC...WXYZ stellar-agent pay GDEST...WXYZ "1 XLM" '
                    '--source GSRC...WXYZ --secret-env WALLET_SK',
                ),
            ),
        ),
        Case(
            "rule 3: prefix assignment in an inline span",
            "3",
            KEYS_PAGE,
            lambda tree: append(
                tree,
                KEYS_PAGE,
                "Or run `WALLET_SK=S... stellar-agent pay` once.\n",
            ),
        ),
        Case(
            "rule 3: PowerShell assignment",
            "3",
            GETTING_STARTED,
            lambda tree: append(
                tree,
                GETTING_STARTED,
                fenced("powershell", "$env:WALLET_SK = 'S...'"),
            ),
        ),
        Case(
            "rule 3: PowerShell assignment with $Env",
            "3",
            GETTING_STARTED,
            lambda tree: append(
                tree,
                GETTING_STARTED,
                fenced("powershell", "$Env:WALLET_SK = 'S...'"),
            ),
        ),
        Case(
            "rule 3: placeholder with an ellipsis character",
            "3",
            KEYS_PAGE,
            lambda tree: append(
                tree,
                KEYS_PAGE,
                fenced("bash", "export WALLET_SK=S\u2026"),
            ),
        ),
        Case(
            "rule 3: cmd set",
            "3",
            GETTING_STARTED,
            lambda tree: append(
                tree,
                GETTING_STARTED,
                fenced("bat", 'set "WALLET_SK=S..."'),
            ),
        ),
        Case(
            "rule 3b: missing unset",
            "3b",
            GETTING_STARTED,
            lambda tree: replace(
                tree,
                GETTING_STARTED,
                PAY_BLOCK_END,
                PAY_BLOCK_END_WITHOUT_UNSET,
            ),
        ),
        Case(
            "rule 3b: unset in a later section",
            "3b",
            GETTING_STARTED,
            unset_in_later_section,
        ),
        Case(
            "rule 3b: unset sentence in the next section",
            "3b",
            KEYS_PAGE,
            lambda tree: append(
                tree,
                KEYS_PAGE,
                fenced("bash", "read -rs WALLET_SK") + "\n## Clean up\n\nRun `unset WALLET_SK`.\n",
            ),
        ),
        Case(
            "rule 3b: read -sr",
            "3b",
            KEYS_PAGE,
            lambda tree: append(tree, KEYS_PAGE, fenced("bash", "read -sr WALLET_SK")),
        ),
        Case(
            "rule 3b: read -r -s",
            "3b",
            KEYS_PAGE,
            lambda tree: append(tree, KEYS_PAGE, fenced("bash", "read -r -s WALLET_SK")),
        ),
        Case(
            "rule 3b: read with a prefix assignment",
            "3b",
            KEYS_PAGE,
            lambda tree: append(
                tree,
                KEYS_PAGE,
                fenced("bash", "IFS= read -rs WALLET_SK"),
            ),
        ),
        Case(
            "rule 3b: read in a tilde fence",
            "3b",
            KEYS_PAGE,
            lambda tree: append(tree, KEYS_PAGE, "~~~bash\nread -rs WALLET_SK\n~~~\n"),
        ),
        Case(
            "rule 3b: read in a fence opened on a list item",
            "3b",
            KEYS_PAGE,
            lambda tree: append(
                tree,
                KEYS_PAGE,
                "- ```bash\n  read -rs WALLET_SK\n  ```\n",
            ),
        ),
        Case(
            "rule 3b: second read before unset",
            "3b",
            REFERENCE_COMMANDS,
            lambda tree: replace(
                tree,
                REFERENCE_COMMANDS,
                "  --salt-random\nunset DEPLOYER_SK\n```\n\nExample: deploy with a passkey",
                "  --salt-random\n```\n\nExample: deploy with a passkey",
            ),
        ),
        Case(
            "rule 3b: missing unset sentence after a signer-source read",
            "3b",
            REFERENCE_SIGNERS,
            lambda tree: replace(
                tree,
                REFERENCE_SIGNERS,
                "After the last example, run `unset WALLET_SK`.",
                "The examples end here.",
            ),
        ),
        Case(
            "rule 4: changed pkg-url",
            "4",
            CLI_MANIFEST,
            lambda tree: replace(
                tree,
                CLI_MANIFEST,
                'pkg-url = "{ repo }/releases/download/v{ version }/'
                'stellar-agent-{ version }-{ target }.tar.xz"',
                'pkg-url = "https://example.com/{ version }/{ target }.tar.xz"',
            ),
        ),
        Case(
            "rule 4: changed pkg-fmt",
            "4",
            CLI_MANIFEST,
            lambda tree: replace(tree, CLI_MANIFEST, 'pkg-fmt = "txz"', 'pkg-fmt = "tgz"'),
        ),
        Case(
            "rule 4: changed bin-dir",
            "4",
            CLI_MANIFEST,
            lambda tree: replace(
                tree,
                CLI_MANIFEST,
                'bin-dir = "stellar-agent-{ version }-{ target }/{ bin }{ binary-ext }"',
                'bin-dir = "{ bin }{ binary-ext }"',
            ),
        ),
        Case(
            "rule 4: changed override pkg-url",
            "4",
            CLI_MANIFEST,
            lambda tree: replace(
                tree,
                CLI_MANIFEST,
                'pkg-url = "{ repo }/releases/download/v{ version }/'
                'stellar-agent-{ version }-{ target }.zip"',
                'pkg-url = "https://example.com/{ version }/{ target }.zip"',
            ),
        ),
        Case(
            "rule 4: changed override pkg-fmt",
            "4",
            CLI_MANIFEST,
            lambda tree: replace(tree, CLI_MANIFEST, 'pkg-fmt = "zip"', 'pkg-fmt = "bin"'),
        ),
        Case(
            "rule 4: extra override table",
            "4",
            CLI_MANIFEST,
            lambda tree: append(
                tree,
                CLI_MANIFEST,
                "[package.metadata.binstall.overrides.'cfg(target_os = \"linux\")']\n"
                'pkg-url = "https://example.com/{ version }/{ target }.tar.xz"\n',
            ),
        ),
        Case(
            "rule 4: extra key",
            "4",
            CLI_MANIFEST,
            lambda tree: replace(
                tree,
                CLI_MANIFEST,
                'disabled-strategies = ["quick-install", "compile"]\n',
                'disabled-strategies = ["quick-install", "compile"]\n'
                'signing = { algorithm = "minisign", pubkey = "RWQ" }\n',
            ),
        ),
        Case(
            "rule 4: missing disabled-strategies",
            "4",
            CLI_MANIFEST,
            lambda tree: replace(
                tree,
                CLI_MANIFEST,
                'disabled-strategies = ["quick-install", "compile"]\n',
                "",
            ),
        ),
        Case(
            "rule 4: missing CLI binstall table",
            "4",
            CLI_MANIFEST,
            lambda tree: remove_binstall(tree, CLI_MANIFEST),
        ),
        Case(
            "rule 4: binstall metadata in the MCP manifest",
            "4",
            MCP_MANIFEST,
            lambda tree: append(
                tree,
                MCP_MANIFEST,
                "[package.metadata.binstall]\n"
                'pkg-url = "{ repo }/releases/download/v{ version }/'
                'stellar-agent-{ version }-{ target }.tar.xz"\n',
            ),
        ),
        Case(
            "rule 4: explicit MCP executable target",
            "4",
            MCP_MANIFEST,
            lambda tree: append(
                tree, MCP_MANIFEST, '[[bin]]\nname = "stellar-agent-mcp"\npath = "src/main.rs"\n'
            ),
        ),
        Case(
            "rule 4: implicit MCP executable source",
            "4",
            MCP_MANIFEST,
            lambda tree: implicit_executable(tree, "src/main.rs"),
        ),
        Case(
            "rule 4: implicit MCP executable directory",
            "4",
            MCP_MANIFEST,
            lambda tree: implicit_executable(tree, "src/bin/stellar-agent-mcp.rs"),
        ),
        Case(
            "rule 1: install of the MCP package",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced("bash", f"cargo install --locked stellar-agent-mcp@{version}"),
            ),
        ),
        Case(
            "rule 1: binstall of the MCP package",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced(
                    "bash",
                    "cargo binstall --locked --disable-strategies quick-install,compile "
                    f"stellar-agent-mcp@{version}",
                ),
            ),
        ),
        Case(
            "rule 1: install naming both packages",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                f"Run `cargo install --locked stellar-agent-cli@{version} "
                f"stellar-agent-mcp@{version}`.\n",
            ),
        ),
        Case(
            "rule 1: binstall naming both packages",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced(
                    "bash",
                    "cargo binstall --locked --disable-strategies quick-install,compile "
                    f"stellar-agent-cli@{version} stellar-agent-mcp@{version}",
                ),
            ),
        ),
        Case(
            "rule 1: path install of the MCP package",
            "1",
            SOURCE_BUILD,
            lambda tree: append(
                tree,
                SOURCE_BUILD,
                fenced("bash", "cargo install --locked --path crates/stellar-agent-mcp"),
            ),
        ),
        Case(
            "rule 4: crate-level repository",
            "4",
            CLI_MANIFEST,
            lambda tree: replace(
                tree,
                CLI_MANIFEST,
                "repository.workspace = true",
                'repository = "https://github.com/Soneso/stellar-agent-wallet"',
            ),
        ),
        Case(
            "rule 4: changed root repository",
            "4",
            ROOT_MANIFEST,
            lambda tree: replace(
                tree,
                ROOT_MANIFEST,
                'repository = "https://github.com/Soneso/stellar-agent-wallet"',
                'repository = "https://github.com/example/stellar-agent-wallet"',
            ),
        ),
    ]


def near_misses(tree: pathlib.Path) -> None:
    """Text the check must accept, added to the passing tree."""
    version = workspace_version(tree)
    append(
        tree,
        CLIENT_PAGE,
        "## Near-miss fixture\n\n"
        "A placeholder pin: `cargo install --locked stellar-agent-cli@<version>`.\n"
        "Copy the installed executable: "
        "`cp ~/.cargo/bin/stellar-agent ~/.cargo/bin/stellar-agent-mcp`.\n"
        "Run cargo install for each tool the gates use.\n"
        "Run cargo install other-stellar-agent-cli@0.0.1 for an unrelated tool.\n"
        f"The current release is stellar-agent-cli@{version}.\n"
        f"Its provenance file is stellar-agent-{version}.intoto.jsonl, "
        f"in the stellar-agent-{version} release.\n"
        f"The Linux archive is stellar-agent-{version}-x86_64-unknown-linux-gnu.tar.xz, "
        f"named after the template stellar-agent-{version}-<target>.tar.xz.\n"
        f"The release URL releases/download/v{version}/SHA256SUMS fills the template "
        f"releases/download/v<version>/SHA256SUMS, and its base is releases/download/v{version}.\n"
        f"Run `cargo install stellar-agent-cli@{version}\n--locked` by hand.\n"
        "Run cargo binstall --locked --disable-strategies `quick-install,compile` "
        f"stellar-agent-cli@{version}.\n\n"
        + fenced(
            "bash",
            "cargo install --locked cargo-deny\n"
            "export STELLAR_AGENT_KEYRING_BACKEND=headless-env\n"
            "export STAGE=STAGING\n"
            "cargo install stellar-agent-mcp-macros@0.0.1\n"
            "cargo binstall --locked --disable-strategies quick-install "
            f"--disable-strategies=compile stellar-agent-cli@{version}\n"
            'cargo binstall --locked --disable-strategies "quick-install,compile" '
            f"stellar-agent-cli@{version}\n"
            f"cargo install --locked stellar-agent-cli@{version} && "
            "cp ~/.cargo/bin/stellar-agent ~/.cargo/bin/stellar-agent-mcp\n"
            f'cargo install stellar-agent-cli@{version} --root "./a #b" --locked\n'
            f"cargo install stellar-agent-cli@{version} --root './a #c' --locked\n"
            f"cargo install stellar-agent-cli@{version} --root ./a#d --locked",
        )
        + "\n"
        + fenced("bash", "read -rs NEAR_SAME_SK\nunset NEAR_SAME_SK")
        + "\n"
        + fenced("bash", "read -sr NEAR_ESCAPE_SK")
        + "\nType a literal \\` character, then run `unset NEAR_ESCAPE_SK`.\n",
    )


def excluded_files(tree: pathlib.Path) -> None:
    """Tracked files the check excludes, each holding an unlocked install."""
    version = workspace_version(tree)
    unlocked = fenced("bash", f"cargo install stellar-agent-cli@{version}")
    add_tracked(tree, "CHANGELOG.md", "# Changelog\n\n" + unlocked)
    add_tracked(tree, "crates/stellar-agent-cli/vendor/notes.md", unlocked)
    add_tracked(tree, "crates/stellar-agent-cli/tests/fixtures/notes.md", unlocked)
    add_tracked(tree, ".github/scripts/fixtures/notes.md", unlocked)


def scope_cases(check, selected=None):
    groups = {
        "I01": [("changelog.d/entry.added.md", False), ("changelog.d/README.md", False)],
        "I02": [("docs/changelog.d/note.md", True), ("changelog.docs/note.md", True)],
    }
    failures = 0
    for label, paths in groups.items():
        if selected and selected != label:
            continue
        bad = [path for path, expected in paths if check.is_scanned(path) != expected]
        if bad:
            failures += 1
            print(f"FAIL {label}: install scope differs for {', '.join(bad)}")
        else:
            print(f"ok    {label}: install scope holds")
    return failures


def workspace_version(tree: pathlib.Path) -> str:
    with open(tree / ROOT_MANIFEST, "rb") as handle:
        return tomllib.load(handle)["workspace"]["package"]["version"]


BASELINES = (
    ("clean copy", None),
    ("clean copy with near misses", near_misses),
    ("clean copy with excluded files", excluded_files),
)


def prepare_pristine(root: pathlib.Path, check, scratch: str) -> pathlib.Path:
    pristine = pathlib.Path(scratch) / "pristine"
    for relative in (ROOT_MANIFEST, *check.WALLET_MANIFESTS):
        target = pristine / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / relative, target)
    for relative, text in pages(workspace_version(root)).items():
        target = pristine / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    subprocess.run(["git", "init", "-q"], cwd=pristine, check=True)
    subprocess.run(["git", "add", "-A"], cwd=pristine, check=True)
    return pristine


def run_control(name: str, pristine: pathlib.Path, scratch: str, version: str):
    pin = CONTROLS[name][0]
    case = next((item for item in cases(version) if item.name == pin), None)
    if case is None:
        return False, [f"FAIL  control {name}: pinning case {pin} is missing"]
    original = pathlib.Path(scratch) / f"control-{name}-original"
    shutil.copytree(pristine, original)
    ok, lines, _ = evaluate_case(CHECK, original, case)
    shutil.rmtree(original, ignore_errors=True)
    if not ok:
        return False, [f"FAIL  control {name}: pinning case fails on the original checker"] + lines
    try:
        source = CHECK.read_text(encoding="utf-8")
        mutant_path = pathlib.Path(scratch) / f"check-{name}.py"
        mutant_path.write_text(mutant_source(source, name), encoding="utf-8", newline="\n")
    except (OSError, ValueError) as error:
        return False, [f"FAIL  control {name}: {error}"]
    tree = pathlib.Path(scratch) / f"control-{name}-mutant"
    shutil.copytree(pristine, tree)
    broke, lines, result = evaluate_case(mutant_path, tree, case)
    shutil.rmtree(tree, ignore_errors=True)
    if broke or result is None or result.returncode != 0:
        return False, [f"FAIL  control {name}: mutant did not fail as predicted"] + lines
    return True, [f"ok    control {name}: exit {result.returncode}; {pin} broke"]


def run_mutations(root: pathlib.Path, selected: str | None) -> int:
    if selected is not None and selected not in CONTROLS:
        print(f"test-check-install-surface: unknown mutation control: {selected}", file=sys.stderr)
        return 2
    wanted = [selected] if selected is not None else list(CONTROLS)
    failed: list[str] = []
    version = workspace_version(root)
    with tempfile.TemporaryDirectory(prefix="install-surface-mutations-") as scratch:
        pristine = prepare_pristine(root, load_check(), scratch)
        for name in wanted:
            ok, lines = run_control(name, pristine, scratch, version)
            for line in lines:
                print(line)
            if not ok:
                failed.append(name)
    print(
        f"install surface mutation controls: {len(wanted) - len(failed)} of {len(wanted)} passed"
    )
    if failed:
        print(f"failed controls: {', '.join(failed)}", file=sys.stderr)
        return 1
    return 0


def run_default(root: pathlib.Path) -> int:
    check = load_check()
    version = workspace_version(root)
    failures = scope_cases(check)
    with tempfile.TemporaryDirectory(prefix="install-surface-") as scratch:
        pristine = prepare_pristine(root, check, scratch)

        def fresh(label: str) -> pathlib.Path:
            tree = pathlib.Path(scratch) / label
            shutil.copytree(pristine, tree)
            return tree

        for label, mutate in BASELINES:
            tree = fresh(label.replace(" ", "-"))
            try:
                if mutate is not None:
                    mutate(tree)
            except (AssertionError, OSError, subprocess.CalledProcessError) as error:
                failures += 1
                print(f"FAIL  {label}: {error}")
                continue
            result = run_check(tree)
            if result.returncode == 0:
                print(f"ok    {label} passes")
            else:
                failures += 1
                print(f"FAIL  {label}: exit {result.returncode}\n{result.stdout}{result.stderr}")

        for index, case in enumerate(cases(version)):
            tree = fresh(f"case-{index:02d}")
            ok, lines, _ = evaluate_case(CHECK, tree, case)
            for line in lines:
                print(line)
            failures += not ok
    total = len(BASELINES) + len(cases(version)) + 2
    print(f"install surface self-test: {total - failures} of {total} passed")
    return 1 if failures else 0


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "--case":
        return (1 if scope_cases(load_check(), argv[2]) else 0) if argv[2] in ("I01", "I02") else 2
    rest = argv[1:]
    if rest and not rest[0].startswith("-"):
        root = pathlib.Path(rest[0]).resolve()
        rest = rest[1:]
    else:
        root = pathlib.Path(HERE.parent.parent).resolve()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mutations", nargs="?", const="all", default=None, metavar="CONTROL")
    args = parser.parse_args(rest)
    if args.mutations is not None:
        return run_mutations(root, None if args.mutations == "all" else args.mutations)
    return run_default(root)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
