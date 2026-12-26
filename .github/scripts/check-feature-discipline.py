#!/usr/bin/env python3
"""Fail closed on accidental mainnet-write activation in builds and releases.

Metadata and resolved graphs are read offline from the locked workspace.
The command inventory records the executable cargo and cross calls of the
workflows and of the scripts they name. DATA_SCRIPTS lists the scripts
whose cargo text is fixture data; their own self-tests and the preflight
drift check cover them. Shell syntax the scanner does not model fails
closed when its text runs cargo or cross.

Rules:
  D1  the pinned mainnet-write declarations and the default of the two
      binary packages hold, and no other feature, no other default and no
      normal dependency declaration reaches mainnet-write
  D2  no dev or build dependency declaration requests a feature that
      reaches mainnet-write; a declaration that keeps a binary package's
      default reaches it
  D3  every cargo and cross call matches the reviewed inventory, and each
      resolved graph has mainnet-write in the state its record relies on;
      a record relies on the feature when its feature list names
      mainnet-write, or when it keeps the default features and selects the
      workspace or a binary package; each resolving record resolves for its
      explicit --target, or else for the triple RUNNER_TARGETS gives its
      runner label, and an unknown or unresolved runner fails; the testnet
      acceptance driver's feature list resolves for both values of
      MAINNET_WRITE from the reviewed text of its suite_features function,
      and a driver whose function or assignment differs fails; the isolated
      CLI build has one record per share and state with its exact feature list;
      feature-off
      records refuse mainnet-write on any resolved package, and each
      selected binary gets a root view of the one resolution, whose
      positive-control closure feature-on records require; a compiler
      argument --cfg fails; a --config word anywhere in a call, a
      +toolchain word after cargo or cross and a leading option outside
      GLOBAL_OPTIONS fail, and the family is the first word after the
      allowed leading options; a $ left in the family or a word before it
      fails;
      spaces and tabs are the only blanks and a line ends at a line feed;
      a heredoc is read only when its delimiter, after << and at most one
      space, is an identifier, alone or in one pair of quotes, and, when
      unquoted, with no body line that ends in a backslash; a here-string
      that runs cargo is read only when each command word that reads it
      is a bare word that names no interpreter or command runner, and an
      interpreter outside that table, such as busybox sh, reads a
      here-string unseen
  D4  no build script, every build.rs in the tree and every custom-build
      target in metadata, emits a feature cfg, and every line it
      prints is a literal or a formatted line with {} or {name}
      placeholders whose arguments are plain literals or form a reviewed
      statement
  D5  the tree holds no cargo configuration file
  D6  Cross.toml holds only a digest-pinned cross-rs aarch64 image and the
      two pre-build commands
  D7  no workflow, composite action or named script sets a variable that
      injects compiler flags, compiler wrappers or features; a text is a
      workflow or action string after YAML decoding, or a script file; a
      NAME is an ASCII letter or underscore followed by ASCII letters,
      digits or underscores; in a text that names the environment file,
      in any case, every line that is no comment holds balanced double
      and single quotes, no line naming the
      file follows a line ending in a backslash or a backtick, and each
      line naming the file, a comment included, is an echo of one
      NAME=VALUE argument appended to $GITHUB_ENV or an Add-Content of one
      quoted NAME=VALUE string to $env:GITHUB_ENV, words separated by
      spaces or tabs and spelled in exactly that case; every other such
      line is refused, among them printf, tee, Set-Content, multiline
      entries, options other than -Path and -Value, arrays and reads; a
      named Python script names the file on no line, apart from
      ENV_FILE_READERS; the value of a referenced variable is not read, so
      one that holds a line break, or backslashes under an echo that
      expands them, writes more entries; a function or alias defined
      earlier that redefines echo or Add-Content changes what a shape line
      writes; escaped quotes keep the raw counts even while an argument
      spans lines, as after printf "\\"; and a shape line inside a heredoc
      body or a PowerShell block comment is data and writes nothing; a
      mapping key whose name ends in RUSTFLAGS or RUSTDOCFLAGS, in any
      case, such as an action's rustflags input, holds no --cfg
  D8  no workflow document, read whole, no named script and not
      building.md enables every feature
  D9  CI's feature-on-clippy, feature-on-doc, feature-on-test,
      feature-on-test-extra, and coverage-on in
      coverage.yml may name mainnet-write in feature lists; the testnet driver's resolved suite lists
      and exact isolated on-state build are allowed in its two legacy acceptance jobs;
      the exact provider, oracle outcome, platform and browser prebuilds are allowed in
      their build jobs;
      release-shaped builds activate it through the binary defaults
  D10 the CI and documented feature lists equal the declared features
      except default and mainnet-write
  D11 the release, publish and rehearsal workflows expect the marker on
  D12 the marker literal appears in crates/ only in core's two cfg arms
  D13 every declared feature is classified as product or test; product
      features reach no test features or optional test packages, and no
      non-optional normal or build dependency enables either

  D15 is a lexical storage guard beside runtime refusal of unmarked storage,
      paths outside permitted sandbox roots, and implicit wallet path fallbacks.
      It recognizes apple_native_keyring_store, dbus_secret_service_keyring_store,
      windows_native_keyring_store, security_framework (except base::Error),
      dbus_secret_service, dbus, windows_sys paths and imports containing
      Credentials, ProjectDirs, BaseDirs, UserDirs, directories, dirs, home_dir
      calls and home imports, storage dependency renames in member manifests
      and root workspace.dependencies, platform suffix literals, and the
      stellar-agent or Soneso.stellar-agent component literals in join,
      PathBuf::from and Path::new calls outside production resolvers and
      documentation; live grants and marker ownership retain their boundaries.
      The production resolvers are production_data_root in the core profile
      schema, canonical_data_root in the headless keyring, and account_home in
      the core observability module, which finds the folder that log masking
      replaces.
"""
import argparse
import ast
from collections import Counter
import fnmatch
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
import tomllib

FEATURE = 'mainnet-write'
TEST_FEATURES = ('live-platform-keyring', 'test-helpers', 'test-hooks', 'test-loopback', 'testnet-acceptance',
                 'testnet-helpers', 'testnet-integration', 'wiremock-helpers',
                 'verifier-registry', 'operator-enroll-browser-acceptance')
PRODUCT_FEATURES = ('default', 'mainnet-write', 'deploy-cli')
TEST_PACKAGES = ('stellar-agent-test-support', 'stellar-agent-smart-account-acceptance')
ALL_FEATURES = '--all-' + 'features'
MARKER = 'STELLAR_AGENT_BUILD_' + 'MAINNET_WRITE='
PACKAGES = tuple('stellar-agent-' + name for name in (
    'core', 'network', 'cli', 'mcp', 'sep10', 'sep43', 'x402', 'x402-identity'))
DECLARATIONS = {
    PACKAGES[0]: [],
    PACKAGES[1]: [PACKAGES[0] + '/' + FEATURE],
    PACKAGES[2]: [PACKAGES[index] + '/' + FEATURE for index in (0, 1, 3)],
    PACKAGES[3]: [PACKAGES[index] + '/' + FEATURE for index in (0, 1, 5, 6, 7)],
    PACKAGES[4]: [PACKAGES[0] + '/' + FEATURE, PACKAGES[1] + '/' + FEATURE],
    PACKAGES[5]: [PACKAGES[0] + '/' + FEATURE, PACKAGES[1] + '/' + FEATURE],
    PACKAGES[6]: [PACKAGES[index] + '/' + FEATURE for index in (0, 1, 5)],
    PACKAGES[7]: [PACKAGES[index] + '/' + FEATURE for index in (0, 1, 4)],
    # A test-only forwarding feature: the remote approval library has no
    # gate of its own, and the forwarded crates are its test dependencies.
    'stellar-agent-approval-remote': [PACKAGES[index] + '/' + FEATURE for index in (0, 1, 3)],
}
# The packages whose default enables mainnet-write, and that exact default:
# the CLI, which builds the executable, and the MCP library, whose default
# serves its direct dependents. Every other package keeps mainnet-write out
# of its default.
DEFAULTS = {PACKAGES[2]: [FEATURE], PACKAGES[3]: [FEATURE]}
# The executable targets of the queried packages, which must equal the bin
# targets in the metadata. The CLI's stellar-agent is the only executable;
# its stellar-agent-mcp name is a copy of the built file.
BINARY_NAMES = {PACKAGES[2]: 'stellar-agent'}
# Runner labels define the implicit target of each reviewed invocation.
RUNNER_TARGETS = {
    'ubuntu-24.04': 'x86_64-unknown-linux-gnu',
    'ubuntu-24.04-arm': 'aarch64-unknown-linux-gnu',
    'windows-2025': 'x86_64-pc-windows-msvc',
    'macos-26': 'aarch64-apple-darwin',
}
# The declaring packages a single-package on record resolves with the
# feature: the package and every package its declaration forwards to,
# transitively. The network-only forwarding tripwire reaches core and
# network, the CLI alone every declaring package, the MCP server alone
# every declaring package except the CLI, and each library the testnet
# acceptance driver builds with the feature its own closure. Every other on
# record selects them all.
POSITIVE_CONTROLS = {
    ('-p', PACKAGES[1]): PACKAGES[:2],
    ('-p', PACKAGES[2]): PACKAGES,
    ('-p', PACKAGES[3]): tuple(name for name in PACKAGES if name != PACKAGES[2]),
    ('-p', PACKAGES[4]): (PACKAGES[0], PACKAGES[1], PACKAGES[4]),
    ('-p', PACKAGES[5]): (PACKAGES[0], PACKAGES[1], PACKAGES[5]),
    ('-p', PACKAGES[6]): (PACKAGES[0], PACKAGES[1], PACKAGES[5], PACKAGES[6]),
    ('-p', PACKAGES[7]): (PACKAGES[0], PACKAGES[1], PACKAGES[4], PACKAGES[7]),
    # The remote approval forwarding feature reaches the MCP server's closure.
    ('-p', 'stellar-agent-approval-remote'): tuple(name for name in PACKAGES if name != PACKAGES[2]),
}
# The testnet acceptance driver passes each suite the feature list that this
# function prints and run_suite, build_provider_preflight and build_oracle_outcome
# assign to features.
# D3 reads both assignments as reviewed text and resolves $features for each value
# of MAINNET_WRITE the driver accepts: off gives the suite's feature, on
# gives mainnet-write before it when the crate's manifest has a line that
# starts with a mainnet-write assignment, as the grep reads it.
TESTNET_DRIVER = '.github/scripts/run-testnet-acceptance.sh'
TESTNET_ACTIVATION_ALLOWANCE = tuple(
    ('testnet.yml', job, TESTNET_DRIVER)
    for job in ('acceptance-1', 'acceptance-2', 'provider-build', 'oracle-build', 'platform-build', 'browser-build'))
TESTNET_PROVIDER_TARGET = 'provider_preflight_testnet_acceptance'
TESTNET_PROVIDER_BUILD = 'cargo test -p stellar-agent-cli --no-default-features --features "$features" --test provider_preflight_testnet_acceptance --no-run --message-format=json'
TESTNET_PROVIDER_ENTRY = 'bash .github/scripts/run-testnet-acceptance.sh --build-provider-preflight'
TESTNET_ORACLE_TARGET = 'oracle_outcome_testnet_acceptance'
TESTNET_ORACLE_BUILD = 'cargo test -p stellar-agent-network --no-default-features --features "$features" --test oracle_outcome_testnet_acceptance --no-run --message-format=json'
TESTNET_ORACLE_ENTRY = 'bash .github/scripts/run-testnet-acceptance.sh --build-oracle-outcome'
TESTNET_PLATFORM_TARGET = 'platform_provisioning_testnet_acceptance'
TESTNET_PLATFORM_ENTRY = 'bash .github/scripts/run-testnet-acceptance.sh --build-platform-provisioning'
TESTNET_PLATFORM_BUILDS = (
    'cargo test -p stellar-agent-cli --no-default-features --features mainnet-write,testnet-acceptance,live-platform-keyring --test platform_provisioning_testnet_acceptance --no-run --message-format=json',
    'cargo test -p stellar-agent-cli --no-default-features --features testnet-acceptance,live-platform-keyring --test platform_provisioning_testnet_acceptance --no-run --message-format=json',
)
TESTNET_BROWSER_TARGET = 'browser_origin_testnet_acceptance'
TESTNET_BROWSER_ENTRY = 'bash .github/scripts/run-testnet-acceptance.sh --build-browser-origin'
TESTNET_BROWSER_BUILDS = (
    'cargo test -p stellar-agent-cli --no-default-features --features mainnet-write,testnet-acceptance,live-platform-keyring --test browser_origin_testnet_acceptance --no-run --message-format=json',
    'cargo test -p stellar-agent-cli --no-default-features --features testnet-acceptance,live-platform-keyring --test browser_origin_testnet_acceptance --no-run --message-format=json',
)
TESTNET_FEATURES_FUNCTION = '''suite_features() {
  local crate="$1" feature="$2" target="$3" storage
  storage=$(suite_storage "$crate" "$target") || return 1
  if [ "$storage" = native-capable ]; then
    if ! grep -qE '^live-platform-keyring *=' "$REPO_ROOT/crates/$crate/Cargo.toml"; then
      echo "error: native suite $crate/$target lacks live-platform-keyring" >&2
      return 1
    fi
    if [ "${STELLAR_AGENT_TEST_KEYRING-headless}" = platform ] && [[ ",$feature," != *,live-platform-keyring,* ]]; then
      feature="$feature,live-platform-keyring"
    fi
  fi
  if [ "$MAINNET_WRITE" = "on" ] && grep -qE '^mainnet-write *=' "$REPO_ROOT/crates/$crate/Cargo.toml"; then
    printf 'mainnet-write,%s\\n' "$feature"
  else
    printf '%s\\n' "$feature"
  fi
}'''
TESTNET_FEATURES_ASSIGNMENT = 'features=$(suite_features "$crate" "$feature" "$target") || return 3'
# Before each MCP suite of CHILD_DRIVER_SUITES the driver builds the CLI and
# MCP tests together with the suite's features, so the child executable
# exists. The inventory reads this one reviewed command for those suites
# only, once per job and feature list.
TESTNET_PREBUILD = 'cargo test -p stellar-agent-cli -p "$crate" --no-default-features --features "$features" --no-run'
TESTNET_BINARY_OFF = 'cargo build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features test-helpers --features stellar-agent-network/test-helpers'
TESTNET_BINARY_ON = 'cargo build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features mainnet-write,test-helpers --features stellar-agent-network/test-helpers'
TESTNET_BINARY_FUNCTION = '''build_acceptance_binary() {
  if [ "$MAINNET_WRITE" = on ]; then
    cargo build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features mainnet-write,test-helpers --features stellar-agent-network/test-helpers
  else
    cargo build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features test-helpers --features stellar-agent-network/test-helpers
  fi
}'''
TESTNET_BINARY_CALL = '  build_acceptance_binary || exit 3'
REFUSED_VARS = ['RUST' + 'C', 'RUSTC_' + 'WRAPPER', 'RUSTC_WORKSPACE_' + 'WRAPPER',
                'CARGO_BUILD_' + 'RUSTC*', 'RUST' + 'FLAGS', 'CARGO_ENCODED_' + 'RUSTFLAGS',
                'CARGO_BUILD_' + 'RUSTFLAGS', 'CARGO_TARGET_*_' + 'RUSTFLAGS',
                'TARGET_*_' + 'RUSTFLAGS', 'CARGO_' + 'FEATURE_*', 'CROSS_' + '*']
# Rustdoc flag variables, refused when their value passes --cfg.
RUSTDOC_VARS = ('RUSTDOCFLAGS', 'CARGO_BUILD_RUSTDOCFLAGS',
                'CARGO_ENCODED_RUSTDOCFLAGS')
# D7 skips these paths, each for the reason given.
EXEMPT = {
    '.github/scripts/test-rebuild-vendored-wasm.sh':
        'assigns refused variables to prove that the rebuild refuses them',
    '.github/scripts/check-feature-discipline.py':
        'spells the refused variables as the list it enforces',
    '.github/scripts/test-check-feature-discipline.py':
        'assigns refused variables to prove that this checker refuses them',
}
# Named Python scripts that spell the environment file as text they read
# and never write it, each for the reason given. D7 skips only its
# environment-file line rule for them; D8 and the assignment scan still read
# them.
ENV_FILE_READERS = {
    '.github/scripts/check-workflow-invariants.py':
        'reads environment-file writes for release-toolchain and '
        'rehearsal-security-probes',
    '.github/scripts/test-check-workflow-invariants.py':
        'holds fixtures for release-toolchain and rehearsal-security-probes',
}
# D3 and D9 read the cargo and cross text of these scripts as data, each
# for the reason given. Every other named script is scanned for commands.
# D9 allows legacy suite/build commands in the two acceptance jobs and the exact
# provider, oracle outcome, platform and browser prebuilds in their respective
# build jobs.
DATA_SCRIPTS = {
    '.github/scripts/test-check-production-surface.py':
        'drives metadata-only consumers with local cargo and rustc fixtures',
    '.github/scripts/test-check-test-results.py':
        'checks captured Cargo output and workflow commands with local fixtures',
    '.github/scripts/preflight.sh':
        'its registry rows mirror CI steps for local runs, and '
        'test-preflight.sh compares them with the workflows',
    '.github/scripts/test-preflight.sh':
        'runs preflight.sh against stub tools and expected registry rows',
    '.github/scripts/check-feature-discipline.py':
        'runs the metadata and tree queries this inventory derives',
    '.github/scripts/test-check-feature-discipline.py':
        'builds and queries scratch fixture workspaces only',
    '.github/scripts/test-check-crates-exist.sh':
        'drives check-crates-exist.sh with a stub cargo',
    '.github/scripts/test-publish-crates-check.sh':
        'reads workspace metadata into a stub fixture and runs '
        'publish-crates.sh, whose calls the publish tier step lists',
    '.github/scripts/test-publish-crates-verify.sh':
        'reads workspace metadata into a stub fixture and drives '
        'publish-crates.sh with a stub cargo',
    '.github/scripts/test-publish-release-evidence.py':
        'drives publish evidence steps with local fixture tools',
    '.github/scripts/test-release-checks.sh':
        'drives the release check scripts with stub cargo, 7z and binaries',
    '.github/scripts/test-run-testnet-acceptance.sh':
        'sources run-testnet-acceptance.sh for its functions and drives it '
        'with a stub cargo or a filter that matches no suite',
}
# Nextest run resolves dev-dependencies and accepts only the CI shard flags.
# Each flag's arity is explicit. Compilation and output filters do not
# select crates.
DROP_FLAGS = {
    '--all-targets': 0, '--lib': 0, '--doc': 0, '--bins': 0, '--tests': 0, '--examples': 0,
    '--benches': 0, '--bin': 1, '--test': 1, '--example': 1, '--bench': 1,
    '--no-run': 0, '--release': 0, '--locked': 0, '--offline': 0, '--frozen': 0,
    '--target': 1, '--target-dir': 1, '--no-deps': 0, '--json': 0, '--lcov': 0,
    '--html': 0, '--text': 0, '--summary-only': 0, '--output-path': 1,
    '--output-dir': 1, '--ignore-filename-regex': 1, '--doctests': 0,
    '--show-instantiations': 0, '--branch': 0, '--no-report': 0,
    '--jobs': 1, '-j': 1, '--color': 1, '--message-format': 1,
}
# Instrumented nextest (`cargo llvm-cov nextest`) measures the whole workspace
# selection, unpartitioned, under the CI profile, and writes one JSON report.
# It accepts only these flags and no test filter; the other llvm-cov modes
# are refused.
LLVM_COV_NEXTEST_FLAGS = {'--workspace', '--no-default-features', '--features', '--profile',
                          '--json', '--summary-only', '--output-path'}
LLVM_COV_MODES = {'run', 'test', 'report', 'clean', 'show-env'}
FAMILIES = {'build': 'normal,build', 'check': 'normal,build',
            'nextest': 'normal,build,dev', 'test': 'normal,build,dev', 'clippy': 'normal,build,dev',
            'doc': 'normal,build,dev', 'llvm-cov': 'normal,build,dev'}
# The options a cargo or cross call may place before its subcommand, with
# their arity. None of them changes what the build compiles or with which
# features; every other leading option fails.
GLOBAL_OPTIONS = {'-V': 0, '--version': 0, '-v': 0, '-vv': 0, '--verbose': 0,
                  '-q': 0, '--quiet': 0, '--locked': 0, '--frozen': 0,
                  '--offline': 0, '--color': 1}
# Target selections that compile tests, benches or examples: a build or
# check with one of them resolves the dev-dependencies too.
DEV_TARGET_FLAGS = ('--all-targets', '--tests', '--test', '--benches',
                    '--bench', '--examples', '--example')
SCRIPT_REF = re.compile(r'\.github/(?:scripts|actions)/[\w./-]+\.(?:sh|py|ps1)')
# A cargo or cross command word followed by an argument.
CARGO_WORD = re.compile(r'(?<![\w.-])(?:cargo|cross)[ \t]')
# A shell that runs its -c argument as a script, and eval. The scanner
# does not model the command text they receive.
SHELL_STRING = re.compile(
    r'(?:(?:(?:ba|da|k|z)?sh|pwsh|powershell)[ \t]+(?:--?[A-Za-z-]+[ \t]+)*'
    r'-(?:[A-Za-z]*c[A-Za-z]*|Command|EncodedCommand)|eval)(?=[ \t])')
# A shell or interpreter that runs the text it reads.
INTERPRETER_NAME = (r'(?:(?:ba|da|k|z)?sh|pwsh|powershell|python3?|node|perl|'
                    r'ruby)')
# A command that executes a heredoc body as a program.
INTERPRETER = re.compile(
    r'(?:^|[ \t;&|(`/])' + INTERPRETER_NAME + r'(?=[ \t<|;&)]|$)')
# A command that runs another command named in its arguments.
COMMAND_RUNNER = (r'(?:env|exec|command|builtin|sudo|doas|nice|nohup|time|'
                  r'timeout|xargs|stdbuf|setsid)')
# The command word of a shell segment after its assignment words, the
# command word the scanner reads, and an interpreter or a command runner
# as that word.
COMMAND_WORD = re.compile(
    r'[ \t]*(?:[A-Za-z_]\w*=(?:"[^"]*"|\'[^\']*\'|[^ \t"\'])*[ \t]+)*([^ \t<>|;&()]*)')
BARE_WORD = re.compile(r'[A-Za-z0-9_./+-]+')
INTERPRETER_WORD = re.compile(
    r'(?:[^ \t]*/)?(?:' + INTERPRETER_NAME + '|' + COMMAND_RUNNER + ')')
# A heredoc operator and its delimiter: a bare word, or that word wholly
# inside one pair of single or double quotes, ending at a space, a tab, an
# operator or the end of the line.
HEREDOC = re.compile(
    r'<< ?(?:([A-Za-z_][A-Za-z0-9_]*)|\'([A-Za-z_][A-Za-z0-9_]*)\'|"([A-Za-z_][A-Za-z0-9_]*)")'
    r'(?=[ \t;&|<>)]|$)')
# The blanks that separate shell words.
BLANKS = ' \t'
# A bash assignment to an upper-case name, and a PowerShell environment
# assignment, whose name Windows reads without regard to case.
SHELL_ASSIGNMENT = re.compile(r'\b([A-Z][A-Z0-9_]*)\s*=')
POWERSHELL_ASSIGNMENT = re.compile(r'\$env:([A-Za-z_]\w*)\s*=', re.I)
# The two environment-file lines D7 models, each appending one NAME=VALUE
# entry: echo of one argument, bare or double-quoted, to the bash file
# reference, and Add-Content of one quoted string to the PowerShell
# reference. A bash value holds plain characters and variable references;
# a PowerShell value holds plain characters and backslashes, which
# PowerShell keeps as they stand.
ENV_NAME = r'[A-Za-z_][A-Za-z0-9_]*'
ENV_REFERENCE = r'\$' + ENV_NAME + r'|\$\{' + ENV_NAME + r'\}'
ENV_FILE_ECHO = re.compile(
    r'echo[ \t]+(?P<quote>"?)(?P<name>' + ENV_NAME
    + r')=(?P<value>(?:[A-Za-z0-9_./:@+-]|' + ENV_REFERENCE + r')*)'
    r'(?P=quote)[ \t]+>>[ \t]+'
    r'(?:"\$GITHUB_ENV"|\$GITHUB_ENV|"\$\{GITHUB_ENV\}"|\$\{GITHUB_ENV\})')
ENV_FILE_CONTENT = re.compile(
    r'Add-Content[ \t]+(?:\$env:GITHUB_ENV|-Path[ \t]+\$env:GITHUB_ENV[ \t]+-Value)[ \t]+'
    r'(?P<quote>["\'])(?P<name>' + ENV_NAME
    + r')=(?P<value>[A-Za-z0-9_./:\\@+-]*)'
    r'(?P=quote)')
# Rust comments, string and character literals, as the lexer finds them.
RUST_TOKEN = re.compile(
    r'(?P<line>//)|(?P<block>/\*)'
    r'|(?<!\w)(?P<raw>(?:br|cr|r)(?P<hashes>#*)")'
    r'|(?P<string>(?:(?<!\w)[bc])?")'
    r"|(?<!\w)(?P<char>b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F]{1,6}\}|[^\n])"
    r"|[^\\'\n])')")
RUST_STRING_BODY = re.compile(r'(?:[^"\\]|\\.)*"', re.S)
RUST_BLOCK_EDGE = re.compile(r'/\*|\*/')
RUST_ESCAPE = re.compile(
    r'\\(?:\n\s*|x([0-9a-fA-F]{2})|u\{([0-9a-fA-F]{1,6})\}|(.))', re.S)
# A build-script directive with a literal key.
DIRECTIVE = re.compile(r'cargo::?([A-Za-z0-9_-]+)=')
# Text that lets a formatted argument start another directive line.
DIRECTIVE_TOKENS = ('\n', 'cargo:', 'rustc-')
# A placeholder of a format string, the placeholder field D4 supports
# beside the empty one, and a named format argument.
PLACEHOLDER = re.compile(r'\{([^{}]*)\}')
PLACEHOLDER_NAME = re.compile(r'[A-Za-z_]\w*')
NAMED_ARGUMENT = re.compile(r'\s*([A-Za-z_]\w*)\s*=(?!=)\s*')
# Formatted build-script emissions whose arguments D4 cannot read, each
# reviewed as printing one directive with a key other than rustc-cfg: the
# build script and the statement, whitespace collapsed. Any change to a
# statement makes it unreviewed again. The review covers how each
# argument is built: the smart-account path joins CARGO_MANIFEST_DIR and
# a constant vendored path, so a change to how that path is built needs
# the same review even when the statement text stays identical.
REVIEWED_EMISSIONS = {
    'crates/stellar-agent-smart-account/build.rs': {
        'println!("cargo:rerun-if-changed={}", path.display())',
    },
}
# The cross image Cross.toml may name; Cross.toml alone holds the digest.
CROSS_IMAGE = r'ghcr\.io/cross-rs/aarch64-unknown-linux-gnu@sha256:[0-9a-f]{64}'
CROSS_PRE_BUILD = ['dpkg --add-architecture $CROSS_DEB_ARCH',
                   'apt-get -o Acquire::Retries=3 update && '
                   'apt-get -o Acquire::Retries=3 install --assume-yes libudev-dev:$CROSS_DEB_ARCH']


def run_cargo(root, args):
    result = subprocess.run(['cargo', '--color', 'never', *args], cwd=root, text=True, encoding='utf-8', capture_output=True,
                            env={**os.environ, 'CARGO_NET_OFFLINE': 'true'})
    if result.returncode:
        message = 'cargo ' + ' '.join(args) + ': ' + result.stderr.strip()
        if 'offline' in result.stderr:
            message += '\nIf the Cargo cache is incomplete, run `cargo fetch --locked` and repeat the check.'
        raise ValueError(message)
    return result.stdout


def numbered_lines(text, raw=lambda: False):
    """Yield (line number, logical line) of shell text.

    A physical line ends at a line feed. Continuation lines are joined,
    comment lines skipped and spaces and tabs stripped. The number is the
    first physical line of the logical line. While raw() holds, each
    physical line is yielded as it stands, so a heredoc body keeps its
    blanks, backslashes and comment lines.
    """
    pending, start = '', 1
    for number, line in enumerate(text.split('\n'), 1):
        if not pending and raw():
            yield number, line
            continue
        if line.lstrip(BLANKS).startswith('#'):
            continue
        if not pending:
            start = number
        line = pending + line.strip(BLANKS)
        if line.endswith('\\'):
            pending = line[:-1] + ' '
        else:
            pending = ''
            if line:
                yield start, line
    if pending:
        raise ValueError('unterminated shell continuation')


def logical_lines(text):
    for _, line in numbered_lines(text):
        yield line


def run_text(step):
    """The text of a step's run: value; YAML can parse one as another
    scalar type."""
    value = step.get('run')
    return '' if value is None else str(value)


def refused(name):
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in REFUSED_VARS)


def refused_value(name, value):
    """Whether a variable assignment can inject flags or features.

    Windows reads environment names without regard to case, so the name is
    compared in upper case.
    """
    name = str(name).upper()
    return refused(name) or (name in RUSTDOC_VARS and '--cfg' in str(value))


def source_files(root, names):
    for directory, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in ('target', 'node_modules', '.git', '.claude', '.codex')]
        for name in names:
            if name in files:
                yield pathlib.Path(directory) / name


def config_paths(root):
    return (path for path in source_files(root, ('config', 'config.toml')) if path.parent.name == '.cargo')


def env_guard(directory, environ):
    errors = [f'refused environment variable {name}' for name in environ if refused(name)]
    for name in RUSTDOC_VARS:
        if '--cfg' in environ.get(name, ''):
            errors.append(f'{name} contains --cfg')
    locations = [parent / '.cargo' for parent in (directory, *directory.parents)]
    cargo_home = pathlib.Path(environ.get('CARGO_HOME', str(pathlib.Path.home() / '.cargo')))
    locations.append(cargo_home)
    for location in dict.fromkeys(locations):
        for name in ('config', 'config.toml'):
            if (location / name).exists():
                errors.append(f'cargo config exists: {location / name}')
    return errors


def subcommand(words):
    """The subcommand of a cargo or cross call and the index after it.

    A --config word anywhere in the call fails, since it can set rustflags
    or features; so does a +toolchain word after the command name. The
    options before the subcommand come from GLOBAL_OPTIONS, and any other
    leading option fails. A $ left in the subcommand or in a word before it
    fails, so a variable cannot hide the family from the inventory: add()
    reads the raw call, and translate() the expanded one. A call without a
    subcommand, such as cargo -V, has the empty subcommand.
    """
    for word in words[1:]:
        if word == '--config' or word.startswith('--config='):
            raise ValueError('forbidden flag --config')
    if len(words) > 1 and words[1].startswith('+'):
        raise ValueError(f'forbidden toolchain override {words[1]}')
    i = 1
    while i < len(words) and words[i].startswith('-'):
        flag, equal, _ = words[i].partition('=')
        if flag not in GLOBAL_OPTIONS or (equal and not GLOBAL_OPTIONS[flag]):
            raise ValueError(f'forbidden global option {flag}')
        if GLOBAL_OPTIONS[flag] and not equal:
            i += 1
            if i == len(words):
                raise ValueError(f'missing value for {flag}')
        i += 1
    for word in words[1:i + 1]:
        if '$' in word:
            raise ValueError(f'unresolved command family {word}')
    return (words[i], i + 1) if i < len(words) else ('', i)


def selected_packages(selection):
    """The packages a translated selection names with -p and with --exclude."""
    def values(option):
        return {selection[i + 1] for i, word in enumerate(selection[:-1]) if word == option}
    return values('-p'), values('--exclude')


def translate(command):
    words = shlex.split(command)
    if not words or words[0] not in ('cargo', 'cross'):
        raise ValueError('unsupported resolving command family')
    family, i = subcommand(words)
    if family not in FAMILIES:
        raise ValueError('unsupported resolving command family')
    edges = FAMILIES[family]
    nextest_mode = None
    nextest_options = set()
    if family == 'nextest':
        if words[:2] != ['cargo', 'nextest']:
            raise ValueError('unsupported nextest command')
        if i == len(words) or words[i] != 'run':
            raise ValueError('unsupported nextest subcommand')
        nextest_mode = words[i]
        i += 1
    coverage_nextest = family == 'llvm-cov' and i < len(words) and words[i] == 'nextest'
    if family == 'llvm-cov' and i < len(words) and words[i] in LLVM_COV_MODES:
        raise ValueError(f'unsupported llvm-cov mode {words[i]}')
    if coverage_nextest:
        i += 1
    selected, features, target = [], [], None
    bins, target_filters, all_bins = [], False, False
    while i < len(words):
        word = words[i]
        if word == '--' and nextest_mode is None and not coverage_nextest:
            break
        flag, equal, value = word.partition('=')
        if coverage_nextest:
            if flag not in LLVM_COV_NEXTEST_FLAGS:
                raise ValueError(f'unclassified llvm-cov nextest argument {word}')
            if flag == '--profile':
                if not equal:
                    i += 1
                    if i == len(words):
                        raise ValueError(f'missing value for {flag}')
                    value = words[i]
                if value != 'ci':
                    raise ValueError(f'unsupported llvm-cov nextest {flag}: {value}')
                nextest_options.add('--profile')
                i += 1
                continue
        if nextest_mode is not None:
            allowed = {'--workspace', '--no-default-features', '--features', '--partition', '--profile'}
            if flag not in allowed:
                raise ValueError(f'unclassified nextest argument {word}')
        if nextest_mode is not None and flag in ('--partition', '--profile'):
            if not equal:
                i += 1
                if i == len(words):
                    raise ValueError(f'missing value for {flag}')
                value = words[i]
            valid = (bool(re.fullmatch(r'count:[123]/3', value)) if flag == '--partition'
                     else value == 'ci')
            nextest_options.add(flag)
            if not valid:
                raise ValueError(f'unsupported nextest {flag}: {value}')
            i += 1
            continue
        if flag == ALL_FEATURES:
            raise ValueError(f'forbidden flag {flag}')
        if flag in ('-p', '--package', '--features', '-F', '--exclude'):
            if not equal:
                i += 1
                if i == len(words):
                    raise ValueError(f'missing value for {flag}')
                value = words[i]
            if flag in ('--features', '-F'):
                features.extend(['--features', value])
            else:
                selected.extend(['-p' if flag in ('-p', '--package') else flag, value])
        elif flag in ('--workspace', '--no-default-features'):
            if equal:
                raise ValueError(f'unexpected value for {flag}')
            (selected if flag == '--workspace' else features).append(flag)
        elif flag in DROP_FLAGS:
            arity = DROP_FLAGS[flag]
            # Integration tests and benchmarks also build package binaries.
            if flag in ('--bins', '--all-targets', '--tests', '--test', '--benches', '--bench'):
                all_bins = True
            if flag in ('--lib', '--doc', '--bin', '--test', '--tests', '--example', '--examples', '--bench', '--benches'):
                target_filters = True
            if flag in DEV_TARGET_FLAGS and family in ('build', 'check'):
                edges = 'normal,build,dev'
            if arity:
                if not equal:
                    i += 1
                    if i == len(words):
                        raise ValueError(f'missing value for {flag}')
                    value = words[i]
                if flag == '--target':
                    if target is not None:
                        raise ValueError('multiple targets require separate inventory rows')
                    target = value
                if flag == '--bin':
                    bins.append(value)
            elif equal:
                raise ValueError(f'unexpected value for {flag}')
        elif word.startswith('-') or family not in ('test', 'llvm-cov'):
            raise ValueError(f'unclassified argument {word}')
        i += 1
    if not selected or (selected and selected[0] == '--exclude'):
        selected.insert(0, '--workspace')
    if nextest_mode is not None and nextest_options != {'--partition', '--profile'}:
        raise ValueError('nextest requires partition and CI profile')
    if coverage_nextest and nextest_options != {'--profile'}:
        raise ValueError('llvm-cov nextest requires the CI profile')
    return {'selection': selected, 'features': features, 'edges': edges, 'target': target,
            'bins': None if all_bins or not target_filters else bins}


def parse_tree(output):
    """Read package occurrences and follow Cargo's deduplicated subtree links.

    A node includes its source, version and resolved features. Root views
    follow this one resolution, preserving workspace feature unification.
    """
    nodes, children, roots, stack, definitions, references = {}, {}, {}, [], set(), set()
    pattern = re.compile(r'(\d+)([A-Za-z0-9_-]+) v(\d+\.\d+\.\d+(?:[-+][\w.+-]+)?)'
                         r'( \([^|\n]+\))?\|([\w+.,-]*)( \(\*\))?')
    for line in output.splitlines():
        if not line:
            continue
        match = pattern.fullmatch(line)
        if match is None:
            raise ValueError(f'invalid cargo tree line: {line!r}')
        depth, name, version, source, features, repeated = match.groups()
        depth = int(depth)
        if depth > len(stack):
            raise ValueError(f'invalid cargo tree depth: {line!r}')
        key = (name, version, source, features)
        nodes[key] = (name, FEATURE in features.split(','))
        children.setdefault(key, set())
        if depth:
            children[stack[depth - 1]].add(key)
        else:
            if name in roots:
                raise ValueError(f'duplicate cargo tree root: {name}')
            roots[name] = key
        stack[depth:] = [key]
        (references if repeated else definitions).add(key)
    if not roots or references - definitions:
        raise ValueError('cargo tree has no roots or an unresolved subtree')

    def states(keys):
        found = {}
        for key in keys:
            name, enabled = nodes[key]
            found.setdefault(name, []).append(enabled)
        return found

    def reachable(root):
        seen, pending = set(), [root]
        while pending:
            key = pending.pop()
            if key not in seen:
                seen.add(key)
                pending.extend(children[key])
        return states(seen)

    return {'all': states(nodes), 'roots': {name: reachable(key) for name, key in roots.items()}}


def relied_state(translated):
    """on: an explicit mainnet-write, or kept defaults that select a binary package."""
    features, selection = translated['features'], translated['selection']
    if FEATURE in ','.join(features).replace('/', ',').split(','):
        return 'on'
    if '--no-default-features' in features:
        return 'off'
    named, excluded = selected_packages(selection)
    binaries = set(DEFAULTS)
    return 'on' if ('--workspace' in selection and binaries - excluded) or named & binaries else 'off'


def graph_state(root, translated):
    # The package format includes resolved features on every occurrence.
    args = ['tree', '--locked', '--offline', '--prefix', 'depth', '--target', translated['target'],
            '-e', translated['edges'], '-f', '{p}|{f}',
            *translated['selection'], *translated['features']]
    return parse_tree(run_cargo(root, args))


def query_key(row):
    return json.dumps({key: row[key] for key in ('selection', 'features', 'edges', 'target')}, sort_keys=True)


def binary_views(graph, row):
    selection = row['selection']
    named, excluded = selected_packages(selection)
    views = {}
    for package, binary in BINARY_NAMES.items():
        selected = (('--workspace' in selection and package not in excluded) or package in named)
        selected = selected and (row['bins'] is None or binary in row['bins'])
        views[package] = graph['roots'].get(package, {}) if selected else None
    return views


def runner_label(runner, values):
    """A job's runs-on value with its variables expanded, a label of RUNNER_TARGETS."""
    if not isinstance(runner, str):
        raise ValueError('unresolvable runner host')
    runner = expand(runner, values)
    if runner not in RUNNER_TARGETS:
        raise ValueError(f'unknown runner {runner}')
    return runner


def runner_target(runner, values):
    """The implicit target triple of a job's runner."""
    return RUNNER_TARGETS[runner_label(runner, values)]


def resolve_context(runner, values, translated):
    host = runner_target(runner, values)
    target = translated['target'] or host
    if not re.fullmatch(r'[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+){2,}', target):
        raise ValueError(f'unresolvable target {target!r}')
    return {**translated, 'target': target, 'runner': runner_label(runner, values)}


def expand(command, env):
    def expression(match):
        key = match[1].strip()
        if key.startswith('env.'):
            key = key[4:]
        if key not in env:
            raise ValueError(f'unresolved variable {key}')
        return str(env[key])
    command = re.sub(r'\$\{\{\s*(.*?)\s*\}\}', expression, command)
    def shell(match):
        key = match[1] or match[2]
        if key not in env:
            raise ValueError(f'unresolved variable {key}')
        return str(env[key])
    result = re.sub(r'\$\{([\w]+)\}|\$([A-Za-z_]\w*)', shell, command)
    if '$' in result:
        raise ValueError('unresolved variable in ' + result)
    return result


def check_heredoc(heredoc, source):
    """Refuse a heredoc body whose cargo or cross text could execute."""
    text = '\n'.join(heredoc['lines'])
    if not CARGO_WORD.search(text):
        return
    where = f"{source}:{heredoc['number']}"
    if heredoc['interpreter']:
        raise ValueError(f'{where}: an interpreter executes a heredoc that '
                         f'runs cargo or cross: {heredoc["line"]}')
    if not heredoc['quoted'] and ('$(' in text or '`' in text):
        raise ValueError(f'{where}: a substitution in an unquoted heredoc '
                         f'runs cargo or cross: {heredoc["line"]}')


def here_string_reader(word, own):
    """Return why the command word that reads a here-string whose text runs
    cargo or cross is refused, or None.

    own is true for the command of the here-string's own segment and false
    for a command a pipe feeds. The scanner reads only a BARE_WORD that
    names neither an interpreter nor a COMMAND_RUNNER.
    """
    if own and not word:
        return 'a here-string before the command word runs cargo or cross'
    if not BARE_WORD.fullmatch(word):
        return 'an unmodelled command word reads a here-string that runs cargo or cross'
    if INTERPRETER_WORD.fullmatch(word):
        return 'an interpreter or a command runner reads a here-string that runs cargo or cross'
    return None


def commands(text, source='run block'):
    """Extract the cargo and cross calls of shell text.

    Quoted words, comments and heredoc bodies are data. A command
    substitution, $( ) or a backtick pair, opens a new shell context even
    inside a double-quoted word. A call starts a command: at the start of
    a line, or after a blank, a slash, a parenthesis, ;, &, | or a
    backtick. A heredoc's delimiter is a HEREDOC word, and its body ends
    at the first physical line that equals the delimiter as it stands;
    any other text after << raises ValueError, and so does a body line of
    an unquoted heredoc that ends in a backslash, which the shell joins
    with the next line. Syntax the scanner does not model also raises
    ValueError naming the source, the line and the construct when its
    text runs cargo or cross: a shell's -c script, eval, a heredoc that an
    interpreter executes, a substitution inside an unquoted heredoc, and a
    here-string that here_string_reader refuses for the command word of
    its segment or of a command that a pipe outside quotes after it feeds.
    A segment starts after ;, &, | or (. A substitution keeps its own
    segment and pipeline, and the outer ones resume after it.
    """
    pending, body = [], None
    for number, line in numbered_lines(text, lambda: body is not None):
        if body is not None:
            if line == body['delimiter']:
                check_heredoc(body, source)
                body = pending.pop(0) if pending else None
            elif not body['quoted'] and line.endswith('\\'):
                raise ValueError(f'{source}:{number}: a heredoc body line the scanner '
                                 f'cannot place: {line}')
            else:
                body['lines'].append(line)
            continue
        # Each substitution context keeps its quote, segment, pipeline state
        # and depth of plain parentheses; only a ) at depth zero ends $( ).
        quote, stack, segment, fed, depth = None, [], 0, False, 0
        i = 0
        while i < len(line):
            char = line[i]
            if char == "\\" and quote != "'":
                i += 2
                continue
            if line[i:i + 2] == '$(' and quote != "'":
                stack.append((quote, segment, fed, depth, ')'))
                quote, segment, fed, depth = None, i + 2, False, 0
                i += 2
                continue
            if char == '`' and quote != "'":
                if stack and stack[-1][4] == '`':
                    quote, segment, fed, depth, _ = stack.pop()
                else:
                    stack.append((quote, segment, fed, depth, '`'))
                    quote, segment, fed, depth = None, i + 1, False, 0
                i += 1
                continue
            if char == ')' and quote is None and depth:
                depth -= 1
            elif char == ')' and quote is None and stack and stack[-1][4] == ')':
                quote, segment, fed, depth, _ = stack.pop()
            elif char in ("'", '"'):
                quote = None if quote == char else char if quote is None else quote
            elif quote is None:
                if char == '#' and (i == 0 or line[i - 1] in BLANKS):
                    break
                if char in ';&|(':
                    # A pipe hands a here-string's text to the next command;
                    # ||, ;, & and ( end that pipeline.
                    pipe = char == '|' and '|' not in (line[i - 1:i], line[i + 1:i + 2])
                    if pipe and fed:
                        reader = COMMAND_WORD.match(line, i + 2 if line[i + 1:i + 2] == '&' else i + 1)[1]
                        problem = here_string_reader(reader, False)
                        if problem:
                            raise ValueError(f'{source}:{number}: {problem}: {line}')
                    elif not pipe and line[i - 1:i + 1] != '|&':
                        fed = False
                    depth += char == '('
                    segment = i + 1
                if line.startswith('<<<', i):
                    if CARGO_WORD.search(line, i):
                        problem = here_string_reader(COMMAND_WORD.match(line, segment, i)[1], True)
                        if problem:
                            raise ValueError(f'{source}:{number}: {problem}: {line}')
                        fed = True
                    i += 3
                    continue
                if line.startswith('<<', i):
                    heredoc = HEREDOC.match(line, i)
                    if heredoc is None:
                        raise ValueError(f'{source}:{number}: a heredoc the scanner does not '
                                         f'model: {line}')
                    pending.append({
                        'delimiter': next(group for group in heredoc.groups() if group),
                        'quoted': heredoc[1] is None, 'lines': [], 'number': number,
                        'interpreter': bool(INTERPRETER.search(line)), 'line': line})
                    i = heredoc.end()
                    continue
                start = i == 0 or line[i - 1] in ' \t/(;&|`'
                data = start and re.match(r'[ \t]*(echo|printf)\b', line[segment:i])
                if start and not data and SHELL_STRING.match(line, i) and CARGO_WORD.search(line, i):
                    raise ValueError(f'{source}:{number}: a shell string or eval runs '
                                     f'cargo or cross: {line}')
                match = re.match(r'(cargo|cross)[ \t]+', line[i:]) if start else None
                if match and not data:
                    end, argument_quote = i + match.end(), None
                    while end < len(line):
                        c = line[end]
                        if c == "\\":
                            end += 2
                            continue
                        if c in ("'", '"'):
                            argument_quote = None if argument_quote == c else c if argument_quote is None else argument_quote
                        elif argument_quote is None and (c in ';&|)>`' or c == '#' and line[end - 1] in BLANKS):
                            break
                        end += 1
                    call = line[i:end].strip(BLANKS)
                    # Digits joined to > name a file descriptor, not an
                    # argument.
                    if end < len(line) and line[end] == '>' and line[end - 1].isdigit():
                        call = re.sub(r'[ \t]+\d+$', '', call)
                    yield call
                    i = end
                    continue
            i += 1
        if pending:
            body = pending.pop(0)
    if body is not None:
        check_heredoc(body, source)


def workflow_inputs(root):
    import yaml
    workflows, scripts = {}, {}
    directory = root / '.github/workflows'
    for path in sorted([*directory.glob('*.yml'), *directory.glob('*.yaml')]):
        document = yaml.safe_load(path.read_text(encoding='utf-8'))
        workflows[path.name] = document
        for job in (document.get('jobs') or {}).values():
            for step in job.get('steps', []):
                for reference in SCRIPT_REF.findall(run_text(step)):
                    scripts[reference] = None
    # Include transitive script references and local composite actions.
    actions = root / '.github/actions'
    for path in sorted([*actions.rglob('action.yml'), *actions.rglob('action.yaml')]):
        workflows[path.relative_to(root).as_posix()] = yaml.safe_load(path.read_text(encoding='utf-8'))
        for reference in SCRIPT_REF.findall(path.read_text(encoding='utf-8')):
            scripts[reference] = None
        for script in path.parent.rglob('*.sh'):
            scripts[script.relative_to(root).as_posix()] = None
    pending = list(scripts)
    while pending:
        reference = pending.pop()
        path = root / reference
        if not path.is_file():
            raise ValueError(f'missing named script {reference}')
        source = path.read_text(encoding='utf-8')
        scripts[reference] = source
        if reference in DATA_SCRIPTS or path.suffix == '.py':
            continue
        for child in SCRIPT_REF.findall('\n'.join(logical_lines(source))):
            if child not in scripts:
                scripts[child] = None
                pending.append(child)
    return workflows, scripts


def script_commands(path, source):
    """Yield a script's cargo calls; in Python, only literal subprocess
    calls count, never command examples or fixtures."""
    if path.suffix != '.py':
        yield from commands(source, path.as_posix())
        return
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or not node.args:
            continue
        if node.func.attr not in ('run', 'Popen', 'check_call', 'check_output', 'system', 'popen', 'execvp', 'execvpe'):
            continue
        argument = node.args[0]
        try:
            value = ast.literal_eval(argument)
        except (ValueError, TypeError):
            if isinstance(argument, (ast.List, ast.Tuple)) and argument.elts and isinstance(argument.elts[0], ast.Constant):
                if argument.elts[0].value in ('cargo', 'cross'):
                    raise ValueError('unresolved Python cargo argument') from None
            continue
        if isinstance(value, (list, tuple)) and value and value[0] in ('cargo', 'cross'):
            if not all(isinstance(word, str) for word in value):
                raise ValueError('non-string Python cargo argument')
            yield shlex.join(value)
        elif isinstance(value, str):
            yield from commands(value, path.as_posix())


def step_scripts(text, scripts):
    """Yield (path, source) of each non-data script a run block names,
    transitively, in the order the inventory reads them."""
    pending = list(dict.fromkeys(SCRIPT_REF.findall(text)))
    seen = set()
    while pending:
        reference = pending.pop(0)
        if reference in seen:
            continue
        seen.add(reference)
        if reference in DATA_SCRIPTS:
            continue
        path = pathlib.Path(reference)
        source = scripts[reference]
        yield path, source
        if path.suffix != '.py':
            pending.extend(SCRIPT_REF.findall('\n'.join(logical_lines(source))))


def testnet_suite_entries(source, share=''):
    numerator, denominator = 1, 1
    if share:
        if not re.fullmatch(r'[1-9][0-9]*/[1-9][0-9]*', str(share)):
            raise ValueError('invalid testnet SHARE')
        numerator, denominator = map(int, share.split('/'))
        if numerator > denominator:
            raise ValueError('invalid testnet SHARE')
    suites = re.search(r'^SUITES=\((.*?)^\)', source, re.M | re.S)
    if not suites:
        raise ValueError('SUITES literal is missing')
    for index, suite in enumerate(shlex.split(suites[1], comments=True)):
        # The script splits an entry on IFS: space, tab and line feed.
        fields = [field for field in re.split(r'[ \t\n]+', suite) if field]
        if len(fields) != 3:
            raise ValueError('invalid SUITES entry')
        if index % denominator == numerator - 1:
            yield dict(zip(('crate', 'feature', 'target'), fields))


def testnet_child_suites(source):
    """The MCP suites the testnet acceptance driver prebuilds a child for."""
    listed = re.search(r'^CHILD_DRIVER_SUITES=\((.*?)^\)', source, re.M | re.S)
    if not listed:
        raise ValueError(f'{TESTNET_DRIVER}: CHILD_DRIVER_SUITES literal is missing')
    suites = shlex.split(listed[1], comments=True)
    targets = {entry['target'] for entry in testnet_suite_entries(source) if entry['crate'] == PACKAGES[3]}
    if not suites or not set(suites) <= targets:
        raise ValueError(f'{TESTNET_DRIVER}: CHILD_DRIVER_SUITES names a suite outside the MCP SUITES entries')
    return set(suites)


def testnet_feature_lists(root, source, entry):
    """The distinct feature lists the testnet acceptance driver passes one
    SUITES entry, off first; refuses a driver whose suite_features or
    features assignment differs from the reviewed text."""
    functions = re.findall(r'^suite_features\(\)[ \t]*\{\n.*?^\}', source, re.M | re.S)
    if functions != [TESTNET_FEATURES_FUNCTION]:
        raise ValueError(f'{TESTNET_DRIVER}: suite_features differs from the reviewed text')
    assignments = [line.strip(BLANKS) for line in source.split('\n')
                   if re.search(r'(?<![\w-])features=', line)]
    if assignments != [TESTNET_FEATURES_ASSIGNMENT] * 3:
        raise ValueError(f'{TESTNET_DRIVER}: the features assignment differs from the reviewed text')
    manifest = pathlib.Path(root) / 'crates' / entry['crate'] / 'Cargo.toml'
    if not manifest.is_file():
        raise ValueError(f'{TESTNET_DRIVER}: no manifest for suite crate {entry["crate"]}')
    lists = [entry['feature']]
    if re.search(r'^mainnet-write *=', manifest.read_text(encoding='utf-8'), re.M):
        lists.append(f'{FEATURE},{entry["feature"]}')
    return lists


def provider_entry(text):
    return [line for line in text.splitlines() if TESTNET_DRIVER in line] == [TESTNET_PROVIDER_ENTRY]


def check_provider_build(source):
    bodies = re.findall(r'^build_provider_preflight\(\)[ \t]*\{\n.*?^\}', source, re.M | re.S)
    if len(bodies) != 1 or list(script_commands(pathlib.Path(TESTNET_DRIVER), bodies[0])) != [TESTNET_PROVIDER_BUILD]:
        raise ValueError('provider build command differs from the reviewed command')


def oracle_entry(text):
    return [line for line in text.splitlines() if TESTNET_DRIVER in line] == [TESTNET_ORACLE_ENTRY]


def check_oracle_build(source):
    bodies = re.findall(r'^build_oracle_outcome\(\)[ \t]*\{\n.*?^\}', source, re.M | re.S)
    if len(bodies) != 1 or list(script_commands(pathlib.Path(TESTNET_DRIVER), bodies[0])) != [TESTNET_ORACLE_BUILD]:
        raise ValueError('oracle outcome build command differs from the reviewed command')


def platform_entry(text):
    return [line for line in text.splitlines() if TESTNET_DRIVER in line] == [TESTNET_PLATFORM_ENTRY]


def check_platform_build(source):
    bodies = re.findall(r'^build_platform_provisioning\(\)[ \t]*\{\n.*?^\}', source, re.M | re.S)
    if len(bodies) != 1 or tuple(script_commands(pathlib.Path(TESTNET_DRIVER), bodies[0])) != TESTNET_PLATFORM_BUILDS:
        raise ValueError('platform build commands differ from the reviewed commands')


def browser_entry(text):
    return [line for line in text.splitlines() if TESTNET_DRIVER in line] == [TESTNET_BROWSER_ENTRY]


def check_browser_build(source):
    bodies = re.findall(r'^build_browser_origin\(\)[ \t]*\{\n.*?^\}', source, re.M | re.S)
    if len(bodies) != 1 or tuple(script_commands(pathlib.Path(TESTNET_DRIVER), bodies[0])) != TESTNET_BROWSER_BUILDS:
        raise ValueError('browser build commands differ from the reviewed commands')


def inventory(root, workflows, scripts):
    if TESTNET_DRIVER in scripts:
        source = scripts[TESTNET_DRIVER]
        check_provider_build(source)
        check_oracle_build(source)
        check_platform_build(source)
        check_browser_build(source)
        functions = re.findall(r'^build_acceptance_binary\(\)[ \t]*\{\n.*?^\}', source, re.M | re.S)
        if functions != [TESTNET_BINARY_FUNCTION] or source.splitlines().count(TESTNET_BINARY_CALL) != 1:
            raise ValueError(f'{TESTNET_DRIVER}: isolated binary build differs from the reviewed text')
    rows = []
    def add(workflow, job, step, source, command, env, runner, matrix):
        provider_build = source == TESTNET_DRIVER and command == TESTNET_PROVIDER_BUILD
        oracle_build = source == TESTNET_DRIVER and command == TESTNET_ORACLE_BUILD
        platform_build = source == TESTNET_DRIVER and command in TESTNET_PLATFORM_BUILDS
        browser_build = source == TESTNET_DRIVER and command in TESTNET_BROWSER_BUILDS
        if source == TESTNET_DRIVER:
            platform_job = (workflow, job) == ('testnet.yml', 'platform-build')
            if platform_job and not platform_entry(env['_run']):
                raise ValueError('platform build entry differs from the reviewed command')
            if platform_build != platform_job:
                return
            browser_job = (workflow, job) == ('testnet.yml', 'browser-build')
            if browser_job and not browser_entry(env['_run']):
                raise ValueError('browser build entry differs from the reviewed command')
            if browser_build != browser_job:
                return
            build_job = (workflow, job) == ('testnet.yml', 'provider-build')
            if build_job and not provider_entry(env['_run']):
                raise ValueError('provider build entry differs from the reviewed command')
            if provider_build != build_job:
                return
            oracle_job = (workflow, job) == ('testnet.yml', 'oracle-build')
            if oracle_job and not oracle_entry(env['_run']):
                raise ValueError('oracle outcome build entry differs from the reviewed command')
            if oracle_build != oracle_job:
                return
        words = shlex.split(command)
        family, _ = subcommand(words)
        # Packaged and installed sources are checked by their binary markers.
        resolving = family in FAMILIES
        variants = [env]
        if resolving and matrix:
            if set(matrix) != {'include'} or not isinstance(matrix['include'], list) or not matrix['include']:
                raise ValueError('unresolvable runner matrix')
            variants = [{**env, **{f'matrix.{key}': value for key, value in cell.items()}}
                        for cell in matrix['include']]
        if '$feature' in command and source == 'ci.yml':
            loop = re.search(r'for[ \t]+feature[ \t]+in[ \t]+([^;\n]+);[ \t]*do', env['_run'])
            if loop is None or '$' in loop[1]:
                raise ValueError('feature loop must have a literal feature list')
            variants = [{**values, 'feature': f} for values in variants for f in shlex.split(loop[1])]
        if source.endswith('/release/build.sh'):
            builds = []
            for values in variants:
                target = values.get('matrix.target', runner_target(runner, values))
                if (words[0] == 'cross') == (target == 'aarch64-unknown-linux-gnu'):
                    builds.append({**values, 'TARGET': target})
            variants = builds
        if source.endswith('run-testnet-acceptance.sh') and family != 'build' and not (platform_build or browser_build):
            prebuild = command == TESTNET_PREBUILD
            if '--no-run' in words and not (prebuild or provider_build or oracle_build):
                raise ValueError(f'{TESTNET_DRIVER}: the paired prebuild differs from the reviewed text')
            children = testnet_child_suites(scripts[source]) if prebuild else set()
            contexts, variants, seen = variants, [], set()
            for values in contexts:
                for entry in testnet_suite_entries(scripts[source], values.get('SHARE', '')):
                    provider = entry['target'] == TESTNET_PROVIDER_TARGET
                    if provider_build and not provider:
                        continue
                    if oracle_build and entry['target'] != TESTNET_ORACLE_TARGET:
                        continue
                    if entry['target'] in (TESTNET_PROVIDER_TARGET, TESTNET_PLATFORM_TARGET, TESTNET_BROWSER_TARGET, TESTNET_ORACLE_TARGET) and '--delegate-provider-preflight' in values['_run']:
                        continue
                    if prebuild and (entry['crate'] != PACKAGES[3] or entry['target'] not in children):
                        continue
                    for features in testnet_feature_lists(root, scripts[source], entry):
                        variant = {**values, **entry, 'features': features}
                        key = expand(command, variant)
                        if prebuild and key in seen:
                            continue
                        seen.add(key)
                        variants.append(variant)
        for values in variants:
            expanded = expand(command, values) if resolving else command
            if any(word == '--cfg' or word.startswith('--cfg=') for word in shlex.split(expanded)):
                raise ValueError(f'{source}: compiler argument --cfg is forbidden')
            translated = resolve_context(runner, values, translate(expanded)) if resolving else None
            rows.append({'workflow': workflow, 'job': job, 'step': step, 'source': source,
                         'command': expanded, 'relied_on': relied_state(translated) if resolving else 'not relied on',
                         **(translated or {'selection': [], 'features': [], 'edges': None, 'target': None})})
    for workflow, document in workflows.items():
        jobs = document.get('jobs') or {'composite': {'steps': document.get('runs', {}).get('steps', [])}}
        for job_name, job in jobs.items():
            env = {**document.get('env', {}), **job.get('env', {})}
            matrix = job.get('strategy', {}).get('matrix', {})
            for step in job.get('steps', []):
                values = {**env, **step.get('env', {}), '_run': run_text(step)}
                name = step.get('name', step.get('uses', 'unnamed'))
                text = run_text(step)
                for command in commands(text, f'{workflow}:{job_name}:{name}'):
                    add(workflow, job_name, name, workflow, command, values, job.get('runs-on'), matrix)
                for path, source in step_scripts(text, scripts):
                    for command in script_commands(path, source):
                        add(workflow, job_name, name, path.as_posix(), command, values, job.get('runs-on'), matrix)
    return sorted(rows, key=lambda row: json.dumps(row, sort_keys=True))


def activates(command, env):
    """Whether a cargo or cross call enables mainnet-write.

    The variables env defines are expanded first. An activation is a
    --features or -F value that names the feature, for any package.
    """
    def value(match):
        key = (match[1] or match[2] or match[3]).strip()
        key = key[4:] if key.startswith('env.') else key
        return str(env.get(key, match[0]))
    text = re.sub(r'\$\{\{\s*([^}]*?)\s*\}\}|\$\{(\w+)\}|\$([A-Za-z_]\w*)', value, command)
    words = shlex.split(text)
    lists, i = [], 2
    while i < len(words) and words[i] != '--':
        word = words[i]
        if word in ('--features', '-F') and i + 1 < len(words):
            lists.append(words[i + 1])
            i += 1
        elif word.startswith('--features='):
            lists.append(word.partition('=')[2])
        elif word.startswith('-F') and len(word) > 2:
            lists.append(word[2:])
        i += 1
    items = {item.rsplit('/', 1)[-1] for listed in lists for item in re.split(r'[\s,]+', listed)}
    return FEATURE in items


def rust_code(text):
    """Lex Rust source into code and string literals.

    Returns the source with every comment blanked, line breaks kept, and
    the string literals as (start, end, value) with their escapes decoded.
    Character literals stay code, so a quote inside one opens no string.
    """
    out, strings, position = [], [], 0
    while (match := RUST_TOKEN.search(text, position)) is not None:
        out.append(text[position:match.start()])
        if match['line'] is not None:
            end = text.find('\n', match.start())
            end = len(text) if end < 0 else end
            out.append(' ' * (end - match.start()))
        elif match['block'] is not None:
            depth, end = 1, match.end()
            while depth and (edge := RUST_BLOCK_EDGE.search(text, end)) is not None:
                depth += 1 if edge[0] == '/*' else -1
                end = edge.end()
            if depth:
                raise ValueError('unterminated block comment')
            out.append(re.sub(r'[^\n]', ' ', text[match.start():end]))
        elif match['raw'] is not None:
            closing = '"' + match['hashes']
            end = text.find(closing, match.end())
            if end < 0:
                raise ValueError('unterminated raw string')
            end += len(closing)
            strings.append((match.start(), end, text[match.end():end - len(closing)]))
            out.append(text[match.start():end])
        elif match['string'] is not None:
            body = RUST_STRING_BODY.match(text, match.end())
            if body is None:
                raise ValueError('unterminated string')
            end = body.end()
            strings.append((match.start(), end, rust_unescape(body[0][:-1])))
            out.append(text[match.start():end])
        else:
            end = match.end()
            out.append(match[0])
        position = end
    out.append(text[position:])
    return ''.join(out), strings


def rust_unescape(body):
    def value(match):
        if match[1] or match[2]:
            return chr(int(match[1] or match[2], 16))
        if match[3] is None:
            return ''
        return {'n': '\n', 'r': '\r', 't': '\t', '0': '\0'}.get(match[3], match[3])
    return RUST_ESCAPE.sub(value, body)


def directive_problems(value):
    """Yield why lines of a println! format literal escape D4.

    A line with a placeholder is safe when its literal head is no prefix
    of a directive, or names a literal key other than rustc-cfg. A literal
    rustc-cfg line must not set a feature.
    """
    for line in value.split('\n'):
        plain = line.replace('{{', '\0').replace('}}', '\0')
        cut = plain.find('{')
        head = plain if cut < 0 else plain[:cut]
        directive = DIRECTIVE.match(head)
        if directive is None:
            if cut >= 0 and (head.startswith('cargo:') or 'cargo:'.startswith(head)):
                yield 'formatted directive without a literal key'
        elif directive[1] == 'rustc-cfg':
            if cut >= 0:
                yield 'formatted rustc-cfg directive'
            elif re.match(r'\s*feature\b', head[directive.end():]):
                yield 'rustc-cfg sets a feature'


def format_arguments(code, bare, strings, start):
    """Return (statement end, arguments) of the println! call whose format
    literal starts at start: each argument as (name or None, literal value
    or None for an expression the check cannot read)."""
    ends = {s: (e, value) for s, e, value in strings}
    position, depth, pieces, piece = ends[start][0], 0, [], None
    while position < len(bare):
        char = bare[position]
        if char in '([{':
            depth += 1
        elif char in ')]}':
            if depth == 0:
                break
            depth -= 1
        elif char == ',' and depth == 0:
            if piece is not None:
                pieces.append((piece, position))
            piece = position + 1
        position += 1
    if piece is not None:
        pieces.append((piece, position))
    arguments = []
    for first, last in pieces:
        segment = code[first:last]
        if not segment.strip():
            continue
        named = NAMED_ARGUMENT.match(segment)
        offset = first + (named.end() if named else len(segment) - len(segment.lstrip()))
        literal = ends.get(offset)
        plain = literal is not None and not code[literal[0]:last].strip()
        arguments.append((named[1] if named else None, literal[1] if plain else None))
    return position, arguments


def cfg_emissions(text, reviewed=frozenset()):
    """Yield (line number, problem, line) for each refused build output.

    Standard output reaches cargo only through println! with a literal
    format; print! and output handles fail closed, and so does a rustc-cfg
    literal that is no println! format. A formatted line is accepted only
    when each placeholder is {} or {name}, without an index or a format
    specification, and either each argument is a plain string literal free
    of DIRECTIVE_TOKENS and each named placeholder names such an argument,
    or its statement is one of reviewed.
    """
    code, strings = rust_code(text)
    bare = list(code)
    for start, end, _ in strings:
        bare[start:end] = ' ' * (end - start)
    bare = ''.join(bare)
    lines = text.splitlines()
    def where(position):
        number = text.count('\n', 0, position) + 1
        return number, lines[number - 1].strip()
    formats = set()
    for match in re.finditer(r'(?<![\w])(?:print\s*!|stdout(?![\w]))', bare):
        number, line = where(match.start())
        yield number, 'unsupported standard output', line
    starts = {start: value for start, _, value in strings}
    for match in re.finditer(r'(?<![\w])println\s*!\s*\(', bare):
        number, line = where(match.start())
        start = match.end()
        while start < len(code) and code[start].isspace():
            start += 1
        if code[start:start + 1] == ')':
            continue
        if start not in starts:
            yield number, 'println! format is not a string literal', line
            continue
        formats.add(start)
        for problem in directive_problems(starts[start]):
            yield number, problem, line
        end, arguments = format_arguments(code, bare, strings, start)
        names = {name for name, value in arguments if name and value is not None}
        fields = PLACEHOLDER.findall(starts[start].replace('{{', '').replace('}}', ''))
        captured = [field for field in fields if field and field not in names]
        statement = ' '.join(code[match.start():end + 1].split())
        if any(field and not PLACEHOLDER_NAME.fullmatch(field) for field in fields):
            yield number, 'formatted output with a format specification', line
        elif (captured or any(value is None for _, value in arguments)) and statement not in reviewed:
            yield number, 'formatted output with a non-literal argument', line
        elif any(token in value for _, value in arguments if value for token in DIRECTIVE_TOKENS):
            yield number, 'formatted output argument can start a directive', line
    for start, _, value in strings:
        if 'rustc-cfg' in value and start not in formats:
            number, line = where(start)
            yield number, 'rustc-cfg outside a println! format', line


class Checker:
    def __init__(self, root):
        self.root = root
        self.errors = []
        self.metadata = json.loads(run_cargo(root, ['metadata', '--format-version', '1', '--locked', '--offline', '--no-deps']))
        self.packages = {p['name']: p for p in self.metadata['packages']}

    def fail(self, rule, message):
        self.errors.append(f'{rule}: {message}')

    def reaches(self, package, feature, targets, seen=None, test_packages=()):
        seen = set() if seen is None else seen
        key = (package, feature)
        if key in seen:
            return False
        seen.add(key)
        if feature in targets:
            return True
        data = self.packages.get(package)
        if not data:
            return False
        for edge in data['features'].get(feature, []):
            if '/' in edge:
                dependency, child = edge.split('/', 1)
                dependency = dependency.rstrip('?')
                for dep in data['dependencies']:
                    if (dep.get('rename') or dep['name']) != dependency:
                        continue
                    if self.reaches(dep['name'], child, targets, seen, test_packages):
                        return True
                    if '?' not in edge and dep.get('optional') and self.dependency_reaches(dep, targets, seen, test_packages):
                        return True
            elif edge.startswith('dep:'):
                for dep in data['dependencies']:
                    if (dep.get('rename') or dep['name']) == edge[4:] and self.dependency_reaches(dep, targets, seen, test_packages):
                        return True
            elif self.reaches(package, edge, targets, seen, test_packages):
                return True
        return False

    def dependency_reaches(self, dependency, targets, seen=None, test_packages=()):
        if dependency['name'] in test_packages:
            return True
        features = list(dependency['features'])
        if dependency['uses_default_features']:
            features.append('default')
        return any(self.reaches(dependency['name'], feature, targets, seen, test_packages) for feature in features)

    def D1(self):
        """The pinned declarations and defaults hold; nothing else reaches the feature."""
        for package, expected in DECLARATIONS.items():
            if self.packages.get(package, {}).get('features', {}).get(FEATURE) != expected:
                self.fail('D1', f'{package}: declaration differs')
        for package, expected in DEFAULTS.items():
            if self.packages.get(package, {}).get('features', {}).get('default') != expected:
                self.fail('D1', f'{package}: default differs')
        for name, package in self.packages.items():
            for feature in package['features']:
                if feature == FEATURE and name in DECLARATIONS:
                    continue
                if feature == 'default' and name in DEFAULTS:
                    continue
                if self.reaches(name, feature, {FEATURE}):
                    self.fail('D1', f'{name}/{feature} reaches {FEATURE}')
            for dependency in package['dependencies']:
                if dependency['kind'] is None and self.dependency_reaches(dependency, {FEATURE}):
                    self.fail('D1', f'{name}: normal dependency {dependency["name"]} enables {FEATURE}')

    def D2(self):
        """No dev or build dependency declaration reaches the feature."""
        for name, package in self.packages.items():
            for dependency in package['dependencies']:
                if dependency['kind'] in ('dev', 'build') and self.dependency_reaches(dependency, {FEATURE}):
                    self.fail('D2', f'{name}: {dependency["kind"]} dependency enables {FEATURE}')

    def D3(self):
        """The inventory matches; resolved graphs hold the relied-on state."""
        for name in PACKAGES:
            if name not in self.packages:
                self.fail('D3', f'queried package missing from metadata: {name}')
                return
        executables = {name: sorted(target['name'] for target in self.packages[name]['targets']
                                    if 'bin' in target['kind'])
                       for name in PACKAGES}
        executables = {name: binaries for name, binaries in executables.items() if binaries}
        expected_executables = {name: [binary] for name, binary in BINARY_NAMES.items()}
        if executables != expected_executables:
            self.fail('D3', f'executable targets {executables} differ from BINARY_NAMES {expected_executables}')
        actual = inventory(self.root, self.workflows, self.scripts)
        # The records form a multiset: their order carries no meaning.
        expected = Counter(json.dumps(r, sort_keys=True) for r in INVOCATIONS)
        found = Counter(json.dumps(r, sort_keys=True) for r in actual)
        if found != expected:
            for row in sorted((found - expected).elements()):
                self.fail('D3', 'unlisted or changed invocation: ' + row)
            for row in sorted((expected - found).elements()):
                self.fail('D3', 'listed invocation vanished: ' + row)
            return
        queries = {}
        for row in actual:
            if row['relied_on'] == 'not relied on':
                continue
            key = query_key(row)
            if key not in queries:
                queries[key] = graph_state(self.root, row)
            graph = queries[key]
            states = graph['all']
            context = f'{row["workflow"]}:{row["job"]}:{row["step"]}: {row["command"]}: {row["target"]}'
            if row['relied_on'] == 'off' and any(any(v) for v in states.values()):
                enabled = sorted(name for name, values in states.items() if any(values))
                self.fail('D3', f'{context}: resolved {FEATURE} on {", ".join(enabled)}')
            positive = True
            if row['relied_on'] == 'on':
                wanted = POSITIVE_CONTROLS.get(tuple(row['selection']), PACKAGES)
                positive = bool(wanted) and all(states.get(name) and all(states[name]) for name in wanted)
                if not positive:
                    self.fail('D3', f'{context}: positive control lacks feature on {wanted}')
            for package, view in binary_views(graph, row).items():
                binary = BINARY_NAMES[package]
                if view is None:
                    print(f'D3: {context}: {binary}: not selected')
                    continue
                if not view:
                    self.fail('D3', f'{context}: {binary}: graph missing')
                elif row['relied_on'] == 'on' and positive:
                    wanted = POSITIVE_CONTROLS[('-p', package)]
                    if not wanted or not all(view.get(name) and all(view[name]) for name in wanted):
                        self.fail('D3', f'{context}: {binary}: positive control lacks feature on {wanted}')
                print(f'D3: {context}: {binary}: {row["relied_on"]}; {len(view)} packages')
        print(f'D3: {len(queries)} distinct offline target queries')

    def D4(self):
        """No build.rs in the tree or custom-build target emits a feature cfg or an opaque line."""
        paths = {path.resolve() for path in source_files(self.root, ('build.rs',))}
        for package in self.packages.values():
            for target in package['targets']:
                if 'custom-build' in target['kind']:
                    paths.add(pathlib.Path(target['src_path']).resolve())
        for path in sorted(paths):
            try:
                relative = path.relative_to(pathlib.Path(self.root).resolve()).as_posix()
            except ValueError:
                relative = None
            reviewed = REVIEWED_EMISSIONS.get(relative, frozenset())
            for number, problem, line in cfg_emissions(path.read_text(encoding='utf-8'), reviewed):
                self.fail('D4', f'{relative or path}:{number}: {problem}: {line}')

    def D5(self):
        """The tree holds no cargo configuration file."""
        for path in config_paths(self.root):
            self.fail('D5', f'cargo config: {path.relative_to(self.root).as_posix()}')

    def D6(self):
        """Cross.toml holds the pinned image and the pre-build commands."""
        cross = tomllib.loads((self.root / 'Cross.toml').read_text(encoding='utf-8'))
        targets = cross.get('target') if isinstance(cross.get('target'), dict) else {}
        entry = targets.get('aarch64-unknown-linux-gnu')
        entry = entry if isinstance(entry, dict) else {}
        if set(cross) != {'target'} or set(targets) != {'aarch64-unknown-linux-gnu'} \
                or set(entry) != {'image', 'pre-build'}:
            self.fail('D6', 'Cross.toml holds keys outside the image and pre-build allowlist')
        if not re.fullmatch(CROSS_IMAGE, str(entry.get('image'))):
            self.fail('D6', 'Cross.toml image is not a cross-rs aarch64 image pinned by digest')
        if entry.get('pre-build') != CROSS_PRE_BUILD:
            self.fail('D6', 'Cross.toml pre-build commands differ from the allowlist')

    def D7(self):
        """No workflow, action or named script sets a refused variable."""
        def walk(where, value, environment=False):
            # An env mapping reports a refused variable once, as a refused
            # mapping; every other key whose name ends in a flag variable
            # reports a --cfg value.
            if isinstance(value, dict):
                for name, content in value.items():
                    if environment and refused_value(name, content):
                        self.fail('D7', f'{where}: refused env mapping {name}')
                    elif str(name).upper().endswith(('RUSTFLAGS', 'RUSTDOCFLAGS')) and '--cfg' in str(content):
                        self.fail('D7', f'{where}: {name} contains --cfg')
                    walk(where, content, name == 'env' and isinstance(content, dict))
            elif isinstance(value, list):
                for entry in value:
                    walk(where, entry)
            elif isinstance(value, str):
                self.refused_shell(where, value)
        for name, document in self.workflows.items():
            walk(name, document)
        for path, text in self.scripts.items():
            if path not in EXEMPT:
                if pathlib.Path(path).suffix == '.py':
                    self.refused_python(path, text)
                else:
                    self.refused_shell(path, text)

    def refused_shell(self, where, text):
        for number, line in numbered_lines(text):
            names = {match[1] for match in SHELL_ASSIGNMENT.finditer(line)}
            names |= {match[1] for match in POWERSHELL_ASSIGNMENT.finditer(line)}
            for name in sorted(names):
                if refused_value(name, line):
                    self.fail('D7', f'{where}:{number}: refused assignment {name}')
        # A text that names the environment file is read one physical line
        # at a time. A line other than a comment must hold an even number of
        # double quotes and of single quotes, so that no quote carries it
        # into the next line, and a line that names the file must not follow
        # a line that ends in a backslash or a backtick, which joins the two.
        # Only when every line passes is each line that names the file,
        # comments included, read against the shapes.
        if not re.search(r'GITHUB_ENV', text, re.I):
            return
        lines = text.split('\n')
        unplaced = [(number, line) for number, line in enumerate(lines, 1)
                    if (not line.lstrip(BLANKS).startswith('#')
                        and (line.count('"') % 2 or line.count("'") % 2))
                    or (number > 1 and lines[number - 2].endswith(('\\', '`'))
                        and re.search(r'GITHUB_ENV', line, re.I))]
        for number, line in unplaced:
            self.fail('D7', f'{where}:{number}: a line the scanner cannot place in a text '
                            f'that names the environment file: {line.strip(BLANKS)}')
        for number, line in [] if unplaced else enumerate(lines, 1):
            problem = env_file_problem(line)
            if problem:
                self.fail('D7', f'{where}:{number}: {problem}: {line.strip(BLANKS)}')

    def refused_python(self, path, text):
        if path not in ENV_FILE_READERS:
            for number, line in enumerate(text.split('\n'), 1):
                if re.search(r'GITHUB_ENV', line, re.I):
                    self.fail('D7', f'{path}:{number}: environment-file line in a Python '
                                    f'script: {line.strip(BLANKS)}')
        def names(node):
            """Yield (name node, value node) pairs an environment receives."""
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Subscript) and environ(target.value):
                        yield target.slice, node.value
            elif isinstance(node, ast.Call):
                function = node.func
                if isinstance(function, ast.Attribute) and environ(function.value) \
                        and function.attr in ('setdefault', 'update'):
                    if function.attr == 'setdefault' and node.args:
                        yield node.args[0], node.args[1] if len(node.args) > 1 else None
                    for argument in node.args if function.attr == 'update' else ():
                        yield from mapping(argument)
                    for keyword in node.keywords:
                        yield ast.Constant(keyword.arg), keyword.value
                if isinstance(function, ast.Attribute) and function.attr == 'putenv' and node.args:
                    yield node.args[0], node.args[1] if len(node.args) > 1 else None
                for keyword in node.keywords:
                    if keyword.arg == 'env':
                        yield from mapping(keyword.value)
        def mapping(node):
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if key is not None:
                        yield key, value
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == 'dict':
                for keyword in node.keywords:
                    if keyword.arg is not None:
                        yield ast.Constant(keyword.arg), keyword.value
        def environ(node):
            return isinstance(node, ast.Attribute) and node.attr == 'environ'
        for node in ast.walk(ast.parse(text)):
            for key, value in names(node):
                if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
                    self.fail('D7', f'{path}:{node.lineno}: environment name is not a literal')
                    continue
                literal = value.value if isinstance(value, ast.Constant) else ''
                if refused_value(key.value, literal):
                    self.fail('D7', f'{path}:{node.lineno}: refused Python environment {key.value}')

    def D8(self):
        """No workflow, named script or building.md enables every feature."""
        for name, text in self.texts():
            if ALL_FEATURES in text:
                self.fail('D8', f'{name}: forbidden feature umbrella')

    def texts(self):
        for name, document in self.workflows.items():
            yield name, json.dumps(document)
        for path, text in self.scripts.items():
            if path not in EXEMPT:
                yield path, text
        yield 'building.md', (self.root / 'docs/maintainers/building.md').read_text(encoding='utf-8')

    def D9(self):
        """Allow legacy acceptance and the exact provider, oracle, platform and browser build entries."""
        for workflow, document in self.workflows.items():
            top = document.get('env', {})
            jobs = document.get('jobs') or {'composite': {'steps': document.get('runs', {}).get('steps', [])}}
            for job_name, job in jobs.items():
                allowed = workflow == 'ci.yml' and job_name in ('feature-on-clippy', 'feature-on-test', 'feature-on-doc',
                                                                             'feature-on-test-extra')
                allowed = allowed or workflow == 'coverage.yml' and job_name == 'coverage-on'
                where = f'{workflow}:{job_name}'
                for step in job.get('steps', []):
                    text = run_text(step)
                    scripts = list(step_scripts(text, self.scripts))
                    for path, source in scripts:
                        if path.as_posix() == TESTNET_DRIVER:
                            if job_name == 'provider-build' and (workflow != 'testnet.yml' or
                                    not provider_entry(text)):
                                self.fail('D9', f'{where}: provider build entry differs')
                            if job_name == 'oracle-build' and (workflow != 'testnet.yml' or not oracle_entry(text)):
                                self.fail('D9', f'{where}: oracle outcome build entry differs')
                            if job_name == 'platform-build' and (workflow != 'testnet.yml' or not platform_entry(text)):
                                self.fail('D9', f'{where}: platform build entry differs')
                            if job_name == 'browser-build' and (workflow != 'testnet.yml' or not browser_entry(text)):
                                self.fail('D9', f'{where}: browser build entry differs')
                            try:
                                check_provider_build(source)
                                check_oracle_build(source)
                                check_platform_build(source)
                                check_browser_build(source)
                            except ValueError as error:
                                self.fail('D9', f'{where}: {error}')
                            activations = [features for entry in testnet_suite_entries(source)
                                           for features in testnet_feature_lists(self.root, source, entry)
                                           if FEATURE in features.split(',')]
                            if activations and (workflow, job_name, TESTNET_DRIVER) not in TESTNET_ACTIVATION_ALLOWANCE:
                                self.fail('D9', f'{where}: feature activation outside allowed jobs: '
                                          f'{TESTNET_DRIVER} ({activations[0]})')
                    if allowed:
                        continue
                    env = {**top, **job.get('env', {}), **step.get('env', {})}
                    calls = list(commands(text, where))
                    for path, source in scripts:
                        calls.extend(command for command in script_commands(path, source)
                                     if not (path.as_posix() == TESTNET_DRIVER
                                             and command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0], TESTNET_BROWSER_BUILDS[0])
                                             and (workflow, job_name, TESTNET_DRIVER) in TESTNET_ACTIVATION_ALLOWANCE))
                    for command in calls:
                        if activates(command, env):
                            self.fail('D9', f'{where}: feature activation outside allowed jobs: {command}')
        for path, text in self.scripts.items():
            if path in DATA_SCRIPTS:
                continue
            for command in script_commands(pathlib.Path(path), text):
                if path == TESTNET_DRIVER and command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0], TESTNET_BROWSER_BUILDS[0]):
                    continue
                if activates(command, {}):
                    self.fail('D9', f'{path}: feature activation: {command}')

    def D10(self):
        """CI and documented feature lists equal the declared features."""
        expected = set().union(*(p['features'] for p in self.packages.values())) - {'default', FEATURE}
        actual = self.workflows['ci.yml'].get('env', {}).get('FEATURES_EXCEPT_MAINNET_WRITE', '')
        if set(actual.split(',')) != expected:
            self.fail('D10', 'CI feature set differs from metadata')
        docs = (self.root / 'docs/maintainers/building.md').read_text(encoding='utf-8')
        match = re.search(r'^FEATURES_EXCEPT_MAINNET_WRITE=["\']?([\w,-]+)', docs, re.M)
        if not match or set(match[1].split(',')) != expected:
            self.fail('D10', 'documented feature set differs from metadata')

    def D11(self):
        """Release, publish and rehearsal expect the marker on."""
        for workflow in ('release.yml', 'publish.yml', 'release-rehearsal.yml'):
            if self.workflows[workflow].get('env', {}).get('EXPECTED_MAINNET_WRITE') != 'on':
                self.fail('D11', f'{workflow}: expected marker is not on')

    def D12(self):
        """The marker literal appears only in core's two cfg arms."""
        for path in (self.root / 'crates').rglob('*.rs'):
            text = rust_code(path.read_text(encoding='utf-8'))[0]
            count = text.count(MARKER)
            expected = 2 if path.relative_to(self.root).as_posix() == 'crates/stellar-agent-core/src/build_info.rs' else 0
            if count != expected:
                self.fail('D12', f'{path.relative_to(self.root).as_posix()}: {count} marker literals, expected {expected}')

    def D13(self):
        """Product features and dependencies activate no test-only code."""
        tests, products = set(TEST_FEATURES), set(PRODUCT_FEATURES)
        for name, package in self.packages.items():
            for feature in package['features']:
                if (feature in tests) == (feature in products):
                    self.fail('D13', f'{name}/{feature} must be classified exactly once')
                if feature in products and self.reaches(name, feature, tests, test_packages=TEST_PACKAGES):
                    self.fail('D13', f'{name}/{feature} reaches a test feature or package')
            for dependency in package['dependencies']:
                if dependency['kind'] in (None, 'build') and not dependency['optional'] and self.dependency_reaches(
                        dependency, tests, test_packages=TEST_PACKAGES):
                    self.fail('D13', f'{name}: {dependency["kind"] or "normal"} dependency {dependency["name"]} enables test code')

    def D14(self):
        """Every development graph enables storage isolation."""
        protected = {'stellar-agent-' + name for name in ('core', 'network', 'headless-keyring', 'smart-account')}
        storage = protected | {'directories', 'apple-native-keyring-store', 'dbus-secret-service-keyring-store', 'windows-native-keyring-store'}
        for member in self.packages:
            for target in ('x86_64-unknown-linux-gnu', 'aarch64-apple-darwin', 'x86_64-pc-windows-msvc'):
                for flags in ([], ['--no-default-features']):
                    args = ['tree', '--locked', '--offline', '-p', member, '--target', target,
                            '-e', 'normal,build,dev', '--prefix', 'depth', '-f', '{p}|{f}', *flags]
                    for line in run_cargo(self.root, args).splitlines():
                        match = re.match(r'\d+(\S+) v[^|]+\|([^ ]*)', line)
                        if match and match[1] in protected and 'test-helpers' not in match[2].split(','):
                            self.fail('D14', f'{member} {target} {flags}: {match[1]} lacks isolation')
        for target in ('x86_64-unknown-linux-gnu', 'aarch64-apple-darwin', 'x86_64-pc-windows-msvc'):
            data = json.loads(run_cargo(self.root, ['metadata', '--locked', '--offline', '--all-features',
                                                   '--filter-platform', target, '--format-version', '1']))
            names = {package['id']: package['name'] for package in data['packages']}
            nodes = {node['id']: node for node in data['resolve']['nodes']}
            pending = [dependency['pkg'] for node in nodes.values() for dependency in node['deps']
                       if any(kind['kind'] == 'build' for kind in dependency['dep_kinds'])]
            visited = set()
            while pending:
                package = pending.pop()
                if package in visited:
                    continue
                visited.add(package)
                if names[package] in storage:
                    self.fail('D14', f'{target}: build dependency reaches {names[package]}')
                pending.extend(dependency['pkg'] for dependency in nodes[package]['deps']
                               if any(kind['kind'] in (None, 'build') for kind in dependency['dep_kinds']))
        for row in inventory(self.root, self.workflows, self.scripts):
            if 'live-platform-keyring' not in row['command']:
                continue
            allowed = row['job'] == 'platform-keyring' or row['source'] == TESTNET_DRIVER
            compile_only = '--no-run' in row['command'] or re.search(r'cargo (clippy|doc|check)\b', row['command'])
            if not allowed and not compile_only:
                self.fail('D14', f'live execution outside acceptance: {row["command"]}')

    def D15(self):
        """Storage constructors and live grants stay inside their boundaries."""
        network = 'crates/stellar-agent-network/src/keyring.rs'
        core = 'crates/stellar-agent-core/src/profile/schema.rs'
        headless = 'crates/stellar-agent-headless-keyring/src/lib.rs'
        production_resolvers = {
            core: 'production_data_root',
            headless: 'canonical_data_root',
            'crates/stellar-agent-core/src/observability/mod.rs': 'account_home',
        }
        roundtrip = 'crates/stellar-agent-network/tests/keyring_platform.rs'
        acceptance = {
            'crates/stellar-agent-cli/src/main.rs',
            'crates/stellar-agent-cli/tests/pay_policy_v1_testnet_acceptance.rs',
            'crates/stellar-agent-cli/tests/pay_timeout_reconcile_testnet_acceptance.rs',
            'crates/stellar-agent-cli/tests/profile_init_enroll_signer_testnet_acceptance.rs',
            'crates/stellar-agent-cli/tests/platform_provisioning_testnet_acceptance.rs',
            'crates/stellar-agent-cli/tests/browser_origin_testnet_acceptance.rs',
        }
        acceptance_children = acceptance | {
            'crates/stellar-agent-cli/src/acceptance_storage.rs',
            'crates/stellar-agent-cli/tests/cli/acceptance_storage.rs',
            'crates/stellar-agent-cli/tests/claim_testnet_acceptance.rs',
            'crates/stellar-agent-cli/tests/cap85_external_ref_cli_testnet_acceptance.rs',
            'crates/stellar-agent-cli/tests/smart_account_execute_testnet_acceptance.rs',
            'crates/stellar-agent-cli/tests/cli_submit_only_network_binding_testnet_acceptance.rs',
        }
        native = r'\b(?:apple_native_keyring_store|dbus_secret_service_keyring_store|windows_native_keyring_store|security_framework(?!\s*::\s*base\s*::\s*Error\b)|dbus_secret_service|dbus)\b|\bwindows_sys\b[^;]*\bCredentials\b'
        resolver = r'\b(?:ProjectDirs|BaseDirs|UserDirs|directories\s*::|dirs\s*::|home_dir\s*\()|\bextern\s+crate\s+(?:directories|dirs)\b'
        resolver += r'|\buse\s+[^;]*\b(?:home\s*::|home_dir\b|dirs\s*::|directories\s*::)[^;]*;'
        live = r'\b(?:init_platform_keyring_store_live|LivePlatformKeyring)\b'
        storage_packages = {'apple-native-keyring-store', 'dbus-secret-service-keyring-store',
                            'windows-native-keyring-store', 'security-framework',
                            'dbus-secret-service', 'dbus', 'windows-sys', 'directories', 'dirs'}
        manifests = list((self.root / 'crates').glob('*/Cargo.toml'))
        if (self.root / 'Cargo.toml').is_file():
            manifests.append(self.root / 'Cargo.toml')
        for manifest in manifests:
            def check_renames(table):
                for name, value in table.items():
                    if isinstance(value, dict):
                        if value.get('package') in storage_packages and name != value['package']:
                            self.fail('D15', f'{manifest.relative_to(self.root).as_posix()}: renamed storage dependency')
                        check_renames(value)
            tables = tomllib.loads(manifest.read_text(encoding='utf-8'))
            if manifest == self.root / 'Cargo.toml':
                tables = tables.get('workspace', {}).get('dependencies', {})
            check_renames(tables)
        for path in (self.root / 'crates').rglob('*.rs'):
            relative = path.relative_to(self.root).as_posix()
            source = path.read_text(encoding='utf-8')
            code, strings = rust_code(source)
            if '--test-live-platform-keyring' in code and relative not in acceptance_children:
                self.fail('D15', f'{relative}: live child entry outside acceptance')
            bare = list(code)
            for start, end, _ in strings:
                bare[start:end] = ' ' * (end - start)
            bare = ''.join(bare)
            helper_use = re.search(r'\b(?:acceptance_storage|acceptance_child_fixture)\b\s*(?:::|as\b|[;,}])', bare)
            helper_path = any(
                re.search(r'(?:^|[/\\])acceptance_storage\.rs$', literal)
                and re.search(r'#\s*\[[^\]]*\bpath\s*=\s*$', bare[:start])
                for start, _, literal in strings
            )
            if (helper_use or helper_path) and relative not in acceptance_children:
                self.fail('D15', f'{relative}: acceptance helper outside acceptance')
            def body(name, kind='fn'):
                match = re.search(r'\b' + kind + ' ' + name + r'\b[^;]*?\{', bare)
                if not match:
                    return (-1, -1)
                depth = 1
                for end in range(match.end(), len(bare)):
                    depth += (bare[end] == '{') - (bare[end] == '}')
                    if not depth:
                        return (match.start(), end)
                raise ValueError(f'{relative}: unclosed storage body')
            regions = {}
            if relative == network:
                regions[native] = body('construct_native_store')
                regions[live] = body('live', 'mod')
                for call in re.finditer(r'\bconstruct_native_store\b', bare):
                    if re.search(r'\bfn\s+$', bare[:call.start()]):
                        continue
                    allowed_calls = (body('init_production_store'), regions[live])
                    if not any(start <= call.start() < end for start, end in allowed_calls):
                        self.fail('D15', f'{relative}: native factory call outside its entry points')
            if relative == 'crates/stellar-agent-cli/src/main.rs':
                regions[live] = body('live_acceptance_entry')
            if relative in production_resolvers:
                regions[resolver] = body(production_resolvers[relative])
            for start, _, literal in strings:
                component = literal in ('stellar-agent', 'Soneso.stellar-agent') and re.search(
                    r'(?:\.\s*join|PathBuf\s*::\s*from|Path\s*::\s*new)\s*\(\s*$', bare[:start])
                if component or any(suffix in literal for suffix in ('Soneso.stellar-agent', '.local/share/stellar-agent')):
                    low, high = regions.get(resolver, (-1, -1))
                    if not low <= start < high:
                        self.fail('D15', f'{relative}: platform wallet suffix outside production resolver')
            for pattern in (native, resolver, live):
                for match in re.finditer(pattern, bare):
                    allowed = pattern == live and (relative == roundtrip or relative in acceptance - {'crates/stellar-agent-cli/src/main.rs'})
                    start, end = regions.get(pattern, (-1, -1))
                    if not allowed and not start <= match.start() < end:
                        self.fail('D15', f'{relative}:{source.count(chr(10), 0, match.start()) + 1}: storage escape')
            # Imports retain their source paths, including renamed and public imports.
            # Doc code has no constructor allowance, including no-run examples.
            docs = '\n'.join(re.sub(r'^\s*//[/!] ?', '', line) for line in source.splitlines()
                             if re.match(r'^\s*//[/!]', line))
            for block in re.findall(r'```[^\n]*\n(.*?)```', docs, re.S):
                if re.search(native + '|' + resolver + '|' + live, rust_code(block)[0]):
                    self.fail('D15', f'{relative}: storage constructor in documentation')
            if '.stellar-agent-test-sandbox' in code and relative not in (core, headless, 'crates/stellar-agent-test-support/src/sandbox.rs'):
                self.fail('D15', f'{relative}: sandbox marker outside its owner')

    def run(self):
        self.workflows, self.scripts = workflow_inputs(self.root)
        for number in range(1, 16):
            rule = f'D{number}'
            try:
                getattr(self, rule)()
            except (ValueError, OSError, KeyError, TypeError, SyntaxError) as error:
                self.fail(rule, str(error))
        return self.errors


def env_file_problem(line):
    """Return why a line that names the GitHub environment file escapes D7,
    or None.

    A line names the file when it holds GITHUB_ENV in any case. D7 models
    two whole lines, ENV_FILE_ECHO and ENV_FILE_CONTENT, matched after
    spaces and tabs at both ends and no other character, each writing one
    NAME=VALUE entry whose name D7 then checks. Every other line that
    names the file is refused, valid shell or not: printf, tee,
    Set-Content, multiline entries, echo options, options other than -Path
    and -Value, arrays, further redirects, operators and reads.
    """
    if not re.search(r'GITHUB_ENV', line, re.I):
        return None
    text = line.strip(BLANKS)
    shape = ENV_FILE_ECHO.fullmatch(text) or ENV_FILE_CONTENT.fullmatch(text)
    if shape is None:
        return 'environment-file line outside the modelled forms'
    if refused_value(shape['name'], shape['value']):
        return f'refused environment-file write {shape["name"]}'
    return None


# Reviewed command records. Updating a workflow command requires reviewing its
# package selection, feature flags, edge kinds, target, runner, selected
# binaries and expected feature state here.
INVOCATIONS = [
    {'workflow': 'ci.yml', 'job': 'test-extra', 'step': 'Check the production test-helper boundary', 'source': '.github/scripts/check-production-surface.py', 'command': 'cargo build --locked --no-default-features --lib -p stellar-agent-core -p stellar-agent-smart-account --message-format=json', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-core', '-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features'], 'edges': 'normal,build', 'target': 'x86_64-unknown-linux-gnu', 'bins': [], 'runner': 'ubuntu-24.04'},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Verify optimized Wasm identity and deployment security', 'source': 'release-rehearsal.yml', 'command': 'cargo test --release --locked --target x86_64-unknown-linux-gnu -p stellar-agent-smart-account  --features test-helpers,deploy-cli --lib --test vendored_wasm_release_cfg --  vendored_wasm_tests deployment::deploy::tests::  vendored_table_entries embedded_wasm_constants digest_constants  verifier_allowlist_ threshold_policy_hashes weighted_threshold_policy_hashes  deploy_smart_account_dry_run deploy_webauthn_verifier_dry_run  deploy_ed25519_verifier_dry_run deploy_spending_limit_policy_dry_run  deploy_timelock_controller_dry_run deploy_policy_dry_run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--features', 'test-helpers,deploy-cli'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'macos-26'},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Verify optimized Wasm identity and deployment security', 'source': 'release-rehearsal.yml', 'command': 'cargo test --release --locked --target x86_64-unknown-linux-gnu -p stellar-agent-smart-account  --features test-helpers,deploy-cli --lib --test vendored_wasm_release_cfg --  vendored_wasm_tests deployment::deploy::tests::  vendored_table_entries embedded_wasm_constants digest_constants  verifier_allowlist_ threshold_policy_hashes weighted_threshold_policy_hashes  deploy_smart_account_dry_run deploy_webauthn_verifier_dry_run  deploy_ed25519_verifier_dry_run deploy_spending_limit_policy_dry_run  deploy_timelock_controller_dry_run deploy_policy_dry_run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--features', 'test-helpers,deploy-cli'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'macos-26'},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Verify optimized Wasm identity and deployment security', 'source': 'release-rehearsal.yml', 'command': 'cargo test --release --locked --target x86_64-unknown-linux-gnu -p stellar-agent-smart-account  --features test-helpers,deploy-cli --lib --test vendored_wasm_release_cfg --  vendored_wasm_tests deployment::deploy::tests::  vendored_table_entries embedded_wasm_constants digest_constants  verifier_allowlist_ threshold_policy_hashes weighted_threshold_policy_hashes  deploy_smart_account_dry_run deploy_webauthn_verifier_dry_run  deploy_ed25519_verifier_dry_run deploy_spending_limit_policy_dry_run  deploy_timelock_controller_dry_run deploy_policy_dry_run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--features', 'test-helpers,deploy-cli'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Verify optimized Wasm identity and deployment security', 'source': 'release-rehearsal.yml', 'command': 'cargo test --release --locked --target x86_64-unknown-linux-gnu -p stellar-agent-smart-account  --features test-helpers,deploy-cli --lib --test vendored_wasm_release_cfg --  vendored_wasm_tests deployment::deploy::tests::  vendored_table_entries embedded_wasm_constants digest_constants  verifier_allowlist_ threshold_policy_hashes weighted_threshold_policy_hashes  deploy_smart_account_dry_run deploy_webauthn_verifier_dry_run  deploy_ed25519_verifier_dry_run deploy_spending_limit_policy_dry_run  deploy_timelock_controller_dry_run deploy_policy_dry_run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--features', 'test-helpers,deploy-cli'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Verify optimized Wasm identity and deployment security', 'source': 'release-rehearsal.yml', 'command': 'cargo test --release --locked --target x86_64-unknown-linux-gnu -p stellar-agent-smart-account  --features test-helpers,deploy-cli --lib --test vendored_wasm_release_cfg --  vendored_wasm_tests deployment::deploy::tests::  vendored_table_entries embedded_wasm_constants digest_constants  verifier_allowlist_ threshold_policy_hashes weighted_threshold_policy_hashes  deploy_smart_account_dry_run deploy_webauthn_verifier_dry_run  deploy_ed25519_verifier_dry_run deploy_spending_limit_policy_dry_run  deploy_timelock_controller_dry_run deploy_policy_dry_run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--features', 'test-helpers,deploy-cli'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'windows-2025'},

    {'workflow':'testnet.yml','job':'acceptance-1','step':'Run testnet acceptance suites','source':'.github/scripts/run-testnet-acceptance.sh','command':'cargo build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features test-helpers --features stellar-agent-network/test-helpers','relied_on':'off','selection':['-p','stellar-agent-cli'],'features':['--no-default-features','--features','test-helpers','--features','stellar-agent-network/test-helpers'],'edges':'normal,build','target':'x86_64-unknown-linux-gnu','bins':['stellar-agent'],'runner':'ubuntu-24.04'},
    {'workflow':'testnet.yml','job':'acceptance-1','step':'Run testnet acceptance suites','source':'.github/scripts/run-testnet-acceptance.sh','command':'cargo build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features mainnet-write,test-helpers --features stellar-agent-network/test-helpers','relied_on':'on','selection':['-p','stellar-agent-cli'],'features':['--no-default-features','--features','mainnet-write,test-helpers','--features','stellar-agent-network/test-helpers'],'edges':'normal,build','target':'x86_64-unknown-linux-gnu','bins':['stellar-agent'],'runner':'ubuntu-24.04'},
    {'workflow':'testnet.yml','job':'acceptance-2','step':'Run testnet acceptance suites','source':'.github/scripts/run-testnet-acceptance.sh','command':'cargo build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features test-helpers --features stellar-agent-network/test-helpers','relied_on':'off','selection':['-p','stellar-agent-cli'],'features':['--no-default-features','--features','test-helpers','--features','stellar-agent-network/test-helpers'],'edges':'normal,build','target':'x86_64-unknown-linux-gnu','bins':['stellar-agent'],'runner':'ubuntu-24.04'},
    {'workflow':'testnet.yml','job':'acceptance-2','step':'Run testnet acceptance suites','source':'.github/scripts/run-testnet-acceptance.sh','command':'cargo build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features mainnet-write,test-helpers --features stellar-agent-network/test-helpers','relied_on':'on','selection':['-p','stellar-agent-cli'],'features':['--no-default-features','--features','mainnet-write,test-helpers','--features','stellar-agent-network/test-helpers'],'edges':'normal,build','target':'x86_64-unknown-linux-gnu','bins':['stellar-agent'],'runner':'ubuntu-24.04'},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Build binaries', 'source': '.github/scripts/release/build.sh', 'command': 'cargo build --release --locked --target "aarch64-apple-darwin" --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'aarch64-apple-darwin', 'bins': ['stellar-agent'], 'runner': 'macos-26'},
    {'workflow': 'release.yml', 'job': 'build', 'step': 'Build binaries', 'source': '.github/scripts/release/build.sh', 'command': 'cargo build --release --locked --target "aarch64-apple-darwin" --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'aarch64-apple-darwin', 'bins': ['stellar-agent'], 'runner': 'macos-26'},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Build binaries', 'source': '.github/scripts/release/build.sh', 'command': 'cargo build --release --locked --target "x86_64-apple-darwin" --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'x86_64-apple-darwin', 'bins': ['stellar-agent'], 'runner': 'macos-26'},
    {'workflow': 'release.yml', 'job': 'build', 'step': 'Build binaries', 'source': '.github/scripts/release/build.sh', 'command': 'cargo build --release --locked --target "x86_64-apple-darwin" --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'x86_64-apple-darwin', 'bins': ['stellar-agent'], 'runner': 'macos-26'},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Build binaries', 'source': '.github/scripts/release/build.sh', 'command': 'cargo build --release --locked --target "x86_64-pc-windows-msvc" --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'x86_64-pc-windows-msvc', 'bins': ['stellar-agent'], 'runner': 'windows-2025'},
    {'workflow': 'release.yml', 'job': 'build', 'step': 'Build binaries', 'source': '.github/scripts/release/build.sh', 'command': 'cargo build --release --locked --target "x86_64-pc-windows-msvc" --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'x86_64-pc-windows-msvc', 'bins': ['stellar-agent'], 'runner': 'windows-2025'},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Build binaries', 'source': '.github/scripts/release/build.sh', 'command': 'cargo build --release --locked --target "x86_64-unknown-linux-gnu" --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'x86_64-unknown-linux-gnu', 'bins': ['stellar-agent'], 'runner': 'ubuntu-24.04'},
    {'workflow': 'release.yml', 'job': 'build', 'step': 'Build binaries', 'source': '.github/scripts/release/build.sh', 'command': 'cargo build --release --locked --target "x86_64-unknown-linux-gnu" --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'x86_64-unknown-linux-gnu', 'bins': ['stellar-agent'], 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'release-shape', 'step': 'Build and check the release binaries', 'source': '.github/scripts/release/build.sh', 'command': 'cargo build --release --locked --target "x86_64-unknown-linux-gnu" --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'x86_64-unknown-linux-gnu', 'bins': ['stellar-agent'], 'runner': 'ubuntu-24.04'},
    {'workflow': 'notarize-smoke.yml', 'job': 'build', 'step': 'Build binaries', 'source': 'notarize-smoke.yml', 'command': 'cargo build --release --locked --target aarch64-apple-darwin --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'aarch64-apple-darwin', 'bins': ['stellar-agent'], 'runner': 'macos-26'},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Build binaries', 'source': '.github/scripts/release/build.sh', 'command': 'cross build --release --locked --target "aarch64-unknown-linux-gnu" --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'aarch64-unknown-linux-gnu', 'bins': ['stellar-agent'], 'runner': 'ubuntu-24.04'},
    {'workflow': 'release.yml', 'job': 'build', 'step': 'Build binaries', 'source': '.github/scripts/release/build.sh', 'command': 'cross build --release --locked --target "aarch64-unknown-linux-gnu" --bin stellar-agent','relied_on': 'on', 'selection': ['--workspace'], 'features': [], 'edges': 'normal,build', 'target': 'aarch64-unknown-linux-gnu', 'bins': ['stellar-agent'], 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'Approval + toolset-grant store persist regression (stellar-agent-core)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-core --no-default-features --lib -- approval::store::tests::persist approval::toolset_grant::tests::persist approval::store::recovery::', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-core'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'Profile ownership regressions (stellar-agent-core)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-core --no-default-features --lib -- profile::ownership::', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-core'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'Audit-log regression (stellar-agent-core)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-core --no-default-features --lib -- audit_log:: wallet::mlock::tests::fresh_threads_allocate_seed_pages_at_every_stack_offset', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-core'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'Build headless keyring and Windows identity tests (unbounded compile phase)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-headless-keyring -p stellar-agent-windows-identity --no-default-features --lib --no-run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-headless-keyring', '-p', 'stellar-agent-windows-identity'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'Build network tests (unbounded compile phase)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-network --no-default-features --features test-helpers --lib --test network --test network_test_helpers --no-run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-network'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'Build core tests (unbounded compile phase)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-core --no-default-features --lib --no-run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-core'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'Build MPP tests (unbounded compile phase)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-mpp --no-default-features --lib --no-run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mpp'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-libraries', 'step': 'Build smart-account tests (unbounded compile phase)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-smart-account --no-default-features --lib --test smart_account --no-run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-libraries', 'step': 'Build toolsets-runtime tests (unbounded compile phase)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-toolsets-runtime --no-default-features --features test-helpers --lib --no-run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-toolsets-runtime'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-libraries', 'step': 'Build MCP library tests (unbounded compile phase)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-mcp --no-default-features --lib --no-run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'Headless keyring and Windows identity suites', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-headless-keyring -p stellar-agent-windows-identity --no-default-features --lib', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-headless-keyring', '-p', 'stellar-agent-windows-identity'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-libraries', 'step': 'MCP rule-tool suite (audit path end-to-end)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-mcp --no-default-features --lib -- tools::rules:: tools::rule_create:: tools::business_entry::tests::classic_failed_reopen_preserves_write_channel tools::business_entry::tests::payment_failed_reopen_preserves_write_channel', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'MPP authorization-store regression', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-mpp --no-default-features --lib store::tests::', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mpp'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'DPAPI protect failure regression', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-network --no-default-features --features test-helpers --lib keyring::tests::dpapi_protect_failure_reaches_wallet_error -- --exact', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-network'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'Network portable unit regressions (stellar-agent-network)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-network --no-default-features --features test-helpers --lib -- keyring::tests::platform_store_initialization_failure_is_platform_error operation_entry::approval_reuse::tests:: counterparty::cache::tests:: submission_record::tests::exposed_mark_failure_branches_consume_or_defer_approval', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-network'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'Network portable integration regressions (stellar-agent-network)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-network --no-default-features --features test-helpers --test network --test network_test_helpers -- submission_record_integration::an_untraversable_audit_directory_refuses_as_record_unavailable_before_the_receipt builder_cache_account_topup2::read_cache_entry_fresh_file_binding_stale_is_false', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-network'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-storage', 'step': 'Run clippy on Windows', 'source': 'ci.yml', 'command': 'cargo clippy --workspace --all-targets --no-default-features --features "live-platform-keyring,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-integration,testnet-helpers,verifier-registry,wiremock-helpers,deploy-cli,operator-enroll-browser-acceptance" -- -D warnings', 'relied_on': 'off', 'selection': ['--workspace'], 'features': ['--no-default-features', '--features', 'live-platform-keyring,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-integration,testnet-helpers,verifier-registry,wiremock-helpers,deploy-cli,operator-enroll-browser-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-libraries', 'step': 'Smart-account wire-code suite', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-smart-account --no-default-features --lib', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-libraries', 'step': 'Smart-account submission-records mock regression', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-smart-account --no-default-features --test smart_account -- submission_records_mock::multicall_chain_mismatch_has_no_side_effects', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-libraries', 'step': 'Toolset-runtime lock-safe refusal regressions', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-toolsets-runtime --no-default-features --features test-helpers --lib -- tests::a_lease_refuses_a_changed_protection_scope tests::requirements_binding_refuses_before_effects', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-toolsets-runtime'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-console', 'step': 'MCP binary and console-event tests, feature off (unbounded compile phase)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-default-features --features test-helpers --no-run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-console', 'step': 'MCP console-event shutdown tests, feature off', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-default-features --features test-helpers --test mcp -- halt_integration::windows_', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-console', 'step': 'MCP console-event shutdown tests, feature off', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-default-features --features test-helpers --test mcp -- common::child_process::windows_tests:: common::child_process::pseudo_console::tests::', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-console', 'step': 'Portable CLI unit regressions, feature off', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-default-features --features test-helpers --bin stellar-agent -- commands::approve::serve::tests::protected_serve_refusals_precede_presence_state commands::approve::serve::tests::run_remote_without_profile_block_exits_1_without_panic commands::approve::serve::tests::protected_testnet_serve_refuses_remote_before_effects commands::profile::enable_protections::tests::protected_provisioning_cycle_preserves_consent_and_signer_checks commands::profile::policy_authoring::tests::guard_open_does_not_truncate commands::tx::receipt::tests::a_clear_row_that_cannot_be_appended_keeps_the_disposition_clearable commands::tx::receipt::tests::an_unrepresentable_oracle_deadline_refuses_before_any_request', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': ['stellar-agent'], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-console', 'step': 'Profile delete regressions, feature off', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-default-features --features test-helpers --bin stellar-agent -- commands::profile::delete::', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': ['stellar-agent'], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-console', 'step': 'Portable CLI integration regressions, feature off', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --no-default-features --features test-helpers --test browser_origin --test cli --test platform_provisioning -- tx_receipt_clear_integration::a_failed_clear_append_is_retried_without_a_failure_row platform_worker_composes_cleanup_and_offline_evidence platform_concurrent_workers_keep_distinct_ownership acceptance::consent::lifecycle_tests::child_wait_timeout_retains_attempt_after_reaping', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-console', 'step': 'MCP binary and console-event tests, feature on (unbounded compile phase)', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --features test-helpers --no-run', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-console', 'step': 'MCP console-event shutdown tests, feature on', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --features test-helpers --test mcp -- halt_integration::windows_', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-console', 'step': 'MCP console-event shutdown tests, feature on', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --features test-helpers --test mcp -- common::child_process::windows_tests:: common::child_process::pseudo_console::tests::', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': None, 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-console', 'step': 'Portable CLI and MCP regressions, feature on', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --features test-helpers --bin stellar-agent -- common::protected_confirm::tests::canonical_consent_tests::cli_insertion_failures_release_store_and_preserve_atomic_image common::protected_confirm::tests::canonical_consent_tests::failed_open_cleanup_preserves_protected_work_and_scope common::proof_row_status_tests::every_cli_row_reports_its_approval_without_consuming_it', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': ['stellar-agent'], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'windows-console', 'step': 'Portable CLI and MCP regressions, feature on', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --features test-helpers --lib -- tools::business_entry::tests::canonical_prepare_crashes_and_races_converge', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--features', 'test-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-pc-windows-msvc', 'bins': [], 'runner': 'windows-2025'},
    {'workflow': 'ci.yml', 'job': 'platform-keyring', 'step': 'Build the platform keyring test', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-network --features live-platform-keyring --test keyring_platform --no-run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-network'], 'features': ['--features', 'live-platform-keyring'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'platform-keyring', 'step': 'Run the platform keyring round trip', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-network --features live-platform-keyring --test keyring_platform -- --ignored --exact keyring_platform_roundtrip', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-network'], 'features': ['--features', 'live-platform-keyring'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'release-shape', 'step': 'Build and check the release binaries', 'source': '.github/scripts/release/check-host.sh', 'command': 'cargo build --locked -p stellar-agent-cli', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': [], 'edges': 'normal,build', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'feature-on-test-extra', 'step': 'Check network feature forwarding in isolation', 'source': 'ci.yml', 'command': 'cargo check -p stellar-agent-network --features mainnet-write', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-network'], 'features': ['--features', 'mainnet-write'], 'edges': 'normal,build', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'test-extra', 'step': 'Check each test-support feature set', 'source': 'ci.yml', 'command': 'cargo check -p stellar-agent-test-support --no-default-features --features "test-helpers"', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-test-support'], 'features': ['--no-default-features', '--features', 'test-helpers'], 'edges': 'normal,build', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'test-extra', 'step': 'Check each test-support feature set', 'source': 'ci.yml', 'command': 'cargo check -p stellar-agent-test-support --no-default-features --features "testnet-helpers"', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-test-support'], 'features': ['--no-default-features', '--features', 'testnet-helpers'], 'edges': 'normal,build', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'test-extra', 'step': 'Check each test-support feature set', 'source': 'ci.yml', 'command': 'cargo check -p stellar-agent-test-support --no-default-features --features "verifier-registry"', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-test-support'], 'features': ['--no-default-features', '--features', 'verifier-registry'], 'edges': 'normal,build', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'test-extra', 'step': 'Check each test-support feature set', 'source': 'ci.yml', 'command': 'cargo check -p stellar-agent-test-support --no-default-features --features "wiremock-helpers"', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-test-support'], 'features': ['--no-default-features', '--features', 'wiremock-helpers'], 'edges': 'normal,build', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'test-extra', 'step': 'Check each test-support feature set', 'source': 'ci.yml', 'command': 'cargo check -p stellar-agent-test-support --no-default-features', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-test-support'], 'features': ['--no-default-features'], 'edges': 'normal,build', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'test-extra', 'step': 'Run the test-support Friendbot unit tests', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-test-support --no-default-features --features testnet-helpers --lib', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-test-support'], 'features': ['--no-default-features', '--features', 'testnet-helpers'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': [], 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'test-extra', 'step': 'Verify that protected testnet pays once after separate consent', 'source': 'ci.yml', 'command': 'cargo test -p stellar-agent-cli --no-default-features --features testnet-acceptance --bin stellar-agent -- commands::pay::tests::protected_testnet_pays_once_after_a_separate_consent --exact', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': ['stellar-agent'], 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'feature-on-clippy', 'step': 'Run clippy', 'source': 'ci.yml', 'command': 'cargo clippy --workspace --all-targets --features "mainnet-write,live-platform-keyring,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-integration,testnet-helpers,verifier-registry,wiremock-helpers,deploy-cli,operator-enroll-browser-acceptance" -- -D warnings', 'relied_on': 'on', 'selection': ['--workspace'], 'features': ['--features', 'mainnet-write,live-platform-keyring,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-integration,testnet-helpers,verifier-registry,wiremock-helpers,deploy-cli,operator-enroll-browser-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'clippy', 'step': 'Run clippy', 'source': 'ci.yml', 'command': 'cargo clippy --workspace --all-targets --no-default-features --features "live-platform-keyring,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-integration,testnet-helpers,verifier-registry,wiremock-helpers,deploy-cli,operator-enroll-browser-acceptance" -- -D warnings', 'relied_on': 'off', 'selection': ['--workspace'], 'features': ['--no-default-features', '--features', 'live-platform-keyring,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-integration,testnet-helpers,verifier-registry,wiremock-helpers,deploy-cli,operator-enroll-browser-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'feature-on-doc', 'step': 'Build the rustdoc', 'source': 'ci.yml', 'command': 'cargo doc --workspace --no-deps --features "mainnet-write,live-platform-keyring,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-integration,testnet-helpers,verifier-registry,wiremock-helpers,deploy-cli,operator-enroll-browser-acceptance"', 'relied_on': 'on', 'selection': ['--workspace'], 'features': ['--features', 'mainnet-write,live-platform-keyring,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-integration,testnet-helpers,verifier-registry,wiremock-helpers,deploy-cli,operator-enroll-browser-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'doc', 'step': 'Build the rustdoc', 'source': 'ci.yml', 'command': 'cargo doc --workspace --no-deps --no-default-features --features "live-platform-keyring,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-integration,testnet-helpers,verifier-registry,wiremock-helpers,deploy-cli,operator-enroll-browser-acceptance"', 'relied_on': 'off', 'selection': ['--workspace'], 'features': ['--no-default-features', '--features', 'live-platform-keyring,test-helpers,test-hooks,test-loopback,testnet-acceptance,testnet-integration,testnet-helpers,verifier-registry,wiremock-helpers,deploy-cli,operator-enroll-browser-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'coverage.yml', 'job': 'coverage-on', 'step': 'Measure feature-on offline line coverage', 'source': 'coverage.yml', 'command': 'cargo llvm-cov nextest --profile ci --workspace --features mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry --json --summary-only --output-path cov-feature-on.json', 'relied_on': 'on', 'selection': ['--workspace'], 'features': ['--features', 'mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'coverage.yml', 'job': 'coverage-off', 'step': 'Measure offline line coverage', 'source': 'coverage.yml', 'command': 'cargo llvm-cov nextest --profile ci --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry --json --summary-only --output-path cov-feature-off.json', 'relied_on': 'off', 'selection': ['--workspace'], 'features': ['--no-default-features', '--features', 'test-helpers,test-hooks,test-loopback,verifier-registry'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'feature-on-test-extra', 'step': 'Run the feature-on doctests', 'source': 'ci.yml', 'command': 'cargo test --workspace --features mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry --doc', 'relied_on': 'on', 'selection': ['--workspace'], 'features': ['--features', 'mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': [], 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'test', 'step': 'Run the shard tests', 'source': 'ci.yml', 'command': 'cargo nextest run --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry --partition count:1/3 --profile ci', 'relied_on': 'off', 'selection': ['--workspace'], 'features': ['--no-default-features', '--features', 'test-helpers,test-hooks,test-loopback,verifier-registry'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'feature-on-test', 'step': 'Run the shard tests', 'source': 'ci.yml', 'command': 'cargo nextest run --workspace --features mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry --partition count:1/3 --profile ci', 'relied_on': 'on', 'selection': ['--workspace'], 'features': ['--features', 'mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'test', 'step': 'Run the shard tests', 'source': 'ci.yml', 'command': 'cargo nextest run --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry --partition count:2/3 --profile ci', 'relied_on': 'off', 'selection': ['--workspace'], 'features': ['--no-default-features', '--features', 'test-helpers,test-hooks,test-loopback,verifier-registry'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'feature-on-test', 'step': 'Run the shard tests', 'source': 'ci.yml', 'command': 'cargo nextest run --workspace --features mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry --partition count:2/3 --profile ci', 'relied_on': 'on', 'selection': ['--workspace'], 'features': ['--features', 'mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'test', 'step': 'Run the shard tests', 'source': 'ci.yml', 'command': 'cargo nextest run --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry --partition count:3/3 --profile ci', 'relied_on': 'off', 'selection': ['--workspace'], 'features': ['--no-default-features', '--features', 'test-helpers,test-hooks,test-loopback,verifier-registry'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'feature-on-test', 'step': 'Run the shard tests', 'source': 'ci.yml', 'command': 'cargo nextest run --workspace --features mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry --partition count:3/3 --profile ci', 'relied_on': 'on', 'selection': ['--workspace'], 'features': ['--features', 'mainnet-write,test-helpers,test-hooks,test-loopback,verifier-registry'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'ci.yml', 'job': 'test-extra', 'step': 'Run the offline doctests', 'source': 'ci.yml', 'command': 'cargo test --workspace --no-default-features --features test-helpers,test-hooks,test-loopback,verifier-registry --doc', 'relied_on': 'off', 'selection': ['--workspace'], 'features': ['--no-default-features', '--features', 'test-helpers,test-hooks,test-loopback,verifier-registry'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': [], 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-anchor" --no-default-features --features "testnet-acceptance" --test "anchor_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-anchor'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-approval-remote" --no-default-features --features "operator-enroll-browser-acceptance" --test "operator_enroll_browser_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-approval-remote'], 'features': ['--no-default-features', '--features', 'operator-enroll-browser-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-approval-remote" --no-default-features --features "mainnet-write,operator-enroll-browser-acceptance" --test "operator_enroll_browser_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-approval-remote'], 'features': ['--no-default-features', '--features', 'mainnet-write,operator-enroll-browser-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-approval-remote" --no-default-features --features "operator-enroll-browser-acceptance" --test "presence_browser_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-approval-remote'], 'features': ['--no-default-features', '--features', 'operator-enroll-browser-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-approval-remote" --no-default-features --features "mainnet-write,operator-enroll-browser-acceptance" --test "presence_browser_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-approval-remote'], 'features': ['--no-default-features', '--features', 'mainnet-write,operator-enroll-browser-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-approval-remote" --no-default-features --features "testnet-acceptance" --test "remote_approval_browser_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-approval-remote'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-approval-remote" --no-default-features --features "mainnet-write,testnet-acceptance" --test "remote_approval_browser_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-approval-remote'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-approval-remote" --no-default-features --features "testnet-acceptance" --test "rule_proposal_remote_browser_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-approval-remote'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-approval-remote" --no-default-features --features "mainnet-write,testnet-acceptance" --test "rule_proposal_remote_browser_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-approval-remote'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "testnet-acceptance" --test "cap85_external_ref_cli_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "mainnet-write,testnet-acceptance" --test "cap85_external_ref_cli_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "testnet-acceptance" --test "claim_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "mainnet-write,testnet-acceptance" --test "claim_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "testnet-acceptance" --test "cli_submit_only_network_binding_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "mainnet-write,testnet-acceptance" --test "cli_submit_only_network_binding_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "testnet-acceptance" --test "pay_policy_v1_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "mainnet-write,testnet-acceptance" --test "pay_policy_v1_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "testnet-acceptance" --test "pay_timeout_reconcile_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "mainnet-write,testnet-acceptance" --test "pay_timeout_reconcile_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "testnet-acceptance" --test "profile_init_enroll_signer_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "mainnet-write,testnet-acceptance" --test "profile_init_enroll_signer_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "testnet-acceptance" --test "smart_account_execute_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "mainnet-write,testnet-acceptance" --test "smart_account_execute_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "testnet-acceptance" --test "smart_account_multicall_cli_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "mainnet-write,testnet-acceptance" --test "smart_account_multicall_cli_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-defindex" --no-default-features --features "testnet-acceptance" --test "defindex_deposit_submit_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-defindex'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-defindex" --no-default-features --features "testnet-acceptance" --test "defindex_vault_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-defindex'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-dex" --no-default-features --features "testnet-acceptance" --test "dex_swap_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-dex'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "approve_serve_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "approve_serve_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "claim_commit_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "claim_commit_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "create_account_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "create_account_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "dex_quote_wire_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "dex_quote_wire_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "pay_commit_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "pay_commit_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "testnet-acceptance" --test "status_receipt_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-cli" --no-default-features --features "mainnet-write,testnet-acceptance" --test "status_receipt_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "transaction_status_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "transaction_status_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "policy_value_descriptor_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "policy_value_descriptor_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "rule_create_commit_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "rule_create_commit_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "sep43_sign_and_submit_transaction_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "sep43_sign_and_submit_transaction_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "toolset_sign_payment_gated_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "toolset_sign_payment_gated_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "trustline_classic_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'provider-build', 'step': 'Build provider preflight', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-cli --no-default-features --features "testnet-acceptance" --test provider_preflight_testnet_acceptance --no-run --message-format=json', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'provider-build', 'step': 'Build provider preflight', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-cli --no-default-features --features "mainnet-write,testnet-acceptance" --test provider_preflight_testnet_acceptance --no-run --message-format=json', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'oracle-build', 'step': 'Build oracle outcome acceptance', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-network --no-default-features --features "testnet-acceptance,test-hooks" --test oracle_outcome_testnet_acceptance --no-run --message-format=json', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-network'], 'features': ['--no-default-features', '--features', 'testnet-acceptance,test-hooks'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'oracle-build', 'step': 'Build oracle outcome acceptance', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-network --no-default-features --features "mainnet-write,testnet-acceptance,test-hooks" --test oracle_outcome_testnet_acceptance --no-run --message-format=json', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-network'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance,test-hooks'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    # The paired prebuild of the child-driver suites, once per job and state.
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-cli -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --no-run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-cli -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --no-run', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-cli -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --no-run', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-cli -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --no-run', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "trustline_classic_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "x402_authenticated_payment_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "x402_authenticated_payment_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "testnet-acceptance" --test "x402_create_payment_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mcp" --no-default-features --features "mainnet-write,testnet-acceptance" --test "x402_create_payment_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-mcp'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-mpp" --no-default-features --features "testnet-acceptance" --test "sponsored_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-mpp'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-pool" --no-default-features --features "testnet-acceptance" --test "load_testnet"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-pool'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-pool" --no-default-features --features "testnet-acceptance" --test "pool_concurrent_testnet"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-pool'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-pool" --no-default-features --features "testnet-acceptance" --test "pool_testnet_init"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-pool'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-sep10" --no-default-features --features "testnet-integration" --test "sep10_replay_adversarial"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-sep10'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-sep10" --no-default-features --features "mainnet-write,testnet-integration" --test "sep10_replay_adversarial"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-sep10'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-sep10" --no-default-features --features "testnet-integration" --test "sep10_round_trip_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-sep10'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-sep10" --no-default-features --features "mainnet-write,testnet-integration" --test "sep10_round_trip_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-sep10'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-sep43" --no-default-features --features "testnet-acceptance" --test "sep43_sdk_v17_interop_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-sep43'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-sep43" --no-default-features --features "mainnet-write,testnet-acceptance" --test "sep43_sdk_v17_interop_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-sep43'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-sep48" --no-default-features --features "testnet-acceptance" --test "sep48_preview_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-sep48'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-sep7" --no-default-features --features "testnet-acceptance" --test "sep7_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-sep7'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account-acceptance" --no-default-features --features "testnet-integration" --test "cap85_external_ref_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account-acceptance'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account-acceptance" --no-default-features --features "testnet-integration" --test "smart_account_ergonomics_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account-acceptance'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account-acceptance" --no-default-features --features "testnet-integration" --test "smart_account_policy_observability_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account-acceptance'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account-acceptance" --no-default-features --features "testnet-integration" --test "smart_account_rules_webauthn_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account-acceptance'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "deploy_c_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "quorum_authorization_info_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_caps_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_delegation_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_list_rules_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_migrate_verifier_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_multicall_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_policy_mutators_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_rules_pinning_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_rules_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_session_rule_expiry_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_session_rule_horizon_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_signers_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_sim_audit_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-smart-account" --no-default-features --features "testnet-integration" --test "smart_account_timelock_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'], 'features': ['--no-default-features', '--features', 'testnet-integration'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-stablecoin" --no-default-features --features "testnet-acceptance" --test "trustline_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-stablecoin'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-x402-identity" --no-default-features --features "testnet-acceptance" --test "sep10_gate_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-x402-identity'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-1', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-x402-identity" --no-default-features --features "mainnet-write,testnet-acceptance" --test "sep10_gate_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-x402-identity'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-x402" --no-default-features --features "testnet-acceptance" --test "x402_exact_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-x402'], 'features': ['--no-default-features', '--features', 'testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'acceptance-2', 'step': 'Run testnet acceptance suites', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p "stellar-agent-x402" --no-default-features --features "mainnet-write,testnet-acceptance" --test "x402_exact_testnet_acceptance"  -- --include-ignored --test-threads=1 --nocapture', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-x402'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'publish.yml', 'job': 'publish', 'step': 'Require the pinned toolchain', 'source': 'publish.yml', 'command': 'cargo -V', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'publish.yml', 'job': 'publish', 'step': 'Require the pinned toolchain', 'source': 'publish.yml', 'command': 'cargo -V', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'ci.yml', 'job': 'deny', 'step': 'Check licenses and advisories', 'source': 'ci.yml', 'command': 'cargo deny check', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'release.yml', 'job': 'preflight', 'step': 'unnamed', 'source': 'release.yml', 'command': 'cargo deny check', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'ci.yml', 'job': 'feature-discipline', 'step': 'Fetch the locked graph', 'source': 'ci.yml', 'command': 'cargo fetch --locked', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'ci.yml', 'job': 'windows-gates', 'step': 'Set up Python and fetch the locked graph', 'source': 'ci.yml', 'command': 'cargo fetch --locked', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'release.yml', 'job': 'verify-provenance', 'step': 'Fetch the locked graph', 'source': 'release.yml', 'command': 'cargo fetch --locked', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'ci.yml', 'job': 'fmt', 'step': 'Check formatting', 'source': 'ci.yml', 'command': 'cargo fmt --all -- --check', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'ci.yml', 'job': 'windows-gates', 'step': 'Check formatting on a Windows checkout', 'source': 'ci.yml', 'command': 'cargo fmt --all -- --check', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'vendored-wasm.yml', 'job': 'stellar-cli-25', 'step': 'Build from a git archive of the tag', 'source': 'vendored-wasm.yml', 'command': 'cargo install --locked --path cmd/stellar-cli --root "$RUNNER_TEMP/stellar-cli-25"', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'publish.yml', 'job': 'verify-install', 'step': 'Verify registry installs', 'source': '.github/scripts/release/verify-install.sh', 'command': 'cargo install --locked --version "$V" "$package" --root "$RUNNER_TEMP/verify-install"', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'vendored-wasm.yml', 'job': 'stellar-cli-28', 'step': 'Build the crates.io package', 'source': 'vendored-wasm.yml', 'command': 'cargo install --locked stellar-cli --version "$CLI_VERSION" --root "$RUNNER_TEMP/stellar-cli-28"', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Install cross (for aarch64-unknown-linux-gnu)', 'source': 'release-rehearsal.yml', 'command': 'cargo install cross --version 0.2.5 --locked', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'release.yml', 'job': 'build', 'step': 'Install cross (for aarch64-unknown-linux-gnu)', 'source': 'release.yml', 'command': 'cargo install cross --version 0.2.5 --locked', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'ci.yml', 'job': 'machete', 'step': 'Check for unused dependencies', 'source': 'ci.yml', 'command': 'cargo machete', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'release-rehearsal.yml', 'job': 'build', 'step': 'Read the workspace version', 'source': 'release-rehearsal.yml', 'command': 'cargo metadata --format-version 1 --no-deps --locked', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'release.yml', 'job': 'preflight', 'step': 'Warn when a workspace member is missing on crates.io', 'source': '.github/scripts/check-crates-exist.sh', 'command': 'cargo metadata --format-version 1 --no-deps --offline --frozen', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'release.yml', 'job': 'preflight', 'step': 'Verify workspace.package.repository invariance', 'source': 'release.yml', 'command': 'cargo metadata --format-version 1 --no-deps --offline --frozen', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'release.yml', 'job': 'preflight', 'step': 'Verify tag matches workspace version', 'source': '.github/scripts/release-preflight-version-check.sh', 'command': 'cargo metadata --format-version 1 --no-deps "${CARGO_FLAGS[@]}"', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'publish.yml', 'job': 'publish', 'step': "Verify every workspace member carries the tag's version", 'source': '.github/scripts/release-preflight-version-check.sh', 'command': 'cargo metadata --format-version 1 --no-deps "${CARGO_FLAGS[@]}"', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'publish.yml', 'job': 'verify', 'step': "Verify every workspace member carries the tag's version", 'source': '.github/scripts/release-preflight-version-check.sh', 'command': 'cargo metadata --format-version 1 --no-deps "${CARGO_FLAGS[@]}"', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'publish.yml', 'job': 'publish', 'step': 'Publish all crates in dependency order', 'source': '.github/scripts/publish-crates.sh', 'command': 'cargo metadata --no-deps --format-version 1', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'ci.yml', 'job': 'release-contracts', 'step': 'Check the publish tiers', 'source': '.github/scripts/publish-crates.sh', 'command': 'cargo metadata --no-deps --format-version 1', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'publish.yml', 'job': 'publish', 'step': 'Regenerate the archives without building', 'source': 'publish.yml', 'command': 'cargo package --workspace --locked --no-verify --target-dir "$RUNNER_TEMP/publish-target"', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'publish.yml', 'job': 'verify', 'step': 'Build and package every crate', 'source': 'publish.yml', 'command': 'cargo package --workspace --locked', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'release-rehearsal.yml', 'job': 'verify-crates', 'step': 'Build and package every crate', 'source': 'release-rehearsal.yml', 'command': 'cargo package --workspace --locked', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'publish.yml', 'job': 'publish', 'step': 'Publish all crates in dependency order', 'source': '.github/scripts/publish-crates.sh', 'command': 'cargo publish -p "$name" --locked --no-verify', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'ci.yml', 'job': 'release-contracts', 'step': 'Check the publish tiers', 'source': '.github/scripts/publish-crates.sh', 'command': 'cargo publish -p "$name" --locked --no-verify', 'relied_on': 'not relied on', 'selection': [], 'features': [], 'edges': None, 'target': None},
    {'workflow': 'testnet.yml', 'job': 'platform-build', 'step': 'Build protected provisioning bundle', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-cli --no-default-features --features mainnet-write,testnet-acceptance,live-platform-keyring --test platform_provisioning_testnet_acceptance --no-run --message-format=json', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance,live-platform-keyring'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'platform-build', 'step': 'Build protected provisioning bundle', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-cli --no-default-features --features testnet-acceptance,live-platform-keyring --test platform_provisioning_testnet_acceptance --no-run --message-format=json', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance,live-platform-keyring'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'browser-build', 'step': 'Build protected browser origin bundle', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-cli --no-default-features --features mainnet-write,testnet-acceptance,live-platform-keyring --test browser_origin_testnet_acceptance --no-run --message-format=json', 'relied_on': 'on', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'mainnet-write,testnet-acceptance,live-platform-keyring'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
    {'workflow': 'testnet.yml', 'job': 'browser-build', 'step': 'Build protected browser origin bundle', 'source': '.github/scripts/run-testnet-acceptance.sh', 'command': 'cargo test -p stellar-agent-cli --no-default-features --features testnet-acceptance,live-platform-keyring --test browser_origin_testnet_acceptance --no-run --message-format=json', 'relied_on': 'off', 'selection': ['-p', 'stellar-agent-cli'], 'features': ['--no-default-features', '--features', 'testnet-acceptance,live-platform-keyring'], 'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu', 'bins': None, 'runner': 'ubuntu-24.04'},
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', nargs='?', type=pathlib.Path, default=pathlib.Path.cwd(),
                        help='the checkout; with --env-guard, the build directory')
    parser.add_argument('--env-guard', action='store_true')
    args = parser.parse_args()
    try:
        errors = env_guard(args.root.resolve(), os.environ) if args.env_guard else Checker(args.root).run()
    except (ValueError, OSError) as error:
        errors = [str(error)]
    for error in errors:
        print(error, file=sys.stderr)
    if not errors:
        print('feature discipline holds')
    return int(bool(errors))


if __name__ == '__main__':
    sys.exit(main())
