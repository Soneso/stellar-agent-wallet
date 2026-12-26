#!/usr/bin/env python3
"""Synthetic Cargo fixtures and isolated rule regressions.

Every rule has a regression: a fixture that violates that rule alone,
which the rule must reject. A clean synthetic workspace passes D1 to D4
and D13,
and the copied live inputs pass D5 to D12 before each edit. Named unit
cases pin the command scanner, the translation, the Rust lexer and each
refusal branch; --case runs one of them, or units, graphs or a rule.

--mutations disables each rule or its MCP default equality in a scratch copy and
requires every regression of that rule to fail against the copy. It
proves that each regression depends on its rule rather than on another
rule or on the fixture alone. D3's target and dev-edge fixtures isolate
graph evaluation from D1 and D2, whose topology rules those declarations
violate too.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
# The live inputs each workflow rule reads besides .github: D5 walks the
# fixture root itself, D12 reads the Rust sources under crates/.
RULE_INPUTS = {'D5': (), 'D6': ('Cross.toml',), 'D7': (),
               'D8': ('docs/maintainers/building.md',),
               'D9': tuple(path.relative_to(ROOT).as_posix() for path in sorted((ROOT / 'crates').glob('*/Cargo.toml'))),
               'D10': ('docs/maintainers/building.md',), 'D11': (),
               'D12': ('crates',), 'D13': ()}
# Violating variants per rule. D1 has eight variants. Three remove forwards:
# network to core, x402-identity to sep10, and mcp to x402-identity.
# One lets x402-identity's test-helpers reach the feature through sep10.
# One gives core the feature by default; two remove it from the binary defaults.
# One keeps mcp's default on a normal dependency.
# D2 has a dev dependency that requests core's feature, one that requests
# x402's, one that keeps mcp's default, and an mcp self dev
# dependency that keeps its own default. D3 has a crate outside the
# workspace that enables core's feature in an off graph, and x402 off in an
# on graph of cli and mcp whose declaration does not forward to it. D7 has
# the workflow env map, an echo that appends a lower-case refused name to
# the environment file and a lower-case PowerShell assignment. D13 makes
# test-helpers a default, requests it from a normal and from a build
# dependency, adds a feature that no list classifies, and reaches the
# test-support package directly and through a default.
VARIANTS = {'D1': 8, 'D2': 4, 'D3': 2, 'D7': 3, 'D13': 6}
# The normal dependencies of each synthetic workspace member, in the order
# its mainnet-write declaration forwards to them; other declares no feature.
# The members cli and mcp enable mainnet-write by default; cli alone has an
# executable target, and mcp is a library.
FIXTURE_DEPENDENCIES = {
    'core': [], 'network': ['core'], 'cli': ['core', 'network', 'mcp'],
    'mcp': ['core', 'network', 'sep43', 'x402', 'x402-identity'],
    'sep10': ['core', 'network'], 'sep43': ['core', 'network'],
    'x402': ['core', 'network', 'sep43'], 'x402-identity': ['core', 'network', 'sep10'],
    'approval-remote': ['core', 'network', 'mcp'],
    'other': [],
}
# The one error of each variant that targets a crate of the authorized
# mainnet items: the variant holds exactly one defect.
SINGLE_ERRORS = {
    ('D1', 1): 'D1: stellar-agent-x402-identity: declaration differs',
    ('D1', 2): 'D1: stellar-agent-mcp: declaration differs',
    ('D1', 3): 'D1: stellar-agent-x402-identity/test-helpers reaches mainnet-write',
    ('D1', 5): 'D1: stellar-agent-cli: default differs',
    ('D1', 6): 'D1: stellar-agent-other: normal dependency stellar-agent-mcp enables mainnet-write',
    ('D1', 7): 'D1: stellar-agent-mcp: default differs',
    ('D2', 1): 'D2: stellar-agent-other: dev dependency enables mainnet-write',
    ('D2', 2): 'D2: stellar-agent-other: dev dependency enables mainnet-write',
    ('D2', 3): 'D2: stellar-agent-mcp: dev dependency enables mainnet-write',
    ('D3', 1): 'positive control lacks feature',
}
# The default of the synthetic cli and mcp members.
BINARY_DEFAULT = 'default=["mainnet-write"]'

# The on graph of D3's second variant: cli and mcp reach every declaring
# crate, and neither selects x402 itself.
SELECTED_ON = 'cargo test -p stellar-agent-cli -p stellar-agent-mcp --features mainnet-write'
# Build-script output D4 accepts: literal directives, a cfg that is no
# feature, and formatted directives with a literal key and literal
# arguments.
SAFE_BUILD = (
    'use std::io::{self, Write};\n'
    'fn main() {\n'
    '    // println!("cargo:rustc-cfg=feature=\\"sample\\"");\n'
    '    println!("cargo:rerun-if-changed=build.rs");\n'
    '    println!("cargo:rustc-cfg=sample");\n'
    '    println!("cargo::rustc-check-cfg=cfg(sample)");\n'
    '    println!("cargo:rerun-if-changed={}", "src");\n'
    '    println!("cargo:warning={note}", note = "plain",);\n'
    '    let _ = writeln!(io::stderr(), "build.rs: {}", 1);\n'
    '    println!();\n'
    '}\n')
REVIEWED_LINE = 'println!("cargo:rerun-if-changed={}", path.display())'
REFUSED = 'RUST' + 'FLAGS'
LIVE = {}


def load(path):
    spec = importlib.util.spec_from_file_location('feature_discipline', path)
    module = importlib.util.module_from_spec(spec)
    # Mutation and control loads use current source even when cached timestamps match.
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


def live_packages(m):
    if 'packages' not in LIVE:
        LIVE['packages'] = m.Checker(ROOT).packages
    return LIVE['packages']


def workspace(root, mutation=None):
    names = list(FIXTURE_DEPENDENCIES)
    root.mkdir(parents=True)
    (root / 'Cargo.toml').write_text('[workspace]\nresolver="2"\nmembers=[' + ','.join(json.dumps(n) for n in names) + ']\n', encoding='utf-8', newline='\n')
    for name in names:
        path = root / name
        (path / 'src').mkdir(parents=True)
        (path / 'src/lib.rs').write_text('pub fn sample() {}\n', encoding='utf-8', newline='\n')
        if name == 'cli':
            (path / 'src/main.rs').write_text('fn main() {}\n', encoding='utf-8', newline='\n')
        dependencies = FIXTURE_DEPENDENCIES[name]
        edges = [f'stellar-agent-{dep}/mainnet-write' for dep in dependencies]
        features = '' if name == 'other' else 'mainnet-write=' + json.dumps(edges) + '\n'
        default = BINARY_DEFAULT if name in ('cli', 'mcp') else 'default=[]'
        manifest = f'[package]\nname="stellar-agent-{name}"\nversion="0.0.0"\nedition="2024"\n[features]\n{default}\n' + features
        if name == 'cli':
            manifest += '[[bin]]\nname="stellar-agent"\npath="src/main.rs"\n'
        manifest += '[dependencies]\n' + ''.join(f'stellar-agent-{dep}={{path="../{dep}",default-features=false}}\n' for dep in dependencies)
        (path / 'Cargo.toml').write_text(manifest, encoding='utf-8', newline='\n')
    if mutation:
        mutation(root)
    result = subprocess.run(['cargo', 'metadata', '--offline', '--format-version', '1'], cwd=root, text=True, encoding='utf-8', capture_output=True)
    if result.returncode:
        raise AssertionError(result.stderr)


def append(root, path, text):
    with (root / path).open('a', encoding='utf-8', newline='\n') as stream:
        stream.write(text)


def replace(root, path, old, new):
    p = root / path
    text = p.read_text(encoding='utf-8')
    assert old in text, (path, old)
    p.write_text(text.replace(old, new), encoding='utf-8', newline='\n')


def graph_fixture(states):
    return {'all': states, 'roots': {name: states for name in ('stellar-agent-cli', 'stellar-agent-mcp')}}


def graph_checker(m, root, command, state='off'):
    c = m.Checker(root)
    c.workflows = {'fixture.yml': {'jobs': {'test': {'runs-on': 'ubuntu-24.04', 'steps': [{'name': 'test', 'run': command}]}}}}
    c.scripts = {}
    row = {'workflow': 'fixture.yml', 'job': 'test', 'step': 'test', 'source': 'fixture.yml',
           'command': command, 'relied_on': state, **m.translate(command)}
    row.update(target=row['target'] or 'x86_64-unknown-linux-gnu', runner='ubuntu-24.04')
    m.INVOCATIONS = [row]
    return c


def bare_checker(m, root=None, workflows=None, scripts=None, packages=None):
    """A checker over the given inputs, without reading metadata."""
    c = object.__new__(m.Checker)
    c.root, c.errors = root, []
    c.workflows, c.scripts = workflows or {}, scripts or {}
    c.packages = packages or {}
    return c


def rejects(c, rule, fragment):
    c.errors = []
    getattr(c, rule)()
    assert any(e.startswith(rule + ':') and fragment in e for e in c.errors), \
        f'{rule}: no error with {fragment!r}: {c.errors}'


def accepts(c, rule, label):
    c.errors = []
    getattr(c, rule)()
    assert not c.errors, f'{label}: accepted form rejected: {c.errors}'


def live_root(rule, root):
    """Copy .github and the inputs RULE_INPUTS names for rule to root."""
    root.mkdir(parents=True)
    shutil.copytree(ROOT / '.github', root / '.github', ignore=shutil.ignore_patterns('__pycache__'))
    for relative in RULE_INPUTS[rule]:
        source = ROOT / relative
        if source.is_dir():
            for path in source.rglob('*.rs'):
                target = root / path.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(path, target)
        else:
            (root / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, root / relative)
    return root


def rule_fixture(m, rule, directory, variant=0):
    if rule == 'D13':
        root = directory / rule
        def setup(r):
            replace(r, 'core/Cargo.toml', 'default=[]', 'default=[]\ntest-helpers=[]')
            replace(r, 'other/Cargo.toml', 'default=[]', 'default=[]\ntest-helpers=[]')
            replace(r, 'Cargo.toml', 'members=[', 'members=["test-support",')
            (r / 'test-support/src').mkdir(parents=True)
            (r / 'test-support/src/lib.rs').write_text('pub fn sample() {}\n', encoding='utf-8', newline='\n')
            (r / 'test-support/Cargo.toml').write_text(
                '[package]\nname="stellar-agent-test-support"\nversion="0.0.0"\nedition="2024"\n',
                encoding='utf-8', newline='\n')
        workspace(root, setup)
        c = m.Checker(root)
        c.D13()
        assert not c.errors, f'D13: baseline rejected: {c.errors}'
        manifest = 'other/Cargo.toml'
        if variant == 0:
            replace(root, manifest, 'default=[]', 'default=["test-helpers"]')
        elif variant in (1, 2):
            kind = '[build-dependencies]\n' if variant == 2 else ''
            append(root, manifest, kind + 'stellar-agent-core={path="../core",features=["test-helpers"]}\n')
        elif variant == 3:
            replace(root, manifest, 'default=[]', 'default=[]\nunclassified=[]')
        elif variant == 4:
            append(root, manifest, 'stellar-agent-test-support={path="../test-support"}\n')
        else:
            replace(root, manifest, 'default=[]', 'default=["dep:stellar-agent-test-support"]')
            append(root, manifest, 'stellar-agent-test-support={path="../test-support",optional=true}\n')
        c = m.Checker(root)
        for other in ('D1', 'D2', 'D4'):
            getattr(c, other)()
        assert not c.errors, f'D13: another rule rejects the fixture: {c.errors}'
    elif rule in ('D1', 'D2', 'D3', 'D4'):
        root = directory / rule
        def mutate(r):
            if rule == 'D1' and variant == 0:
                replace(r, 'network/Cargo.toml', 'mainnet-write=["stellar-agent-core/mainnet-write"]', 'mainnet-write=[]')
            elif rule == 'D1' and variant == 1:
                replace(r, 'x402-identity/Cargo.toml', ', "stellar-agent-sep10/mainnet-write"', '')
            elif rule == 'D1' and variant == 2:
                replace(r, 'mcp/Cargo.toml', ', "stellar-agent-x402-identity/mainnet-write"', '')
            elif rule == 'D1' and variant == 3:
                replace(r, 'x402-identity/Cargo.toml', 'default=[]\n',
                        'default=[]\ntest-helpers=["stellar-agent-sep10/mainnet-write"]\n')
            elif rule == 'D1' and variant == 4:
                replace(r, 'core/Cargo.toml', 'default=[]\n', 'default=["mainnet-write"]\n')
            elif rule == 'D1' and variant == 5:
                replace(r, 'cli/Cargo.toml', BINARY_DEFAULT + '\n', 'default=[]\n')
            elif rule == 'D1' and variant == 6:
                append(r, 'other/Cargo.toml', 'stellar-agent-mcp={path="../mcp"}\n')
            elif rule == 'D1':
                replace(r, 'mcp/Cargo.toml', BINARY_DEFAULT + '\n', 'default=[]\n')
            elif rule == 'D2' and variant == 0:
                append(r, 'other/Cargo.toml', '[dev-dependencies]\nstellar-agent-core={path="../core",features=["mainnet-write"]}\n')
            elif rule == 'D2' and variant == 1:
                append(r, 'other/Cargo.toml', '[dev-dependencies]\nstellar-agent-x402={path="../x402",features=["mainnet-write"]}\n')
            elif rule == 'D2' and variant == 2:
                append(r, 'other/Cargo.toml', '[dev-dependencies]\nstellar-agent-mcp={path="../mcp"}\n')
            elif rule == 'D2':
                append(r, 'mcp/Cargo.toml', '[dev-dependencies]\nstellar-agent-mcp={path="."}\n')
            elif rule == 'D3' and variant == 1:
                replace(r, 'mcp/Cargo.toml', ', "stellar-agent-x402/mainnet-write"', '')
            elif rule == 'D3':
                (r / 'external/src').mkdir(parents=True)
                (r / 'external/src/lib.rs').write_text('pub fn sample() {}\n', encoding='utf-8', newline='\n')
                (r / 'external/Cargo.toml').write_text('[package]\nname="external"\nversion="0.0.0"\nedition="2024"\n[dependencies]\nstellar-agent-core={path="../core",features=["mainnet-write"]}\n', encoding='utf-8', newline='\n')
                append(r, 'other/Cargo.toml', 'external={path="../external"}\n')
                replace(r, 'Cargo.toml', 'resolver="2"', 'resolver="2"\nexclude=["external"]')
            elif rule == 'D4':
                (r / 'other/build.rs').write_text('fn main() { println!("cargo:rustc-cfg=feature=\\"mainnet-write\\""); }\n', encoding='utf-8', newline='\n')
        workspace(root, mutate)
        if rule == 'D3' and variant == 1:
            c = graph_checker(m, root, SELECTED_ON, 'on')
        elif rule == 'D3':
            c = graph_checker(m, root, 'cargo build --workspace --no-default-features')
        else:
            c = m.Checker(root)
    else:
        root = live_root(rule, directory / rule)
        c = bare_checker(m, root, packages=live_packages(m))
        c.workflows, c.scripts = m.workflow_inputs(root)
        getattr(c, rule)()
        assert not c.errors, f'{rule}: baseline rejected: {c.errors}'
        if rule == 'D5':
            (root / 'contracts/sample/.cargo').mkdir(parents=True)
            (root / 'contracts/sample/.cargo/config.toml').write_text('[build]\n', encoding='utf-8', newline='\n')
        elif rule == 'D6':
            append(root, 'Cross.toml', '\n[build.env]\npassthrough=["' + REFUSED + '"]\n')
        elif rule == 'D7':
            steps = c.workflows['release.yml']['jobs']['build']['steps']
            if variant == 0:
                c.workflows['ci.yml'].setdefault('env', {})[REFUSED] = '-C debuginfo=0'
            elif variant == 1:
                steps.append({'run': f'echo "{REFUSED.lower()}=-Cdebuginfo" >> "$GITHUB_ENV"'})
            else:
                steps.append({'shell': 'pwsh', 'run': f'$env:{REFUSED.lower()} = "-C debuginfo=0"'})
        elif rule == 'D8':
            append(root, 'docs/maintainers/building.md', '\ncargo build ' + m.ALL_FEATURES + '\n')
        elif rule == 'D9':
            c.workflows['release.yml']['jobs']['build']['steps'].append({'run': 'cargo build --features mainnet-write'})
        elif rule == 'D10':
            c.workflows['ci.yml']['env']['FEATURES_EXCEPT_MAINNET_WRITE'] = 'test-helpers'
        elif rule == 'D11':
            c.workflows['release.yml']['env']['EXPECTED_MAINNET_WRITE'] = 'off'
        elif rule == 'D12':
            append(root, 'crates/stellar-agent-core/src/lib.rs', '\nconst EXTRA: &str = "' + m.MARKER + 'off";\n')
    getattr(c, rule)()
    return c.errors


def regression(m, rule, directory, variant=0):
    errors = rule_fixture(m, rule, directory / f'{rule}-{variant}', variant)
    assert errors and all(e.startswith(rule + ':') for e in errors), \
        f'{rule}: violating fixture accepted: {errors}'
    single = SINGLE_ERRORS.get((rule, variant))
    assert single is None or (len(errors) == 1 and single in errors[0]), \
        f'{rule} variant {variant}: expected one error with {single!r}: {errors}'


def graph_cases(m, tmp, selected=None):
    def check(name, mutation, command, want, state='off', fragment=''):
        if selected and selected != name:
            return
        root = tmp / name
        workspace(root, mutation)
        c = graph_checker(m, root, command, state)
        with contextlib.redirect_stdout(io.StringIO()):
            c.D3()
        if bool(c.errors) != want:
            raise AssertionError(f'{name}: errors {c.errors}, expected failure={want}')
        print(f'ok {name}')
    check('graph-baseline', None, 'cargo build --workspace --no-default-features', False)
    check('graph-positive', None, 'cargo test --workspace --features mainnet-write', False, 'on')
    check('graph-positive-selected', None, SELECTED_ON, False, 'on')
    if not selected or selected == 'graph-positive-mutated':
        root = tmp / 'graph-positive-mutated'
        workspace(root)
        original = m.graph_state
        for name in m.PACKAGES:
            c = graph_checker(m, root, 'cargo test --workspace --features mainnet-write', 'on')
            states = {p: [True] for p in m.PACKAGES}
            states[name] = [False]
            m.graph_state = lambda _root, _query: graph_fixture(states)
            try:
                c.D3()
                assert c.errors, f'graph-positive-mutated: accepted missing activation on {name}'
            finally:
                m.graph_state = original
        print('ok graph-positive-mutated')
    check('graph-bin-workspace', lambda r: append(r, 'other/Cargo.toml',
          'stellar-agent-core={path="../core",features=["mainnet-write"]}\n'),
          'cargo build --no-default-features --bin stellar-agent', True)
    check('graph-target-specific', lambda r: append(r, 'other/Cargo.toml',
          '[target.\'cfg(windows)\'.dependencies]\nstellar-agent-core={path="../core",features=["mainnet-write"]}\n'),
          'cargo build --workspace --no-default-features --target x86_64-pc-windows-msvc', True)
    dev = lambda r: append(r, 'other/Cargo.toml',
                           '[dev-dependencies]\nstellar-agent-core={path="../core",features=["mainnet-write"]}\n')
    check('graph-dev-build', dev, 'cargo build --workspace --no-default-features', False)
    check('graph-dev-test', dev, 'cargo test --workspace --no-default-features', True)
    check('graph-absent', None, 'cargo check -p stellar-agent-other', False)
    # The binary defaults: kept defaults resolve the feature on, and every
    # declaration that keeps a binary default turns an off run on.
    check('graph-default-on', None, 'cargo build --workspace', False, 'on')
    check('graph-default-recorded-off', None, 'cargo build --workspace', True)
    check('graph-default-dev-edge', lambda r: append(r, 'other/Cargo.toml',
          '[dev-dependencies]\nstellar-agent-mcp={path="../mcp"}\n'),
          'cargo test --workspace --no-default-features', True)
    check('graph-default-self-edge', lambda r: append(r, 'mcp/Cargo.toml',
          '[dev-dependencies]\nstellar-agent-mcp={path="."}\n'),
          'cargo test -p stellar-agent-mcp --no-default-features', True)
    check('graph-default-edge-disabled', lambda r: append(r, 'other/Cargo.toml',
          '[dev-dependencies]\nstellar-agent-mcp={path="../mcp",default-features=false}\n'),
          'cargo test --workspace --no-default-features', False)
    # A binary package built alone, as cargo install builds it: its default
    # turns the feature on in the declaring packages it reaches.
    check('graph-single-cli', None, 'cargo build -p stellar-agent-cli', False, 'on')
    check('graph-single-mcp', None, 'cargo build -p stellar-agent-mcp', False, 'on')
    check('graph-single-cli-missing', lambda r: replace(r, 'cli/Cargo.toml', ', "stellar-agent-mcp/mainnet-write"', ''),
          'cargo build -p stellar-agent-cli', True, 'on')
    check('graph-single-mcp-missing', lambda r: replace(r, 'mcp/Cargo.toml', ', "stellar-agent-x402-identity/mainnet-write"', ''),
          'cargo build -p stellar-agent-mcp', True, 'on')
    if not selected or selected == 'graph-single-mutated':
        root = tmp / 'graph-single-mutated'
        workspace(root)
        original = m.graph_state
        cli = m.PACKAGES[2]
        wanted = {cli: m.PACKAGES, m.PACKAGES[3]: tuple(p for p in m.PACKAGES if p != cli)}
        try:
            for binary, required in wanted.items():
                command = f'cargo build -p {binary}'
                states = {p: ([True] if p in required else []) for p in m.PACKAGES}
                m.graph_state = lambda _root, _query: graph_fixture(states)
                c = graph_checker(m, root, command, 'on')
                with contextlib.redirect_stdout(io.StringIO()):
                    c.D3()
                assert not c.errors, f'graph-single-mutated: {binary} alone refused its reached packages: {c.errors}'
                for name in required:
                    for activation in ([False], []):
                        states = {p: ([True] if p in required else []) for p in m.PACKAGES}
                        states[name] = activation
                        c = graph_checker(m, root, command, 'on')
                        with contextlib.redirect_stdout(io.StringIO()):
                            c.D3()
                        assert len(c.errors) == 1 and 'positive control lacks feature' in c.errors[0], \
                            f'graph-single-mutated: {binary} requires activation on {name}, state={activation}: {c.errors}'
        finally:
            m.graph_state = original
        print('ok graph-single-mutated')
    for binary in (m.PACKAGES[2], m.PACKAGES[3]):
        name = f'graph-single-{binary.removeprefix("stellar-agent-")}-empty-required'
        if selected and selected != name:
            continue
        root = tmp / name
        workspace(root)
        selection = ('-p', binary)
        original_graph, original_required = m.graph_state, m.POSITIVE_CONTROLS[selection]
        try:
            m.POSITIVE_CONTROLS[selection] = []
            m.graph_state = lambda _root, _query: graph_fixture({p: [] for p in m.PACKAGES})
            c = graph_checker(m, root, f'cargo build -p {binary}', 'on')
            with contextlib.redirect_stdout(io.StringIO()):
                c.D3()
            assert len(c.errors) == 1 and 'positive control lacks feature' in c.errors[0], \
                f'{name}: empty required set needs positive control lacks feature: {c.errors}'
        finally:
            m.graph_state, m.POSITIVE_CONTROLS[selection] = original_graph, original_required
        print(f'ok {name}')
    if not selected or selected == 'graph-missing-metadata':
        root = tmp / 'graph-missing-metadata'
        workspace(root)
        c = graph_checker(m, root, 'cargo build --workspace --no-default-features')
        del c.packages[m.PACKAGES[0]]
        c.D3()
        assert c.errors, 'graph-missing-metadata: missing queried crate accepted'
        print('ok graph-missing-metadata')
    if not selected or selected == 'synthetic-baseline':
        root = tmp / 'synthetic-baseline'
        workspace(root, lambda r: (r / 'core/build.rs').write_text(SAFE_BUILD, encoding='utf-8', newline='\n'))
        c = graph_checker(m, root, 'cargo build --workspace --no-default-features')
        for rule in ('D1', 'D2', 'D3', 'D4'):
            c.errors = []
            with contextlib.redirect_stdout(io.StringIO()):
                getattr(c, rule)()
            assert not c.errors, f'synthetic-baseline: {rule} rejected the clean workspace: {c.errors}'
            print(f'ok synthetic-baseline {rule}')
    if not selected or selected == 'D4-formatted':
        root = tmp / 'D4-formatted'
        workspace(root, lambda r: (r / 'other/build.rs').write_text(
            'fn main() { println!("cargo::rustc-cfg={}", "feature=\\"mainnet-write\\""); }\n',
            encoding='utf-8', newline='\n'))
        c = m.Checker(root)
        rejects(c, 'D4', 'formatted rustc-cfg directive')
        print('ok D4-formatted')
    for name, mode in [('inventory-added', 'add'), ('inventory-vanished', 'remove'),
                       ('inventory-duplicate', 'duplicate'), ('inventory-drift', 'drift')]:
        if selected and selected != name:
            continue
        root = tmp / name
        workspace(root)
        c = graph_checker(m, root, 'cargo build --workspace --no-default-features')
        steps = c.workflows['fixture.yml']['jobs']['test']['steps']
        if mode == 'add':
            steps.append({'name': 'extra', 'run': 'cargo check --workspace'})
        elif mode == 'remove':
            steps.clear()
        elif mode == 'duplicate':
            m.INVOCATIONS = m.INVOCATIONS * 2
        else:
            steps[0]['run'] += ' --release'
        c.D3()
        assert c.errors, f'{name}: inventory drift accepted'
        print(f'ok {name}')


GRAPHS = ('graph-baseline', 'graph-positive', 'graph-positive-selected', 'graph-positive-mutated',
          'graph-bin-workspace',
          'graph-target-specific', 'graph-dev-build', 'graph-dev-test', 'graph-absent',
          'graph-default-on', 'graph-default-recorded-off', 'graph-default-dev-edge',
          'graph-default-self-edge', 'graph-default-edge-disabled', 'graph-single-cli',
          'graph-single-mcp', 'graph-single-cli-missing', 'graph-single-mcp-missing',
          'graph-single-mutated', 'graph-single-cli-empty-required', 'graph-single-mcp-empty-required',
          'graph-missing-metadata', 'synthetic-baseline', 'D4-formatted', 'inventory-added',
          'inventory-vanished', 'inventory-duplicate', 'inventory-drift')
UNITS = {}


def unit(name):
    def register(function):
        UNITS[name] = function
        return function
    return register


def translation_case(family, edges):
    def case(m, tmp, checker):
        actual = m.translate(f'cargo {family} --bin sample --all-targets --target wasm32-unknown-unknown --locked --offline --release -- -D warnings')
        wanted = 'normal,build,dev' if family in ('build', 'check') else edges
        assert actual == {'selection': ['--workspace'], 'features': [], 'edges': wanted, 'target': 'wasm32-unknown-unknown', 'bins': None}, f'translation-{family}'
        actual = m.translate(f'cargo {family} -p sample --features helpers --no-default-features')
        assert actual['selection'] == ['-p', 'sample'] and actual['features'] == ['--features', 'helpers', '--no-default-features'], f'selection-{family}'
        assert actual['edges'] == edges, f'edges-{family}'
    return case


for _family, _edges in {'build': 'normal,build', 'check': 'normal,build',
                        'test': 'normal,build,dev', 'clippy': 'normal,build,dev',
                        'doc': 'normal,build,dev', 'llvm-cov': 'normal,build,dev'}.items():
    UNITS['translation-' + _family] = translation_case(_family, _edges)


@unit('translation-nextest')
def translation_nextest(m, tmp, checker):
    for mode, flags in (('run', '--profile ci'),):
        for shard in (1, 2, 3):
            try:
                row = m.translate(f'cargo nextest {mode} --workspace --features mainnet-write --partition count:{shard}/3 {flags}')
            except ValueError as error:
                raise AssertionError(f'nextest translation: {error}') from error
            assert row == {'selection': ['--workspace'], 'features': ['--features', 'mainnet-write'],
                           'edges': 'normal,build,dev', 'target': None, 'bins': None}, 'nextest translation'
    try:
        row = m.translate("cargo nextest run --workspace --partition=count:2/3 --profile=ci")
    except ValueError as error:
        raise AssertionError(f"nextest equal flags: {error}") from error
    assert row["edges"] == "normal,build,dev", "nextest equal flags"
    try:
        row = m.translate('cargo nextest run --workspace --no-default-features --partition count:1/3 --profile ci')
    except ValueError as error:
        raise AssertionError(f'nextest offline features: {error}') from error
    assert row['features'] == ['--no-default-features'], 'nextest offline features'
    for suffix in ('', 'bench --partition count:1/3 --profile ci', 'bench', 'list', 'list --partition count:1/3 --profile ci', 'run', 'run --partition count:1/3', 'run --profile ci', 'run --unknown', 'run --partition', 'run --partition count:4/3 --profile ci',
                   'run --profile dev --partition count:1/3',
                   'run --partition count:1/3 --profile ci --message-format json', 'run --partition count:1/3 --profile ci -- --ignored', 'run --release',
                   'run --partition count:1/3junk --profile ci'):
        try:
            m.translate('cargo nextest ' + suffix)
        except ValueError:
            continue
        except Exception as error:
            raise AssertionError(f'nextest rejection: {suffix}: {error}') from error
        raise AssertionError('accepted nextest ' + suffix)


@unit('nextest-command')
def nextest_command(m, tmp, checker):
    for command in ('cross nextest run --partition count:1/3 --profile ci',
                    'cargo --locked nextest run --partition count:1/3 --profile ci'):
        try:
            m.translate(command)
        except ValueError:
            continue
        raise AssertionError('accepted non-CI nextest command')


@unit('translation-nextest-scope')
def translation_nextest_scope(m, tmp, checker):
    assert m.translate('cargo test --workspace --message-format json')['edges'] == 'normal,build,dev'
    for command in ('cargo test --profile ci', 'cargo test --partition count:1/3'):
        try:
            m.translate(command)
        except ValueError:
            continue
        raise AssertionError('nextest flag leaked into ' + command)


@unit('translation-llvm-cov-nextest')
def translation_llvm_cov_nextest(m, tmp, checker):
    """Instrumented nextest keeps the coverage selection, features and test dependencies."""
    base = 'cargo llvm-cov nextest --profile ci --workspace'
    for features, expected in (
            ('--no-default-features --features test-helpers,test-hooks',
             ['--no-default-features', '--features', 'test-helpers,test-hooks']),
            ('--features mainnet-write,test-helpers', ['--features', 'mainnet-write,test-helpers'])):
        for report in ('--json --summary-only --output-path cov.json', '--json --output-path=cov.json'):
            try:
                row = m.translate(f'{base} {features} {report}')
            except ValueError as error:
                raise AssertionError(f'llvm-cov nextest translation: {error}') from error
            assert row == {'selection': ['--workspace'], 'features': expected,
                           'edges': 'normal,build,dev', 'target': None, 'bins': None}, 'llvm-cov nextest translation'
    assert m.translate('cargo llvm-cov nextest --profile=ci --workspace')['edges'] == 'normal,build,dev', \
        'llvm-cov nextest equal profile'
    for suffix in ('nextest --workspace', 'nextest --profile dev --workspace', 'nextest --profile',
                   'nextest --profile ci --partition count:1/3', 'nextest --profile ci --lib',
                   'nextest --profile ci --workspace policy::', 'nextest --profile ci -- --ignored',
                   'nextest --profile ci --unknown', 'nextest --profile ci --all-features',
                   'run --workspace', 'test --workspace', 'report --json', 'clean', 'show-env'):
        try:
            m.translate('cargo llvm-cov ' + suffix)
        except ValueError:
            continue
        except Exception as error:
            raise AssertionError(f'llvm-cov rejection: {suffix}: {error}') from error
        raise AssertionError('accepted llvm-cov ' + suffix)
    # The plain llvm-cov form keeps its translation.
    assert m.translate('cargo llvm-cov --workspace --summary-only --json')['edges'] == 'normal,build,dev'


@unit('nextest-job-allowlist')
def nextest_job_allowlist(m, tmp, checker):
    for job in ('feature-on-test', 'feature-on-test-extra', 'feature-on-test-other',
                'feature-on-test-shadow', 'test', 'test (1/3)', 'test-extra'):
        instance = object.__new__(m.Checker)
        instance.root, instance.errors, instance.scripts = tmp, [], {}
        instance.workflows = {'ci.yml': {'jobs': {job: {'steps': [
            {'run': 'cargo nextest run --workspace --features mainnet-write --partition count:1/3 --profile ci'}]}}}}
        instance.D9()
        assert bool(instance.errors) == (job not in ('feature-on-test', 'feature-on-test-extra')), job


@unit('nextest-inventory')
def nextest_inventory(m, tmp, checker):
    workflows, scripts = m.workflow_inputs(ROOT)
    actual = m.inventory(ROOT, workflows, scripts)
    from collections import Counter
    encode = lambda rows: Counter(json.dumps(row, sort_keys=True) for row in rows)
    assert encode(actual) == encode(m.INVOCATIONS), 'reviewed inventory differs'
    for job in ('test', 'feature-on-test'):
        rows = [row for row in actual if row['job'] == job]
        assert len(rows) == 3, 'three run partitions'
        assert {row['edges'] for row in rows} == {'normal,build,dev'}, 'nextest dev dependencies'



@unit('windows-prebuilds')
def windows_prebuilds(m, tmp, checker):
    """Every timed package, feature, host and test-target selection is prebuilt."""
    import copy

    def targets(command):
        words = m.shlex.split(command)
        words = words[:words.index('--')] if '--' in words else words
        return tuple(sorted(
            tuple(word.split('=', 1)) if word.startswith(('--test=', '--bin='))
            else (word, words[index + 1]) if word in ('--test', '--bin') else (word,)
            for index, word in enumerate(words)
            if word in ('--lib', '--bins', '--bin', '--doc', '--test') or word.startswith(('--test=', '--bin='))))

    assert targets('cargo test --lib --bins --doc --test first --test second') == (
        ('--bins',), ('--doc',), ('--lib',), ('--test', 'first'), ('--test', 'second')), 'Windows target selection'
    assert targets('cargo test --lib -- --test ignored --bins --doc') == (('--lib',),), 'Windows libtest separator'
    assert targets('cargo test --test=first --test second -- --test=ignored') == (
        ('--test', 'first'), ('--test', 'second')), 'Windows equals target selection'
    assert targets('cargo test --no-run') == (), 'Windows unrestricted prebuild'
    assert targets('cargo test --bin stellar-agent --bin=other -- --bin ignored') == (
        ('--bin', 'other'), ('--bin', 'stellar-agent')), 'Windows named binary selection'

    def matches(configuration, selection, built):
        return any(config == configuration and (not targets or (selection and set(selection) <= set(targets)))
                   for config, targets in built)

    assert matches('config', (('--test', 'mcp'),), {('config', ())}), 'Windows all-target prebuild'
    assert not matches('config', (('--test', 'other'),), {('config', (('--test', 'mcp'),))}), 'Windows different target'
    assert not matches('other', (('--lib',),), {('config', ())}), 'Windows different configuration'
    combined = {('config', (('--lib',), ('--test', 'network')))}
    assert matches('config', (('--lib',),), combined), 'Windows combined prebuild covers library'
    assert matches('config', (('--test', 'network'),), combined), 'Windows combined prebuild covers integration'
    assert not matches('config', (), combined), 'Windows restricted prebuild cannot cover all targets'
    assert not matches('config', (('--test', 'other'),), combined), 'Windows combined prebuild misses target'
    assert not matches('config', (('--bin', 'stellar-agent'),), combined), 'Windows library cannot cover binary'

    def validate(steps):
        built, timed = set(), 0
        for step in steps:
            for line in step.get('run', '').splitlines():
                line = line.strip()
                if not line.startswith(('cargo test ', 'timeout 600 cargo test ')):
                    continue
                command = line.removeprefix('timeout 600 ').split(' 2>&1')[0]
                row = m.translate(command)
                configuration = (tuple(row['selection']), tuple(row['features']), row['target'])
                selection = targets(command)
                assert row['target'] is None, 'Windows uses the host target throughout'
                if line.startswith('cargo test '):
                    assert '--no-run' in command, 'Windows prebuild executes tests'
                    assert (configuration, selection) not in built, 'Windows configuration built twice'
                    built.add((configuration, selection))
                else:
                    timed += 1
                    assert matches(configuration, selection, built), 'Windows timed configuration lacks an earlier prebuild'
        return len(built), timed

    # Each Windows job prebuilds what it times; a job never reuses another job's build.
    lanes = {'windows-storage': (4, 8), 'windows-libraries': (3, 4), 'windows-console': (2, 9)}

    def validate_lanes(jobs):
        counts = {lane: validate(jobs[lane]['steps']) for lane in lanes}
        assert counts == lanes, 'Windows per-job configuration or timed command count differs'
        assert tuple(map(sum, zip(*counts.values()))) == (9, 21), 'Windows configuration or timed command count differs'

    workflows, _ = m.workflow_inputs(ROOT)
    jobs = workflows['ci.yml']['jobs']
    validate_lanes(jobs)
    windows = {row['job'] for row in m.INVOCATIONS if row['workflow'] == 'ci.yml' and row.get('runner') == 'windows-2025'}
    assert windows == set(lanes), 'Windows invocation records name another owner'
    for lane in lanes:
        steps = {step.get('name') for step in jobs[lane]['steps']}
        records = {row['step'] for row in m.INVOCATIONS if row['workflow'] == 'ci.yml' and row['job'] == lane}
        assert records <= steps, f'{lane} invocation records name a step of another job'
    for old, new, reason in (
            ('--lib --no-run', '--bins --no-run', 'Windows timed configuration lacks an earlier prebuild'),
            ('--lib --test network --test network_test_helpers --no-run',
             '--lib --test network --no-run', 'Windows timed configuration lacks an earlier prebuild'),
            ('--no-default-features --features test-helpers --no-run',
             '--no-default-features --features test-helpers --lib --no-run',
             'Windows timed configuration lacks an earlier prebuild')):
        mutated = copy.deepcopy(jobs)
        step = next(step for lane in lanes for step in mutated[lane]['steps'] if old in step.get('run', ''))
        step['run'] = step['run'].replace(old, new, 1)
        try:
            validate_lanes(mutated)
        except AssertionError as exc:
            assert str(exc) == reason, (reason, str(exc))
        else:
            raise AssertionError('Windows target mutation survived: ' + reason)
    # A prebuild moved to another job leaves its timed run without a build in its own job.
    mutated = copy.deepcopy(jobs)
    build = next(step for step in mutated['windows-libraries']['steps']
                 if step.get('name') == 'Build smart-account tests (unbounded compile phase)')
    mutated['windows-libraries']['steps'].remove(build)
    mutated['windows-storage']['steps'].insert(0, build)
    try:
        validate_lanes(mutated)
    except AssertionError as exc:
        assert str(exc) == 'Windows timed configuration lacks an earlier prebuild', str(exc)
    else:
        raise AssertionError('Windows cross-job prebuild reuse survived')
    # The single-job layout keeps the 9/21 union but fails the per-job counts.
    single = copy.deepcopy(jobs)
    single['windows-storage']['steps'] += single['windows-libraries']['steps'] + single['windows-console']['steps']
    single['windows-libraries']['steps'] = single['windows-console']['steps'] = []
    try:
        validate_lanes(single)
    except AssertionError as exc:
        assert str(exc) == 'Windows per-job configuration or timed command count differs', str(exc)
    else:
        raise AssertionError('Windows single-job layout survived')


@unit('translation-doctests')
def translation_doctests(m, tmp, checker):
    assert m.translate('cargo test -p stellar-agent-core --doc policy::pin::read') == {
        'selection': ['-p', 'stellar-agent-core'], 'features': [],
        'edges': 'normal,build,dev', 'target': None, 'bins': [],
    }


@unit('production-surface-build')
def production_surface_build(m, tmp, checker):
    records = [row for row in m.INVOCATIONS if row['source'] == '.github/scripts/check-production-surface.py']
    assert len(records) == 1, records
    record = records[0]
    assert record['relied_on'] == 'off' and record['edges'] == 'normal,build', record
    assert record['features'] == ['--no-default-features'], record
    assert record['selection'] == ['-p', 'stellar-agent-core', '-p', 'stellar-agent-smart-account'], record
    assert record['bins'] == [], record
    translated = m.translate(record['command'])
    assert translated == {key: record[key] for key in ('selection', 'features', 'edges', 'bins')} | {'target': None}, translated
    for script in ('test-check-production-surface.py', 'test-check-test-results.py'):
        assert m.DATA_SCRIPTS['.github/scripts/' + script], script
    assert '.github/scripts/check-production-surface.py' not in m.DATA_SCRIPTS


@unit('translation-dev-targets')
def case_translation_dev_targets(m, tmp, checker):
    for family in ('build', 'check'):
        for flags in ('--all-targets', '--tests', '--test it', '--benches', '--bench b',
                      '--examples', '--example e'):
            edges = m.translate(f'cargo {family} -p sample {flags}')['edges']
            assert edges == 'normal,build,dev', f'translation-dev-targets: cargo {family} {flags}: {edges}'
        edges = m.translate(f'cargo {family} -p sample --bin sample --lib')['edges']
        assert edges == 'normal,build', f'translation-dev-targets: cargo {family} --bin: {edges}'


@unit('translation-errors')
def case_translation_errors(m, tmp, checker):
    for flag in ('--unknown', '--config=foo', '--all-' + 'features', '--bin'):
        try:
            m.translate('cargo build ' + flag)
        except ValueError:
            pass
        else:
            raise AssertionError(f'translation accepted {flag}')
    assert m.translate('cargo llvm-cov --json --output-path cov.json')['selection'] == ['--workspace']


@unit('command-inventory')
def case_command_inventory(m, tmp, checker):
    calls = list(m.commands('echo "cargo build"; cargo check --workspace; cargo test --lib\nX=$(cargo metadata --no-deps)\ncat <<END\ncargo build --features bad\nEND'))
    assert calls == ['cargo check --workspace', 'cargo test --lib', 'cargo metadata --no-deps'], f'command-inventory: {calls}'


@unit('command-separators')
def case_command_separators(m, tmp, checker):
    calls = list(m.commands('a&&cargo build --workspace;b;cargo check --workspace\n'
                            'x|cargo fmt --check\nY=`cargo tree`'))
    assert calls == ['cargo build --workspace', 'cargo check --workspace', 'cargo fmt --check',
                     'cargo tree'], f'command-separators: {calls}'


@unit('backtick-substitution')
def case_backtick_substitution(m, tmp, checker):
    calls = list(m.commands('X="`cargo metadata --no-deps`"'))
    assert calls == ['cargo metadata --no-deps'], f'backtick-substitution: {calls}'


def refuses_text(m, text, message, label, number=1):
    """commands() refuses text with the full diagnostic: the source, the
    line number, message and the quoted physical line."""
    expected = f'sample.sh:{number}: {message}: {text.split(chr(10))[number - 1]}'
    try:
        list(m.commands(text, 'sample.sh'))
    except ValueError as error:
        assert str(error) == expected, f'{label}: {error} differs from {expected}'
    else:
        raise AssertionError(f'{label}: unmodelled syntax accepted')


@unit('shell-string')
def case_shell_string(m, tmp, checker):
    for text, number in (("bash -c 'cargo check --workspace'", 1), ('true\nsh -ec "cargo build"', 2),
                         ('eval "cargo test"', 1), ("timeout 60 /bin/bash --norc -c 'cargo doc'", 1)):
        refuses_text(m, text, 'a shell string or eval runs cargo or cross', f'shell-string {text!r}', number)
    for text in ("bash -c 'echo ok'", 'echo "bash -c cargo build"'):
        assert list(m.commands(text, 'sample.sh')) == [], f'shell-string accepted {text!r}'


@unit('heredoc-interpreter')
def case_heredoc_interpreter(m, tmp, checker):
    refuses_text(m, "bash <<'EOF'\ncargo build\nEOF", 'an interpreter executes a heredoc that runs cargo or cross',
                 'heredoc-interpreter')
    refuses_text(m, "cat <<'EOF' | sh\ncargo build\nEOF", 'an interpreter executes a heredoc that runs cargo or cross',
                 'heredoc-interpreter pipe')
    refuses_text(m, "bash<<'EOF'\ncargo build\nEOF", 'an interpreter executes a heredoc that runs cargo or cross',
                 'heredoc-interpreter operator')
    assert list(m.commands("cat <<'EOF' > notes\ncargo build\nEOF")) == [], 'heredoc-interpreter data'


@unit('heredoc-grammar')
def case_heredoc_grammar(m, tmp, checker):
    for text in ('cat <<E"OF"\nnotes\nEOF\ncargo build\nE', 'cat <<-EOF\n\tcargo build\n\tEOF',
                 'cat <<\\EOF\ncargo build\nEOF'):
        refuses_text(m, text, 'a heredoc the scanner does not model', f'heredoc-grammar {text!r}')
    for text in ('cat << EOF\nnotes\nEOF\ncargo check', 'cat <<"EOF"\nnotes\nEOF\ncargo check'):
        assert list(m.commands(text)) == ['cargo check'], f'heredoc-grammar accepted {text!r}'


@unit('heredoc-continued-body')
def case_heredoc_continued_body(m, tmp, checker):
    refuses_text(m, 'cat <<EOF\nEO\\\nF\ncargo build', 'a heredoc body line the scanner cannot place',
                 'heredoc-continued-body unquoted', 2)
    found = list(m.commands("cat <<'EOF'\nnotes \\\nEOF\ncargo check"))
    assert found == ['cargo check'], f'heredoc-continued-body quoted: {found}'


@unit('heredoc-ascii-blank')
def case_heredoc_ascii_blank(m, tmp, checker):
    refuses_text(m, 'cat <<EOF\u00a0X\nnotes\nEOF\u00a0X', 'a heredoc the scanner does not model',
                 'heredoc-ascii-blank')
    found = list(m.commands('cargo\u00a0build --workspace'))
    assert found == [], f'heredoc-ascii-blank call word: {found}'


@unit('heredoc-raw-close')
def case_heredoc_raw_close(m, tmp, checker):
    found = list(m.commands("cat <<'EOF'\n  EOF\ncargo build\nEOF"))
    assert found == [], f'heredoc-raw-close indented delimiter: {found}'
    found = list(m.commands("cat <<'EOF'\nnotes \\\nEOF\ncargo check"))
    assert found == ['cargo check'], f'heredoc-raw-close continued body line: {found}'


@unit('heredoc-substitution')
def case_heredoc_substitution(m, tmp, checker):
    refuses_text(m, 'cat <<EOF\nversion $(cargo metadata --no-deps)\nEOF',
                 'a substitution in an unquoted heredoc runs cargo or cross', 'heredoc-substitution')
    refuses_text(m, 'cat <<EOF\nversion `cargo metadata --no-deps`\nEOF',
                 'a substitution in an unquoted heredoc runs cargo or cross', 'heredoc-substitution backtick')
    assert list(m.commands("cat <<'EOF'\nversion $(cargo metadata --no-deps)\nEOF")) == [], \
        'heredoc-substitution quoted'


@unit('here-string')
def case_here_string(m, tmp, checker):
    for text in ("bash <<< 'cargo check --workspace --features mainnet-write'",
                 "bash<<<'cargo check --workspace --features mainnet-write'",
                 "bash -x <<< 'cargo build'", 'echo x; sh<<<"cargo build"'):
        refuses_text(m, text, 'an interpreter or a command runner reads a here-string that runs cargo or cross',
                     f'here-string {text}')
    refuses_text(m, "cat <<< 'cargo build' | sh",
                 'an interpreter or a command runner reads a here-string that runs cargo or cross',
                 'here-string pipe')
    for text in ("cat <<< 'cargo build'", "cat <<< 'run bash then cargo build'"):
        assert list(m.commands(text)) == [], f'here-string data: {text}'
    assert list(m.commands('read -r x <<< "$(cargo metadata --no-deps)"')) == ['cargo metadata --no-deps'], \
        'here-string substitution'


@unit('here-string-unmodelled')
def case_here_string_unmodelled(m, tmp, checker):
    for text in ("'bash'<<<'cargo build'", "cat <<< 'cargo build' | 'sh'"):
        refuses_text(m, text, 'an unmodelled command word reads a here-string that runs cargo or cross',
                     f'here-string-unmodelled {text}')


@unit('here-string-quoted-pipe')
def case_here_string_quoted_pipe(m, tmp, checker):
    for text in ("cat <<< 'cargo build | sh -x'", "cat <<< 'cargo build' || sh fallback.sh"):
        assert list(m.commands(text)) == [], f'here-string-quoted-pipe {text}'


@unit('here-string-pipeline')
def case_here_string_pipeline(m, tmp, checker):
    for text in ("cat <<< 'cargo build' | grep x | sh", "cat <<< 'cargo build' |& grep x | sh"):
        refuses_text(m, text, 'an interpreter or a command runner reads a here-string that runs cargo or cross',
                     f'here-string-pipeline {text}')


@unit('here-string-substitution')
def case_here_string_substitution(m, tmp, checker):
    for text in ("cat <<< 'cargo build' $(true; true) | sh", "cat <<< 'cargo build' `true; true` | sh",
                 "echo \"$(bash <<< 'cargo build')\""):
        refuses_text(m, text, 'an interpreter or a command runner reads a here-string that runs cargo or cross',
                     f'here-string-substitution {text}')
    found = list(m.commands("cat <<< 'cargo build' $(true; true) | grep x"))
    assert found == [], f'here-string-substitution grep: {found}'


@unit('here-string-subshell')
def case_here_string_subshell(m, tmp, checker):
    for text in ("cat <<< 'cargo build' $( (true); true) | sh", "cat <<< 'cargo build' $( (true); (true) ) | sh"):
        refuses_text(m, text, 'an interpreter or a command runner reads a here-string that runs cargo or cross',
                     f'here-string-subshell {text}')
    found = list(m.commands("cat <<< 'cargo build' $( (true); true) | grep x"))
    assert found == [], f'here-string-subshell grep: {found}'


@unit('here-string-command-word')
def case_here_string_command_word(m, tmp, checker):
    refuses_text(m, "<<< 'cargo build' bash", 'a here-string before the command word runs cargo or cross',
                 'here-string-command-word before')
    for text in ("X=1 /bin/bash <<< 'cargo build'", "(bash <<< 'cargo build')"):
        refuses_text(m, text, 'an interpreter or a command runner reads a here-string that runs cargo or cross',
                     f'here-string-command-word {text}')


@unit('here-string-runner')
def case_here_string_runner(m, tmp, checker):
    for text in ("env bash <<< 'cargo build'", "exec bash<<<'cargo build'", "env <<< 'cargo build' bash",
                 "cat <<< 'cargo build' | env sh", "sudo -u x bash <<< 'cargo build'"):
        refuses_text(m, text, 'an interpreter or a command runner reads a here-string that runs cargo or cross',
                     f'here-string-runner {text}')


@unit('heredoc-quoted-operator')
def case_heredoc_quoted_operator(m, tmp, checker):
    calls = list(m.commands('echo "a<<EOF" >> notes\ncargo check --workspace'))
    assert calls == ['cargo check --workspace'], f'heredoc-quoted-operator: {calls}'


@unit('fd-redirect')
def case_fd_redirect(m, tmp, checker):
    calls = list(m.commands('cargo metadata --format-version 1 >out.json\n'
                            'cargo publish -p x 2>&1 | tee log'))
    assert calls == ['cargo metadata --format-version 1', 'cargo publish -p x'], f'fd-redirect: {calls}'


@unit('feature-loop')
def case_feature_loop(m, tmp, checker):
    workflow = {'ci.yml': {'jobs': {'check': {'runs-on': 'ubuntu-24.04', 'steps': [{'name': 'loop', 'run':
        'for feature in test-helpers testnet-helpers; do\n'
        'cargo check -p sample --features "$feature"\ndone'}]}}}}
    rows = m.inventory(tmp, workflow, {})
    assert len(rows) == 2, 'feature-loop: literal list drift was ignored'
    assert {row['features'][-1] for row in rows} == {'test-helpers', 'testnet-helpers'}, 'feature-loop: incorrect expansion'


def testnet_driver(m, function=None, assignment=None, extra=''):
    """A testnet acceptance driver with two suites: crate a declares
    mainnet-write, crate b does not."""
    function = m.TESTNET_FEATURES_FUNCTION if function is None else function
    assignment = m.TESTNET_FEATURES_ASSIGNMENT if assignment is None else assignment
    return (m.TESTNET_BINARY_FUNCTION + '\n' + m.TESTNET_BINARY_CALL + '\n' + function + '\n'
            'SUITES=(\n  "a testnet-acceptance a_testnet"\n  "b testnet-integration b_testnet"\n)\n'
            'run_suite() {\n  local crate="$1" feature="$2" target="$3" features\n'
            f'  {assignment}\n{extra}'
            '  cargo test -p "$crate" --no-default-features --features "$features" --test "$target"\n}\n'
            'build_provider_preflight() {\n' + f'  {assignment}\n' + m.TESTNET_PROVIDER_BUILD + '\n}\n'
            'build_oracle_outcome() {\n' + f'  {assignment}\n' + m.TESTNET_ORACLE_BUILD + '\n}\n'
            'build_platform_provisioning() {\n' + '\n'.join(m.TESTNET_PLATFORM_BUILDS) + '\n}\n'
            'build_browser_origin() {\n' + '\n'.join(m.TESTNET_BROWSER_BUILDS) + '\n}\n')


def testnet_inventory(m, tmp, driver, manifests=('a', 'b')):
    for crate in manifests:
        (tmp / 'crates' / crate).mkdir(parents=True, exist_ok=True)
        features = 'mainnet-write = []\n' if crate == 'a' else 'other = []\n'
        (tmp / 'crates' / crate / 'Cargo.toml').write_text('[features]\n' + features, encoding='utf-8', newline='\n')
    workflow = {'testnet.yml': {'jobs': {f'acceptance-{k}': {'runs-on': 'ubuntu-24.04',
        'env': {'SHARE': f'{k}/2'}, 'steps': [{'name': 'suites', 'run': 'bash ' + m.TESTNET_DRIVER}]}
        for k in (1, 2)}}}
    return m.inventory(tmp, workflow, {m.TESTNET_DRIVER: driver})


@unit('testnet-driver-features')
def case_testnet_driver_features(m, tmp, checker):
    rows = testnet_inventory(m, tmp, testnet_driver(m))
    found = sorted((row['job'], row['selection'][1], row['features'][-1], row['relied_on'])
                   for row in rows if '--test' in row['command'])
    assert found == [('acceptance-1', 'a', 'mainnet-write,testnet-acceptance', 'on'),
                     ('acceptance-1', 'a', 'testnet-acceptance', 'off'),
                     ('acceptance-2', 'b', 'testnet-integration', 'off')], f'testnet-driver-features: {found}'


@unit('testnet-driver-partitions')
def case_testnet_driver_partitions(m, tmp, checker):
    source = (ROOT / m.TESTNET_DRIVER).read_text(encoding='utf-8')
    full = list(m.testnet_suite_entries(source))
    assert len(full) == 65
    assert list(m.testnet_suite_entries(source, '')) == full
    for denominator in (2, 3):
        shares = [list(m.testnet_suite_entries(source, f'{k}/{denominator}'))
                  for k in range(1, denominator + 1)]
        assert sum(map(len, shares)) == 65
        for index, share in enumerate(shares):
            assert share == full[index::denominator], 'partition omits, duplicates or reorders a suite'
    for share in ('0/2', '3/2', '1/0', 'a/b', '1/2/3'):
        try:
            list(m.testnet_suite_entries(source, share))
        except ValueError:
            pass
        else:
            raise AssertionError(f'invalid share accepted: {share}')
    workflows = {'testnet.yml': {'jobs': {f'acceptance-{k}': {
        'runs-on': 'ubuntu-24.04', 'env': {'SHARE': f'{k}/2'},
        'steps': [{'name': 'Run testnet acceptance suites', 'run': 'bash ' + m.TESTNET_DRIVER + ' --delegate-provider-preflight'}]}
        for k in (1, 2)}}}
    workflows['testnet.yml']['jobs']['provider-build'] = {
        'runs-on': 'ubuntu-24.04', 'steps': [{'name': 'Build provider preflight',
        'env': {'SHARE': '2/2'}, 'run': m.TESTNET_PROVIDER_ENTRY}]}
    workflows['testnet.yml']['jobs']['oracle-build'] = {
        'runs-on': 'ubuntu-24.04', 'steps': [{'name': 'Build oracle outcome acceptance',
        'env': {}, 'run': m.TESTNET_ORACLE_ENTRY}]}
    workflows['testnet.yml']['jobs']['platform-build'] = {
        'runs-on': 'ubuntu-24.04', 'steps': [{'name': 'Build protected provisioning bundle',
        'env': {'SHARE': '1/2'}, 'run': m.TESTNET_PLATFORM_ENTRY}]}
    workflows['testnet.yml']['jobs']['browser-build'] = {
        'runs-on': 'ubuntu-24.04', 'steps': [{'name': 'Build protected browser origin bundle',
        'env': {'SHARE': '2/2'}, 'run': m.TESTNET_BROWSER_ENTRY}]}
    helper = '.github/scripts/run-testnet-attempt.sh'
    try:
        rows = m.inventory(ROOT, workflows, {
            m.TESTNET_DRIVER: source, helper: (ROOT / helper).read_text(encoding='utf-8')})
    except ValueError as error:
        raise AssertionError(f'testnet-driver-partitions: valid driver rejected: {error}') from error
    reviewed = [row for row in m.INVOCATIONS if row['workflow'] == 'testnet.yml']
    assert sorted(map(str, rows)) == sorted(map(str, reviewed)), 'reviewed share inventory differs'
    for index in (1, 2):
        targets = {re.search(r'--test "([^" ]+)"', row['command'])[1]
                   for row in rows if row['job'] == f'acceptance-{index}' and '--test' in row['command']}
        assert targets == {entry['target'] for entry in full[index - 1::2]
                           if entry['target'] not in (m.TESTNET_PROVIDER_TARGET, m.TESTNET_PLATFORM_TARGET, m.TESTNET_BROWSER_TARGET,
                                                      m.TESTNET_ORACLE_TARGET)}
    builds = [row for row in rows if row['job'] == 'provider-build']
    assert len(builds) == 2 and {row['relied_on'] for row in builds} == {'off', 'on'}
    assert all('--no-run' in row['command'] and m.TESTNET_PROVIDER_TARGET in row['command'] for row in builds)
    oracle = [row for row in rows if row['job'] == 'oracle-build']
    assert len(oracle) == 2 and {row['relied_on'] for row in oracle} == {'off', 'on'}
    assert all('--no-run' in row['command'] and m.TESTNET_ORACLE_TARGET in row['command'] for row in oracle)
    platform = [row for row in rows if row['job'] == 'platform-build']
    assert len(platform) == 2 and {row['relied_on'] for row in platform} == {'off', 'on'}
    assert all('--no-run' in row['command'] and '--bin' not in row['command'] and m.TESTNET_PLATFORM_TARGET in row['command'] for row in platform)
    browser = [row for row in rows if row['job'] == 'browser-build']
    assert len(browser) == 2 and {row['relied_on'] for row in browser} == {'off', 'on'}
    assert all('--no-run' in row['command'] and '--bin' not in row['command'] and m.TESTNET_BROWSER_TARGET in row['command'] for row in browser)


@unit('testnet-driver-binary')
def case_testnet_driver_binary(m, tmp, checker):
    source = testnet_driver(m)
    rows = testnet_inventory(m, tmp / 'valid', source)
    builds = [row for row in rows if row['command'].startswith('cargo build ')]
    assert len(builds) == 4, 'one isolated build per share and feature state'
    for job in ('acceptance-1', 'acceptance-2'):
        found = {row['relied_on']: row for row in builds if row['job'] == job}
        for state, command in (('off', m.TESTNET_BINARY_OFF), ('on', m.TESTNET_BINARY_ON)):
            row = found[state]
            assert row['command'] == command
            assert row['selection'] == ['-p', 'stellar-agent-cli']
            assert row['edges'] == 'normal,build' and row['bins'] == ['stellar-agent']
            assert row['features'] == ['--no-default-features', '--features',
                                      ('mainnet-write,' if state == 'on' else '') + 'test-helpers',
                                      '--features', 'stellar-agent-network/test-helpers']
    for index, broken in enumerate((
            source.replace(m.TESTNET_BINARY_FUNCTION, ''),
            source.replace(m.TESTNET_BINARY_CALL, ''),
            source.replace(m.TESTNET_BINARY_CALL, m.TESTNET_BINARY_CALL + '\n' + m.TESTNET_BINARY_CALL),
            source.replace('if [ "$MAINNET_WRITE" = on ]', 'if [ "$MAINNET_WRITE" = off ]'),
            source.replace(m.TESTNET_BINARY_OFF, m.TESTNET_BINARY_OFF.replace(' --features stellar-agent-network/test-helpers', '')),
            source.replace(m.TESTNET_BINARY_ON, m.TESTNET_BINARY_ON.replace('mainnet-write,test-helpers', 'test-helpers')),
    )):
        try:
            testnet_inventory(m, tmp / str(index), broken)
        except ValueError as error:
            assert 'isolated binary build differs' in str(error)
        else:
            raise AssertionError('changed or missing isolated binary build accepted')


@unit('testnet-driver-reviewed-text')
def case_testnet_driver_reviewed_text(m, tmp, checker):
    always_on = m.TESTNET_FEATURES_FUNCTION.replace('if [ "$MAINNET_WRITE" = "on" ] && grep', 'if grep', 1)
    assert always_on != m.TESTNET_FEATURES_FUNCTION, 'testnet-driver-reviewed-text: fixture edit missed'
    cases = [
        ('changed function', testnet_driver(m, function=always_on), ('a', 'b'), 'suite_features differs'),
        ('second function', testnet_driver(m, function=m.TESTNET_FEATURES_FUNCTION + '\n' + always_on),
         ('a', 'b'), 'suite_features differs'),
        ('changed assignment', testnet_driver(m, assignment='features="mainnet-write,$feature"'),
         ('a', 'b'), 'features assignment differs'),
        ('second assignment', testnet_driver(m, extra='  features="mainnet-write,$feature"\n'),
         ('a', 'b'), 'features assignment differs'),
        ('missing manifest', testnet_driver(m), ('a',), 'no manifest for suite crate b'),
    ]
    for label, driver, manifests, message in cases:
        directory = tmp / label.replace(' ', '-')
        try:
            testnet_inventory(m, directory, driver, manifests)
        except Exception as error:
            assert isinstance(error, ValueError) and message in str(error), \
                f'testnet-driver-reviewed-text: {label}: {type(error).__name__}: {error}'
        else:
            raise AssertionError(f'testnet-driver-reviewed-text: {label}: accepted')


@unit('testnet-driver-activation')
def case_testnet_driver_activation(m, tmp, checker):
    root = live_root('D9', tmp / 'testnet-driver-activation')
    workflows, scripts = m.workflow_inputs(root)
    accepts(bare_checker(m, root, workflows, scripts), 'D9', 'testnet-driver-activation')
    replace(root, '.github/workflows/testnet.yml', '  acceptance-1:\n', '  nightly:\n')
    workflows, scripts = m.workflow_inputs(root)
    c = bare_checker(m, root, workflows, scripts)
    c.D9()
    expected = f'D9: testnet.yml:nightly: feature activation outside allowed jobs: {m.TESTNET_DRIVER} (mainnet-write,'
    assert c.errors and any(error.startswith(expected) for error in c.errors), \
        f'testnet-driver-activation: nightly fixture accepted or wrong failure: {c.errors}'
    assert any('testnet.yml:nightly:' in error and m.TESTNET_BINARY_ON in error for error in c.errors), \
        'testnet-driver-activation: isolated build allowed in another job'
    workflows, scripts = m.workflow_inputs(ROOT)
    scripts[m.TESTNET_DRIVER] += '\ncargo test -p stellar-agent-cli --features mainnet-write\n'
    c = bare_checker(m, ROOT, workflows, scripts)
    c.D9()
    assert f'D9: {m.TESTNET_DRIVER}: feature activation: cargo test -p stellar-agent-cli --features mainnet-write' in c.errors, \
        'testnet-driver-activation: another command allowed in the script'
    assert any('testnet.yml:acceptance-1:' in error and 'cargo test -p stellar-agent-cli --features mainnet-write' in error
               for error in c.errors), 'testnet-driver-activation: another command allowed in the job'
    scripts['.github/scripts/foreign-build.sh'] = m.TESTNET_BINARY_ON
    c = bare_checker(m, ROOT, workflows, scripts)
    c.D9()
    assert any('.github/scripts/foreign-build.sh: feature activation:' in error for error in c.errors), \
        'testnet-driver-activation: another script allowed'


@unit('provider-build-activation')
def case_provider_build_activation(m, tmp, checker):
    workflows, scripts = m.workflow_inputs(ROOT)
    accepts(bare_checker(m, ROOT, workflows, scripts), 'D9', 'provider-build-activation')
    import copy
    for label, workflow_edit, source in [
        ('wrong-job', True, scripts[m.TESTNET_DRIVER]),
        ('changed-command', False, scripts[m.TESTNET_DRIVER].replace(m.TESTNET_PROVIDER_BUILD, m.TESTNET_PROVIDER_BUILD.replace(' --no-run', ''))),
        ('extra-command', False, scripts[m.TESTNET_DRIVER].replace(m.TESTNET_PROVIDER_BUILD, 'cargo check -p stellar-agent-cli\n  ' + m.TESTNET_PROVIDER_BUILD)),
    ]:
        changed = copy.deepcopy(workflows)
        if workflow_edit:
            changed['testnet.yml']['jobs']['provider-other'] = changed['testnet.yml']['jobs'].pop('provider-build')
        c = bare_checker(m, ROOT, changed, {**scripts, m.TESTNET_DRIVER: source})
        c.D9()
        assert c.errors, f'{label}: provider activation accepted'
    wrong = copy.deepcopy(workflows)
    steps = wrong['testnet.yml']['jobs']['provider-build']['steps']
    for step in steps:
        if m.TESTNET_PROVIDER_ENTRY in step.get('run', ''):
            step['run'] = step['run'].replace(m.TESTNET_PROVIDER_ENTRY, 'bash ' + m.TESTNET_DRIVER)
    rejects(bare_checker(m, ROOT, wrong, scripts), 'D9', 'provider build entry differs')
    duplicate = copy.deepcopy(workflows)
    for step in duplicate['testnet.yml']['jobs']['provider-build']['steps']:
        if m.TESTNET_PROVIDER_ENTRY in step.get('run', ''):
            step['run'] += '\nbash ' + m.TESTNET_DRIVER + '\n'
    rejects(bare_checker(m, ROOT, duplicate, scripts), 'D9', 'provider build entry differs')


@unit('platform-build-activation')
def case_platform_build_activation(m, tmp, checker):
    import copy
    workflows, scripts = m.workflow_inputs(ROOT)
    accepts(bare_checker(m, ROOT, workflows, scripts), 'D9', 'platform-build-activation')
    for label, source in [
        ('changed-command', scripts[m.TESTNET_DRIVER].replace(m.TESTNET_PLATFORM_BUILDS[0],
            m.TESTNET_PLATFORM_BUILDS[0].replace(' --no-run', ''))),
        ('extra-command', scripts[m.TESTNET_DRIVER] + '\ncargo test -p stellar-agent-cli --features mainnet-write\n'),
    ]:
        c = bare_checker(m, ROOT, workflows, {**scripts, m.TESTNET_DRIVER: source})
        c.D9()
        assert c.errors, f'platform-build-activation: {label} accepted'
    wrong = copy.deepcopy(workflows)
    wrong['testnet.yml']['jobs']['platform-other'] = wrong['testnet.yml']['jobs'].pop('platform-build')
    c = bare_checker(m, ROOT, wrong, scripts)
    c.D9()
    assert any('platform-other:' in error and m.TESTNET_PLATFORM_BUILDS[0] in error for error in c.errors), \
        'platform-build-activation: platform command allowed in another job'
    foreign = {**scripts, '.github/scripts/foreign-platform.sh': m.TESTNET_PLATFORM_BUILDS[0]}
    rejects(bare_checker(m, ROOT, workflows, foreign), 'D9', 'foreign-platform.sh: feature activation:')
    for entry in ('bash ' + m.TESTNET_DRIVER, m.TESTNET_PLATFORM_ENTRY + '\n' + m.TESTNET_PLATFORM_ENTRY):
        changed = copy.deepcopy(workflows)
        for step in changed['testnet.yml']['jobs']['platform-build']['steps']:
            if m.TESTNET_PLATFORM_ENTRY in step.get('run', ''):
                step['run'] = step['run'].replace(m.TESTNET_PLATFORM_ENTRY, entry)
        rejects(bare_checker(m, ROOT, changed, scripts), 'D9', 'platform build entry differs')


@unit('browser-build-activation')
def case_browser_build_activation(m, tmp, checker):
    import copy
    workflows, scripts = m.workflow_inputs(ROOT)
    accepts(bare_checker(m, ROOT, workflows, scripts), 'D9', 'browser-build-activation')
    for label, source in [
        ('changed-command', scripts[m.TESTNET_DRIVER].replace(m.TESTNET_BROWSER_BUILDS[0],
            m.TESTNET_BROWSER_BUILDS[0].replace(' --no-run', ''))),
        ('extra-command', scripts[m.TESTNET_DRIVER] + '\ncargo test -p stellar-agent-cli --features mainnet-write\n'),
    ]:
        c = bare_checker(m, ROOT, workflows, {**scripts, m.TESTNET_DRIVER: source})
        c.D9()
        assert c.errors, f'browser-build-activation: {label} accepted'
    wrong = copy.deepcopy(workflows)
    wrong['testnet.yml']['jobs']['browser-other'] = wrong['testnet.yml']['jobs'].pop('browser-build')
    c = bare_checker(m, ROOT, wrong, scripts)
    c.D9()
    assert any('browser-other:' in error and m.TESTNET_BROWSER_BUILDS[0] in error for error in c.errors), \
        'browser-build-activation: browser command allowed in another job'
    foreign = {**scripts, '.github/scripts/foreign-browser.sh': m.TESTNET_BROWSER_BUILDS[0]}
    rejects(bare_checker(m, ROOT, workflows, foreign), 'D9', 'foreign-browser.sh: feature activation:')
    for entry in ('bash ' + m.TESTNET_DRIVER, m.TESTNET_BROWSER_ENTRY + '\n' + m.TESTNET_BROWSER_ENTRY):
        changed = copy.deepcopy(workflows)
        for step in changed['testnet.yml']['jobs']['browser-build']['steps']:
            if m.TESTNET_BROWSER_ENTRY in step.get('run', ''):
                step['run'] = step['run'].replace(m.TESTNET_BROWSER_ENTRY, entry)
        rejects(bare_checker(m, ROOT, changed, scripts), 'D9', 'browser build entry differs')


def prebuild_driver(m, children='"m_child" "m_child_two"', prebuild=None):
    """A testnet acceptance driver with three MCP suites, two of them
    child-driver suites in share 1/2, and one suite of crate b."""
    prebuild = m.TESTNET_PREBUILD if prebuild is None else prebuild
    return (m.TESTNET_BINARY_FUNCTION + '\n' + m.TESTNET_BINARY_CALL + '\n' + m.TESTNET_FEATURES_FUNCTION + '\n'
            f'CHILD_DRIVER_SUITES=(\n  {children}\n)\n'
            'SUITES=(\n  "stellar-agent-mcp testnet-acceptance m_child"\n'
            '  "stellar-agent-mcp testnet-acceptance m_plain"\n'
            '  "stellar-agent-mcp testnet-acceptance m_child_two"\n'
            '  "b testnet-integration b_testnet"\n)\n'
            'run_suite() {\n  local crate="$1" feature="$2" target="$3" features\n'
            f'  {m.TESTNET_FEATURES_ASSIGNMENT}\n'
            f'  if needs_server_child "$crate" "$target"; then\n    {prebuild} 2>&1 | tee "$log"\n  fi\n'
            '  cargo test -p "$crate" --no-default-features --features "$features" --test "$target"\n}\n'
            'build_provider_preflight() {\n' + f'  {m.TESTNET_FEATURES_ASSIGNMENT}\n' + m.TESTNET_PROVIDER_BUILD + '\n}\n'
            'build_oracle_outcome() {\n' + f'  {m.TESTNET_FEATURES_ASSIGNMENT}\n' + m.TESTNET_ORACLE_BUILD + '\n}\n'
            'build_platform_provisioning() {\n' + '\n'.join(m.TESTNET_PLATFORM_BUILDS) + '\n}\n'
            'build_browser_origin() {\n' + '\n'.join(m.TESTNET_BROWSER_BUILDS) + '\n}\n')


def prebuild_inventory(m, tmp, driver):
    for crate, features in (('stellar-agent-mcp', 'mainnet-write = []\n'), ('b', 'other = []\n')):
        (tmp / 'crates' / crate).mkdir(parents=True, exist_ok=True)
        (tmp / 'crates' / crate / 'Cargo.toml').write_text('[features]\n' + features, encoding='utf-8', newline='\n')
    workflow = {'testnet.yml': {'jobs': {f'acceptance-{k}': {'runs-on': 'ubuntu-24.04',
        'env': {'SHARE': f'{k}/2'}, 'steps': [{'name': 'suites', 'run': 'bash ' + m.TESTNET_DRIVER}]}
        for k in (1, 2)}}}
    return m.inventory(tmp, workflow, {m.TESTNET_DRIVER: driver})


@unit('testnet-driver-prebuild')
def case_testnet_driver_prebuild(m, tmp, checker):
    rows = prebuild_inventory(m, tmp / 'reviewed', prebuild_driver(m))
    prebuilds = sorted((row['job'], row['command'], row['relied_on'], tuple(row['selection']), tuple(row['features']))
                       for row in rows if '--no-run' in row['command'])
    pair = ('-p', 'stellar-agent-cli', '-p', 'stellar-agent-mcp')
    assert prebuilds == [
        ('acceptance-1', 'cargo test -p stellar-agent-cli -p "stellar-agent-mcp" --no-default-features '
         '--features "mainnet-write,testnet-acceptance" --no-run', 'on', pair,
         ('--no-default-features', '--features', 'mainnet-write,testnet-acceptance')),
        ('acceptance-1', 'cargo test -p stellar-agent-cli -p "stellar-agent-mcp" --no-default-features '
         '--features "testnet-acceptance" --no-run', 'off', pair,
         ('--no-default-features', '--features', 'testnet-acceptance')),
    ], f'testnet-driver-prebuild: prebuild rows {prebuilds}'
    suites = sorted((row['job'], row['command'].split('--test ')[1].split()[0]) for row in rows if '--test ' in row['command'])
    assert suites == [('acceptance-1', '"m_child"'), ('acceptance-1', '"m_child"'),
                      ('acceptance-1', '"m_child_two"'), ('acceptance-1', '"m_child_two"'),
                      ('acceptance-2', '"b_testnet"'), ('acceptance-2', '"m_plain"'), ('acceptance-2', '"m_plain"')], \
        f'testnet-driver-prebuild: suite rows {suites}'
    cases = [
        ('changed prebuild', prebuild_driver(m, prebuild=m.TESTNET_PREBUILD.replace('-p stellar-agent-cli ', '')),
         'paired prebuild differs'),
        ('foreign child', prebuild_driver(m, children='"b_testnet"'), 'outside the MCP SUITES entries'),
        ('empty child list', prebuild_driver(m, children=''), 'outside the MCP SUITES entries'),
    ]
    for label, driver, message in cases:
        try:
            prebuild_inventory(m, tmp / label.replace(' ', '-'), driver)
        except Exception as error:
            assert isinstance(error, ValueError) and message in str(error), \
                f'testnet-driver-prebuild: {label}: {type(error).__name__}: {error}'
        else:
            raise AssertionError(f'testnet-driver-prebuild: {label}: accepted')


@unit('binary-names')
def case_binary_names(m, tmp, checker):
    original = m.INVOCATIONS
    m.INVOCATIONS = []
    try:
        c = bare_checker(m, ROOT, packages=live_packages(m))
        with contextlib.redirect_stdout(io.StringIO()):
            c.D3()
        assert not c.errors, f'binary-names: the live executable targets are refused: {c.errors}'
        for label, mutate in (
                ('implicit', lambda r: (r / 'mcp/src/main.rs').write_text('fn main() {}\n', encoding='utf-8', newline='\n')),
                ('explicit', lambda r: replace(r, 'mcp/Cargo.toml', '[dependencies]\n',
                                               '[[bin]]\nname="stellar-agent-mcp"\npath="src/lib.rs"\n[dependencies]\n'))):
            root = tmp / label
            workspace(root, mutate)
            c = m.Checker(root)
            c.workflows, c.scripts = {}, {}
            with contextlib.redirect_stdout(io.StringIO()):
                c.D3()
            assert len(c.errors) == 1 and 'executable targets' in c.errors[0] and 'stellar-agent-mcp' in c.errors[0], \
                f'binary-names: an MCP executable target is accepted ({label}): {c.errors}'
        root = tmp / 'library'
        workspace(root)
        c = m.Checker(root)
        c.workflows, c.scripts = {}, {}
        with contextlib.redirect_stdout(io.StringIO()):
            c.D3()
        assert not c.errors, f'binary-names: the library-only fixture is refused: {c.errors}'
    finally:
        m.INVOCATIONS = original


@unit('transitive-scripts')
def case_transitive_scripts(m, tmp, checker):
    workflow = {'ci.yml': {'jobs': {'check': {'runs-on': 'ubuntu-24.04', 'steps': [{'name': 'outer', 'run': 'bash .github/scripts/outer.sh'}]}}}}
    scripts = {'.github/scripts/outer.sh': 'bash .github/scripts/inner.sh',
               '.github/scripts/inner.sh': 'cargo check -p sample'}
    rows = m.inventory(tmp, workflow, scripts)
    assert len(rows) == 1 and rows[0]['source'].endswith('inner.sh'), 'transitive-script: command omitted'


@unit('test-script-scanned')
def case_test_script_scanned(m, tmp, checker):
    workflow = {'ci.yml': {'jobs': {'check': {'runs-on': 'ubuntu-24.04', 'steps': [{'name': 'self-test', 'run':
        'bash .github/scripts/test-sample.sh\nbash .github/scripts/test-preflight.sh'}]}}}}
    scripts = {'.github/scripts/test-sample.sh': 'cargo check -p sample',
               '.github/scripts/test-preflight.sh': 'cargo check -p data'}
    rows = m.inventory(tmp, workflow, scripts)
    assert [row['source'] for row in rows] == ['.github/scripts/test-sample.sh'], \
        f'test-script-scanned: {[row["source"] for row in rows]}'


@unit('scalar-run')
def case_scalar_run(m, tmp, checker):
    workflow = {'w.yml': job([{'run': True}, {'run': 'cargo check -p sample'}])}
    rows = m.inventory(tmp, workflow, {})
    assert [row['command'] for row in rows] == ['cargo check -p sample'], f'scalar-run: {rows}'


@unit('python-commands')
def case_python_commands(m, tmp, checker):
    source = 'example = ["cargo", "build"]\nimport subprocess\nsubprocess.run(["cargo", "check", "--workspace"])'
    calls = list(m.script_commands(pathlib.Path('helper.py'), source))
    assert calls == ['cargo check --workspace'], 'Python command classified as data'


@unit('yaml-workflows')
def case_yaml_workflows(m, tmp, checker):
    root = tmp / 'yaml-workflows'
    (root / '.github/workflows').mkdir(parents=True)
    (root / '.github/actions').mkdir()
    (root / '.github/workflows/sample.yaml').write_text(
        'jobs:\n  check:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: check\n        run: cargo check -p sample\n',
        encoding='utf-8', newline='\n')
    workflows, scripts = m.workflow_inputs(root)
    rows = m.inventory(root, workflows, scripts)
    assert [row['workflow'] for row in rows] == ['sample.yaml'], f'yaml-workflows: {rows}'


@unit('composite-actions')
def case_composite_actions(m, tmp, checker):
    (tmp / 'docs/maintainers').mkdir(parents=True, exist_ok=True)
    (tmp / 'docs/maintainers/building.md').write_text('', encoding='utf-8', newline='\n')
    for rule, feature in [('D8', m.ALL_FEATURES), ('D9', '--features ' + m.FEATURE)]:
        c = bare_checker(m, tmp, {'action.yml': {'runs': {'steps': [{'run': 'cargo build ' + feature}]}}})
        getattr(c, rule)()
        assert c.errors, f'{rule}: composite action activation accepted'


@unit('exemption-path')
def case_exemption_path(m, tmp, checker):
    c = bare_checker(m, scripts={'.github/actions/test-rebuild-vendored-wasm.sh': REFUSED + '=bad'})
    c.D7()
    assert c.errors, 'D7: exemption matched the wrong path'


@unit('unresolved-variable')
def case_unresolved_variable(m, tmp, checker):
    try:
        m.expand('cargo build --features $FLAGS', {'FLAGS': '$UNRESOLVED'})
    except ValueError:
        pass
    else:
        raise AssertionError('unresolved variable accepted')


@unit('tree-output')
def case_tree_output(m, tmp, checker):
    graph = m.parse_tree('0mainnet-write-path v0.0.0 (/a/mainnet-write)|\n'
                         '1stellar-agent-core v0.0.0 (/a path)|mainnet-write\n'
                         '2leaf v1.0.0|\n'
                         '1stellar-agent-core v0.0.0 (/mainnet-write path)|\n'
                         '0stellar-agent-mcp v0.0.0 (/a)|\n'
                         '1stellar-agent-core v0.0.0 (/a path)|mainnet-write (*)\n')
    assert sorted(graph['all']['stellar-agent-core']) == [False, True], 'tree-output: feature state'
    assert graph['roots']['stellar-agent-mcp']['leaf'] == [False], 'tree-output: subtree link'
    assert graph['roots']['stellar-agent-mcp']['stellar-agent-core'] == [True], 'tree-output: occurrence identity'
    for output in ('unexpected', '0sample v0.0.0|\nunknown output', '0sample v0.0.0|\n2child v0.0.0|',
                   '0sample v0.0.0| (*)', '0sample v0.0.0|bad feature', '0sample v0.0.0|\x1b[0m', ''):
        try:
            m.parse_tree(output)
        except ValueError:
            pass
        else:
            raise AssertionError(f'tree-output: unknown output accepted: {output!r}')


@unit('cargo-color-never')
def case_cargo_color_never(m, tmp, checker):
    result = subprocess.run([sys.executable, str(HERE / 'test-check-feature-discipline.py'),
                             '--case', 'graph-baseline', '--checker', str(checker)],
                            env={**os.environ, 'CARGO_TERM_COLOR': 'always', 'PYTHONIOENCODING': 'utf-8'},
                            text=True, encoding='utf-8', capture_output=True)
    assert result.returncode == 0, \
        f'cargo-color-never: forced color query fails: {result.stdout}\n{result.stderr}'


@unit('environment-guard')
def case_environment_guard(m, tmp, checker):
    home = str(tmp / 'cargo-home')
    for variable in ('RUSTC', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'CARGO_BUILD_RUSTC',
                     'CARGO_BUILD_RUSTC_WRAPPER', REFUSED, 'CARGO_ENCODED_' + REFUSED,
                     'CARGO_BUILD_' + REFUSED, 'CARGO_TARGET_X_' + REFUSED, 'TARGET_X_' + REFUSED,
                     'CARGO_FEATURE_MAINNET_WRITE', 'CROSS_CONTAINER_OPTS'):
        assert m.env_guard(tmp, {variable: '', 'CARGO_HOME': home}), f'env-guard-{variable}'
    assert not m.env_guard(tmp, {'CARGO_PROFILE_RELEASE_DEBUG': '0', 'CARGO_HOME': home}), \
        'env-guard: a profile variable was refused'
    assert m.env_guard(tmp, {'RUSTDOCFLAGS': '--cfg feature="mainnet-write"', 'CARGO_HOME': home}), \
        'env-guard: RUSTDOCFLAGS with --cfg accepted'
    for location in (tmp / '.cargo', tmp / 'cargo-home'):
        location.mkdir(exist_ok=True)
        path = location / 'config.toml'
        path.write_text('', encoding='utf-8', newline='\n')
        assert m.env_guard(tmp / 'child', {'CARGO_HOME': home}), 'env-guard-config'
        path.unlink()


@unit('rustdoc-variants')
def case_rustdoc_variants(m, tmp, checker):
    home = str(tmp / 'cargo-home')
    for name in ('CARGO_BUILD_RUSTDOCFLAGS', 'CARGO_ENCODED_RUSTDOCFLAGS'):
        assert m.env_guard(tmp, {name: '--cfg x', 'CARGO_HOME': home}), f'rustdoc-variants: guard accepted {name}'
        assert not m.env_guard(tmp, {name: '-D warnings', 'CARGO_HOME': home}), f'rustdoc-variants: guard refused {name}'
        rejects(bare_checker(m, workflows={'w.yml': {'env': {name: '--cfg x'}}}), 'D7', name)


@unit('guard-root')
def case_guard_root(m, tmp, checker):
    outer, elsewhere, home = tmp / 'guard/outer', tmp / 'guard/elsewhere', tmp / 'guard/home'
    for directory in (outer / 'checkout', outer / '.cargo', elsewhere, home):
        directory.mkdir(parents=True)
    (outer / '.cargo/config.toml').write_text('', encoding='utf-8', newline='\n')
    environ = {k: v for k, v in os.environ.items() if not m.refused(k) and k not in m.RUSTDOC_VARS}
    result = subprocess.run([sys.executable, '-B', str(checker), '--env-guard', str(outer / 'checkout')],
                            cwd=elsewhere, env={**environ, 'CARGO_HOME': str(home), 'PYTHONIOENCODING': 'utf-8'},
                            capture_output=True, text=True, encoding='utf-8')
    assert result.returncode == 1 and 'cargo config exists' in result.stderr, \
        f'guard-root: the guard ignored the named checkout: {result.returncode} {result.stderr}'


@unit('test-feature-topology')
def case_test_feature_topology(m, tmp, checker):
    dependency = {'name': 'stellar-agent-test-support', 'rename': 'support',
                  'features': ['test-helpers'], 'uses_default_features': False,
                  'kind': None, 'optional': True}
    package = {'features': {'default': [], 'test-helpers': ['dep:support']},
               'dependencies': [dependency]}
    c = bare_checker(m, packages={'fixture': package})
    c.D13()
    assert not c.errors, f'test-only optional dependency rejected: {c.errors}'
    for edge in ('dep:support', 'support/test-helpers', 'support/default'):
        package['features']['default'] = [edge]
        c.errors = []
        c.D13()
        assert c.errors == ['D13: fixture/default reaches a test feature or package'], (edge, c.errors)
    dependency['name'] = 'stellar-agent-smart-account-acceptance'
    package['features']['default'] = ['dep:support']
    c.errors = []
    c.D13()
    assert c.errors == ['D13: fixture/default reaches a test feature or package'], c.errors
    dependency['name'] = 'member'
    c.packages['member'] = {'features': {'default': ['test-hooks'], 'test-hooks': []}, 'dependencies': []}
    assert c.reaches('fixture', 'default', set(m.TEST_FEATURES)), 'transitive dependency default missed'


@unit('topology')
def case_topology(m, tmp, checker):
    c = bare_checker(m)
    dependency = {'name': 'core', 'rename': 'renamed', 'features': [],
                  'uses_default_features': True, 'kind': None, 'target': None}
    c.packages = {'core': {'features': {'mainnet-write': [], 'alias': ['mainnet-write'], 'default': ['alias']}, 'dependencies': []},
                  'other': {'features': {'local': ['next'], 'next': ['renamed/alias'],
                                         'weak': ['renamed?/alias'], 'dep': ['dep:renamed']},
                            'dependencies': [dependency]}}
    for feature in ('local', 'weak', 'dep'):
        assert c.reaches('other', feature, {m.FEATURE}), f'topology-{feature}: activation missed'
    assert c.dependency_reaches(dependency, {m.FEATURE}), 'topology-default: activation missed'
    dependency['uses_default_features'] = False
    assert not c.dependency_reaches(dependency, {m.FEATURE}), 'topology-default-disabled'
    dependency['features'] = ['alias']
    assert c.dependency_reaches(dependency, {m.FEATURE}), 'topology-dependency-features'
    for kind in ('dev', 'build'):
        for target in (None, 'cfg(windows)'):
            c.errors = []
            c.packages['core']['dependencies'] = [
                {**dependency, 'kind': kind, 'target': target, 'name': 'core'}]
            c.D2()
            assert c.errors, f'D2-{kind}-{target}: self dependency activation missed'


@unit('d1-normal-dependency')
def case_d1_normal_dependency(m, tmp, checker):
    core = m.PACKAGES[0]
    def dep(name, features=()):
        return {'name': name, 'rename': None, 'features': list(features),
                'uses_default_features': name not in m.DEFAULTS, 'kind': None, 'target': None}
    packages = {}
    for name, declaration in m.DECLARATIONS.items():
        deps = [forward.split('/', 1)[0] for forward in declaration]
        packages[name] = {'features': {m.FEATURE: declaration, 'default': m.DEFAULTS.get(name, [])},
                          'dependencies': [dep(d) for d in deps]}
    packages['other'] = {'features': {'default': []}, 'dependencies': [dep(core, [m.FEATURE])]}
    c = bare_checker(m, packages=packages)
    c.D1()
    assert c.errors == [f'D1: other: normal dependency {core} enables {m.FEATURE}'], f'd1-normal-dependency: {c.errors}'


@unit('d11-workflows')
def case_d11_workflows(m, tmp, checker):
    c = bare_checker(m)
    for workflow in ('release.yml', 'publish.yml', 'release-rehearsal.yml'):
        c.workflows = {name: {'env': {'EXPECTED_MAINNET_WRITE': 'on'}}
                       for name in ('release.yml', 'publish.yml', 'release-rehearsal.yml')}
        c.workflows[workflow]['env'].clear()
        rejects(c, 'D11', workflow)


@unit('relied-state')
def case_relied_state(m, tmp, checker):
    for command, state in (
            ('cargo build --workspace', 'on'),
            ('cargo build --release --locked --bin stellar-agent --bin stellar-agent-mcp', 'on'),
            ('cargo build -p stellar-agent-cli', 'on'),
            ('cargo build -p stellar-agent-mcp', 'on'),
            ('cargo test --workspace --exclude stellar-agent-cli', 'on'),
            ('cargo test --workspace --exclude stellar-agent-cli --exclude stellar-agent-mcp', 'off'),
            ('cargo check -p stellar-agent-core', 'off'),
            ('cargo test --workspace --no-default-features --features test-helpers', 'off'),
            ('cargo test -p stellar-agent-mcp --no-default-features --lib', 'off'),
            ('cargo check -p stellar-agent-network --features mainnet-write', 'on'),
            ('cargo check -p stellar-agent-core --features stellar-agent-core/mainnet-write', 'on'),
            ('cargo test --workspace --no-default-features --features mainnet-write,test-helpers', 'on')):
        found = m.relied_state(m.translate(command))
        assert found == state, f'relied-state: {command}: {found}, expected {state}'


@unit('cargo-error')
def case_cargo_error(m, tmp, checker):
    original = m.subprocess.run
    class Failed:
        returncode = 1
        stdout = ''
    try:
        for stderr, expected in (
                ('fixture cargo error', 'cargo tree --offline: fixture cargo error'),
                ('fixture cargo error\nnote: offline mode was specified',
                 'cargo tree --offline: fixture cargo error\nnote: offline mode was specified\n'
                 'If the Cargo cache is incomplete, run `cargo fetch --locked` and repeat the check.')):
            Failed.stderr = stderr
            m.subprocess.run = lambda *a, **k: Failed()
            try:
                m.run_cargo(tmp, ['tree', '--offline'])
            except ValueError as error:
                assert str(error) == expected, str(error)
            else:
                raise AssertionError('cargo error accepted')
    finally:
        m.subprocess.run = original


@unit('rehearsal-security-inventory')
def case_rehearsal_security_inventory(m, tmp, checker):
    workflows, scripts = m.workflow_inputs(ROOT)
    found = [row for row in m.inventory(ROOT, workflows, scripts)
             if row['step'] == 'Verify optimized Wasm identity and deployment security']
    reviewed = [row for row in m.INVOCATIONS
                if row['step'] == 'Verify optimized Wasm identity and deployment security']
    assert sorted(reviewed, key=lambda row: json.dumps(row, sort_keys=True)) == found, \
        'rehearsal security inventory drift'
    command = "cargo test --release --locked --target x86_64-unknown-linux-gnu -p stellar-agent-smart-account --features test-helpers,deploy-cli --lib --test vendored_wasm_release_cfg -- vendored_wasm_tests deployment::deploy::tests:: vendored_table_entries embedded_wasm_constants digest_constants verifier_allowlist_ threshold_policy_hashes weighted_threshold_policy_hashes deploy_smart_account_dry_run deploy_webauthn_verifier_dry_run deploy_ed25519_verifier_dry_run deploy_spending_limit_policy_dry_run deploy_timelock_controller_dry_run deploy_policy_dry_run"
    expected = {'workflow': 'release-rehearsal.yml', 'job': 'build',
                'step': 'Verify optimized Wasm identity and deployment security',
                'source': 'release-rehearsal.yml', 'command': command,
                'relied_on': 'off', 'selection': ['-p', 'stellar-agent-smart-account'],
                'features': ['--features', 'test-helpers,deploy-cli'],
                'edges': 'normal,build,dev', 'target': 'x86_64-unknown-linux-gnu',
                'bins': None}
    normalized = sorted([{**row, 'command': ' '.join(row['command'].split())} for row in reviewed],
                        key=lambda row: row['runner'])
    assert normalized == [{**expected, 'runner': runner} for runner in
                          ('macos-26', 'macos-26', 'ubuntu-24.04', 'ubuntu-24.04', 'windows-2025')], \
        'rehearsal security inventory must retain all five matrix expansions'


@unit('inventory-order')
def case_inventory_order(m, tmp, checker):
    c = m.Checker(ROOT)
    c.workflows, c.scripts = m.workflow_inputs(ROOT)
    committed = list(m.INVOCATIONS)
    expected = len({json.dumps({key: row[key] for key in ('selection', 'features', 'edges', 'target')}, sort_keys=True)
                    for row in committed if row['relied_on'] != 'not relied on'})
    original, calls = m.graph_state, []
    def stub(_root, query):
        calls.append(query)
        on = m.relied_state(query) == 'on'
        return graph_fixture({name: [on] for name in m.PACKAGES})
    m.graph_state = stub
    try:
        for label, table in (('reversed', committed[::-1]), ('rotated', committed[1:] + committed[:1])):
            m.INVOCATIONS = table
            calls.clear()
            c.errors = []
            with contextlib.redirect_stdout(io.StringIO()):
                c.D3()
            assert not c.errors and expected and len(calls) == expected, \
                f'inventory-order {label}: {len(calls)} queries, expected {expected}: {c.errors[:2]}'
    finally:
        m.graph_state = original
        m.INVOCATIONS = committed


def problems(m, text):
    return [problem for _, problem, _ in m.cfg_emissions(text)]


@unit('d4-safe')
def case_d4_safe(m, tmp, checker):
    assert problems(m, SAFE_BUILD) == [], f'd4-safe: {problems(m, SAFE_BUILD)}'


@unit('d4-formatted-cfg')
def case_d4_formatted_cfg(m, tmp, checker):
    found = problems(m, 'fn main() { println!("cargo::rustc-cfg={}", "feature=\\"mainnet-write\\""); }\n')
    assert found == ['formatted rustc-cfg directive'], f'd4-formatted-cfg: {found}'


@unit('d4-dynamic-format')
def case_d4_dynamic_format(m, tmp, checker):
    found = problems(m, 'fn main() { println!(concat!("cargo:", "rerun-if-changed=x")); }\n')
    assert found == ['println! format is not a string literal'], f'd4-dynamic-format: {found}'


@unit('d4-split-key')
def case_d4_split_key(m, tmp, checker):
    for text in ('fn main() { println!("cargo:rustc-{}=feature=x", "cfg"); }\n',
                 'fn main() { println!("{}", "plain"); }\n'):
        found = problems(m, text)
        assert found == ['formatted directive without a literal key'], f'd4-split-key: {found}'


@unit('d4-concat-argument')
def case_d4_concat_argument(m, tmp, checker):
    found = problems(m, 'fn main() { println!("cargo:warning={}", '
                        'concat!("\\ncargo:rustc-", "cfg=feature=\\"mainnet-write\\"")); }\n')
    assert found == ['formatted output with a non-literal argument'], f'd4-concat-argument: {found}'


@unit('d4-variable-argument')
def case_d4_variable_argument(m, tmp, checker):
    found = problems(m, 'fn main() { let note = String::new(); println!("cargo:warning={}", note); }\n')
    assert found == ['formatted output with a non-literal argument'], f'd4-variable-argument: {found}'


@unit('d4-captured-argument')
def case_d4_captured_argument(m, tmp, checker):
    found = problems(m, 'fn main() { let note = 1; println!("cargo:warning={note}"); }\n')
    assert found == ['formatted output with a non-literal argument'], f'd4-captured-argument: {found}'


@unit('d4-token-argument')
def case_d4_token_argument(m, tmp, checker):
    for argument in ('"x\\ncargo:warning=y"', '"cargo:warning=y"', '"rustc-env=X=1"'):
        found = problems(m, 'fn main() { println!("cargo:warning={}", ' + argument + '); }\n')
        assert found == ['formatted output argument can start a directive'], f'd4-token-argument {argument}: {found}'


@unit('d4-literal-argument')
def case_d4_literal_argument(m, tmp, checker):
    for text in ('fn main() { println!("cargo:warning={}", "plain text"); }\n',
                 'fn main() { println!("cargo:warning={a} {b}", a = "one", b = r#"two"#); }\n'):
        assert problems(m, text) == [], f'd4-literal-argument: {problems(m, text)}'


@unit('d4-reviewed')
def case_d4_reviewed(m, tmp, checker):
    text = 'fn main() { let path = std::path::Path::new("src"); ' + REVIEWED_LINE + '; }\n'
    assert problems(m, text) == ['formatted output with a non-literal argument'], 'd4-reviewed: unreviewed accepted'
    found = [problem for _, problem, _ in m.cfg_emissions(text, {REVIEWED_LINE})]
    assert found == [], f'd4-reviewed: reviewed statement rejected: {found}'
    live = m.Checker(ROOT)
    live.D4()
    assert not live.errors, f'd4-reviewed: the live build script was rejected: {live.errors}'


@unit('d4-format-specification')
def case_d4_format_specification(m, tmp, checker):
    for text in ('fn main() { println!("cargo:warning={:\\n>2}argo:rustc-cfg=feature=\\"mainnet-write\\"", "c"); }\n',
                 'fn main() { println!("cargo:warning={:?}", "c"); }\n',
                 'fn main() { println!("cargo:warning={0}", "c"); }\n',
                 'fn main() { println!("cargo:warning={:>8}", "c"); }\n'):
        found = problems(m, text)
        assert found == ['formatted output with a format specification'], f'd4-format-specification {text}: {found}'
    for text in ('fn main() { println!("cargo:warning={}", "c"); }\n',
                 'fn main() { println!("cargo:warning={path}", path = "c"); }\n'):
        assert problems(m, text) == [], f'd4-format-specification accepted {text}: {problems(m, text)}'


@unit('d4-reviewed-exact')
def case_d4_reviewed_exact(m, tmp, checker):
    text = ('fn main() { let path = std::path::Path::new("src"); '
            'println!("cargo:rerun-if-changed={}", path.parent().unwrap().display()); }\n')
    found = [problem for _, problem, _ in m.cfg_emissions(text, {REVIEWED_LINE})]
    assert found == ['formatted output with a non-literal argument'], f'd4-reviewed-exact: {found}'


@unit('d4-newline-argument')
def case_d4_newline_argument(m, tmp, checker):
    found = problems(m, 'fn main() { println!("cargo:warning={}", "x\\ny"); }\n')
    assert found == ['formatted output argument can start a directive'], f'd4-newline-argument: {found}'


@unit('d4-cfg-outside-println')
def case_d4_cfg_outside_println(m, tmp, checker):
    found = problems(m, 'const CFG: &str = "cargo:rustc-cfg=feature=\\"mainnet-write\\"";\n'
                        'fn main() { let _ = CFG; }\n')
    assert found == ['rustc-cfg outside a println! format'], f'd4-cfg-outside-println: {found}'


@unit('d4-stdout')
def case_d4_stdout(m, tmp, checker):
    found = problems(m, 'use std::io::Write;\nfn main() {\n'
                        '    writeln!(std::io::stdout(), "x").unwrap();\n    print!("y");\n}\n')
    assert found == ['unsupported standard output'] * 2, f'd4-stdout: {found}'


@unit('rust-lexer')
def case_rust_lexer(m, tmp, checker):
    sample = ("let a = '\"'; // " + m.MARKER + "x\n"
              "/* outer /* inner */ " + m.MARKER + "y */ let b = r#\"x\"y\"#;\n"
              "let c = \"q\\\"r\"; let d: &'static str = \"s\";\n")
    code, strings = m.rust_code(sample)
    found = (m.MARKER in code, [value for _, _, value in strings], len(code), code.count('\n'))
    assert found == (False, ['x"y', 'q"r', 's'], len(sample), 3), f'rust-lexer: {found}'


def marker_root(m, tmp, name, build_info, extra):
    root = tmp / name
    core = root / 'crates/stellar-agent-core/src'
    core.mkdir(parents=True)
    (core / 'build_info.rs').write_text(build_info, encoding='utf-8', newline='\n')
    for relative, text in extra.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text(text, encoding='utf-8', newline='\n')
    return bare_checker(m, root)


@unit('d12-string-literal')
def case_d12_string_literal(m, tmp, checker):
    build_info = (ROOT / 'crates/stellar-agent-core/src/build_info.rs').read_text(encoding='utf-8')
    c = marker_root(m, tmp, 'd12-string-literal', build_info, {
        'crates/sample/src/lib.rs': 'const URL: &str = "https://' + m.MARKER + 'off";\n',
        'crates/sample/src/notes.rs': '// ' + m.MARKER + 'off\n/* ' + m.MARKER + 'on */\n'})
    c.D12()
    assert c.errors == ['D12: crates/sample/src/lib.rs: 1 marker literals, expected 0'], f'd12-string-literal: {c.errors}'


@unit('d12-missing-literal')
def case_d12_missing_literal(m, tmp, checker):
    build_info = (ROOT / 'crates/stellar-agent-core/src/build_info.rs').read_text(encoding='utf-8')
    assert build_info.count(m.MARKER + 'on"') == 1, 'd12-missing-literal: the core arm moved'
    c = marker_root(m, tmp, 'd12-missing-literal', build_info.replace(m.MARKER + 'on"', 'OTHER=on"'), {})
    c.D12()
    assert c.errors == ['D12: crates/stellar-agent-core/src/build_info.rs: 1 marker literals, expected 2'], \
        f'd12-missing-literal: {c.errors}'


def cross_checker(m, tmp, name, old='', new=''):
    root = tmp / name
    root.mkdir()
    text = (ROOT / 'Cross.toml').read_text(encoding='utf-8')
    assert old in text, f'{name}: Cross.toml drifted'
    (root / 'Cross.toml').write_text(text.replace(old, new, 1), encoding='utf-8', newline='\n')
    return bare_checker(m, root)


@unit('d6-image')
def case_d6_image(m, tmp, checker):
    digest = re.search(r'sha256:([0-9a-f]{64})', (ROOT / 'Cross.toml').read_text(encoding='utf-8'))[1]
    accepts(cross_checker(m, tmp, 'd6-live'), 'D6', 'd6-image live')
    accepts(cross_checker(m, tmp, 'd6-bump', digest, 'a' * 64), 'D6', 'd6-image digest bump')
    rejects(cross_checker(m, tmp, 'd6-repository', 'ghcr.io/cross-rs/', 'ghcr.io/other/'), 'D6', 'pinned by digest')
    rejects(cross_checker(m, tmp, 'd6-tag', '@sha256:' + digest, ':0.2.5'), 'D6', 'pinned by digest')


@unit('d6-pre-build')
def case_d6_pre_build(m, tmp, checker):
    rejects(cross_checker(m, tmp, 'd6-pre-build', 'libudev-dev:$CROSS_DEB_ARCH',
                          'libudev-dev:$CROSS_DEB_ARCH libssl-dev'), 'D6', 'pre-build commands differ')


def job(steps, **extra):
    return {'jobs': {'job': {'runs-on': 'ubuntu-24.04', 'steps': steps, **extra}}}


@unit('d7-job-env')
def case_d7_job_env(m, tmp, checker):
    rejects(bare_checker(m, workflows={'w.yml': job([], env={REFUSED: '-C x'})}), 'D7', 'refused env mapping')


@unit('d7-step-env')
def case_d7_step_env(m, tmp, checker):
    rejects(bare_checker(m, workflows={'w.yml': job([{'env': {REFUSED: '-C x'}, 'run': 'true'}])}),
            'D7', 'refused env mapping')


@unit('d7-composite-env')
def case_d7_composite_env(m, tmp, checker):
    action = {'runs': {'steps': [{'env': {REFUSED.lower(): '-C x'}, 'run': 'true', 'shell': 'bash'}]}}
    rejects(bare_checker(m, workflows={'.github/actions/x/action.yml': action}), 'D7', 'refused env mapping')


@unit('d7-run-assignment')
def case_d7_run_assignment(m, tmp, checker):
    rejects(bare_checker(m, workflows={'w.yml': job([{'run': f'export {REFUSED}=-Cdebuginfo=0'}])}),
            'D7', 'refused assignment')


@unit('d7-powershell')
def case_d7_powershell(m, tmp, checker):
    run = f'$env:{REFUSED.lower()} = "-C x"'
    rejects(bare_checker(m, workflows={'w.yml': job([{'shell': 'pwsh', 'run': run}])}), 'D7', 'refused assignment')


OUTSIDE = 'environment-file line outside the modelled forms'
UNPLACED = 'a line the scanner cannot place in a text that names the environment file'
LOWER = REFUSED.lower()


def outside(m, lines, label):
    """Every line falls outside the modelled environment-file forms."""
    for line in lines:
        found = m.env_file_problem(line)
        assert found == OUTSIDE, f'{label} {line}: {found}'


@unit('d7-env-file-write')
def case_d7_env_file_write(m, tmp, checker):
    for run in (f'echo "{LOWER}=-Cx" >> "$GITHUB_ENV"', f"Add-Content $env:GITHUB_ENV '{LOWER}=-Cx'"):
        rejects(bare_checker(m, workflows={'w.yml': job([{'run': run}])}), 'D7', 'refused environment-file write')


@unit('d7-env-file-outside')
def case_d7_env_file_outside(m, tmp, checker):
    rejects(bare_checker(m, workflows={'w.yml': job([{'run': 'printf "SAFE=ok" >> "$GITHUB_ENV"'}])}), 'D7',
            OUTSIDE + ': printf "SAFE=ok" >> "$GITHUB_ENV"')
    rejects(bare_checker(m, workflows={'w.yml': job([{'run': 'echo "SAFE=ok" \\\n  >> "$GITHUB_ENV"'}])}), 'D7',
            'w.yml:2: ' + UNPLACED + ': >> "$GITHUB_ENV"')
    outside(m, (
        'printf "SAFE=ok" >> "$GITHUB_ENV"',
        'echo "SAFE=ok" | tee -a "$GITHUB_ENV"',
        'Set-Content $env:GITHUB_ENV "SAFE=ok"',
        'echo -e "SAFE=ok" >> "$GITHUB_ENV"',
        'echo -n SAFE=ok >> "$GITHUB_ENV"',
        'echo "SAFE=ok" "x" >> "$GITHUB_ENV"',
        "echo 'SAFE=ok' >> \"$GITHUB_ENV\"",
        'echo "NOTES<<D" >> "$GITHUB_ENV"',
        'Add-Content $env:GITHUB_ENV "NOTES<<D"',
        f'echo "SAFE=1\\n{REFUSED}=-Cx" >> "$GITHUB_ENV"',
        'echo "SAFE=a b" >> "$GITHUB_ENV"',
        'echo "SAFE=a\\nb" >> "$GITHUB_ENV"',
        'echo "SAFE=$(id)" >> "$GITHUB_ENV"',
        f'Add-Content $env:GITHUB_ENV "SAFE=ok`n{LOWER}=-Cx"',
        'Add-Content $env:GITHUB_ENV "SAFE=$x"',
        f'Add-Content $env:GITHUB_ENV "SAFE=ok","{LOWER}=-Cx"',
        'Add-Content -Path $env:GITHUB_ENV -Encoding utf8 -Value "SAFE=ok"',
        'Add-Content -Path $env:GITHUB_ENV -NoNewline -Value "SAFE="',
        'Add-Content $env:GITHUB_ENV SAFE=ok',
        "Add-Content $env:GITHUB_ENV \"SAFE=ok'",
        'Add-Content $env:GITHUB_ENV "SAFE=ok" | Out-Null',
        'echo "SAFE=ok" >> "$GITHUB_ENV" > /dev/null',
        'echo "SAFE=ok" > "$GITHUB_ENV"',
        'false && echo "SAFE=ok" >> "$GITHUB_ENV"',
        'echo "SAFE=ok" >> "$GITHUB_ENV"; true',
        'echo "SAFE=ok" >> "$GITHUB_ENV" # note',
        'echo "SAFE=ok" >> "$GITHUB_ENV}"',
        "echo \"SAFE=ok\" >> '$GITHUB_ENV'",
        'cat "$GITHUB_ENV"',
        'Add-Content $Env:GITHUB_ENV "SAFE=ok"',
        'Add-Content ${env:GITHUB_ENV} "SAFE=ok"',
    ), 'd7-env-file-outside')


@unit('d7-env-file-constraints')
def case_d7_env_file_constraints(m, tmp, checker):
    outside(m, (
        'echo "GITHUB_ENV_NOTE=x" >> "$OUT"',
        'echo "$NAME=ok" >> "$GITHUB_ENV"',
        'echo "SAFE=ok >> "$GITHUB_ENV"',
        'x; Add-Content $env:GITHUB_ENV "SAFE=ok"',
        'echo "SAFE=ok" >>"$GITHUB_ENV"',
        'ECHO "SAFE=ok" >> "$GITHUB_ENV"',
        'Add-Content -path $env:GITHUB_ENV -Value "SAFE=ok"',
        'echo "SAFE=ok" >> "$github_env"',
        'Add-Content $env:GITHUB_ENV "SAFE=a`b"',
        'echo "SAFE=ok" >> ${GITHUB_ENV',
        '\u00a0echo SAFE=ok >> "$GITHUB_ENV"',
        'echo "1SAFE=ok" >> "$GITHUB_ENV"',
        'Add-Content $env:GITHUB_ENV "1SAFE=ok"',
        'echo "SAFE=${VALUE" >> "$GITHUB_ENV"',
        'add-content $env:GITHUB_ENV "SAFE=ok"',
        'Add-Content -Path $env:GITHUB_ENV -value "SAFE=ok"',
        'Add-Content $env:GITHUB_ENV "SAFE=ok" "EXTRA=x"',
    ), 'd7-env-file-constraints')
    rejects(bare_checker(m, workflows={'w.yml': job([{'run': 'echo "SAFE=ok" >> "$github_env"'}])}), 'D7',
            OUTSIDE + ': echo "SAFE=ok" >> "$github_env"')


@unit('d7-env-file-context')
def case_d7_env_file_context(m, tmp, checker):
    for run, line in ((f'Write-Output "\n#"; Add-Content $env:GITHUB_ENV \'{LOWER}=-Cx\'', 'w.yml:1: '
                       + UNPLACED + ': Write-Output "'),
                      (f'echo \'x\n#\'; echo "{LOWER}=-Cx" >> "$GITHUB_ENV"', "w.yml:1: " + UNPLACED + ": echo 'x")):
        rejects(bare_checker(m, workflows={'w.yml': job([{'run': run}])}), 'D7', line)
    script = '# writes nothing to $GITHUB_ENV, the caller\'s file\necho "done"\n'
    rejects(bare_checker(m, scripts={'.github/scripts/sample.sh': script}), 'D7',
            '.github/scripts/sample.sh:1: ' + OUTSIDE + ": # writes nothing to $GITHUB_ENV, the caller's file")


@unit('d7-env-file-continuation')
def case_d7_env_file_continuation(m, tmp, checker):
    for run, line in (("printf '%s' \\\necho \"SAFE=ok\" >> \"$GITHUB_ENV\"", 'echo "SAFE=ok" >> "$GITHUB_ENV"'),
                      ("Write-Output x `\nAdd-Content $env:GITHUB_ENV \"SAFE=ok\"",
                       'Add-Content $env:GITHUB_ENV "SAFE=ok"'),
                      (f"printf '%s\\n' x\\\n#; printf '%s\\n' '{LOWER}=-Cx' >> \"$GITHUB_ENV\"\ntrue",
                       f"#; printf '%s\\n' '{LOWER}=-Cx' >> \"$GITHUB_ENV\"")):
        rejects(bare_checker(m, workflows={'w.yml': job([{'run': run}])}), 'D7', 'w.yml:2: ' + UNPLACED + ': ' + line)
    sodium = '.github/scripts/release/sodium.sh'
    accepts(bare_checker(m, scripts={sodium: (ROOT / sodium).read_text(encoding='utf-8')}), 'D7', 'd7-env-file-continuation sodium')


@unit('d7-env-file-comment-line')
def case_d7_env_file_comment_line(m, tmp, checker):
    run = f"<#\n#> ; Add-Content $env:GITHUB_ENV '{LOWER}=-Cx'"
    rejects(bare_checker(m, workflows={'w.yml': job([{'shell': 'pwsh', 'run': run}])}), 'D7',
            f"w.yml:2: {OUTSIDE}: #> ; Add-Content $env:GITHUB_ENV '{LOWER}=-Cx'")


@unit('d7-python-env-file')
def case_d7_python_env_file(m, tmp, checker):
    sample = '.github/scripts/sample.py'
    text = f'import os\nopen(os.environ["GITHUB_ENV"], "a").write("{REFUSED}=-Cx\\n")\n'
    rejects(bare_checker(m, scripts={sample: text}), 'D7',
            f'{sample}:2: environment-file line in a Python script: open(os.environ["GITHUB_ENV"], "a")')
    lower = 'import os\nopen(os.environ["github_env"], "a")\n'
    rejects(bare_checker(m, scripts={sample: lower}), 'D7',
            f'{sample}:2: environment-file line in a Python script: open(os.environ["github_env"], "a")')
    accepts(bare_checker(m, scripts={sample: 'print("ok")\n'}), 'D7', 'd7-python-env-file plain script')
    readers = {path: (ROOT / path).read_text(encoding='utf-8') for path in ('.github/scripts/check-workflow-invariants.py',
                                                           '.github/scripts/test-check-workflow-invariants.py')}
    accepts(bare_checker(m, scripts=readers), 'D7', 'd7-python-env-file readers')
    path = '.github/scripts/check-workflow-invariants.py'
    copy = {path: readers[path] + f"\nimport os\nos.environ['{REFUSED}'] = '-Cx'\n"}
    rejects(bare_checker(m, scripts=copy), 'D7', f'refused Python environment {REFUSED}')


@unit('d7-env-file-counterexamples')
def case_d7_env_file_counterexamples(m, tmp, checker):
    outside(m, (
        "Add-Content $env:GITHUB_ENV 'NOTES<<$env:GITHUB_ENV'",
        "Add-Content $env:GITHUB_ENV '$env:GITHUB_ENV','SAFE=ok'",
        f'Add-Content $env:GITHUB_ENV "{LOWER}=-C x"',
        'Add-Content -Path $env:GITHUB_ENV -Value "NOTES<<-Value"',
        f'Add-Content -Path $env:GITHUB_ENV -Value "{LOWER}=-C x"',
        'Add-Content -Path $env:GITHUB_ENV -Value "-Value"',
        'echo "NOTES<<D" >> "$GITHUB_ENV" > /dev/null',
        f"printf '%s=%s\\n' {REFUSED} '-C x' >> \"$GITHUB_ENV\"",
        'echo "NOTES<<D" >> "$GITHUB_ENV}"',
        "echo \"NOTES<<D\" >> '$GITHUB_ENV'",
        'false && echo "NOTES<<D" >> "$GITHUB_ENV"',
        'echo "NOTES<<D" >> "$GITHUB_ENV"',
        f"printf '%s=%s\\n' {REFUSED} '-C x' | tee -- \"$GITHUB_ENV\" -a",
        "echo -e 'SAFE=ok' >> \"$GITHUB_ENV\"",
    ), 'd7-env-file-counterexamples')


@unit('d7-env-file-accepted')
def case_d7_env_file_accepted(m, tmp, checker):
    run = ('echo "RUSTUP_TOOLCHAIN=$RELEASE_TOOLCHAIN" >> "$GITHUB_ENV"\n'
           'echo SAFE=ok >> $GITHUB_ENV\n'
           'echo "SODIUM_DIST_DIR=${DIST_DIR}/lib" >> "${GITHUB_ENV}"\n'
           'echo SAFE=ok >> ${GITHUB_ENV}\n'
           'Add-Content $env:GITHUB_ENV "OPENSSL_SRC_PERL=C:\\Strawberry\\perl\\bin\\perl.exe"\n'
           'Add-Content -Path $env:GITHUB_ENV -Value "SAFE=ok"\n'
           "Add-Content $env:GITHUB_ENV 'SAFE=ok'\n"
           'echo "SAFE=" >> "$GITHUB_ENV"\n'
           'Add-Content $env:GITHUB_ENV "SAFE="\n'
           "# the runner's step reads this file")
    accepts(bare_checker(m, workflows={'w.yml': job([{'run': run}])}), 'D7', 'd7-env-file-accepted')


@unit('d7-python-env')
def case_d7_python_env(m, tmp, checker):
    path = '.github/scripts/sample.py'
    for source, fragment in (
            ("import subprocess\nsubprocess.run(['x'], env={'" + REFUSED + "': '-C x'})\n",
             'refused Python environment'),
            ("import os\nos.environ['" + REFUSED + "'] = '-C x'\n", 'refused Python environment'),
            ("import subprocess\nname = 'X'\nsubprocess.run(['x'], env={name: '1'})\n",
             'environment name is not a literal')):
        rejects(bare_checker(m, scripts={path: source}), 'D7', fragment)


@unit('d8-workflow')
def case_d8_workflow(m, tmp, checker):
    (tmp / 'docs/maintainers').mkdir(parents=True, exist_ok=True)
    (tmp / 'docs/maintainers/building.md').write_text('', encoding='utf-8', newline='\n')
    rejects(bare_checker(m, tmp, {'w.yml': job([{'run': 'cargo build ' + m.ALL_FEATURES}])}), 'D8', 'w.yml')


@unit('d8-reader')
def case_d8_reader(m, tmp, checker):
    (tmp / 'docs/maintainers').mkdir(parents=True, exist_ok=True)
    (tmp / 'docs/maintainers/building.md').write_text('', encoding='utf-8', newline='\n')
    path = '.github/scripts/check-workflow-invariants.py'
    text = (ROOT / path).read_text(encoding='utf-8') + '\n# cargo build ' + m.ALL_FEATURES + '\n'
    rejects(bare_checker(m, tmp, scripts={path: text}), 'D8', path)


@unit('d8-script')
def case_d8_script(m, tmp, checker):
    (tmp / 'docs/maintainers').mkdir(parents=True, exist_ok=True)
    (tmp / 'docs/maintainers/building.md').write_text('', encoding='utf-8', newline='\n')
    rejects(bare_checker(m, tmp, scripts={'.github/scripts/s.sh': 'cargo build ' + m.ALL_FEATURES}),
            'D8', '.github/scripts/s.sh')


@unit('d9-script')
def case_d9_script(m, tmp, checker):
    rejects(bare_checker(m, scripts={'.github/scripts/s.sh': 'cargo build --features ' + m.FEATURE}),
            'D9', '.github/scripts/s.sh: feature activation')


@unit('d9-workflow-env')
def case_d9_workflow_env(m, tmp, checker):
    workflow = {'env': {'EXTRA': m.FEATURE}, **job([{'run': 'cargo build --features "$EXTRA"'}])}
    rejects(bare_checker(m, workflows={'release.yml': workflow}), 'D9', 'outside allowed jobs')


@unit('d9-echo-and-comments')
def case_d9_echo_and_comments(m, tmp, checker):
    run = (f'echo "{m.FEATURE} stays off"\necho ok # {m.FEATURE} stays off\n'
           f'# {m.FEATURE} is off\ncargo build --features test-helpers')
    workflows = {'release.yml': {'env': {'NOTE': m.FEATURE}, **job([{'run': run}])},
                 'ci.yml': {'jobs': {'feature-on-test': {'steps': [
                     {'run': 'cargo test --features ' + m.FEATURE}]}}}}
    accepts(bare_checker(m, workflows=workflows), 'D9', 'd9-echo-and-comments')


@unit('d9-coverage-allowance')
def case_d9_coverage_allowance(m, tmp, checker):
    def coverage(job_name):
        command = 'cargo llvm-cov --workspace --features ' + m.FEATURE + ',test-helpers'
        return {'coverage.yml': {'jobs': {job_name: {'steps': [{'run': command}]}}}}
    accepts(bare_checker(m, workflows=coverage('coverage-on')), 'D9', 'd9-coverage-allowance coverage-on')
    for job_name in ('coverage-off', 'coverage'):
        rejects(bare_checker(m, workflows=coverage(job_name)), 'D9',
                f'coverage.yml:{job_name}: feature activation outside allowed jobs')


@unit('d10-documentation')
def case_d10_documentation(m, tmp, checker):
    import yaml
    root = tmp / 'd10-documentation'
    (root / 'docs/maintainers').mkdir(parents=True)
    text = (ROOT / 'docs/maintainers/building.md').read_text(encoding='utf-8')
    line = re.search(r'^FEATURES_EXCEPT_MAINNET_WRITE=[\w,-]+$', text, re.M)[0]
    (root / 'docs/maintainers/building.md').write_text(text.replace(line, line.rsplit(',', 1)[0], 1), encoding='utf-8', newline='\n')
    ci = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8'))
    c = bare_checker(m, root, {'ci.yml': ci}, packages=live_packages(m))
    c.D10()
    assert c.errors == ['D10: documented feature set differs from metadata'], f'd10-documentation: {c.errors}'


RELEASE_TARGETS = ('x86_64-unknown-linux-gnu', 'aarch64-unknown-linux-gnu',
                   'x86_64-apple-darwin', 'aarch64-apple-darwin', 'x86_64-pc-windows-msvc')


@unit('graph-target-pair')
def case_graph_target_pair(m, tmp, checker):
    for index, (table, active) in enumerate((
            ('cfg(windows)', {RELEASE_TARGETS[4]}),
            ('cfg(target_arch = "aarch64")', {RELEASE_TARGETS[1], RELEASE_TARGETS[3]}),
            ('x86_64-apple-darwin', {RELEASE_TARGETS[2]}))):
        root = tmp / str(index)
        workspace(root, lambda r: append(r, 'other/Cargo.toml',
                  f"[target.'{table}'.dependencies]\n"
                  'stellar-agent-core={path="../core",features=["mainnet-write"]}\n'))
        for target in RELEASE_TARGETS:
            c = graph_checker(m, root, f'cargo build --workspace --no-default-features --target {target}')
            with contextlib.redirect_stdout(io.StringIO()):
                c.D3()
            expected = target in active
            assert bool(c.errors) == expected, f'graph-target-pair: {table}: {target}: {c.errors}, failure={expected}'
            if expected:
                assert len(c.errors) == 1 and f'{target}: resolved mainnet-write on stellar-agent-core' in c.errors[0], c.errors
            print(f'graph-target-pair: {table}: {target}: {"refuses" if expected else "passes"}')


@unit('graph-target-cache')
def case_graph_target_cache(m, tmp, checker):
    root = tmp / 'workspace'
    workspace(root)
    linux, windows = RELEASE_TARGETS[0], RELEASE_TARGETS[4]
    command = 'cargo build --workspace --no-default-features --target '
    c = graph_checker(m, root, command + linux)
    c.workflows['fixture.yml']['jobs']['test']['steps'] = [
        {'name': 'test', 'run': command + target} for target in (linux, windows, linux)]
    base = m.INVOCATIONS[0]
    m.INVOCATIONS = [{**base, 'command': command + target, 'target': target} for target in (linux, windows, linux)]
    original, calls = m.graph_state, []
    def graph(_root, row):
        calls.append(row['target'])
        return graph_fixture({name: [row['target'] == windows] for name in m.PACKAGES})
    m.graph_state = graph
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            c.D3()
        assert sorted(calls) == sorted([linux, windows]), f'graph-target-cache: targets share a query: {calls}'
        assert len(c.errors) == 1 and windows in c.errors[0] and 'resolved mainnet-write' in c.errors[0], c.errors
    finally:
        m.graph_state = original


@unit('graph-binary-views')
def case_graph_binary_views(m, tmp, checker):
    root = tmp / 'workspace'
    workspace(root)
    c = graph_checker(m, root, 'cargo build --workspace', 'on')
    row = m.INVOCATIONS[0]
    graph = m.graph_state(root, row)
    views = m.binary_views(graph, row)
    assert set(graph['roots']) == set(c.packages), 'graph-binary-views: workspace selection differs'
    cli, mcp = m.PACKAGES[2:4]
    assert set(views) == {cli}, f'graph-binary-views: executable views beyond the CLI: {sorted(views)}'
    assert views[cli]['stellar-agent-core'] == [True] and views[cli]['stellar-agent-sep10'] == [True], views
    assert mcp in views[cli] and cli not in graph['roots'][mcp], \
        'graph-binary-views: CLI view lacks MCP or the MCP closure holds CLI'
    original = m.graph_state
    try:
        # The MCP root is a library graph: its absence or an off state there
        # reaches no executable view.
        for absent in (True, False):
            changed = {'all': graph['all'], 'roots': {name: dict(view) for name, view in graph['roots'].items()}}
            if absent:
                del changed['roots'][mcp]
            else:
                changed['roots'][mcp]['stellar-agent-core'] = [False]
            m.graph_state = lambda _root, _row: changed
            c.errors = []
            with contextlib.redirect_stdout(io.StringIO()):
                c.D3()
            assert not c.errors, f'graph-binary-views: the MCP library root changes an executable view: {c.errors}'
        for package in (cli,):
            for absent in (True, False):
                changed = {'all': graph['all'], 'roots': {name: dict(view) for name, view in graph['roots'].items()}}
                if absent:
                    del changed['roots'][package]
                else:
                    changed['roots'][package]['stellar-agent-core'] = [False]
                m.graph_state = lambda _root, _row: changed
                c.errors = []
                with contextlib.redirect_stdout(io.StringIO()):
                    c.D3()
                diagnostic = 'graph missing' if absent else 'positive control lacks feature'
                assert len(c.errors) == 1 and f'{m.BINARY_NAMES[package]}: {diagnostic}' in c.errors[0], \
                    f'graph-binary-views: {package}: {diagnostic}: {c.errors}'
    finally:
        m.graph_state = original
    command = 'cargo build --workspace --no-default-features --features stellar-agent-cli/mainnet-write'
    c = graph_checker(m, root, command, 'on')
    graph = m.graph_state(root, m.INVOCATIONS[0])
    views = m.binary_views(graph, m.INVOCATIONS[0])
    assert views[cli]['stellar-agent-mcp'] == [True] and graph['roots'][mcp]['stellar-agent-core'] == [True], \
        'graph-binary-views: workspace unification disappears from the CLI view or the MCP root'
    c = graph_checker(m, root, 'cargo build -p stellar-agent-mcp --no-default-features')
    row = m.INVOCATIONS[0]
    graph = m.graph_state(root, row)
    assert graph['all']['stellar-agent-core'] == [False], 'graph-binary-views: isolated scope differs'
    assert m.binary_views(graph, row)[cli] is None, 'graph-binary-views: unselected CLI reports a state'
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        c.D3()
    assert not c.errors and 'stellar-agent: not selected' in output.getvalue(), c.errors
    for flags, selected in (('--bin stellar-agent', {cli}), ('--lib', set()), ('--bins', {cli}),
                            ('--test sample', {cli}), ('--tests', {cli}),
                            ('--bench sample', {cli}), ('--benches', {cli}),
                            ('--example sample', set())):
        c = graph_checker(m, root, 'cargo build --workspace --no-default-features ' + flags)
        views = m.binary_views(graph, m.INVOCATIONS[0])
        assert {name for name, view in views.items() if view is not None} == selected, \
            f'graph-binary-views: {flags}: binary selection differs'


@unit('graph-any-package')
def case_graph_any_package(m, tmp, checker):
    def external(r):
        (r / 'external/src').mkdir(parents=True)
        (r / 'external/src/lib.rs').write_text('pub fn sample() {}\n', encoding='utf-8', newline='\n')
        (r / 'external/Cargo.toml').write_text(
            '[package]\nname="external"\nversion="0.0.0"\nedition="2024"\n[features]\nmainnet-write=[]\n',
            encoding='utf-8', newline='\n')
        replace(r, 'Cargo.toml', 'resolver="2"', 'resolver="2"\nexclude=["external"]')
        append(r, 'other/Cargo.toml', 'external={path="../external",features=["mainnet-write"]}\n')
    root = tmp / 'workspace'
    workspace(root, external)
    c = graph_checker(m, root, 'cargo build --workspace --no-default-features')
    with contextlib.redirect_stdout(io.StringIO()):
        c.D3()
    assert len(c.errors) == 1 and 'resolved mainnet-write on external' in c.errors[0], \
        f'graph-any-package: external activation accepted: {c.errors}'
    c = graph_checker(m, root, 'cargo build -p stellar-agent-core --no-default-features')
    with contextlib.redirect_stdout(io.StringIO()):
        c.D3()
    assert not c.errors, f'graph-any-package: clean scope refused: {c.errors}'


@unit('graph-host-context')
def case_graph_host_context(m, tmp, checker):
    expected = {'ubuntu-24.04': RELEASE_TARGETS[0], 'ubuntu-24.04-arm': RELEASE_TARGETS[1],
                'windows-2025': RELEASE_TARGETS[4], 'macos-26': RELEASE_TARGETS[3]}
    for runner, target in expected.items():
        rows = m.inventory(tmp, {'w.yml': job([{'run': 'cargo check --workspace'}], **{'runs-on': runner})}, {})
        assert len(rows) == 1 and rows[0]['target'] == target and rows[0]['runner'] == runner, \
            f'graph-host-context: {runner}: {rows}'
    for runner in ('unknown', 'ubuntu-latest', '${{ matrix.os }}', None, ['self-hosted', 'linux']):
        try:
            m.inventory(tmp, {'w.yml': job([{'run': 'cargo check --workspace'}], **{'runs-on': runner})}, {})
        except ValueError:
            pass
        else:
            raise AssertionError(f'graph-host-context: unknown host accepted: {runner}')
    c = m.resolve_context('ubuntu-24.04', {}, m.translate('cross build --target aarch64-unknown-linux-gnu'))
    assert c['target'] == RELEASE_TARGETS[1] and c['runner'] == 'ubuntu-24.04', 'graph-host-context: cross target'
    workflows, scripts = m.workflow_inputs(ROOT)
    rows = m.inventory(ROOT, workflows, scripts)
    for workflow in ('release.yml', 'release-rehearsal.yml'):
        builds = [row for row in rows if row['workflow'] == workflow and row['source'].endswith('/release/build.sh')]
        assert sorted(row['target'] for row in builds) == sorted(RELEASE_TARGETS), f'graph-host-context: {workflow}'
        for row in builds:
            assert row['bins'] == ['stellar-agent'], row
    host = {'ci.yml': job([{'run': 'bash .github/scripts/release/check-host.sh'}], **{'runs-on': 'macos-26'})}
    rows = m.inventory(ROOT, host, scripts)
    assert len(rows) == 2 and all(row['target'] == RELEASE_TARGETS[3] for row in rows), 'graph-host-context: host script'
    assert sorted(row['command'] for row in rows) == [
        'cargo build --locked -p stellar-agent-cli',
        'cargo build --release --locked --target "aarch64-apple-darwin" --bin stellar-agent'], \
        'graph-host-context: host script commands'


@unit('workflow-flag-guards')
def case_workflow_flag_guards(m, tmp, checker):
    (tmp / 'docs/maintainers').mkdir(parents=True)
    (tmp / 'docs/maintainers/building.md').write_text('', encoding='utf-8', newline='\n')
    variables = (REFUSED, 'CARGO_ENCODED_' + REFUSED, 'CARGO_BUILD_' + REFUSED, 'CARGO_FEATURE_SAMPLE')
    for workflow in ('release.yml', 'release-rehearsal.yml', 'publish.yml', 'ci.yml'):
        for variable in variables:
            for step in ({'env': {variable: 'sample'}, 'run': 'true'}, {'run': f'{variable}=sample cargo build'}):
                c = bare_checker(m, tmp, {workflow: job([step])})
                rejects(c, 'D7', variable)
        for step in ({'run': 'cargo build ' + m.ALL_FEATURES}, {'env': {'FLAGS': m.ALL_FEATURES}},
                     {'uses': 'sample/action@v1', 'with': {'args': m.ALL_FEATURES}}):
            rejects(bare_checker(m, tmp, {workflow: job([step])}), 'D8', 'forbidden feature umbrella')
    accepts(bare_checker(m, tmp, {'ci.yml': job([{'env': {'RUSTDOCFLAGS': '-D warnings'}}])}), 'D7', 'safe rustdoc')


@unit('rustflags-input')
def case_rustflags_input(m, tmp, checker):
    for variable in ('rustflags', 'rustdocflags', 'CARGO_TARGET_SAMPLE_RUSTFLAGS'):
        steps = [{'uses': 'sample/action@v1', 'with': {variable: '--cfg feature="mainnet-write"'}}]
        rejects(bare_checker(m, workflows={'release.yml': job(steps)}), 'D7', variable + ' contains --cfg')
    accepts(bare_checker(m, workflows={'release.yml': job([{'with': {'rustflags': '-C debuginfo=0'}}])}),
            'D7', 'safe action input')


@unit('compiler-cfg-argument')
def case_compiler_cfg_argument(m, tmp, checker):
    for family in ('rustc', 'rustdoc', 'clippy'):
        for argument in ('--cfg sample', '--cfg=sample'):
            workflow = {'ci.yml': job([{'run': f'cargo {family} -- {argument}'}])}
            try:
                m.inventory(tmp, workflow, {})
            except ValueError as error:
                assert 'compiler argument --cfg is forbidden' in str(error), str(error)
            else:
                raise AssertionError('compiler-cfg-argument: compiler cfg accepted')
    workflow = {'ci.yml': job([{'run': 'cargo clippy -- $FLAGS'}], env={'FLAGS': '--cfg sample'})}
    try:
        m.inventory(tmp, workflow, {})
    except ValueError as error:
        assert 'compiler argument --cfg is forbidden' in str(error), str(error)
    else:
        raise AssertionError('compiler-cfg-argument: compiler cfg accepted through a variable')
    rows = m.inventory(tmp, {'ci.yml': job([{'run': 'cargo clippy -- -D warnings'}])}, {})
    assert len(rows) == 1, 'compiler-cfg-argument: safe compiler flags refused'


@unit('build-script-outside-metadata')
def case_build_script_outside_metadata(m, tmp, checker):
    path = tmp / 'excluded/build.rs'
    path.parent.mkdir()
    path.write_text('fn main() { println!("cargo:rerun-if-changed=src"); }\n', encoding='utf-8', newline='\n')
    c = bare_checker(m, tmp)
    accepts(c, 'D4', 'literal build output')
    path.write_text('fn main() { println!("cargo:rustc-cfg=feature=\\"mainnet-write\\""); }\n', encoding='utf-8', newline='\n')
    rejects(c, 'D4', 'rustc-cfg sets a feature')


@unit('cargo-config-paths')
def case_cargo_config_paths(m, tmp, checker):
    c = bare_checker(m, tmp)
    accepts(c, 'D5', 'no configuration')
    for name in ('config', 'config.toml'):
        path = tmp / 'excluded/nested/.cargo' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('[build]\n', encoding='utf-8', newline='\n')
        rejects(c, 'D5', f'excluded/nested/.cargo/{name}')
        path.unlink()


def refuses_inventory(m, tmp, workflow, fragment, label):
    """inventory() refuses the workflow with a diagnostic holding fragment."""
    try:
        m.inventory(tmp, {'ci.yml': workflow}, {})
    except ValueError as error:
        assert fragment in str(error), f'{label}: diagnostic differs: {error}'
    else:
        raise AssertionError(f'{label}: accepted')


@unit('cargo-global-options')
def case_cargo_global_options(m, tmp, checker):
    for command, fragment in (
            ('cargo --config \'build.rustflags=["--cfg","feature=\\"mainnet-write\\""]\' build --release --locked',
             'forbidden flag --config'),
            ('cargo --config=ci.toml build', 'forbidden flag --config'),
            ('cargo +stable build --release --locked', 'forbidden toolchain override +stable'),
            ('cargo -Z unstable-options build', 'forbidden global option -Z'),
            ('cargo -C sub build', 'forbidden global option -C'),
            ('cross --list', 'forbidden global option --list'),
            ('cargo --color', 'missing value for --color'),
            ('cargo $ARGS build --release', 'unresolved command family $ARGS'),
            ('cargo ${FLAGS} build', 'unresolved command family ${FLAGS}'),
            ('cross $X build', 'unresolved command family $X')):
        refuses_inventory(m, tmp, job([{'run': command}]), fragment, 'cargo-global-options: ' + command)
    trailing = 'cargo build --locked --release --target x86_64-unknown-linux-gnu'
    for leading in ('cargo --locked build --release --target x86_64-unknown-linux-gnu',
                    'cargo --color always -q build --locked --release --target x86_64-unknown-linux-gnu',
                    'cargo --color=never build --locked --release --target x86_64-unknown-linux-gnu'):
        assert m.translate(leading) == m.translate(trailing), f'cargo-global-options: {leading}: translation differs'
        rows = [m.inventory(tmp, {'ci.yml': job([{'run': command}])}, {})
                for command in (leading, trailing)]
        assert len(rows[0]) == len(rows[1]) == 1, f'cargo-global-options: {leading}: {rows}'
        resolved = [{key: value for key, value in row[0].items() if key != 'command'} for row in rows]
        assert resolved[0] == resolved[1] and resolved[0]['relied_on'] == 'on', \
            f'cargo-global-options: {leading} resolves differently: {resolved}'
    for command in ('cargo -V', 'cargo --version'):
        rows = m.inventory(tmp, {'ci.yml': job([{'run': command}])}, {})
        assert [row['relied_on'] for row in rows] == ['not relied on'], f'cargo-global-options: {command}: {rows}'


@unit('translation-multiple-targets')
def case_translation_multiple_targets(m, tmp, checker):
    for command in ('cargo build --target x86_64-unknown-linux-gnu --target aarch64-apple-darwin',
                    'cargo build --target=x86_64-unknown-linux-gnu --target aarch64-apple-darwin'):
        try:
            m.translate(command)
        except ValueError as error:
            assert 'multiple targets require separate inventory rows' in str(error), str(error)
        else:
            raise AssertionError(f'translation-multiple-targets: accepted {command}')


@unit('tree-duplicate-root')
def case_tree_duplicate_root(m, tmp, checker):
    try:
        m.parse_tree('0stellar-agent-cli v0.0.0 (/a)|\n'
                     '1stellar-agent-core v0.0.0 (/b)|\n'
                     '0stellar-agent-cli v0.0.0 (/a)|mainnet-write\n')
    except ValueError as error:
        assert 'duplicate cargo tree root: stellar-agent-cli' in str(error), str(error)
    else:
        raise AssertionError('tree-duplicate-root: accepted a second root of one package')


@unit('unresolvable-target')
def case_unresolvable_target(m, tmp, checker):
    for target in ('wasm32', 'x86_64-unknown', '../x86_64-unknown-linux-gnu'):
        refuses_inventory(m, tmp, job([{'run': f"cargo build --target '{target}'"}]),
                          f'unresolvable target {target!r}', f'unresolvable-target: {target}')
    rows = m.inventory(tmp, {'ci.yml': job([{'run': 'cargo build --target wasm32-unknown-unknown'}])}, {})
    assert [row['target'] for row in rows] == ['wasm32-unknown-unknown'], f'unresolvable-target: {rows}'


@unit('runner-matrix')
def case_runner_matrix(m, tmp, checker):
    include = [{'target': 'x86_64-unknown-linux-gnu'}]
    for matrix in ({'os': ['ubuntu-24.04'], 'include': include}, {'os': ['ubuntu-24.04']},
                   {'include': []}, {'include': 'x86_64-unknown-linux-gnu'}):
        refuses_inventory(m, tmp, job([{'run': 'cargo check --workspace'}], strategy={'matrix': matrix}),
                          'unresolvable runner matrix', f'runner-matrix: {matrix}')
    rows = m.inventory(tmp, {'ci.yml': job([{'run': 'cargo check --workspace'}],
                                           strategy={'matrix': {'include': include}})}, {})
    assert len(rows) == 1 and rows[0]['target'] == 'x86_64-unknown-linux-gnu', f'runner-matrix: {rows}'


@unit('graph-exclude-binary')
def case_graph_exclude_binary(m, tmp, checker):
    root = tmp / 'workspace'
    workspace(root)
    cli, mcp = m.PACKAGES[2:4]
    c = graph_checker(m, root, f'cargo build --workspace --exclude {cli} --no-default-features')
    row = m.INVOCATIONS[0]
    graph = m.graph_state(root, row)
    assert m.binary_views(graph, row) == {cli: None}, 'graph-exclude-binary: excluded CLI reports a view'
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        c.D3()
    assert not c.errors and 'stellar-agent: not selected' in output.getvalue(), \
        f'graph-exclude-binary: excluded binary reports a state: {c.errors}'
    c = graph_checker(m, root, f'cargo build --workspace --exclude {mcp} --no-default-features')
    row = m.INVOCATIONS[0]
    graph = m.graph_state(root, row)
    views = m.binary_views(graph, row)
    assert set(views) == {cli} and views[cli], f'graph-exclude-binary: binary selection differs: {views}'
    changed = {'all': graph['all'], 'roots': {name: view for name, view in graph['roots'].items() if name != cli}}
    original = m.graph_state
    m.graph_state = lambda _root, _row: changed
    try:
        c.errors = []
        with contextlib.redirect_stdout(io.StringIO()):
            c.D3()
    finally:
        m.graph_state = original
    assert c.errors == [f'D3: fixture.yml:test:test: {row["command"]}: {row["target"]}: stellar-agent: graph missing'], \
        f'graph-exclude-binary: missing selected root accepted: {c.errors}'


@unit('rustdocflags-env-once')
def case_rustdocflags_env_once(m, tmp, checker):
    for name in ('RUSTDOCFLAGS', 'rustdocflags', REFUSED):
        for workflow in (job([{'env': {name: '--cfg x'}, 'run': 'true'}]), {'env': {name: '--cfg x'}}):
            c = bare_checker(m, workflows={'w.yml': workflow})
            c.D7()
            assert c.errors == [f'D7: w.yml: refused env mapping {name}'], \
                f'rustdocflags-env-once: {name}: {c.errors}'
    c = bare_checker(m, workflows={'w.yml': job([{'uses': 'sample/action@v1', 'with': {'rustdocflags': '--cfg x'}}])})
    c.D7()
    assert c.errors == ['D7: w.yml: rustdocflags contains --cfg'], f'rustdocflags-env-once: action input: {c.errors}'


# Each mutation names one assertion whose failure proves its refusal path.
MUTATIONS = {
    'D3-test-binaries': ('graph-binary-views',
        "if flag in ('--bins', '--all-targets', '--tests', '--test', '--benches', '--bench'):",
        "if flag in ('--bins', '--all-targets'):", 'graph-binary-views: --test sample: binary selection differs'),
    'D3-compiler-cfg': ('compiler-cfg-argument',
        "if any(word == '--cfg' or word.startswith('--cfg=') for word in shlex.split(expanded)):",
        'if False:', 'compiler-cfg-argument: compiler cfg accepted'),
    'D3-target-all': ('graph-target-pair',
        "'--target', translated['target']", "'--target', 'all'", 'graph-target-pair:'),
    'D3-cache-without-target': ('graph-target-cache',
        "('selection', 'features', 'edges', 'target')", "('selection', 'features', 'edges')", 'graph-target-cache:'),
    'D3-host-collapse': ('graph-host-context',
        "target = translated['target'] or host",
        "target = translated['target'] or 'x86_64-unknown-linux-gnu'", 'graph-host-context:'),
    'D3-one-binary': ('graph-binary-views',
        'for package, view in binary_views(graph, row).items():',
        'for package, view in binary_views(graph, row).items():\n                if package == PACKAGES[2]:\n                    continue',
        'graph-binary-views:'),
    'D3-mcp-binary-name': ('binary-names',
        "BINARY_NAMES = {PACKAGES[2]: 'stellar-agent'}",
        "BINARY_NAMES = {PACKAGES[2]: 'stellar-agent', PACKAGES[3]: 'stellar-agent-mcp'}",
        'binary-names: the live executable targets are refused'),
    'D3-binary-targets': ('binary-names',
        'if executables != expected_executables:', 'if False:',
        'binary-names: an MCP executable target is accepted'),
    'D3-testnet-prebuild-scope': ('testnet-driver-prebuild',
        "if prebuild and (entry['crate'] != PACKAGES[3] or entry['target'] not in children):",
        'if False:', 'testnet-driver-prebuild: prebuild rows'),
    'D3-testnet-prebuild-text': ('testnet-driver-prebuild',
        "if '--no-run' in words and not (prebuild or provider_build or oracle_build):", 'if False:',
        'testnet-driver-prebuild: changed prebuild: accepted'),
    'D3-isolate-workspace': ('graph-binary-views',
        "*translated['selection'], *translated['features']",
        "*(['-p', PACKAGES[2]] if '--workspace' in translated['selection'] else translated['selection']), *translated['features']",
        'graph-binary-views:'),
    'D3-known-packages-only': ('graph-any-package',
        'name, enabled = nodes[key]',
        'name, enabled = nodes[key]\n            if name not in PACKAGES:\n                continue', 'graph-any-package:'),
    'D3-unknown-output': ('tree-output',
        "raise ValueError(f'invalid cargo tree line: {line!r}')", 'continue', 'tree-output: unknown output accepted'),
    'D3-cargo-color': ('cargo-color-never',
        "['cargo', '--color', 'never', *args]", "['cargo', *args]", 'cargo-color-never: forced color query fails'),
    'D4-metadata-only': ('build-script-outside-metadata',
        "paths = {path.resolve() for path in source_files(self.root, ('build.rs',))}", 'paths = set()',
        "D4: no error with 'rustc-cfg sets a feature'"),
    'D5-legacy-config': ('cargo-config-paths',
        "source_files(root, ('config', 'config.toml'))", "source_files(root, ('config.toml',))", 'D5: no error with'),
    'D7-rustflags-input': ('rustflags-input',
        "elif str(name).upper().endswith(('RUSTFLAGS', 'RUSTDOCFLAGS')) and '--cfg' in str(content):",
        "elif False:", "D7: no error with 'rustflags contains --cfg'"),
    'D3-global-options': ('cargo-global-options',
        'family, _ = subcommand(words)', "family = words[1] if len(words) > 1 else ''",
        'cargo-global-options: cargo --config \'build.rustflags=["--cfg","feature=\\"mainnet-write\\""]\' '
        'build --release --locked: accepted'),
    'D3-variable-family': ('cargo-global-options',
        "        if '$' in word:\n            raise ValueError(f'unresolved command family {word}')\n",
        "        if False:\n            raise ValueError(f'unresolved command family {word}')\n",
        'cargo-global-options: cargo $ARGS build --release: accepted'),
    'D3-testnet-on-list': ('testnet-driver-features',
        "lists.append(f'{FEATURE},{entry[\"feature\"]}')", 'pass', 'testnet-driver-features:'),
    'D3-testnet-function': ('testnet-driver-reviewed-text',
        'if functions != [TESTNET_FEATURES_FUNCTION]:', 'if False:',
        'testnet-driver-reviewed-text: changed function: accepted'),
    'D3-testnet-assignment': ('testnet-driver-reviewed-text',
        'if assignments != [TESTNET_FEATURES_ASSIGNMENT] * 3:', 'if False:',
        'testnet-driver-reviewed-text: changed assignment: accepted'),
    'D3-testnet-manifest': ('testnet-driver-reviewed-text',
        'if not manifest.is_file():', 'if False:',
        'testnet-driver-reviewed-text: missing manifest: FileNotFoundError'),
    'D9-testnet-allowance': ('testnet-driver-activation',
        "TESTNET_ACTIVATION_ALLOWANCE = tuple(\n    ('testnet.yml', job, TESTNET_DRIVER)\n    for job in ('acceptance-1', 'acceptance-2', 'provider-build', 'oracle-build', 'platform-build', 'browser-build'))",
        'TESTNET_ACTIVATION_ALLOWANCE = ()',
        'testnet-driver-activation: accepted form rejected: [\'D9: testnet.yml:acceptance-1:'),
    'D9-coverage-allowance': ('d9-coverage-allowance',
        "allowed = allowed or workflow == 'coverage.yml' and job_name == 'coverage-on'",
        "allowed = allowed or workflow == 'coverage.yml' and job_name == 'coverage'",
        'd9-coverage-allowance coverage-on: accepted form rejected'),
    'D9-testnet-detection': ('testnet-driver-activation',
        'if path.as_posix() == TESTNET_DRIVER:', 'if False:',
        'testnet-driver-activation: nightly fixture accepted or wrong failure:'),
    'D3-testnet-binary': ('testnet-driver-binary',
        'if functions != [TESTNET_BINARY_FUNCTION] or source.splitlines().count(TESTNET_BINARY_CALL) != 1:',
        'if False:', 'changed or missing isolated binary build accepted'),
    'D3-testnet-build-expansion': ('testnet-driver-binary',
        "if source.endswith('run-testnet-acceptance.sh') and family != 'build' and not (platform_build or browser_build):",
        "if source.endswith('run-testnet-acceptance.sh'):",
        'one isolated build per share and feature state'),
    'D9-testnet-build-job': ('testnet-driver-activation',
        'and (workflow, job_name, TESTNET_DRIVER) in TESTNET_ACTIVATION_ALLOWANCE',
        'and True', 'testnet-driver-activation: isolated build allowed in another job'),
    'D9-testnet-build-command': ('testnet-driver-activation',
        'and command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0], TESTNET_BROWSER_BUILDS[0])\n',
        'and True\n', 'testnet-driver-activation: another command allowed in the job'),
    'D9-testnet-build-script': ('testnet-driver-activation',
        'if path == TESTNET_DRIVER and command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0], TESTNET_BROWSER_BUILDS[0]):',
        'if command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0], TESTNET_BROWSER_BUILDS[0]):', 'testnet-driver-activation: another script allowed'),
    'D9-testnet-script-command': ('testnet-driver-activation',
        'if path == TESTNET_DRIVER and command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0], TESTNET_BROWSER_BUILDS[0]):',
        'if path == TESTNET_DRIVER:', 'testnet-driver-activation: another command allowed in the script'),
    'D9-platform-job-command': ('platform-build-activation',
        'and command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0], TESTNET_BROWSER_BUILDS[0])\n',
        'and command in (TESTNET_BINARY_ON, TESTNET_BROWSER_BUILDS[0])\n', 'platform-build-activation: accepted form rejected'),
    'D9-platform-script-command': ('platform-build-activation',
        'if path == TESTNET_DRIVER and command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0], TESTNET_BROWSER_BUILDS[0]):',
        'if path == TESTNET_DRIVER and command in (TESTNET_BINARY_ON, TESTNET_BROWSER_BUILDS[0]):', 'platform-build-activation: accepted form rejected'),
    'D9-browser-job-command': ('browser-build-activation',
        'and command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0], TESTNET_BROWSER_BUILDS[0])\n',
        'and command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0])\n', 'browser-build-activation: accepted form rejected'),
    'D9-browser-script-command': ('browser-build-activation',
        'if path == TESTNET_DRIVER and command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0], TESTNET_BROWSER_BUILDS[0]):',
        'if path == TESTNET_DRIVER and command in (TESTNET_BINARY_ON, TESTNET_PLATFORM_BUILDS[0]):', 'browser-build-activation: accepted form rejected'),
    'D8-mapping-flags': ('workflow-flag-guards',
        'yield name, json.dumps(document)',
        "yield name, '\\n'.join(run_text(step) for job in document.get('jobs', {}).values() for step in job.get('steps', []))",
        'D8: no error with'),
}


MUTATIONS.update({
    "fold-acceptance-helper": ("d15_refuses_a_live_child_flag_outside_acceptance", "if (helper_use or helper_path) and relative not in acceptance_children:", "if False:", "D15 accepts an ordinary acceptance helper caller"),
    "fold-acceptance-helper-text": ("d15_refuses_a_live_child_flag_outside_acceptance", "helper_use = re.search(r'\\b(?:acceptance_storage|acceptance_child_fixture)\\b\\s*(?:::|as\\b|[;,}])', bare)", "helper_use = re.search(r'\\b(?:acceptance_storage|acceptance_child_fixture)\\b\\s*(?:::|as\\b|[;,}])', code + '')", "D15 mistakes quoted helper text for a caller"),
    "fold-acceptance-helper-path": ("d15_refuses_a_live_child_flag_outside_acceptance", "helper_path = any(", "helper_path = False and any(", "D15 accepts an ordinary acceptance helper path"),
    "fold-acceptance-helper-alias": ("d15_refuses_a_live_child_flag_outside_acceptance", "acceptance_storage|acceptance_child_fixture", "acceptance_storage|unused_fixture", "D15 accepts an ordinary acceptance helper alias"),
    "fold-build-dependency": ("d14_refuses_a_build_dependency_on_a_storage_crate", "if names[package] in storage:", "if False:", "D14 accepts a build dependency on storage"),
    "fold-live-execution": ("d14_refuses_live_execution_outside_the_platform_job", "if not allowed and not compile_only:", "if False:", "D14 accepts live execution outside acceptance"),
    "fold-live-child": ("d15_refuses_a_live_child_flag_outside_acceptance", "if '--test-live-platform-keyring' in code and relative not in acceptance_children:", "if False:", "D15 accepts a live child outside acceptance"),
    "fold-doc-constructor": ("d15_refuses_a_native_constructor_in_a_doc_block", "if re.search(native + '|' + resolver + '|' + live, rust_code(block)[0]):", "if False:", "D15 accepts a storage constructor in documentation"),
    "fold-marker-owner": ("d15_refuses_the_marker_literal_outside_its_owners", "if '.stellar-agent-test-sandbox' in code and relative not in (core, headless, 'crates/stellar-agent-test-support/src/sandbox.rs'):", "if False:", "D15 accepts a sandbox marker outside its owner"),
    "fold-security-framework": ("d15_refuses_security_framework", "security_framework(?!\\s*::\\s*base\\s*::\\s*Error\\b)|", "", "D15 accepts security_framework"),
    "fold-dbus-service": ("d15_refuses_dbus_secret_service", "|dbus_secret_service|", "|", "D15 accepts dbus_secret_service"),
    "fold-manifest-rename": ("d15_refuses_a_manifest_storage_rename", "if value.get('package') in storage_packages and name != value['package']:", "if False:", "D15 accepts a manifest storage rename"),
    "fold-extern-alias": ("d15_refuses_an_extern_crate_resolver_alias", "ProjectDirs|BaseDirs|UserDirs|directories\\s*::|dirs\\s*::|home_dir\\s*\\()|\\bextern\\s+crate\\s+(?:directories|dirs)\\b", "ProjectDirs|directories\\s*::|dirs\\s*::|home_dir\\s*\\()", "D15 accepts an extern crate resolver alias"),
    "fold-platform-suffix": ("d15_refuses_a_hand_built_platform_wallet_path", "if component or any(suffix in literal for suffix in ('Soneso.stellar-agent', '.local/share/stellar-agent')):", "if False:", "D15 accepts a hand built platform wallet path"),
    "fold-account-home": ("d15_allows_the_home_lookup_only_in_account_home", "regions[resolver] = body(production_resolvers[relative])", "regions[resolver] = (0, len(bare))", "D15 accepts a home lookup beside account_home"),
    "fold-lexical-boundaries": ("d15_keeps_fixture_and_lexical_boundaries", "|dbus)\\b", "|unused_dbus)\\b", "D15 accepts storage escape: fn test() { dbus::Connection::new_session(); }"),
})

MUTATIONS.update({
    'nextest-command': ('nextest-command',
        "if words[:2] != ['cargo', 'nextest']:", "if False:", 'accepted non-CI nextest command'),
    'nextest-list-rejected': ('translation-nextest',
        "words[i] != 'run'", "words[i] not in ('run', 'list')", 'accepted nextest list --partition'),
    'nextest-edges': ('translation-nextest',
        "'nextest': 'normal,build,dev'",
        "'nextest': 'normal,build'", 'nextest translation'),
    'nextest-subcommand': ('translation-nextest',
        "words[i] != 'run'",
        "words[i] not in ('run', 'bench')", 'accepted nextest bench'),
    'nextest-separator': ('translation-nextest',
        "if word == '--' and nextest_mode is None and not coverage_nextest:",
        "if word == '--' and not coverage_nextest:", 'accepted nextest run --partition count:1/3 --profile ci -- --ignored'),
    'llvm-cov-nextest-detect': ('translation-llvm-cov-nextest',
        "coverage_nextest = family == 'llvm-cov' and i < len(words) and words[i] == 'nextest'",
        'coverage_nextest = False', 'llvm-cov nextest translation'),
    'llvm-cov-nextest-mode-word': ('translation-llvm-cov-nextest',
        "    if coverage_nextest:\n        i += 1", "    if False:\n        i += 1", 'llvm-cov nextest translation'),
    'llvm-cov-modes': ('translation-llvm-cov-nextest',
        "if family == 'llvm-cov' and i < len(words) and words[i] in LLVM_COV_MODES:", 'if False:',
        'accepted llvm-cov run --workspace'),
    'llvm-cov-nextest-flags': ('translation-llvm-cov-nextest',
        'if flag not in LLVM_COV_NEXTEST_FLAGS:', 'if False:', 'accepted llvm-cov nextest --profile ci --lib'),
    'llvm-cov-nextest-profile-value': ('translation-llvm-cov-nextest',
        "if value != 'ci':", 'if False:', 'accepted llvm-cov nextest --profile dev --workspace'),
    'llvm-cov-nextest-profile-required': ('translation-llvm-cov-nextest',
        "if coverage_nextest and nextest_options != {'--profile'}:", 'if False:',
        'accepted llvm-cov nextest --workspace'),
    'llvm-cov-nextest-separator': ('translation-llvm-cov-nextest',
        "if word == '--' and nextest_mode is None and not coverage_nextest:",
        "if word == '--' and nextest_mode is None:", 'accepted llvm-cov nextest --profile ci -- --ignored'),
    'nextest-profile': ('translation-nextest',
        "value == 'ci'",
        "value in ('ci', 'dev', 'json')", 'accepted nextest run --profile dev --partition count:1/3'),
    'nextest-partition': ('translation-nextest',
        "r'count:[123]/3'",
        "r'count:[1234]/3'", 'accepted nextest run --partition count:4/3 --profile ci'),
    'nextest-validity': ('translation-nextest',
        'if not valid:',
        'if False:', 'accepted nextest run --partition count:4/3 --profile ci'),
    'nextest-scope': ('translation-nextest-scope',
        "if nextest_mode is not None and flag in ('--partition', '--profile'):",
        "if flag in ('--partition', '--profile'):", 'nextest flag leaked into cargo test --profile ci'),
    'nextest-extra-job': ('nextest-job-allowlist',
        "'feature-on-test-extra')", "'unapproved-extra')", 'feature-on-test-extra'),
    'nextest-shadow-job': ('nextest-job-allowlist',
        "'feature-on-test-extra')", "'feature-on-test-extra', 'feature-on-test-shadow')", 'feature-on-test-shadow'),
    'nextest-job-scope': ('nextest-job-allowlist',
        "'feature-on-test-extra')", "'feature-on-test-extra', 'feature-on-test-other')", 'feature-on-test-other'),
    'nextest-missing-mode': ('translation-nextest',
        "if i == len(words) or words[i] != 'run':",
        "if i == len(words):\n            return {}\n        if words[i] != 'run':", 'accepted nextest '),
    'nextest-allowed': ('translation-nextest',
        'if flag not in allowed:',
        'if False:', 'accepted nextest run --partition count:1/3 --profile ci --message-format json'),
    'nextest-missing-value': ('translation-nextest',
        "if i == len(words):\n                    raise ValueError(f'missing value for {flag}')\n                value = words[i]\n            valid =",
        "if False:\n                    raise ValueError(f'missing value for {flag}')\n                value = words[i]\n            valid =", 'nextest rejection: run --partition'),
    'nextest-mode-advance': ('translation-nextest',
        'nextest_mode = words[i]\n        i += 1',
        'nextest_mode = words[i]\n        i += 0', 'nextest translation'),
    'nextest-value-advance': ('translation-nextest',
        '            i += 1\n            continue\n        if flag == ALL_FEATURES:',
        '            i += 0\n            continue\n        if flag == ALL_FEATURES:', 'nextest translation'),
    'nextest-equals': ('translation-nextest',
        "if not equal:\n                i += 1\n                if i == len(words):\n                    raise ValueError(f'missing value for {flag}')\n                value = words[i]\n            valid =",
        "if True:\n                i += 1\n                if i == len(words):\n                    raise ValueError(f'missing value for {flag}')\n                value = words[i]\n            valid =", 'nextest equal flags'),
    'nextest-matrix': ('nextest-inventory',
        "for cell in matrix['include']]",
        "for cell in matrix['include'][:1]]", 'reviewed inventory differs'),
    'nextest-family': ('translation-nextest',
        "if family == 'nextest':",
        'if False:', 'nextest translation'),
    'nextest-option': ('translation-nextest',
        "if nextest_mode is not None and flag in ('--partition', '--profile'):",
        'if False:', 'nextest translation'),
})

MUTATIONS.update({
    'nextest-partition-anchor': ('translation-nextest',
        "re.fullmatch(r'count:[123]/3', value)",
        "re.match(r'count:[123]/3', value)", 'accepted nextest run --partition count:1/3junk --profile ci'),
    'nextest-required': ('translation-nextest',
        "if nextest_mode is not None and nextest_options != {'--partition', '--profile'}:",
        "if False:", 'accepted nextest run'),
    'nextest-options': ('translation-nextest',
        'nextest_options.add(flag)', 'nextest_options.add("--partition")', 'nextest translation'),
    'nextest-offline': ('translation-nextest',
        "allowed = {'--workspace', '--no-default-features', '--features', '--partition', '--profile'}",
        "allowed = {'--workspace', '--features', '--partition', '--profile'}", 'nextest'),
})

def named_mutations(checker, directory, selected=None):
    source = checker.read_text(encoding='utf-8')
    for name, (case, needle, replacement, diagnostic) in MUTATIONS.items():
        if selected and selected != case:
            continue
        assert source.count(needle) == 1, f'{name}: mutation target differs'
        path = directory / (name + '.py')
        path.write_text(source.replace(needle, replacement, 1), encoding='utf-8', newline='\n')
        path.touch()
        result = subprocess.run([sys.executable, str(HERE / 'test-check-feature-discipline.py'),
                                 '--case', case, '--checker', str(path)], text=True, encoding='utf-8',
                                env={**os.environ, 'PYTHONIOENCODING': 'utf-8'}, capture_output=True)
        assert result.returncode == 1 and 'FAIL ' + diagnostic in result.stderr, \
            f'{name}: expected assertion does not fail: {result.stdout}\n{result.stderr}'
        print(f'ok mutation-{name}: {result.stderr.strip()}')
        path.write_text(source, encoding='utf-8', newline='\n')
        assert hashlib.md5(path.read_bytes()).digest() == hashlib.md5(source.encode()).digest(), 'restore differs'
        path.touch()
        result = subprocess.run([sys.executable, str(HERE / 'test-check-feature-discipline.py'),
                                 '--case', case, '--checker', str(path)], text=True, encoding='utf-8',
                                env={**os.environ, 'PYTHONIOENCODING': 'utf-8'}, capture_output=True)
        assert result.returncode == 0, f'{name}: control fails: {result.stdout}\n{result.stderr}'
        print(f'ok control-{name}')


@unit('d14_refuses_a_member_without_the_isolation_edge')
def case_d14_isolation(m, tmp, checker):
    root = tmp / 'workspace'
    root.mkdir()
    (root / 'src').mkdir()
    (root / 'src/lib.rs').write_text('pub fn fixture() {}\n', encoding='utf-8', newline='\n')
    (root / 'Cargo.toml').write_text(
        '[package]\nname="stellar-agent-network"\nversion="0.0.0"\nedition="2024"\n'
        '[features]\ndefault=[]\ntest-hooks=[]\ntest-helpers=[]\n'
        '[dev-dependencies]\nstellar-agent-network={path=".",features=["test-hooks"]}\n[workspace]\n',
        encoding='utf-8', newline='\n')
    m.run_cargo(root, ['metadata', '--offline', '--format-version', '1'])
    c = m.Checker(root)
    c.workflows, c.scripts = {}, {}
    c.D14()
    assert any('lacks isolation' in error for error in c.errors), 'D14 accepts test-hooks without isolation'


@unit('d15_refuses_a_planted_native_constructor')
def case_d15_native(m, tmp, checker):
    path = tmp / 'crates/fixture/tests/planted.rs'
    path.parent.mkdir(parents=True)
    path.write_text('use dbus_secret_service_keyring_store::Store as Planted;\nfn test() { Planted::new(); }\n', encoding='utf-8', newline='\n')
    c = bare_checker(m)
    c.root = tmp
    c.D15()
    assert any('planted.rs' in error for error in c.errors), 'D15 accepts a planted native constructor'


@unit('d15_refuses_a_live_call_outside_the_roundtrip')
def case_d15_live(m, tmp, checker):
    path = tmp / 'crates/fixture/tests/keyring_platform.rs'
    path.parent.mkdir(parents=True)
    path.write_text('fn test() { init_platform_keyring_store_live(permit); }\n', encoding='utf-8', newline='\n')
    c = bare_checker(m)
    c.root = tmp
    c.D15()
    assert any('keyring_platform.rs' in error for error in c.errors), 'D15 accepts a live call outside the roundtrip'


@unit('d15_refuses_a_native_factory_call_in_an_ordinary_test')
def case_d15_factory(m, tmp, checker):
    path = tmp / 'crates/stellar-agent-network/src/keyring.rs'
    path.parent.mkdir(parents=True)
    path.write_text('fn construct_native_store() {}\n#[test] fn planted() { construct_native_store(); }\n', encoding='utf-8', newline='\n')
    c = bare_checker(m)
    c.root = tmp
    c.D15()
    assert any('native factory call outside' in error for error in c.errors), 'D15 accepts an ordinary native factory call'
    path.write_text('fn construct_native_store() {}\n#[test] fn planted() { use crate::construct_native_store as native; native(); }\n', encoding='utf-8', newline='\n')
    c.errors = []
    c.D15()
    assert any('native factory call outside' in error for error in c.errors), 'D15 accepts a renamed native factory'


@unit('d15_refuses_a_resolver_alias_and_allows_fixture_temporaries')
def case_d15_resolver_alias(m, tmp, checker):
    path = tmp / 'crates/fixture/tests/planted.rs'
    path.parent.mkdir(parents=True)
    path.write_text('pub use home::home_dir as root;\nfn test() { root(); }\n', encoding='utf-8', newline='\n')
    c = bare_checker(m)
    c.root = tmp
    c.D15()
    assert c.errors, 'D15 accepts a renamed wallet directory resolver'
    path.write_text('use std::env::temp_dir as fixture;\nuse super::{home, mock};\nfn test() { fixture(); }\n', encoding='utf-8', newline='\n')
    c.errors = []
    c.D15()
    assert not c.errors, 'D15 rejects caller-selected fixture temporary paths'


@unit('d14_refuses_a_build_dependency_on_a_storage_crate')
def case_d14_build_storage(m, tmp, checker):
    c = bare_checker(m)
    c.root, c.packages, c.workflows, c.scripts = tmp, {}, {}, {}
    data = {'packages': [{'id': 'build', 'name': 'build'}, {'id': 'store', 'name': 'directories'}],
            'resolve': {'nodes': [
                {'id': 'build', 'deps': [{'pkg': 'store', 'dep_kinds': [{'kind': 'build'}]}]},
                {'id': 'store', 'deps': []}]}}
    original = m.run_cargo
    try:
        m.run_cargo = lambda root, args: json.dumps(data)
        c.D14()
    finally:
        m.run_cargo = original
    assert any('build dependency reaches' in e for e in c.errors), 'D14 accepts a build dependency on storage'


@unit('d14_refuses_live_execution_outside_the_platform_job')
def case_d14_live_execution(m, tmp, checker):
    c = bare_checker(m)
    c.root, c.packages, c.workflows, c.scripts = tmp, {}, {}, {}
    cargo, inventory = m.run_cargo, m.inventory
    try:
        m.run_cargo = lambda root, args: json.dumps({'packages': [], 'resolve': {'nodes': []}})
        m.inventory = lambda *args: [{'command': 'cargo test -p x --features live-platform-keyring',
                                     'job': 'test', 'source': 'ci.yml'}]
        c.D14()
    finally:
        m.run_cargo, m.inventory = cargo, inventory
    assert any('live execution outside acceptance' in e for e in c.errors), 'D14 accepts live execution outside acceptance'


def d15_fixture(m, tmp, source, manifest=None, relative='crates/fx/tests/planted.rs'):
    path = tmp / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source, encoding='utf-8', newline='\n')
    if manifest is not None:
        (path.parent.parent / 'Cargo.toml').write_text(manifest, encoding='utf-8', newline='\n')
    c = bare_checker(m)
    c.root = tmp
    c.D15()
    return c


@unit('d15_refuses_a_live_child_flag_outside_acceptance')
def case_d15_child(m, tmp, checker):
    c = d15_fixture(m, tmp, 'fn test() { child.arg("--test-live-platform-keyring"); }')
    assert any('live child entry outside acceptance' in e for e in c.errors), 'D15 accepts a live child outside acceptance'
    c = d15_fixture(m, tmp, 'fn test() { acceptance_storage::command(executable, home); }')
    assert any('acceptance helper outside acceptance' in e for e in c.errors), 'D15 accepts an ordinary acceptance helper caller'
    c = d15_fixture(m, tmp, 'use crate::acceptance_child_fixture as selected; fn test() { selected::command(executable, home); }')
    assert any('acceptance helper outside acceptance' in e for e in c.errors), 'D15 accepts an ordinary acceptance helper alias'
    for source in [
        '#[path = "../acceptance_storage.rs"] mod selected;',
        '#[cfg_attr(test, path = "../acceptance_storage.rs")] mod selected;',
    ]:
        c = d15_fixture(m, tmp, source)
        assert any('acceptance helper outside acceptance' in e for e in c.errors), 'D15 accepts an ordinary acceptance helper path'
    c = d15_fixture(m, tmp, 'fn test() { let text = "acceptance_storage::command"; let path = "fixtures/acceptance_storage.rs"; }')
    assert not c.errors, 'D15 mistakes quoted helper text for a caller'


@unit('d15_refuses_a_native_constructor_in_a_doc_block')
def case_d15_doc(m, tmp, checker):
    c = d15_fixture(m, tmp, '/// ```no_run\n/// apple_native_keyring_store::Store::new();\n/// ```\npub fn fixture() {}')
    assert any('storage constructor in documentation' in e for e in c.errors), 'D15 accepts a storage constructor in documentation'


@unit('d15_refuses_the_marker_literal_outside_its_owners')
def case_d15_marker(m, tmp, checker):
    c = d15_fixture(m, tmp, 'const MARKER: &str = ".stellar-agent-test-sandbox";')
    assert any('sandbox marker outside its owner' in e for e in c.errors), 'D15 accepts a sandbox marker outside its owner'


@unit('d15_refuses_security_framework')
def case_d15_security_framework(m, tmp, checker):
    c = d15_fixture(m, tmp, 'fn test() { security_framework::passwords::get_generic_password("svc", "acct"); }')
    assert c.errors, 'D15 accepts security_framework'


@unit('d15_refuses_dbus_secret_service')
def case_d15_dbus_secret_service(m, tmp, checker):
    c = d15_fixture(m, tmp, 'fn test() { dbus_secret_service::SecretService::connect(); }')
    assert c.errors, 'D15 accepts dbus_secret_service'


@unit('d15_refuses_a_manifest_storage_rename')
def case_d15_manifest_rename(m, tmp, checker):
    c = d15_fixture(m, tmp, 'fn test() { os_store::Store::new(); }',
                   '[dependencies]\nos_store = { package = "dbus-secret-service-keyring-store", version = "1" }\n')
    assert any('renamed storage dependency' in e for e in c.errors), 'D15 accepts a manifest storage rename'


@unit('d15_refuses_a_workspace_storage_rename')
def case_d15_workspace_rename(m, tmp, checker):
    (tmp / 'Cargo.toml').write_text(
        '[workspace.dependencies]\nos_store = { package = "dbus-secret-service-keyring-store", version = "1" }\n',
        encoding='utf-8', newline='\n')
    c = d15_fixture(m, tmp, 'fn test() { os_store::Store::new(); }',
                   '[dependencies]\nos_store = { workspace = true }\n')
    assert any('Cargo.toml: renamed storage dependency' in e for e in c.errors), 'D15 accepts a workspace storage rename'


@unit('d15_refuses_an_extern_crate_resolver_alias')
def case_d15_extern_alias(m, tmp, checker):
    c = d15_fixture(m, tmp, 'extern crate directories as platform; fn test() { platform::BaseDirs::new(); }')
    assert c.errors, 'D15 accepts an extern crate resolver alias'


@unit('d15_refuses_a_hand_built_platform_wallet_path')
def case_d15_platform_suffix(m, tmp, checker):
    for suffix in ('.local/share/stellar-agent', 'Soneso.stellar-agent'):
        c = d15_fixture(m, tmp, f'fn test() {{ PathBuf::from(var_os("HOME")).join("{suffix}"); }}')
        assert any('platform wallet suffix' in e for e in c.errors), 'D15 accepts a hand built platform wallet path'


@unit('d15_refuses_grouped_credentials')
def case_d15_grouped_credentials(m, tmp, checker):
    c = d15_fixture(m, tmp, 'use windows_sys::Win32::Security::{Credentials::CredReadW};')
    assert any('storage escape' in e for e in c.errors), 'D15 accepts grouped credentials'


@unit('d15_refuses_a_wallet_component')
def case_d15_wallet_component(m, tmp, checker):
    c = d15_fixture(m, tmp,
                   'fn test() { PathBuf::from(var_os("HOME")).join(".local").join("share").join("stellar-agent"); }')
    assert any('platform wallet suffix' in e for e in c.errors), 'D15 accepts a wallet component'


@unit('d15_keeps_fixture_and_lexical_boundaries')
def case_d15_boundaries(m, tmp, checker):
    allowed = '''// directories::BaseDirs::new(); security_framework::passwords
const TEXT: &str = "directories::BaseDirs::new() dbus_secret_service::SecretService";
/// Soneso.stellar-agent and .local/share/stellar-agent are production suffixes.
fn test() { tempfile::tempdir(); TempDir::new(); tempfile::Builder::new(); std::env::temp_dir(); sandbox::MARKER; }
'''
    assert not d15_fixture(m, tmp, allowed).errors, 'D15 rejects fixture paths, comments, strings or marker references'
    for source in ('fn test() { dbus::Connection::new_session(); }',
                   'fn test() { windows_sys::Win32::Security::Credentials::CredReadW(); }',
                   'use directories::ProjectDirs as P;', 'fn test() { UserDirs::new(); }',
                   'extern crate dirs as platform;',
                   'pub use live::init_platform_keyring_store_live as grant;',
                   'use live::*; fn test() { init_platform_keyring_store_live(permit); }'):
        assert d15_fixture(m, tmp, source).errors, f'D15 accepts storage escape: {source}'


@unit('d15_allows_the_home_lookup_only_in_account_home')
def case_d15_account_home(m, tmp, checker):
    observability = 'crates/stellar-agent-core/src/observability/mod.rs'
    lookup = 'fn account_home() -> Option<PathBuf> { directories::BaseDirs::new().map(|d| d.home_dir().to_path_buf()) }\n'
    other = lookup.replace('account_home', 'other')
    assert d15_fixture(m, tmp, lookup + other, relative=observability).errors, \
        'D15 accepts a home lookup beside account_home'
    assert not d15_fixture(m, tmp, lookup, relative=observability).errors, 'D15 rejects account_home'
    assert d15_fixture(m, tmp, lookup).errors, 'D15 accepts account_home in another file'


@unit('d15_platform_target_keeps_shared_and_offline_boundaries')
def case_d15_platform(m, tmp, checker):
    paths = ['crates/stellar-agent-cli/tests/acceptance/platform.rs',
             'crates/stellar-agent-cli/tests/platform_provisioning.rs',
             'crates/stellar-agent-cli/tests/platform_provisioning_testnet_acceptance.rs']
    sources = ['use live::LivePlatformKeyring; fn entry() { init_platform_keyring_store_live(permit); }',
               'use crate::acceptance_storage; fn entry() { acceptance_storage::child_argument(); }',
               '#[path = "../src/acceptance_storage.rs"] mod selected;',
               'fn entry() { child.arg("--test-live-platform-keyring"); }']
    for relative in paths:
        path = tmp / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        for source in sources:
            path.write_text(source, encoding='utf-8', newline='\n')
            c = bare_checker(m)
            c.root = tmp
            c.D15()
            assert bool(c.errors) == (relative != paths[-1]), (relative, source, c.errors)
        path.write_text('// injected operations only\n', encoding='utf-8', newline='\n')


@unit('d15_browser_target_keeps_shared_and_offline_boundaries')
def case_d15_browser(m, tmp, checker):
    paths = ['crates/stellar-agent-cli/tests/acceptance/browser.rs',
             'crates/stellar-agent-cli/tests/acceptance/consent.rs',
             'crates/stellar-agent-cli/tests/browser_origin.rs',
             'crates/stellar-agent-cli/tests/browser_origin_testnet_acceptance.rs']
    sources = ['use live::LivePlatformKeyring; fn entry() { init_platform_keyring_store_live(permit); }',
               'use crate::acceptance_storage; fn entry() { acceptance_storage::child_argument(); }',
               '#[path = "../src/acceptance_storage.rs"] mod selected;',
               'fn entry() { child.arg("--test-live-platform-keyring"); }']
    for relative in paths:
        path = tmp / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        for source in sources:
            path.write_text(source, encoding='utf-8', newline='\n')
            c = bare_checker(m)
            c.root = tmp
            c.D15()
            assert bool(c.errors) == (relative != paths[-1]), (relative, source, c.errors)
        path.write_text('// injected operations only\n', encoding='utf-8', newline='\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mutations', action='store_true')
    parser.add_argument('--case')
    parser.add_argument('--checker', type=pathlib.Path, default=HERE / 'check-feature-discipline.py')
    args = parser.parse_args()
    rules = [f'D{i}' for i in range(1, 14)]
    if args.case and args.case not in (*UNITS, *GRAPHS, *rules, 'units', 'graphs'):
        print(f'FAIL unknown case {args.case}', file=sys.stderr)
        return 2
    m = load(args.checker)
    try:
        with tempfile.TemporaryDirectory() as scratch:
            tmp = pathlib.Path(scratch)
            for name, case in UNITS.items():
                if not args.case or args.case in (name, 'units'):
                    directory = tmp / 'units' / name
                    directory.mkdir(parents=True)
                    case(m, directory, args.checker)
                    print(f'ok {name}')
            if not args.case or args.case == 'graphs' or args.case in GRAPHS:
                graph_cases(m, tmp / 'graphs', None if args.case in (None, 'graphs') else args.case)
            mutants = {}
            for rule in rules:
                if args.case and args.case != rule:
                    continue
                for variant in range(VARIANTS.get(rule, 1)):
                    regression(m, rule, tmp / 'rules', variant)
                    print(f'ok {rule} variant {variant}')
                    if not args.mutations:
                        continue
                    mutation = f'{rule}-mcp-default' if (rule, variant) == ('D1', 7) else rule
                    if mutation not in mutants:
                        source = args.checker.read_text(encoding='utf-8')
                        if mutation == 'D1-mcp-default':
                            needle = '        for package, expected in DEFAULTS.items():\n'
                            replacement = needle + "            if package == 'stellar-agent-mcp':\n                continue\n"
                        else:
                            needle = f'    def {rule}(self):\n'
                            assert source.count(needle) == 1, f'{rule}: rule method is missing'
                            needle += source.split(needle, 1)[1].split('\n', 1)[0] + '\n'
                            replacement = needle + '        return\n'
                        assert source.count(needle) == 1, f'{mutation}: mutation target is missing'
                        path = tmp / f'mutant-{mutation}.py'
                        path.write_text(source.replace(needle, replacement, 1), encoding='utf-8', newline='\n')
                        mutants[mutation] = load(path)
                    try:
                        regression(mutants[mutation], rule, tmp / 'mutants', variant)
                    except AssertionError as error:
                        if 'violating fixture accepted' not in str(error):
                            raise
                        print(f'ok mutation-{mutation} variant {variant}: {error}')
                    else:
                        raise AssertionError(f'{rule}: the regression passed against the disabled rule')
            if args.mutations:
                named_mutations(args.checker, tmp, args.case)
    except (AssertionError, ValueError, OSError) as error:
        print(f'FAIL {error}', file=sys.stderr)
        return 1
    print('feature discipline tests passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
