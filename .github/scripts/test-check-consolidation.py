#!/usr/bin/env python3
"""Fixture regressions for check-consolidation.py.

Each named case builds Rust snippets or a scratch git repository in a
temporary directory and asserts the computed value or the refusal text.
--case runs one case. --mutations then edits a scratch copy of the checker
once per MUTATIONS row, requires the named case to fail with its diagnostic,
restores the copy with md5 equality and requires the case to pass again, so
every case depends on the branch its row breaks.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import ntpath
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest.mock

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent
BASELINE = '0ddf274f0b36d964e19a1ba7e3898157115caa8e'
A, B = 'stellar-agent-a', 'stellar-agent-b'
LIB = 'crates/a/src/lib.rs'
FEATURE = '#[cfg(feature = "mainnet-write")]'
SOURCE = (FEATURE + '\npub fn alpha() {}\n\n'
          '#[cfg(not(feature = "mainnet-write"))]\npub fn alpha() {}\n\n'
          'pub fn beta() {\n    if cfg!(feature = "mainnet-write") {}\n}\n\n'
          + FEATURE + '\npub fn gamma() {}\n\npub fn delta() {}\n\n'
          '#[cfg(test)]\nmod tests {\n    ' + FEATURE + '\n    fn t() {}\n}\n')
DOCTEST = ('#![cfg_attr(not(feature = "mainnet-write"), '
           'doc = "```compile_fail\\nuse stellar_agent_a::gamma;\\n```")]\n')
CLASSES = ('positive', 'negative', 'mixed', 'cfg_attr', 'cfg_macro', 'required_features', 'doctest')
UNITS = {}


def unit(name):
    def register(function):
        UNITS[name] = function
        return function
    return register


def load(path):
    spec = importlib.util.spec_from_file_location('consolidation', path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    module.ORIGINAL_LITERALS = dict(module.BASELINE_LITERALS)
    return module


@contextlib.contextmanager
def inside(path):
    old = os.getcwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(old)


def q(value):
    return json.dumps(value)


def toml_value(value):
    """A TOML value: a table inline, everything else as JSON, which TOML reads alike."""
    if isinstance(value, dict):
        return '{' + ', '.join(f'{key} = {toml_value(item)}' for key, item in value.items()) + '}'
    return q(value)


def sites_of(m, text):
    return [(s['cls'], s['tail']) for s in m.analyse(text)['sites']]


class Fixture:
    """A scratch workspace: the baseline commit, then the inventory commit."""

    def __init__(self, m, tmp, source=SOURCE, literals=None):
        self.m, self.root = m, tmp / 'repo'
        m.BASELINE_LITERALS = literals or {}
        self.root.mkdir()
        self.git('init', '-q', '-b', 'next')
        self.write({'Cargo.toml': '[workspace]\nmembers = ["crates/a", "crates/b"]\n',
                    'crates/a/Cargo.toml': f'[package]\nname = "{A}"\nversion = "0.0.0"\n',
                    'crates/b/Cargo.toml': f'[package]\nname = "{B}"\nversion = "0.0.0"\n',
                    LIB: source, 'crates/b/src/lib.rs': 'pub fn other() {}\n'})
        self.baseline = self.commit()
        self.landed, self.tables = ['g'], {}
        self.changes = [('g', []), ('h', ['g']), ('k', []), ('adapter-removal-donor-closure', ['g'])]
        self.init = self.commit(data=True)

    def git(self, *args):
        return subprocess.run(['git', '-c', 'user.name=t', '-c', 'user.email=t@example.invalid',
                               '-c', 'commit.gpgsign=false', *args], cwd=self.root, check=True,
                              capture_output=True, text=True, encoding='utf-8').stdout.strip()

    def write(self, files):
        for path, text in files.items():
            target = self.root / path
            if text is None:
                target.unlink()
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(text, encoding='utf-8', newline='\n')

    def counts(self):
        with inside(self.root):
            tree = self.m.Tree()
            sites, members = tree.sites()[0], tree.members()
        # A departed member keeps its zero row, as the inventory records it.
        counts = {crate: dict.fromkeys(CLASSES + ('unassigned',), 0) for crate in sorted({A, B} | members.keys())}
        kept = {row['identity'] for row in self.tables.get('retained', [])}
        kept |= {row['to'] for row in self.tables.get('moved', [])}
        for site in sites:
            counts[site['crate']][site['cls']] += 1
            if not site['test'] and site['cls'] != 'doctest' and site['identity'] not in kept:
                counts[site['crate']]['unassigned'] += 1
        return counts

    def data(self, counts=None, manifest=None, changes=None, multiline=False):
        changes = changes or self.changes
        def row(key, depends, removed=None):
            declared = '' if removed is None else ', doctests_removed = {' + ', '.join(
                f'{q(member)} = {q(count)}' for member, count in removed.items()) + '}'
            return '  {' + f'key = {q(key)}, depends = {q(depends)}, change = "c"{declared}' + '}'
        rows = ',\n'.join(row(*change) for change in changes)
        forms = ''.join(f'\n[[{table}]]\n' + ''.join(f'{k} = {toml_value(v)}\n' for k, v in form.items())
                        for table in ('module_form', 'donor', 'scanner') for form in self.tables.get(table, []))
        landed = ('[\n' + ''.join(f'  {q(key)},\n' for key in sorted(self.landed)) + ']'
                  if multiline else q(self.landed))
        donors = manifest or (f'schema = 1\nbaseline = {q(self.baseline)}\nlanded = {landed}\n'
                              f'change = [\n{rows}\n]\n{forms}')
        # The manifest goes first: its module_form rows decide the classes that the counts measure.
        self.write({'.github/scripts/consolidation-donors.toml': donors})
        counts = counts or self.counts()
        gates = ['schema = 1', 'feature = "mainnet-write"', 'crate = [']
        gates += ['  {name = ' + q(c) + ', ' + ', '.join(f'{k} = {v}' for k, v in row.items()) + '},'
                  for c, row in counts.items()]
        gates.append(']')
        for table in ('owner', 'retained', 'ungated', 'moved'):
            rows = ['{' + ', '.join(f'{k} = {q(v)}' for k, v in row.items()) + '}' for row in self.tables.get(table, [])]
            gates.append(f'{table} = [' + ', '.join(rows) + ']')
        self.write({'.github/scripts/feature-gates.toml': '\n'.join(gates) + '\n'})

    def commit(self, files=None, data=False, **options):
        self.write(files or {})
        if data:
            self.data(**options)
        self.git('add', '-A')
        self.git('commit', '-q', '--allow-empty', '-m', 'c')
        return self.git('rev-parse', 'HEAD')

    def change(self, files=None, landed=(), **tables):
        """Commits files, appends table rows and landed keys, and records measured counts."""
        self.landed = self.landed + list(landed)
        for table, rows in tables.items():
            self.tables[table] = self.tables.get(table, []) + rows
        return self.commit(files, data=True)

    def tree_errors(self):
        errors = []
        with inside(self.root):
            try:
                self.m.check_tree(self.m.Tree(), errors)
            except ValueError as error:
                errors.append(f'error: {error}')
        return errors

    def pair_errors(self, parent=None, child='HEAD'):
        errors = []
        with inside(self.root):
            try:
                self.m.check_pair(self.m.Tree(parent or self.init), self.m.Tree(child), errors)
            except ValueError as error:
                errors.append(f'error: {error}')
        return errors

    def main(self, *argv, **env):
        """Runs main of the checker under test, with env added to the environment."""
        runner = ('import importlib.util, json, sys\n'
                  'spec = importlib.util.spec_from_file_location("consolidation", sys.argv[1])\n'
                  'm = importlib.util.module_from_spec(spec)\n'
                  'exec(compile(open(sys.argv[1], "rb").read(), sys.argv[1], "exec"), m.__dict__)\n'
                  'm.BASELINE_LITERALS = json.loads(sys.argv[2])\n'
                  'sys.exit(m.main(sys.argv[2:]))\n')
        result = subprocess.run([sys.executable, '-c', runner, self.m.__file__, json.dumps(self.m.BASELINE_LITERALS),
                                 *argv], cwd=self.root, text=True, encoding='utf-8', capture_output=True,
                                env={**os.environ, 'PYTHONIOENCODING': 'utf-8', **env})
        return result.returncode, result.stderr


def expect(errors, text, case):
    assert any(text in error for error in errors), f'{case}: no error {text!r} in {errors}'


def clean(errors, case):
    assert not errors, f'{case}: refused: {errors}'


def ungate(source, name):
    return source.replace(FEATURE + f'\npub fn {name}()', f'pub fn {name}()')


def ungated(name):
    return [{'crate': A, 'identity': f'{A}:src/lib::fn {name}', 'change': 'g'}]


@unit('polarity-positive')
def case_polarity_positive(m, tmp):
    for predicate in ('feature = "mainnet-write"', 'all(test, feature = "mainnet-write")',
                      'all(feature = "mainnet-write", any(test, feature = "test-helpers"))'):
        found = sites_of(m, f'#[cfg({predicate})]\nfn x() {{}}\n')
        assert found == [('positive', 'fn x')], f'polarity-positive: {predicate}: {found}'


@unit('polarity-negative')
def case_polarity_negative(m, tmp):
    for predicate in ('not(feature = "mainnet-write")', 'all(not(feature = "mainnet-write"), test)'):
        found = sites_of(m, f'#[cfg({predicate})]\nfn x() {{}}\n')
        assert found == [('negative', 'fn x')], f'polarity-negative: {predicate}: {found}'


@unit('polarity-mixed')
def case_polarity_mixed(m, tmp):
    found = sites_of(m, '#[cfg(any(test, feature = "mainnet-write"))]\nfn x() {}\n')
    assert found == [('mixed', 'fn x')], f'polarity-mixed: {found}'


@unit('polarity-multiline')
def case_polarity_multiline(m, tmp):
    one = m.analyse('#[cfg(all(not(feature = "mainnet-write"), test))]\nfn x() {}\n')['sites'][0]
    many = m.analyse('#[cfg(all(\n    not(feature = "mainnet-write"),\n    test,\n))]\nfn x() {}\n')['sites'][0]
    assert (many['cls'], many['line'], many['end']) == (one['cls'], 1, 4), f'polarity-multiline: {one} {many}'


@unit('classes')
def case_classes(m, tmp):
    text = ('#![cfg(feature = "mainnet-write")]\n'
            '#![cfg_attr(not(feature = "mainnet-write"), doc = "```compile_fail\\nuse c::d::Sym;\\n```")]\n'
            '#![cfg_attr(not(feature = "mainnet-write"), doc = "plain text")]\n'
            '// #[cfg(feature = "mainnet-write")]\n'
            'const NOTE: &str = "#[cfg(feature = \\"mainnet-write\\")] needs mainnet-write";\n'
            '#[cfg_attr(feature = "mainnet-write", inline)]\nfn x() { let _ = cfg!(feature = "mainnet-write"); }\n')
    result = m.analyse(text)
    found = [s['cls'] for s in result['sites']]
    assert found == ['positive', 'doctest', 'cfg_attr', 'cfg_attr', 'cfg_macro'], f'classes: {found}'
    assert result['free'] == [], f'classes: comment or string counted: {result["free"]}'


@unit('unrecognized')
def case_unrecognized(m, tmp):
    for text in ('fn x() { let _ = option_env!("CARGO_FEATURE_MAINNET_WRITE"); }\n',
                 '#[cfg_attr(test, cfg(feature = "mainnet-write"))]\nfn x() {}\n'):
        free = m.analyse(text)['free']
        assert len(free) == 1 and free[0][0] == 1, f'unrecognized: accepted {text!r}: {free}'
    fixture = Fixture(m, tmp)
    fixture.commit({'crates/b/src/lib.rs': 'pub fn other() { let _ = env!("CARGO_FEATURE_MAINNET_WRITE"); }\n'})
    expect(fixture.tree_errors(), "crates/b/src/lib.rs:1: unrecognized gate 'CARGO_FEATURE_MAINNET_WRITE'", 'unrecognized')


@unit('identities')
def case_identities(m, tmp):
    text = ('#![cfg(not(feature = "mainnet-write"))]\n'
            'pub struct S {\n    #[cfg(feature = "mainnet-write")]\n    pub field: u8,\n}\n'
            'enum E {\n    #[cfg(feature = "mainnet-write")]\n    Variant(u8),\n}\n'
            'impl<T: Clone> Trait for S<T> where T: Copy {\n    #[cfg(feature = "mainnet-write")]\n    fn method(&self) {}\n}\n'
            '#[cfg(feature = "mainnet-write")]\nuse a::{b, c};\n'
            'fn body(\n    #[cfg_attr(feature = "mainnet-write", expect(unused))] arg: u8,\n) {\n'
            '    #[cfg(feature = "mainnet-write")]\n    let x = [0u8; 2];\n    let y = \'{\';\n}\n'
            'mod inner {\n    #[cfg(feature = "mainnet-write")]\n    macro_rules! m { () => {} }\n}\n')
    found = [s['tail'] for s in m.analyse(text)['sites']]
    assert found == ['mod self', 'struct S::field field', 'enum E::variant Variant', 'impl Trait for S<T>::fn method',
                     'use a::{b, c}', 'fn body', 'fn body', 'mod inner::macro m'], f'identities: {found}'


@unit('test-sites')
def case_test_sites(m, tmp):
    source = (SOURCE + '#[cfg(test)]\nmod declared;\n#[cfg(test)]\n#[path = "elsewhere.rs"]\nmod renamed;\n'
              '#[cfg(test)]\nmod included {\n    include!("included.rs");\n}\n'
              '#[cfg(any(test, feature = "test-helpers"))]\nmod helpers;\n')
    fixture = Fixture(m, tmp, source)
    gate = FEATURE + '\npub fn g() {}\n'
    fixture.commit({'crates/a/src/declared.rs': gate, 'crates/a/src/elsewhere.rs': gate,
                    'crates/a/src/included.rs': gate, 'crates/a/src/helpers.rs': gate,
                    'crates/a/tests/suite.rs': gate})
    with inside(fixture.root):
        found = {(s['path'].split('crates/a/')[1], s['line']): s['test'] for s in m.Tree().sites()[0]}
    assert found == {('src/lib.rs', 1): False, ('src/lib.rs', 4): False, ('src/lib.rs', 8): False,
                     ('src/lib.rs', 11): False, ('src/lib.rs', 18): True, ('src/declared.rs', 1): True,
                     ('src/elsewhere.rs', 1): True, ('src/included.rs', 1): True,
                     ('src/helpers.rs', 1): False, ('tests/suite.rs', 1): True}, f'test-sites: {found}'


@unit('windows-path-routes')
def case_windows_path_routes(m, tmp):
    win_rel = str(pathlib.PureWindowsPath('sub', 'win.rs'))
    win_manifest = str(pathlib.PureWindowsPath('tests', 'sub', 'custom.rs'))
    source = (SOURCE + '#[cfg(test)]\n#[path = "elsewhere.rs"]\nmod renamed;\n'
              f'#[cfg(test)]\n#[path = {q(win_rel)}]\nmod win_mod;\n'
              '#[cfg(test)]\nmod included {\n    include!("included.rs");\n}\n')
    fixture = Fixture(m, tmp, source)
    gate = FEATURE + '\npub fn g() {}\n'
    fixture.commit({
        'crates/a/Cargo.toml': (f'[package]\nname = "{A}"\nversion = "0.0.0"\n'
                                f'[[test]]\nname = "custom"\npath = {q(win_manifest)}\n'),
        'crates/a/tests/sub/custom.rs': gate,
        'crates/a/src/elsewhere.rs': gate,
        'crates/a/src/sub/win.rs': gate,
        'crates/a/src/included.rs': gate,
    })
    with inside(fixture.root):
        tree = m.Tree()
        original = m.os.path
        m.os.path = ntpath
        try:
            test_files = tree.routes()[0]
        finally:
            m.os.path = original
        found = {(s['path'].split('crates/a/')[1], s['line']): s['test']
                 for s in tree.sites()[0] if s['path'] != LIB}
    expected = {'crates/a/tests/sub/custom.rs', 'crates/a/src/elsewhere.rs',
                'crates/a/src/sub/win.rs', 'crates/a/src/included.rs'}
    assert test_files == expected, f'windows-path-routes: {test_files}'
    assert found == {('tests/sub/custom.rs', 1): True, ('src/elsewhere.rs', 1): True,
                     ('src/sub/win.rs', 1): True, ('src/included.rs', 1): True}, f'windows-path-routes: {found}'


@unit('required-features')
def case_required_features(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.commit({'crates/b/Cargo.toml': f'[package]\nname = "{B}"\nversion = "0.0.0"\n'
                    '[[test]]\nname = "live"\nrequired-features = ["mainnet-write", "test-helpers"]\n'})
    assert fixture.counts()[B]['required_features'] == 1, f'required-features: {fixture.counts()[B]}'
    expect(fixture.tree_errors(), f'crate {B}: recorded', 'required-features')


@unit('accept-inventory')
def case_accept_inventory(m, tmp):
    fixture = Fixture(m, tmp)
    counts = fixture.counts()
    assert counts[A] == {'positive': 3, 'negative': 1, 'mixed': 0, 'cfg_attr': 0, 'cfg_macro': 1,
                         'required_features': 0, 'doctest': 0, 'unassigned': 4}, f'accept-inventory: {counts[A]}'
    clean(fixture.tree_errors(), 'accept-inventory')
    clean(fixture.pair_errors(fixture.baseline, fixture.init), 'accept-inventory')


@unit('r1-off-by-one')
def case_r1(m, tmp):
    fixture = Fixture(m, tmp)
    for delta in (1, -1):
        counts = fixture.counts()
        counts[A]['positive'] += delta
        fixture.data(counts=counts)
        expect(fixture.tree_errors(), f'crate {A}: recorded', f'r1-off-by-one {delta}')


@unit('literal-counts')
def case_literal_counts(m, tmp):
    fixture = Fixture(m, tmp, literals={A: 3})
    clean(fixture.tree_errors(), 'literal-counts')
    m.BASELINE_LITERALS = {A: 2}
    expect(fixture.tree_errors(), "baseline literal counts {'stellar-agent-a': 3} differ", 'literal-counts')


@unit('baseline-literal-counts')
def case_baseline_literal_counts(m, tmp):
    with inside(ROOT):
        if subprocess.run(['git', 'cat-file', '-e', BASELINE + '^{commit}'], capture_output=True).returncode:
            raise AssertionError(f'baseline-literal-counts: the baseline commit {BASELINE} is missing')
        sites = m.Tree(BASELINE).sites()[0]
    literal = {crate: sum(1 for s in sites if s['crate'] == crate and s['literal'] and '/src/' in s['path'])
               for crate in m.ORIGINAL_LITERALS}
    assert literal == m.ORIGINAL_LITERALS == {
        'stellar-agent-network': 196, 'stellar-agent-x402': 42, 'stellar-agent-x402-identity': 21,
        'stellar-agent-sep10': 10, 'stellar-agent-sep43': 6, 'stellar-agent-mcp': 73}, f'baseline-literal-counts: {literal}'


@unit('baseline-missing')
def case_baseline_missing(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.baseline = '1' * 40
    fixture.data()
    expect(fixture.tree_errors(), f'baseline commit {"1" * 40} is missing', 'baseline-missing')


@unit('r2-added-positive')
def case_r2_added(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.change({LIB: SOURCE.replace('pub fn delta', FEATURE + '\npub fn delta')})
    expect(fixture.pair_errors(), f'R2: {A} positive rose from 3 to 4', 'r2-added-positive')


@unit('r2-removed-accept')
def case_r2_removed(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.change({LIB: ungate(SOURCE, 'gamma')}, ungated=ungated('gamma'))
    assert fixture.counts()[A]['positive'] == 2, f'r2-removed-accept: {fixture.counts()[A]}'
    clean(fixture.pair_errors(), 'r2-removed-accept')


@unit('r2-mixed')
def case_r2_mixed(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.change({LIB: SOURCE.replace(FEATURE + '\npub fn gamma', '#[cfg(any(test, feature = "mainnet-write"))]\npub fn gamma')})
    expect(fixture.pair_errors(), f'R2: {A} mixed rose from 0 to 1', 'r2-mixed')


@unit('r3-missing-ungated')
def case_r3_missing(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.change({LIB: ungate(SOURCE, 'gamma')})
    expect(fixture.pair_errors(), f'R3: {A}:src/lib::fn gamma lost its gates without an ungated row', 'r3-missing-ungated')


@unit('r3-ungated-shrunk')
def case_r3_shrunk(m, tmp):
    fixture = Fixture(m, tmp)
    first = fixture.change({LIB: ungate(SOURCE, 'gamma')}, ungated=ungated('gamma'))
    fixture.tables['ungated'] = []
    fixture.change()
    expect(fixture.pair_errors(first), 'pair: ungated is not append-only', 'r3-ungated-shrunk')


@unit('r3-moved-accept')
def case_r3_moved(m, tmp):
    fixture = Fixture(m, tmp)
    moved = [{'crate': A, 'from': f'{A}:src/lib::fn gamma', 'to': f'{A}:src/moved::fn gamma', 'change': 'g'}]
    first = fixture.change({LIB: SOURCE.replace(FEATURE + '\npub fn gamma() {}\n', 'mod moved;\n'),
                            'crates/a/src/moved.rs': FEATURE + '\npub fn gamma() {}\n'}, moved=moved)
    clean(fixture.pair_errors(), 'r3-moved-accept')
    clean(fixture.tree_errors(), 'r3-moved-accept covered')
    again = [{**moved[0], 'from': moved[0]['to'], 'to': f'{A}:src/again::fn gamma'}]
    fixture.change({LIB: SOURCE.replace(FEATURE + '\npub fn gamma() {}\n', 'mod again;\n'), 'crates/a/src/moved.rs': None,
                    'crates/a/src/again.rs': FEATURE + '\npub fn gamma() {}\n'}, moved=again)
    clean(fixture.pair_errors(first), 'r3-moved-accept second')
    clean(fixture.pair_errors(), 'r3-moved-accept both')
    fixture.tables['moved'].reverse()
    fixture.change()
    expect(fixture.pair_errors(), f'R3: moved {A}:src/moved::fn gamma was not gated', 'r3-moved-accept reversed')


@unit('moved-delivery')
def case_moved_delivery(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.change(retained=[{'identity': f'{A}:src/lib::fn gamma', 'change': 'g', 'crate': A, 'reason': 'fixture'}])
    parent = fixture.git('rev-parse', 'HEAD')
    moved = {'crate': A, 'from': f'{A}:src/lib::fn gamma',
             'to': f'{A}:src/moved::fn gamma', 'change': 'h'}
    fixture.change({LIB: SOURCE.replace(FEATURE + '\npub fn gamma() {}\n', 'mod moved;\n'),
                    'crates/a/src/moved.rs': FEATURE + '\npub fn gamma() {}\n'},
                   landed=['h'], moved=[moved])
    clean(fixture.pair_errors(parent), 'moved-delivery')
    clean(fixture.tree_errors(), 'moved-delivery covered')
    fixture.tables['moved'] = [{**moved, 'to': f'{B}:src/lib::fn other'}]
    fixture.commit(data=True)
    expect(fixture.pair_errors(parent), 'crosses crates', 'moved-delivery invalid')
    fixture.tables['moved'] = [moved]
    fixture.change({LIB: SOURCE.replace(FEATURE + '\npub fn gamma() {}\n', 'mod moved;\n')
                    + FEATURE + '\npub fn extra() {}\n'})
    expect(fixture.pair_errors(parent), 'unassigned rose', 'moved-delivery unassigned')


@unit('r3-moved-ungated-from')
def case_r3_moved_from(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.change(moved=[{'crate': A, 'from': f'{A}:src/lib::fn delta', 'to': f'{A}:src/lib::fn delta', 'change': 'g'}])
    expect(fixture.pair_errors(), f'R3: moved {A}:src/lib::fn delta was not gated', 'r3-moved-ungated-from')


@unit('r3-moved-cross-crate')
def case_r3_cross(m, tmp):
    fixture = Fixture(m, tmp)
    moved = [{'crate': A, 'from': f'{A}:src/lib::fn gamma', 'to': f'{B}:src/lib::fn gamma', 'change': 'g'}]
    fixture.change({LIB: ungate(SOURCE, 'gamma'),
                    'crates/b/src/lib.rs': 'pub fn other() {}\n' + FEATURE + '\npub fn gamma() {}\n'}, moved=moved)
    expect(fixture.pair_errors(), 'crosses crates', 'r3-moved-cross-crate')


def regate(m, tmp, case, replacement):
    """Ungates gamma, then gates it again while alpha loses its positive gate."""
    fixture = Fixture(m, tmp)
    first = fixture.change({LIB: ungate(SOURCE, 'gamma')}, ungated=ungated('gamma'))
    source = ungate(ungate(SOURCE, 'gamma'), 'alpha').replace('pub fn gamma() {}', replacement)
    fixture.change({LIB: source})
    errors = fixture.pair_errors(first)
    expect(errors, f'gate on ungated identity {A}:src/lib::fn gamma', case)
    return errors


@unit('regate-offset')
def case_regate_offset(m, tmp):
    errors = regate(m, tmp, 'regate-offset', FEATURE + '\npub fn gamma() {}')
    assert not any(error.startswith('R2') for error in errors), f'regate-offset: count changed: {errors}'


@unit('regate-forms')
def case_regate_forms(m, tmp):
    for index, replacement in enumerate(('#[cfg_attr(feature = "mainnet-write", inline)]\npub fn gamma() {}',
                                         '#[cfg(not(feature = "mainnet-write"))]\npub fn gamma() {}',
                                         'pub fn gamma() { let _ = cfg!(feature = "mainnet-write"); }')):
        directory = tmp / str(index)
        directory.mkdir()
        regate(m, directory, f'regate-forms {index}', replacement)


@unit('r5-new-identity')
def case_r5_new(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.change({LIB: ungate(SOURCE, 'gamma').replace('pub fn delta', FEATURE + '\npub fn delta')},
                   ungated=ungated('gamma'))
    errors = fixture.pair_errors()
    expect(errors, f'R5: {A}:src/lib::fn delta is newly gated without a retained row of None', 'r5-new-identity')
    assert not any(error.startswith('R2') for error in errors), f'r5-new-identity: {errors}'


@unit('r5-retained-accept')
def case_r5_accept(m, tmp):
    fixture = Fixture(m, tmp)
    retained = [{'crate': A, 'identity': f'{A}:src/lib::fn delta', 'change': 'h', 'reason': 'r'}]
    fixture.change({LIB: ungate(SOURCE, 'gamma').replace('pub fn delta', FEATURE + '\npub fn delta')},
                   landed=['h'], ungated=ungated('gamma'), retained=retained)
    clean(fixture.pair_errors(), 'r5-retained-accept')


@unit('r5-retained-other-change')
def case_r5_other(m, tmp):
    fixture = Fixture(m, tmp)
    retained = [{'crate': A, 'identity': f'{A}:src/lib::fn delta', 'change': 'k', 'reason': 'r'}]
    fixture.change({LIB: ungate(SOURCE, 'gamma').replace('pub fn delta', FEATURE + '\npub fn delta')},
                   landed=['h'], ungated=ungated('gamma'), retained=retained)
    expect(fixture.pair_errors(), 'is newly gated without a retained row of h', 'r5-retained-other-change')


def owned(fixture, span, change='h', unassigned=None):
    fixture.tables['owner'] = [{'change': change, 'spans': [f'{LIB}:{span}'], 'treatment': 'migrate'}]
    counts = fixture.counts()
    if unassigned is not None:
        counts[A]['unassigned'] = unassigned
    fixture.data(counts=counts)


@unit('owner-span-no-site')
def case_owner_no_site(m, tmp):
    fixture = Fixture(m, tmp)
    owned(fixture, 13, unassigned=4)
    expect(fixture.tree_errors(), f'span {LIB}:13-13 covers no baseline gate site', 'owner-span-no-site')


@unit('owner-unassigned')
def case_owner_unassigned(m, tmp):
    fixture = Fixture(m, tmp)
    owned(fixture, 11, unassigned=3)
    clean(fixture.tree_errors(), 'owner-unassigned')
    owned(fixture, 11, unassigned=4)
    expect(fixture.tree_errors(), f'crate {A}: recorded', 'owner-unassigned')


@unit('owner-migrate-remaining')
def case_owner_migrate(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.landed = ['g', 'h']
    owned(fixture, 11, unassigned=3)
    expect(fixture.tree_errors(), f'migrated identity {A}:src/lib::fn gamma keeps a gate', 'owner-migrate-remaining')


@unit('unassigned-rose')
def case_unassigned_rose(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.change({LIB: SOURCE.replace('pub fn alpha() {}\n\n#', 'pub fn alpha() { let _ = cfg!(feature = "mainnet-write"); }\n\n#', 1)})
    expect(fixture.pair_errors(), f'pair: {A} unassigned rose to 5', 'unassigned-rose')


@unit('manifest-tree')
def case_manifest_tree(m, tmp):
    fixture = Fixture(m, tmp)
    head = f'schema = 1\nbaseline = {q(fixture.baseline)}\n'
    row = '{key = "g", depends = [], change = "c"}'
    for manifest, text in ((head + f'landed = ["g"]\nextra = 1\nchange = [{row}]\n', 'unknown key extra'),
                           (head + f'change = [{row}]\n', 'missing key landed'),
                           (head + f'landed = "g"\nchange = [{row}]\n', 'landed has the wrong type'),
                           (head + f'landed = ["g"]\nchange = [{row}, {row}]\n', 'duplicate change key g'),
                           (head + f'landed = ["g", "z"]\nchange = [{row}]\n', 'unknown landed key z'),
                           (head + f'landed = ["g", "g"]\nchange = [{row}]\n', 'duplicate landed key g'),
                           (head + 'landed = [\n', 'consolidation-donors.toml: '),
                           (head.replace('schema = 1', 'schema = 2') + f'landed = ["g"]\nchange = [{row}]\n',
                            'schema must be 1'),
                           (head + 'landed = ["g"]\nchange = [{key = "g", depends = ["z"], change = "c"}]\n',
                            'change g: unknown depends key z'),
                           (head + 'landed = ["h", "g"]\nchange = ['
                            '{key = "h", depends = ["z", "k"], change = "c"},'
                            '{key = "g", depends = ["z", "k"], change = "c"},'
                            '{key = "z", depends = [], change = "c"},'
                            '{key = "k", depends = [], change = "c"}]\n',
                            [f'{m.DONORS}: landed {key} depends on unlanded {dep}'
                             for key in ('g', 'h') for dep in ('k', 'z')])):
        fixture.data(manifest=manifest)
        errors = fixture.tree_errors()
        if isinstance(text, list):
            assert errors == text, f'manifest-tree landed dependencies: {errors}'
        elif text == 'change g: unknown depends key z':
            assert errors == [f'{m.DONORS}: {text}'], f'manifest-tree {text}: {errors}'
        else:
            expect(errors, text, f'manifest-tree {text}')
    fixture.landed = []
    fixture.data(changes=[('g', ['h']), ('h', [])])
    clean(fixture.tree_errors(), 'manifest-tree unlanded dependencies')
    fixture.write({'.github/scripts/feature-gates.toml': None})
    expect(fixture.tree_errors(), 'feature-gates.toml: missing', 'manifest-tree missing')


@unit('landed-multiline')
def case_landed_multiline(m, tmp):
    verdicts = []
    for multiline in (False, True):
        directory = tmp / str(multiline)
        directory.mkdir()
        fixture = Fixture(m, directory)
        fixture.landed = ['h', 'g']
        base = fixture.commit(data=True)
        fixture.git('checkout', '-q', '-b', 'topic')
        fixture.data(multiline=multiline)
        for mode in (('tree',), ('base', base)):
            code, output = fixture.main(*mode)
            assert (code, output) == (0, ''), f'landed-multiline {mode}: {output}'
        # A reverted removal must not make a format-only PR walk the topic history.
        fixture.landed = ['g']
        fixture.commit(data=True)
        code, output = fixture.main('base', base)
        assert code == 1 and 'pair: landed lost h' in output, f'landed-multiline intermediate: {output}'
        fixture.landed = ['h', 'g']
        head = fixture.commit(data=True, multiline=multiline)
        fixture.git('checkout', '-q', 'next')
        fixture.git('merge', '-q', '--no-ff', '-m', 'merge', 'topic')
        verdicts.append(fixture.main('event', EVENT_NAME='pull_request', BASE_REF='next',
                                    BASE_SHA=base, HEAD_SHA=head))
    assert verdicts == [(0, ''), (0, '')], f'landed-multiline pull request: {verdicts}'


@unit('landed-multiline-addition')
def case_landed_multiline_addition(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.landed = ['g', 'k']
    base = fixture.commit(data=True, multiline=True)
    fixture.git('checkout', '-q', '-b', 'topic')
    fixture.landed = ['g', 'h', 'k']
    # R5 requires h to be recognized as added, even though it is not a suffix.
    fixture.write({LIB: ungate(SOURCE, 'gamma').replace('pub fn delta', FEATURE + '\npub fn delta')})
    fixture.tables['ungated'] = ungated('gamma')
    fixture.tables['retained'] = [dict(crate=A, identity=f'{A}:src/lib::fn delta', change='h', reason='r')]
    fixture.data(multiline=True)
    for mode in (('tree',), ('base', base)):
        code, output = fixture.main(*mode)
        assert (code, output) == (0, ''), f'landed-multiline-addition {mode}: {output}'
    head = fixture.commit()
    code, output = fixture.main('base', base)
    assert (code, output) == (0, ''), f'landed-multiline-addition committed base: {output}'
    code, output = fixture.main('event', EVENT_NAME='push', REF='refs/heads/next', FORCED='false',
                                BEFORE_SHA=base, AFTER_SHA=head)
    assert (code, output) == (0, ''), f'landed-multiline-addition push: {output}'
    fixture.git('checkout', '-q', 'next')
    fixture.git('merge', '-q', '--no-ff', '-m', 'merge', 'topic')
    code, output = fixture.main('event', EVENT_NAME='pull_request', BASE_REF='next', BASE_SHA=base, HEAD_SHA=head)
    assert (code, output) == (0, ''), f'landed-multiline-addition pull request: {output}'


def landed_multiline_removal(m, tmp, mode):
    fixture = Fixture(m, tmp)
    fixture.landed = ['k', 'h', 'g']
    base = fixture.commit(data=True)
    fixture.git('checkout', '-q', '-b', 'topic')
    fixture.landed = ['g', 'k']
    head = fixture.commit(data=True, multiline=True)
    if mode == 'base':
        code, output = fixture.main('base', base)
    elif mode == 'push':
        code, output = fixture.main('event', EVENT_NAME='push', REF='refs/heads/next', FORCED='false',
                                    BEFORE_SHA=base, AFTER_SHA=head)
    else:
        fixture.git('checkout', '-q', 'next')
        fixture.git('merge', '-q', '--no-ff', '-m', 'merge', 'topic')
        code, output = fixture.main('event', EVENT_NAME='pull_request', BASE_REF='next', BASE_SHA=base, HEAD_SHA=head)
    assert code == 1 and 'pair: landed lost h' in output, f'landed-multiline-removal-{mode}: {output}'


@unit('landed-multiline-removal-base')
def case_landed_multiline_removal_base(m, tmp):
    landed_multiline_removal(m, tmp, 'base')


@unit('landed-multiline-removal-push')
def case_landed_multiline_removal_push(m, tmp):
    landed_multiline_removal(m, tmp, 'push')


@unit('landed-multiline-removal-pull-request')
def case_landed_multiline_removal_pull_request(m, tmp):
    landed_multiline_removal(m, tmp, 'pull-request')


@unit('manifest-pair')
def case_manifest_pair(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.landed = []
    fixture.commit(data=True)
    expect(fixture.pair_errors(), 'pair: landed lost g', 'manifest-pair landed')
    fixture.landed = ['g']
    fixture.commit(data=True, changes=[('g', []), ('h', ['g'])])
    expect(fixture.pair_errors(), 'pair: change row k removed', 'manifest-pair change')
    fixture.baseline = fixture.init
    fixture.commit(data=True)
    expect(fixture.pair_errors(), 'pair: schema or baseline changed', 'manifest-pair baseline')


@unit('base-pairs')
def case_base_pairs(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.git('branch', 'start')
    fixture.change({LIB: ungate(SOURCE, 'gamma')}, ungated=ungated('gamma'))
    code, output = fixture.main('base', 'start')
    assert code == 0, f'base-pairs: clean pair refused: {output}'
    fixture.change({LIB: ungate(SOURCE, 'gamma').replace('pub fn delta', FEATURE + '\npub fn delta')})
    code, output = fixture.main('base', 'start')
    assert code == 1 and 'R2: stellar-agent-a positive rose from 2 to 3' in output, f'base-pairs: {output}'


@unit('base-dirty')
def case_base_dirty(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.write({LIB: SOURCE.replace('pub fn delta', FEATURE + '\npub fn delta')})
    fixture.data()
    code, output = fixture.main('base', 'HEAD')
    assert code == 1 and 'pair HEAD -> working tree:' in output and 'R2:' in output, f'base-dirty: {output}'


@unit('event-push')
def case_event_push(m, tmp):
    fixture = Fixture(m, tmp)
    before = fixture.git('rev-parse', 'HEAD')
    fixture.change({LIB: SOURCE.replace('pub fn delta', FEATURE + '\npub fn delta')})
    fixture.change({'crates/b/src/lib.rs': 'pub fn other() {}\npub fn more() {}\n'})
    env = {'EVENT_NAME': 'push', 'REF': 'refs/heads/next', 'FORCED': 'false', 'BEFORE_SHA': before,
           'AFTER_SHA': fixture.git('rev-parse', 'HEAD')}
    code, output = fixture.main('event', **env)
    assert code == 1 and 'R2: stellar-agent-a positive rose from 3 to 4' in output, f'event-push: {output}'
    code, output = fixture.main('event', **{**env, 'FORCED': 'true'})
    assert code == 0, f'event-push: a forced push checked pairs: {output}'


@unit('event-stack')
def case_event_stack(m, tmp):
    fixture = Fixture(m, tmp)
    base = fixture.git('rev-parse', 'HEAD')
    fixture.git('checkout', '-q', '-b', 'stack')
    fixture.change({LIB: SOURCE.replace('pub fn delta', FEATURE + '\npub fn delta')}, landed=['h'])
    head = fixture.change({LIB: SOURCE}, landed=['k'])
    fixture.git('checkout', '-q', 'next')
    fixture.git('merge', '-q', '--no-ff', '-m', 'merge', 'stack')
    env = {'EVENT_NAME': 'pull_request', 'BASE_REF': 'next', 'BASE_SHA': base, 'HEAD_SHA': head}
    code, output = fixture.main('event', **env)
    assert code == 1 and 'R2: stellar-agent-a positive rose from 3 to 4' in output, f'event-stack: {output}'
    code, output = fixture.main('event', **{**env, 'BASE_REF': 'main'})
    assert code == 0, f'event-stack: a pull request into main checked pairs: {output}'


@unit('event-merge-result')
def case_event_merge_result(m, tmp):
    fixture = Fixture(m, tmp)
    base = fixture.git('rev-parse', 'HEAD')
    fixture.git('checkout', '-q', '-b', 'topic')
    head = fixture.change({LIB: SOURCE.replace('pub fn delta', FEATURE + '\npub fn delta')})
    fixture.git('checkout', '-q', 'next')
    fixture.git('merge', '-q', '--no-ff', '-m', 'merge', 'topic')
    code, output = fixture.main('event', EVENT_NAME='pull_request', BASE_REF='next', BASE_SHA=base, HEAD_SHA=head)
    assert code == 1 and 'R2: stellar-agent-a positive rose from 3 to 4' in output, f'event-merge-result: {output}'


@unit('base-no-pair')
def case_base_no_pair(m, tmp):
    fixture = Fixture(m, tmp)
    code, output = fixture.main('base', 'HEAD')
    assert code == 0, f'base-no-pair: a clean tree without pairs refused: {output}'
    counts = fixture.counts()
    counts[A]['positive'] += 1
    fixture.data(counts=counts)
    fixture.commit()
    code, output = fixture.main('base', 'HEAD')
    assert code == 1 and f'crate {A}: recorded' in output, f'base-no-pair: the tree went unchecked: {output}'


@unit('variant-fields')
def case_variant_fields(m, tmp):
    text = ('pub enum E {\n    V {\n        #[cfg(feature = "mainnet-write")]\n        a: u8,\n'
            '        #[cfg(feature = "mainnet-write")]\n        b: u8,\n    },\n}\n')
    found = sites_of(m, text)
    assert found == [('positive', 'enum E::variant V::field a'), ('positive', 'enum E::variant V::field b')], \
        f'variant-fields: {found}'


@unit('variant-field-transfer')
def case_variant_field_transfer(m, tmp):
    source = SOURCE + 'pub enum E {\n    V {\n        ' + FEATURE + '\n        a: u8,\n        b: u8,\n    },\n}\n'
    fixture = Fixture(m, tmp, source)
    moved = source.replace(FEATURE + '\n        a: u8,\n        b: u8', 'a: u8,\n        ' + FEATURE + '\n        b: u8')
    fixture.change({LIB: moved})
    errors = fixture.pair_errors()
    expect(errors, f'R3: {A}:src/lib::enum E::variant V::field a lost its gates', 'variant-field-transfer')
    expect(errors, f'R5: {A}:src/lib::enum E::variant V::field b is newly gated', 'variant-field-transfer')
    assert not any(error.startswith('R2') for error in errors), f'variant-field-transfer: count changed: {errors}'


@unit('r6-retained-doctest-accept')
def case_r6_retained(m, tmp):
    doctests = DOCTEST + DOCTEST.replace('stellar_agent_a::gamma', 'stellar_agent_a::alpha')
    fixture = Fixture(m, tmp, doctests + SOURCE)
    fixture.change({LIB: doctests + ungate(SOURCE, 'gamma')}, ungated=ungated('gamma'))
    assert fixture.counts()[A]['doctest'] == 2, f'r6-retained-doctest-accept: {fixture.counts()[A]}'
    clean(fixture.pair_errors(), 'r6-retained-doctest-accept')


@unit('test-attribute-order')
def case_test_attribute_order(m, tmp):
    for text in ('#[cfg(feature = "mainnet-write")]\n#[cfg(test)]\nmod tests {}\n',
                 '#[cfg(test)]\n#[cfg(feature = "mainnet-write")]\nmod tests {}\n'):
        found = [s['test'] for s in m.analyse(text)['sites']]
        assert found == [True], f'test-attribute-order: {text!r}: {found}'


@unit('predicate-trailing-comma')
def case_trailing_comma(m, tmp):
    text = ('#[cfg(feature = "mainnet-write",)]\nfn a() {}\n#[cfg(all(test, feature = "mainnet-write",),)]\nfn b() {}\n'
            'fn c() { let _ = cfg!(not(feature = "mainnet-write",),); }\n')
    try:
        found = [s['cls'] for s in m.analyse(text)['sites']]
    except ValueError as error:
        raise AssertionError(f'predicate-trailing-comma: {error}') from None
    assert found == ['positive', 'positive', 'cfg_macro'], f'predicate-trailing-comma: {found}'
    for text in ('#[cfg(feature = "mainnet-write",,)]\nfn a() {}\n', '#[cfg(,)]\nfn a() {}\n'):
        try:
            m.analyse(text)
        except ValueError as error:
            assert 'unparsed cfg predicate' in str(error), f'predicate-trailing-comma: {error}'
        else:
            raise AssertionError(f'predicate-trailing-comma: accepted {text!r}')


@unit('r5-retained-inserted')
def case_r5_inserted(m, tmp):
    fixture = Fixture(m, tmp)
    first = {'crate': A, 'identity': f'{A}:src/lib::fn alpha', 'change': 'g', 'reason': 'r'}
    fixture.change(retained=[first])
    parent = fixture.git('rev-parse', 'HEAD')
    fixture.tables['retained'] = [{'crate': A, 'identity': f'{A}:src/lib::fn delta', 'change': 'h', 'reason': 'r'}, first]
    fixture.change({LIB: ungate(SOURCE, 'gamma').replace('pub fn delta', FEATURE + '\npub fn delta')},
                   landed=['h'], ungated=ungated('gamma'))
    clean(fixture.pair_errors(parent), 'r5-retained-inserted')


@unit('closure-unassigned')
def case_closure(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.landed = ['g', 'adapter-removal-donor-closure']
    fixture.data()
    expect(fixture.tree_errors(), f'crate {A}: 4 unassigned sites remain after adapter-removal-donor-closure',
           'closure-unassigned')
    fixture.tables['retained'] = [{'crate': A, 'identity': f'{A}:src/lib::fn {name}', 'change': 'g', 'reason': 'r'}
                                  for name in ('alpha', 'beta', 'gamma')]
    fixture.data()
    assert fixture.counts()[A]['unassigned'] == 0, f'closure-unassigned: {fixture.counts()[A]}'
    clean(fixture.tree_errors(), 'closure-unassigned')


@unit('owner-span-past-eof')
def case_owner_past_eof(m, tmp):
    fixture = Fixture(m, tmp)
    owned(fixture, '11-500', unassigned=3)
    expect(fixture.tree_errors(), f'span {LIB}:11-500 is absent at the baseline', 'owner-span-past-eof')
    owned(fixture, '500', unassigned=4)
    expect(fixture.tree_errors(), f'span {LIB}:500-500 is absent at the baseline', 'owner-span-past-eof')


@unit('owner-rows-invalid')
def case_owner_rows_invalid(m, tmp):
    fixture = Fixture(m, tmp)
    for row, text in (({'change': 'z', 'spans': [f'{LIB}:11'], 'treatment': 'migrate'}, 'needs exactly one of change'),
                      ({'change': 'h', 'changes': ['h'], 'spans': [f'{LIB}:11'], 'treatment': 'migrate'},
                       'needs exactly one of change'),
                      ({'change': 'h', 'spans': [f'{LIB}:11'], 'treatment': 'keep'}, 'treatment must be migrate or retain'),
                      ({'change': 'h', 'spans': [f'{LIB}:x'], 'treatment': 'migrate'}, "malformed span 'crates/a/src/lib.rs:x'")):
        fixture.tables['owner'] = [row]
        fixture.data()
        expect(fixture.tree_errors(), text, f'owner-rows-invalid {text}')


@unit('parent-inventory-malformed')
def case_parent_malformed(m, tmp):
    fixture = Fixture(m, tmp)
    broken = fixture.commit({'.github/scripts/feature-gates.toml': 'schema = [\n'})
    fixture.commit(data=True)
    expect(fixture.pair_errors(broken), 'the parent inventory does not load', 'parent-inventory-malformed toml')
    single = fixture.commit({'.github/scripts/consolidation-donors.toml': None})
    fixture.commit(data=True)
    expect(fixture.pair_errors(single), 'the parent inventory does not load', 'parent-inventory-malformed single')


@unit('r3-moved-shrunk')
def case_r3_moved_shrunk(m, tmp):
    fixture = Fixture(m, tmp)
    moved = [{'crate': A, 'from': f'{A}:src/lib::fn gamma', 'to': f'{A}:src/moved::fn gamma', 'change': 'g'}]
    first = fixture.change({LIB: SOURCE.replace(FEATURE + '\npub fn gamma() {}\n', 'mod moved;\n'),
                            'crates/a/src/moved.rs': FEATURE + '\npub fn gamma() {}\n'}, moved=moved)
    fixture.tables['moved'] = []
    fixture.change()
    expect(fixture.pair_errors(first), 'pair: moved is not append-only', 'r3-moved-shrunk')


@unit('regate-descendant')
def case_regate_descendant(m, tmp):
    source = SOURCE + FEATURE + '\npub mod helper {\n    pub fn h() {}\n}\n'
    fixture = Fixture(m, tmp, source)
    plain = source.replace(FEATURE + '\npub mod helper', 'pub mod helper')
    first = fixture.change({LIB: plain}, ungated=[{'crate': A, 'identity': f'{A}:src/lib::mod helper', 'change': 'g'}])
    fixture.change({LIB: ungate(plain, 'gamma').replace('    pub fn h()', '    ' + FEATURE + '\n    pub fn h()')},
                   ungated=ungated('gamma'))
    expect(fixture.pair_errors(first), f'gate on ungated identity {A}:src/lib::mod helper::fn h', 'regate-descendant')


def variant_transfer(m, tmp, case, before):
    """Moves a gate from V::a to V::b at equal count, with variant before ahead of V."""
    source = (SOURCE + 'pub enum E {\n    ' + before + ',\n    V {\n        ' + FEATURE
              + '\n        a: u8,\n        b: u8,\n    },\n}\n')
    fixture = Fixture(m, tmp, source)
    fixture.change({LIB: source.replace(FEATURE + '\n        a: u8,\n        b: u8',
                                        'a: u8,\n        ' + FEATURE + '\n        b: u8')})
    errors = fixture.pair_errors()
    expect(errors, f'R3: {A}:src/lib::enum E::variant V::field a lost its gates', case)
    expect(errors, f'R5: {A}:src/lib::enum E::variant V::field b is newly gated', case)


@unit('variant-after-unit')
def case_variant_after_unit(m, tmp):
    variant_transfer(m, tmp, 'variant-after-unit', 'A')


@unit('variant-after-tuple')
def case_variant_after_tuple(m, tmp):
    variant_transfer(m, tmp, 'variant-after-tuple', 'B(u8)')


def doctest_fall(m, tmp, removed=None, files=None):
    """Removes the one doctest of crate a in a commit that lands h, which declares removed."""
    fixture = Fixture(m, tmp, DOCTEST + SOURCE)
    if removed is not None:
        fixture.changes = [('g', []), ('h', ['g'], removed), ('k', []), ('adapter-removal-donor-closure', ['g'])]
    fixture.change(files if files is not None else {LIB: SOURCE}, landed=['h'])
    return fixture.pair_errors()


@unit('doctest-fall-undeclared')
def case_doctest_undeclared(m, tmp):
    expect(doctest_fall(m, tmp), f'R6: {A} doctest count fell from 1 to 0 in HEAD; '
           'the commit declares no doctests_removed for it', 'doctest-fall-undeclared')


@unit('doctest-fall-declared')
def case_doctest_declared(m, tmp):
    clean(doctest_fall(m, tmp, {A: 1}), 'doctest-fall-declared')


@unit('doctest-declared-mismatch')
def case_doctest_mismatch(m, tmp):
    expect(doctest_fall(m, tmp, {A: 2}), f'R6: {A} doctest count fell from 1 to 0 in HEAD; the commit declares 2',
           'doctest-declared-mismatch')


@unit('doctest-declared-no-fall')
def case_doctest_no_fall(m, tmp):
    errors = doctest_fall(m, tmp, {B: 1}, {})
    expect(errors, f'R6: {B} doctest count went from 0 to 0 in HEAD; the commit declares 1 removed',
           'doctest-declared-no-fall')


@unit('doctests-removed-malformed')
def case_doctests_malformed(m, tmp):
    fixture = Fixture(m, tmp)
    for removed, text in (({'stellar-agent-zz': 1}, 'change h: doctests_removed names unknown member stellar-agent-zz'),
                          ({A: 0}, f'change h: doctests_removed for {A} must be a positive integer'),
                          ({A: 'one'}, f'change h: doctests_removed for {A} must be a positive integer'),
                          ({A: True}, f'change h: doctests_removed for {A} must be a positive integer')):
        fixture.changes = [('g', []), ('h', ['g'], removed)]
        fixture.data()
        expect(fixture.tree_errors(), text, f'doctests-removed-malformed {removed}')


B_DOCTEST = DOCTEST.replace('stellar_agent_a', 'stellar_agent_b')


def departed(m, tmp, removed=None):
    """Gives member b one doctest, then removes b from the workspace in a commit that lands h."""
    fixture = Fixture(m, tmp)
    if removed is not None:
        fixture.changes = [('g', []), ('h', ['g'], removed), ('k', []), ('adapter-removal-donor-closure', ['g'])]
    parent = fixture.change({'crates/b/src/lib.rs': B_DOCTEST + 'pub fn other() {}\n'})
    fixture.change({'Cargo.toml': '[workspace]\nmembers = ["crates/a"]\n', 'crates/b/Cargo.toml': None,
                    'crates/b/src/lib.rs': None}, landed=['h'])
    return fixture.pair_errors(parent)


@unit('member-removed-undeclared')
def case_member_removed(m, tmp):
    expect(departed(m, tmp), f'R6: {B} doctest count fell from 1 to 0 in HEAD; '
           'the commit declares no doctests_removed for it', 'member-removed-undeclared')


@unit('member-removed-declared')
def case_member_removed_declared(m, tmp):
    clean(departed(m, tmp, {B: 1}), 'member-removed-declared')


@unit('member-renamed')
def case_member_renamed(m, tmp):
    fixture = Fixture(m, tmp)
    parent = fixture.change({'crates/b/src/lib.rs': FEATURE + '\npub fn g() {}\n'},
                            retained=[{'crate': B, 'identity': f'{B}:src/lib::fn g', 'change': 'h', 'reason': 'r'}],
                            landed=['h'])
    fixture.change({'crates/b/Cargo.toml': '[package]\nname = "stellar-agent-c"\nversion = "0.0.0"\n'})
    expect(fixture.pair_errors(parent), f'R3: {B}:src/lib::fn g lost its gates without an ungated row', 'member-renamed')


def classified(m, tmp, source, files, removal):
    """Removes one #[cfg(test)] from lib.rs and returns the test flag of every site in files."""
    fixture = Fixture(m, tmp, SOURCE + source)
    fixture.commit(files, data=True)
    fixture.change({LIB: SOURCE + source.replace('#[cfg(test)]\n' + removal, removal, 1)})
    with inside(fixture.root):
        return {(s['path'], s['line']): s['test'] for s in m.Tree().sites()[0] if s['path'] in files}


@unit('declared-spaced-path')
def case_declared_spaced(m, tmp):
    found = classified(m, tmp, '#[cfg(test)]\n#[ path = "../tests/shared.rs"]\nmod shared;\n',
                       {'crates/a/tests/shared.rs': FEATURE + '\npub fn s() {}\n'}, '#[ path')
    assert found == {('crates/a/tests/shared.rs', 1): False}, f'declared-spaced-path: {found}'


@unit('declared-inline-module')
def case_declared_inline(m, tmp):
    found = classified(m, tmp, '#[cfg(test)]\nmod tests {\n    #[path = "shared.rs"]\n    mod helper;\n}\n'
                       '#[cfg(test)]\nmod shared;\n', {'crates/a/src/shared.rs': FEATURE + '\npub fn s() {}\n'},
                       'mod shared;')
    assert found == {('crates/a/src/shared.rs', 1): False}, f'declared-inline-module: {found}'
    alone = tmp / 'alone'
    alone.mkdir()
    found = classified(m, alone, '#[cfg(test)]\nmod tests {\n    #[path = "shared.rs"]\n    mod helper;\n}\n',
                       {'crates/a/src/shared.rs': FEATURE + '\npub fn s() {}\n'}, 'no removal')
    assert found == {('crates/a/src/shared.rs', 1): False}, f'declared-inline-module alone: {found}'


@unit('declared-twice')
def case_declared_twice(m, tmp):
    found = classified(m, tmp, '#[cfg(test)]\n#[path = "shared.rs"]\nmod production;\n'
                       '#[cfg(test)]\n#[path = "shared.rs"]\nmod tests;\n',
                       {'crates/a/src/shared.rs': FEATURE + '\npub fn s() {}\n'}, '#[path = "shared.rs"]\nmod production;')
    assert found == {('crates/a/src/shared.rs', 1): False}, f'declared-twice: {found}'


SHARED = {'crates/a/tests/shared.rs': FEATURE + '\npub fn s() {}\n'}
SHARED_FORM = {'file': LIB, 'line': 21, 'target': 'crates/a/tests/shared.rs', 'class': 'production'}


@unit('route-multiline-path')
def case_route_multiline(m, tmp):
    found = classified(m, tmp, '#[cfg(test)]\n#[\n    path = "../tests/shared.rs"\n]\nmod shared;\n', SHARED, '#[\n')
    assert found == {('crates/a/tests/shared.rs', 1): False}, f'route-multiline-path: {found}'


def route_unresolved(m, tmp, case, form):
    """A form at lib.rs:21 fails as unresolved, then passes when a row declares it production."""
    fixture = Fixture(m, tmp, SOURCE + form)
    fixture.commit(SHARED, data=True)
    expect(fixture.tree_errors(), f'{LIB}:21: unresolved module form', case)
    fixture.tables['module_form'] = [SHARED_FORM]
    fixture.commit(data=True)
    clean(fixture.tree_errors(), case)
    with inside(fixture.root):
        found = {s['path']: s['test'] for s in m.Tree().sites()[0] if s['path'] in SHARED}
    assert found == {'crates/a/tests/shared.rs': False}, f'{case}: {found}'


@unit('route-cfg-attr-path')
def case_route_cfg_attr(m, tmp):
    route_unresolved(m, tmp, 'route-cfg-attr-path', '#[cfg_attr(not(test), path = "../tests/shared.rs")]\nmod shared;\n')


@unit('route-include-concat')
def case_route_include(m, tmp):
    route_unresolved(m, tmp, 'route-include-concat', 'include!(concat!("../tests/", "shared.rs"));\n')


@unit('module-form-rows-invalid')
def case_module_form_rows(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + 'include!(concat!("../tests/", "shared.rs"));\n')
    fixture.commit(SHARED)
    for form, text in (({**SHARED_FORM, 'target': 'crates/a/tests/absent.rs'}, 'target crates/a/tests/absent.rs is absent'),
                       ({**SHARED_FORM, 'class': 'bench'}, 'class must be test or production'),
                       ({**SHARED_FORM, 'line': 3}, f'module_form {LIB}:3 matches no unresolved module form')):
        fixture.tables['module_form'] = [SHARED_FORM, form] if 'line' in text else [form]
        fixture.data()
        expect(fixture.tree_errors(), text, f'module-form-rows-invalid {text}')


@unit('route-lib-and-main')
def case_route_lib_main(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + '#[cfg(test)]\nmod shared;\n')
    fixture.commit({'crates/a/src/main.rs': 'mod shared;\nfn main() {}\n',
                    'crates/a/src/shared.rs': FEATURE + '\npub fn s() {}\n'}, data=True)
    with inside(fixture.root):
        found = {s['path']: s['test'] for s in m.Tree().sites()[0] if s['path'].endswith('shared.rs')}
    assert found == {'crates/a/src/shared.rs': False}, f'route-lib-and-main: {found}'


@unit('route-path-parent-child')
def case_route_parent_child(m, tmp):
    found = classified(m, tmp, '#[cfg(test)]\n#[path = "../tests/parent.rs"]\nmod parent;\n',
                       {'crates/a/tests/parent.rs': 'mod child;\n',
                        'crates/a/tests/parent/child.rs': FEATURE + '\npub fn c() {}\n',
                        'crates/a/tests/child.rs': FEATURE + '\npub fn d() {}\n'}, '#[path')
    # Rust loads `mod child;` of a #[path] file beside it, as for a mod.rs file.
    assert found == {('crates/a/tests/parent/child.rs', 1): False, ('crates/a/tests/child.rs', 1): False}, \
        f'route-path-parent-child: {found}'


def shared_class(m, fixture):
    with inside(fixture.root):
        return {s['path']: s['test'] for s in m.Tree().sites()[0] if s['path'] in SHARED}


@unit('candidate-spellings')
def case_candidate_spellings(m, tmp):
    for index, (form, exact) in enumerate((('# [path = "../tests/shared.rs"]\nmod shared;\n', True),
                                           ('#[path = "../tests/shared.rs"]\nmod r#shared;\n', True),
                                           ('include !("../tests/shared.rs");\n', False),
                                           ('include!{"../tests/shared.rs"}\n', False))):
        directory = tmp / str(index)
        directory.mkdir()
        fixture = Fixture(m, directory, SOURCE + form)
        fixture.commit(SHARED, data=True)
        case = f'candidate-spellings {form.strip()!r}'
        if exact:
            assert shared_class(m, fixture) == {'crates/a/tests/shared.rs': False}, f'{case}: {shared_class(m, fixture)}'
        else:
            expect(fixture.tree_errors(), f'{LIB}:21: unresolved module form', case)


@unit('cfg-attr-after-path')
def case_cfg_attr_after_path(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + '#[path = "fallback.rs"]\n#[cfg_attr(test, path = "alternate.rs")]\nmod shared;\n')
    fixture.commit({'crates/a/src/fallback.rs': '', 'crates/a/src/alternate.rs': ''}, data=True)
    expect(fixture.tree_errors(), f'{LIB}:22: unresolved module form', 'cfg-attr-after-path')


@unit('unreached-file-forms')
def case_unreached_forms(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.commit({'crates/a/src/experimental.rs': 'include!(concat!("parts/", "shared.rs"));\n'}, data=True)
    expect(fixture.tree_errors(), 'crates/a/src/experimental.rs:1: unresolved module form', 'unreached-file-forms')


@unit('root-merge')
def case_root_merge(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + 'mod child;\n')
    fixture.commit({'crates/a/Cargo.toml': f'[package]\nname = "{A}"\nversion = "0.0.0"\n'
                    '[[test]]\nname = "reuse"\npath = "src/lib.rs"\n',
                    'crates/a/src/child.rs': FEATURE + '\npub fn c() {}\n'}, data=True)
    with inside(fixture.root):
        found = {s['path']: s['test'] for s in m.Tree().sites()[0] if s['path'].endswith('child.rs')}
    assert found == {'crates/a/src/child.rs': False}, f'root-merge: {found}'


@unit('module-form-duplicates')
def case_module_form_duplicates(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + 'include!(concat!("../tests/", "shared.rs"));\n')
    fixture.commit(SHARED)
    fixture.tables['module_form'] = [{**SHARED_FORM, 'class': 'bench'}, SHARED_FORM]
    fixture.data()
    errors = fixture.tree_errors()
    expect(errors, f'module_form {LIB}:21: form {LIB}:21 is declared twice', 'module-form-duplicates')
    expect(errors, 'class must be test or production', 'module-form-duplicates')


def donor(**fields):
    """A remove row over beta's body; None drops a field."""
    row = {'key': 'r1', 'summary': 's', 'owner': 'h', 'deletes': 'k', 'kind': 'remove', 'spans': [f'{LIB}:7-9'],
           'symbols': ['beta'], 'scope': ['crates/a/src'], 'absent': ['beta']}
    row.update(fields)
    return {key: value for key, value in row.items() if value is not None}


RETAIN = dict(key='r2', kind='retain', deletes='h', spans=[f'{LIB}:14'], symbols=['delta'], absent=None,
              retain=['fn delta'], delegates_to='alpha', reason='r')


def donor_errors(fixture, rows, landed=('g',)):
    fixture.landed, fixture.tables['donor'] = list(landed), rows
    fixture.data()
    return fixture.tree_errors()


@unit('donor-accept')
def case_donor_accept(m, tmp):
    clean(donor_errors(Fixture(m, tmp), [donor(), donor(**RETAIN)]), 'donor-accept')


@unit('donor-refusals')
def case_donor_refusals(m, tmp):
    fixture = Fixture(m, tmp)
    for rows, landed, text in (([donor(extra='x')], 'g', 'donor r1: unknown key extra'),
                               ([donor(summary=None)], 'g', 'donor r1: missing key summary'),
                               ([donor(), donor()], 'g', 'duplicate donor key r1'),
                               ([donor(owner='zz')], 'g', 'donor r1: unknown owner key zz'),
                               ([donor(kind='keep')], 'g', 'donor r1: kind must be remove or retain'),
                               ([donor(kind='retain')], 'g', 'donor r1: a retain row needs reason, retain and delegates_to'),
                               ([donor(spans=['nonsense'])], 'g', "donor r1: malformed span 'nonsense'"),
                               ([donor(spans=[f'{LIB}:7-500'])], 'g', f'span {LIB}:7-500 is absent at the baseline'),
                               ([donor(), donor(key='r2', spans=[f'{LIB}:8-12'], symbols=['x'])], 'g', 'overlaps donor r1'),
                               ([donor(), donor(key='r2', spans=[f'{LIB}:14'])], 'g', 'symbol beta is reserved by r1'),
                               ([donor(pending_expansion='p', absent=None)], 'gh', 'pending_expansion after its owner landed')):
        expect(donor_errors(fixture, rows, landed), text, f'donor-refusals {text}')


@unit('donor-absent-tokens')
def case_donor_absent(m, tmp):
    fixture = Fixture(m, tmp)
    expect(donor_errors(fixture, [donor()], 'gk'), f'donor r1: beta remains at {LIB}:7', 'donor-absent-tokens')
    clean(donor_errors(fixture, [donor(**{**RETAIN, 'deletes': 'k', 'absent': ['beta']})], 'gk'), 'donor-absent-tokens retain')
    kept = SOURCE.replace('pub fn beta() {\n    if cfg!(feature = "mainnet-write") {}\n}\n',
                          '// beta\nconst NOTE: &str = "beta";\n#[cfg(test)]\nmod t {\n    fn beta() {}\n}\n')
    fixture.commit({LIB: kept, 'crates/a/tests/x.rs': 'fn beta() {}\n'})
    clean(donor_errors(fixture, [donor()], 'gk'), 'donor-absent-tokens kept')


@unit('donor-single')
def case_donor_single(m, tmp):
    fixture = Fixture(m, tmp)
    clean(donor_errors(fixture, [donor(single='gamma', absent=None)], 'gh'), 'donor-single')
    for name, count in (('alpha', 2), ('nothing', 0)):
        expect(donor_errors(fixture, [donor(single=name, absent=None)], 'gh'),
               f'donor r1: single {name} has {count} production definitions', f'donor-single {name}')


@unit('donor-sequence')
def case_donor_sequence(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.commit({LIB: SOURCE + 'pub fn copy() {\n    alpha();\n    gamma();\n}\n'})
    row = donor(sequences=[['alpha', 'gamma']], absent=None)
    expect(donor_errors(fixture, [row], 'gh'), f'donor r1: {LIB} fn copy holds the sequence alpha -> gamma', 'donor-sequence')
    clean(donor_errors(fixture, [{**row, 'single': 'copy'}], 'gh'), 'donor-sequence single')


@unit('donor-adapter')
def case_donor_adapter(m, tmp):
    fixture = Fixture(m, tmp)
    expect(donor_errors(fixture, [donor(**RETAIN)], 'gh'), f'donor r2: adapter delta at {LIB} does not reference alpha',
           'donor-adapter')
    expect(donor_errors(fixture, [donor(**{**RETAIN, 'retain': ['fn missing']})], 'gh'),
           'donor r2: retained adapter missing is missing', 'donor-adapter missing')
    fixture.commit({LIB: SOURCE.replace('pub fn delta() {}', 'pub fn delta() {\n    alpha()\n}')})
    clean(donor_errors(fixture, [donor(**RETAIN)], 'gh'), 'donor-adapter delegates')


@unit('donor-pair')
def case_donor_pair(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.tables['donor'] = [donor()]
    parent = fixture.change()
    fixture.tables['donor'] = []
    fixture.change()
    expect(fixture.pair_errors(parent), 'pair: donor row r1 removed', 'donor-pair removed')
    fixture.tables['donor'] = [donor(summary='t')]
    fixture.change()
    expect(fixture.pair_errors(parent), 'pair: donor row r1 changed without landing its owner or deletion',
           'donor-pair changed')
    fixture.change(landed=['h'])
    clean(fixture.pair_errors(parent), 'donor-pair owner')
    deleted = fixture.change({LIB: SOURCE.replace('pub fn beta() {\n    if cfg!(feature = "mainnet-write") {}\n}\n', '')},
                             landed=['k'], ungated=ungated('beta'))
    fixture.tables['donor'] = [donor(summary='u')]
    fixture.change()
    expect(fixture.pair_errors(deleted), 'pair: donor row r1 changed after its deletion landed: summary differs',
           'donor-pair deleted')


OLD, NEW, KEPT = 'crates/a/src/old.rs', 'crates/a/src/new.rs', 'crates/a/src/kept.rs'
# One row holds the six fields a rename may change; old_never and void are a name and a path that were gone before.
CLOSED = donor(deletes='h', scope=[OLD, 'crates/a/src/void'], absent=['fn old_gone', 'old_never', 'old_gone ('], single='old_owner',
               sequences=[['old_first', 'old_last']], retain=['fn old_adapter'], delegates_to='old_owner', reason='r')
CLOSED_FILES = {LIB: SOURCE + 'mod old;\nmod kept;\npub fn old_gone() {}\npub type Call = fn(u8);\n', KEPT: '',
                OLD: 'fn old_first() {}\nfn old_last() {}\nfn old_owner() {\n    old_first();\n    old_last();\n}\n'
                     'fn old_adapter() {\n    old_owner();\n}\n' + '// These lines keep the renamed file similar.\n' * 8}


def renamed(value):
    """value with old spelled new in each of its strings but old_never, which nothing defines."""
    if isinstance(value, str):
        return value.replace('old', 'new').replace('new_never', 'old_never')
    return [renamed(item) for item in value]


MERGED = renamed(CLOSED_FILES[OLD]).replace('fn new_last() {}\n', '').replace('new_last', 'new_first')


@unit('donor-rename')
def case_donor_rename(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.tables['donor'] = [CLOSED]
    parent = fixture.change(CLOSED_FILES, landed=['h'])
    fields = {name: renamed(CLOSED[name]) for name in ('scope', 'absent', 'single', 'sequences', 'retain', 'delegates_to')}
    lib, moved = renamed(CLOSED_FILES[LIB]), renamed(CLOSED_FILES[OLD])
    def errors(row, source=lib, files=None):
        fixture.git('checkout', '-q', parent)
        fixture.tables['donor'] = [donor(**{**CLOSED, **fields, **row})]
        fixture.change({OLD: None, LIB: source, **(files or {NEW: moved})})
        return fixture.pair_errors(parent)
    clean(errors({}), 'donor-rename')
    gone = fields['absent']
    for name, text, row, source, files in (
            ('undefined', 'the parent does not define old_never', {'absent': [gone[0], 'new_never', gone[2]]},
             lib + 'fn new_never() {}\n', None),
            ('still defined', 'old_gone is defined on both sides', {}, lib + 'fn old_gone() {}\n', None),
            ('defined before', 'gamma is defined on both sides', {'absent': ['fn gamma', 'old_never', 'gamma (']}, lib, None),
            ('nowhere', 'the child does not define new_none', {'absent': ['fn new_none', 'old_never', 'new_none (']},
             lib + '// fn new_none() {}\n', None),
            ('merged', 'old_first -> new_first is not one to one', {'sequences': [['new_first', 'new_first']]}, lib,
             {NEW: MERGED}),
            ('shorter', 'a list of absent has 2 entries, not 3', {'absent': gone[:2]}, lib, None),
            ('tokens', "'fn old_gone' and 'new_gone' differ in their token count", {'absent': ['new_gone', *gone[1:]]}, lib, None),
            ('punctuation', 'the parent does not define (', {'absent': [*gone[:2], 'new_gone {']},
             lib.replace('fn(u8)', 'u8') + 'fn block() {\n    const {}\n}\n', None),
            ('removed field', 'a field appears or disappears', {'reason': None}, lib, None),
            ('spans', 'spans differs', {'spans': [f'{LIB}:7-8']}, lib, None),
            ('path before', f'git finds no rename of {OLD} to {KEPT}', {'scope': [KEPT, fields['scope'][1]]},
             lib.replace('mod new;\n', ''), {KEPT: moved}),
            ('path absent', 'git finds no rename of crates/a/src/void to fresh', {'scope': [NEW, 'fresh']}, lib, None),
            ('third file', f'git finds no rename of {OLD} to fresh', {'scope': ['fresh', fields['scope'][1]]},
             lib.replace('mod new;\n', 'mod elsewhere;\nfn fresh() {}\n'),
             {'crates/a/src/elsewhere.rs': moved, 'fresh/part.rs': ''}),
            ('empty file', f'git finds no rename of {OLD} to {NEW}', {}, lib, {NEW: '', KEPT: moved})):
        expect(errors(row, source, files), f'pair: donor row r1 changed after its deletion landed: {text}',
               f'donor-rename {name}')


@unit('donor-rename-root')
def case_donor_rename_root(m, tmp):
    fixture = Fixture(m, tmp)
    # The folder new and the function new share a spelling and come from different old ones.
    source = SOURCE + '#[path = "../../../old.rs"]\nmod file;\n#[path = "../../../old/part.rs"]\nmod part;\npub fn gone() {}\n'
    fixture.tables['donor'] = [donor(deletes='h', scope=['old.rs', 'old/'], absent=['fn gone'])]
    old = {'old.rs': '// file\n', 'old/part.rs': '// part\n', 'old/möre.rs': '// more\n'}
    parent = fixture.change({LIB: source, **old}, landed=['h'])
    fixture.tables['donor'] = [donor(deletes='h', scope=['new.rs', 'new'], absent=['fn new'])]
    fixture.change({LIB: renamed(source.replace('fn gone', 'fn new')), **dict.fromkeys(old),
                    **{renamed(path): text for path, text in old.items()}})
    clean(fixture.pair_errors(parent), 'donor-rename-root')
    fixture.commit({'new/möre.rs': None, 'lost.rs': old['old/möre.rs']})
    expect(fixture.pair_errors(parent), 'git finds no rename of old/ to new', 'donor-rename-root part')


@unit('donor-rename-rows')
def case_donor_rename_rows(m, tmp):
    fixture = Fixture(m, tmp)
    start, moved = fixture.commit(CLOSED_FILES), renamed(CLOSED_FILES[OLD])
    fixture.landed.append('h')
    def change(names, files=None):
        fixture.tables['donor'] = [
            donor(deletes='h', scope=[KEPT], absent=[names[0]]),
            donor(key='r2', deletes='h', spans=[f'{LIB}:14'], symbols=['delta'], scope=[KEPT], absent=[names[1]])]
        return fixture.change(files)
    for name, old, new, text in (
            ('one new', ('old_first', 'old_last'), ('new_first', 'new_first'), MERGED),
            ('one old', ('old_first', 'old_first'), ('new_first', 'new_last'), moved)):
        fixture.git('checkout', '-q', start)
        parent = change(old)
        change(new, {OLD: None, LIB: renamed(CLOSED_FILES[LIB]), NEW: text})
        expect(fixture.pair_errors(parent), 'pair: donor row r1 changed after its deletion landed: '
               'old_first -> new_first is not one to one', f'donor-rename-rows {name}')


SCAN = 'crates/a/tests/scan.rs'


def scan_source(items):
    return f'const ALLOWED: &[&str] = &[{", ".join(q(i) for i in items)}];\nconst SOURCE: &str = include_str!("../src/lib.rs");\n'


@unit('scanner-rows')
def case_scanner_rows(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.commit({SCAN: scan_source('ab')}, data=True)
    expect(fixture.tree_errors(), f'scanner {SCAN} has no row', 'scanner-rows')
    row = {'suite': SCAN, 'reads': ['../src/lib.rs'], 'allowlists': {'ALLOWED': 2}}
    fixture.tables['scanner'] = [row]
    parent = fixture.change()
    clean(fixture.tree_errors(), 'scanner-rows listed')
    for rows, text in (([{**row, 'reads': ['x.rs']}], f'scanner {SCAN}: reads differ'),
                       ([row, {**row, 'suite': 'crates/a/tests/none.rs'}], 'scanner row crates/a/tests/none.rs names no scanner'),
                       ([{**row, 'reads': ['x.rs']}, row], f'duplicate scanner key {SCAN}')):
        fixture.tables['scanner'] = rows
        fixture.data()
        expect(fixture.tree_errors(), text, f'scanner-rows {text}')
    fixture.tables['scanner'] = [{**row, 'allowlists': {'ALLOWED': 3}}]
    fixture.change({SCAN: scan_source('abc')})
    expect(fixture.pair_errors(parent), f'pair: {SCAN} allowlist ALLOWED rose to 3', 'scanner-rows rose')
    reads = ['../../src/checked/audit_readiness.rs',
             '../../../stellar-agent-cli/src/commands/profile/enable_protections.rs']
    row = {'suite': SCAN, 'reads': reads, 'allowlists': {}}
    fixture.tables['scanner'] = [row]
    fixture.change({SCAN: '\n'.join(f'const SOURCE_{i}: &str = include_str!({q(p)});'
                                    for i, p in enumerate(reads))})
    clean(fixture.tree_errors(), 'scanner-rows exact keyring reads')
    for i in range(2):
        for altered in (reads[:i] + reads[i + 1:], [p if j != i else 'wrong.rs' for j, p in enumerate(reads)]):
            fixture.tables['scanner'] = [{**row, 'reads': altered}]
            fixture.data()
            expect(fixture.tree_errors(), f'scanner {SCAN}: reads differ', 'scanner-rows keyring mismatch')


@unit('scanner-unresolved-read')
def case_scanner_unresolved(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.commit({SCAN: 'const A: &str = include_str!(concat!("../src/", "lib.rs"));\n'
                          'const B: &str = include_str !("../src/lib.rs");\n'
                          'const C: &str = include_str! ["../src/other.rs"];\n'}, data=True)
    errors = fixture.tree_errors()
    expect(errors, f'{SCAN}:1: unresolved source read', 'scanner-unresolved-read 1')
    unread = [e for e in errors if 'unresolved source read' in e]
    assert unread == [f'{SCAN}:1: unresolved source read; include_str! needs one string literal'], \
        f'scanner-unresolved-read plain: {unread}'
    with inside(fixture.root):
        reads = m.measured_scanners(m.Tree())[0][SCAN]['reads']
    assert reads == ['../src/lib.rs', '../src/other.rs'], f'scanner-unresolved-read inventory: {reads}'


@unit('raw-attribute-names')
def case_raw_attribute_names(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + '#[r#path = "../tests/shared.rs"]\nmod shared;\n')
    fixture.commit(SHARED, data=True)
    assert shared_class(m, fixture) == {'crates/a/tests/shared.rs': False}, f'raw-attribute-names: {shared_class(m, fixture)}'
    (tmp / 'cfg').mkdir()
    fixture = Fixture(m, tmp / 'cfg', SOURCE + '#[r#cfg_attr(not(test), path = "../tests/shared.rs")]\nmod shared;\n')
    fixture.commit(SHARED, data=True)
    expect(fixture.tree_errors(), f'{LIB}:21: unresolved module form', 'raw-attribute-names cfg_attr')
    (tmp / 'inline').mkdir()  # Only candidate discovery sees a path attribute on an inline module.
    fixture = Fixture(m, tmp / 'inline', SOURCE + '#[r#path = "inline"]\nmod inline {}\n')
    fixture.commit(data=True)
    expect(fixture.tree_errors(), f'{LIB}:21: unresolved module form', 'raw-attribute-names candidate')


@unit('include-space-before-paren')
def case_include_space(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + 'include! ("../tests/shared.rs");\n')
    fixture.tables['scanner'] = [{'suite': LIB, 'reads': ['../tests/shared.rs'], 'allowlists': {}}]  # A path literal reads.
    fixture.commit(SHARED, data=True)
    clean(fixture.tree_errors(), 'include-space-before-paren')
    assert shared_class(m, fixture) == {'crates/a/tests/shared.rs': False}, f'include-space-before-paren: {shared_class(m, fixture)}'


@unit('module-form-lookup-validated')
def case_module_form_lookup(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + 'include!(concat!("../tests/", "shared.rs"));\n')
    fixture.commit(SHARED)
    fixture.tables['module_form'] = [{**SHARED_FORM, 'class': 'bench'}, SHARED_FORM]
    fixture.data()
    expect(fixture.tree_errors(), f'module_form {LIB}:21: form {LIB}:21 is declared twice', 'module-form-lookup-validated')
    assert shared_class(m, fixture) == {'crates/a/tests/shared.rs': True}, \
        f'module-form-lookup-validated: a duplicated row reached the lookup: {shared_class(m, fixture)}'


# A plain mod item inside an inline module, at lib.rs:23, and the file Rust loads for it.
HELPERS = '#[cfg(test)]\nmod helpers {\n    mod shared;\n}\n'
HELPER_TARGET = 'crates/a/src/helpers/shared.rs'


def plain_form(**key):
    """A test-class module_form row for the helpers form, keyed by key."""
    return {'file': LIB, **key, 'target': HELPER_TARGET, 'class': 'test'}


def form_fixture(m, tmp, source, rows, files=None):
    """A fixture whose lib.rs ends with source, declared by the module_form rows."""
    fixture = Fixture(m, tmp, SOURCE + source)
    fixture.tables['module_form'] = rows
    fixture.commit({HELPER_TARGET: 'pub fn s() {}\n', **(files or {})}, data=True)
    return fixture


@unit('module-form-line-shift')
def case_module_form_line_shift(m, tmp):
    fixture = form_fixture(m, tmp, HELPERS, [plain_form(module='helpers::shared')])
    clean(fixture.tree_errors(), 'module-form-line-shift module')
    fixture.change({LIB: '// shift\n' + SOURCE + HELPERS})
    clean(fixture.tree_errors(), 'module-form-line-shift shifted')
    fixture.tables['module_form'] = [plain_form(line=24)]  # A line row declares a plain mod item too.
    fixture.commit(data=True)
    clean(fixture.tree_errors(), 'module-form-line-shift line')
    fixture.change({LIB: '// shift\n// shift\n' + SOURCE + HELPERS})
    errors = fixture.tree_errors()
    expect(errors, f'module_form {LIB}:24 matches no unresolved module form', 'module-form-line-shift line shifted')
    expect(errors, f'{LIB}:25: unresolved module form; declare it with a module_form row (module = "helpers::shared")',
           'module-form-line-shift hint')


@unit('module-form-no-form')
def case_module_form_no_form(m, tmp):
    fixture = form_fixture(m, tmp, HELPERS, [plain_form(module='helpers::shared'), plain_form(module='helpers::absent')])
    expect(fixture.tree_errors(), f'module_form {LIB} module helpers::absent matches no unresolved module form',
           'module-form-no-form')


@unit('module-form-not-plain')
def case_module_form_not_plain(m, tmp):
    """A module row matches neither a #[path] mod item nor a mod item inside a function."""
    for name, source, module, line in (
            ('path', '#[cfg(test)]\nmod helpers {\n    #[path = "shared.rs"]\n    mod shared;\n}\n', 'helpers::shared', 24),
            ('block', '#[cfg(test)]\nfn helper() {\n    mod shared;\n}\n', 'helper::shared', 23)):
        (tmp / name).mkdir()
        errors = form_fixture(m, tmp / name, source, [plain_form(module=module)]).tree_errors()
        case = f'module-form-not-plain {name}'
        expect(errors, f'module_form {LIB} module {module} matches no unresolved module form', case)
        expect(errors, f'{LIB}:{line}: unresolved module form; declare it with a module_form row', case)


@unit('module-form-two-forms')
def case_module_form_two_forms(m, tmp):
    source = '#[cfg(test)]\nmod helpers {\n    #[cfg(unix)]\n    mod shared;\n    #[cfg(not(unix))]\n    mod shared;\n}\n'
    fixture = form_fixture(m, tmp, source, [plain_form(module='helpers::shared')])
    expect(fixture.tree_errors(), f'module_form {LIB} module helpers::shared matches unresolved module forms at '
           'lines 24, 26; declare each by line', 'module-form-two-forms')
    fixture.tables['module_form'] = [plain_form(line=24), plain_form(line=26)]
    fixture.commit(data=True)
    clean(fixture.tree_errors(), 'module-form-two-forms by line')


@unit('module-form-twice')
def case_module_form_twice(m, tmp):
    """Two rows for one form fail, whichever key each uses, and leave the form undeclared."""
    for name, rows in (('module', [plain_form(module='helpers::shared'), plain_form(module='helpers::shared')]),
                       ('module and line', [plain_form(module='helpers::shared'), plain_form(line=23)])):
        (tmp / name).mkdir()
        errors = form_fixture(m, tmp / name, HELPERS, rows).tree_errors()
        case = f'module-form-twice {name}'
        expect(errors, f'module_form {LIB} module helpers::shared: form {LIB}:23 is declared twice', case)
        expect(errors, f'{LIB}:23: unresolved module form', case)
    expect(errors, f'module_form {LIB}:23: form {LIB}:23 is declared twice', 'module-form-twice line')


@unit('module-form-keys')
def case_module_form_keys(m, tmp):
    fixture = form_fixture(m, tmp, HELPERS, [plain_form(line=23, module='helpers::shared')])
    expect(fixture.tree_errors(), f'module_form {LIB}:23: needs exactly one of line and module', 'module-form-keys both')
    fixture.tables['module_form'] = [plain_form()]
    fixture.commit(data=True)
    expect(fixture.tree_errors(), f'module_form {LIB}: needs exactly one of line and module', 'module-form-keys neither')


@unit('module-form-module-type')
def case_module_form_module_type(m, tmp):
    """A module value that is not a string fails the schema, and the row check
    refuses it too and keeps it out of the lookup."""
    fixture = form_fixture(m, tmp, HELPERS, [plain_form(module=7)])
    expect(fixture.tree_errors(), f'{m.DONORS}: module_form 1: module has the wrong type', 'module-form-module-type')
    with inside(fixture.root):
        declared, row_errors = m.Tree().routes()[2:4]
    expect(row_errors, f'module_form {LIB} module 7: needs a file, a line or module, a target and a class',
           'module-form-module-type rows')
    assert not declared, f'module-form-module-type lookup: {declared}'


@unit('module-form-sibling-tests')
def case_module_form_sibling_tests(m, tmp):
    """Two inline modules of one file each declare mod tests, and a module row resolves each."""
    files = {f'crates/a/src/{name}/tests.rs': FEATURE + '\npub fn s() {}\n' for name in ('one', 'two')}
    rows = [{'file': LIB, 'module': f'{name}::tests', 'target': f'crates/a/src/{name}/tests.rs', 'class': 'test'}
            for name in ('one', 'two')]
    fixture = form_fixture(m, tmp, '#[cfg(test)]\nmod one {\n    mod tests;\n}\n'
                           '#[cfg(test)]\nmod two {\n    mod tests;\n}\n', rows, files)
    clean(fixture.tree_errors(), 'module-form-sibling-tests')
    with inside(fixture.root):
        found = {s['path']: s['test'] for s in m.Tree().sites()[0] if s['path'] in files}
    assert found == dict.fromkeys(files, True), f'module-form-sibling-tests classes: {found}'


@unit('module-form-line-two-forms')
def case_module_form_line_two_forms(m, tmp):
    """A line row refuses two forms on its line; a module row names each."""
    files = {'crates/a/src/one/a.rs': '', 'crates/a/src/two/b.rs': ''}
    fixture = form_fixture(m, tmp, '#[cfg(test)]\nmod one { mod a; } mod two { mod b; }\n',
                           [{**plain_form(line=22), 'target': 'crates/a/src/one/a.rs'}], files)
    expect(fixture.tree_errors(), f'module_form {LIB}:22 matches 2 unresolved module forms on one line',
           'module-form-line-two-forms')
    fixture.tables['module_form'] = [{**plain_form(module='one::a'), 'target': 'crates/a/src/one/a.rs'},
                                     {**plain_form(module='two::b'), 'target': 'crates/a/src/two/b.rs'}]
    fixture.commit(data=True)
    clean(fixture.tree_errors(), 'module-form-line-two-forms by module')


@unit('donor-path-target')
def case_donor_path_target(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + '#[path = "../shared.rs"]\nmod shared;\n')
    fixture.commit({'crates/a/shared.rs': 'pub fn shared_only() {}\npub fn gamma() {}\n',
                    'crates/a/tests/t.rs': 'fn gamma() {}\n'}, data=True)
    expect(donor_errors(fixture, [donor(scope=['crates/a'], absent=['shared_only'])], 'gk'),
           'donor r1: shared_only remains at crates/a/shared.rs:1', 'donor-path-target')
    clean(donor_errors(fixture, [donor(absent=['shared_only'])], 'gk'), 'donor-path-target scope')
    expect(donor_errors(fixture, [donor(scope=['crates/a'], single='gamma', absent=None)], 'gh'),
           'donor r1: single gamma has 2 production definitions', 'donor-path-target single')


@unit('donor-token-spelling')
def case_donor_tokens(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + 'pub fn\nsubmit_unauthorized() {}\npub fn uses() {\n    canonical_commit :: run();\n}\n'
                      'pub fn r#raw_name() {}\n')
    errors = donor_errors(fixture, [donor(absent=['fn submit_unauthorized', 'canonical_commit::', 'fn raw_name'])], 'gk')
    for text in ('fn submit_unauthorized remains at crates/a/src/lib.rs:21', 'canonical_commit:: remains at crates/a/src/lib.rs:24',
                 'fn raw_name remains at crates/a/src/lib.rs:26'):
        expect(errors, text, f'donor-token-spelling {text}')
    fixture.commit({LIB: SOURCE + 'pub struct S {\n    canonical_commit: ::std::string::String,\n}\n'})
    clean([e for e in donor_errors(fixture, [donor(absent=['canonical_commit::'])], 'gk') if 'canonical' in e],
          'donor-token-spelling field')


@unit('donor-definitions')
def case_donor_definitions(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + 'pub static mut OWNER: usize = 0;\nmacro_rules! made {\n    () => {};\n}\n'
                      'pub fn adapter(shared: fn()) {}\npub fn copy(alpha: u8, gamma: u8) {}\n'
                      'pub fn reverse() {\n    gamma();\n    alpha();\n}\n')
    for name in ('OWNER', 'made'):
        clean(donor_errors(fixture, [donor(single=name, absent=None)], 'gh'), f'donor-definitions {name}')
    retain = donor(**{**RETAIN, 'retain': ['fn adapter'], 'delegates_to': 'shared'})
    expect(donor_errors(fixture, [retain], 'gh'), f'donor r2: adapter adapter at {LIB} does not reference shared',
           'donor-definitions body')
    clean(donor_errors(fixture, [donor(sequences=[['alpha', 'gamma']], absent=None)], 'gh'), 'donor-definitions parameters')


DEFINED = ('fn d_fn() {}\nconst d_const: u8 = 0;\nstatic d_static: u8 = 0;\nstatic mut d_mut: u8 = 0;\nstruct d_struct;\n'
           'enum d_enum {}\nunion d_union {}\ntype d_type = u8;\ntrait d_trait {}\nmod d_mod {}\n'
           'macro_rules! d_macro {\n    () => {};\n}\nfn twice() {}\nfn\ntwice() {}\n')


@unit('definition-forms')
def case_definition_forms(m, tmp):
    names = ('d_fn', 'd_const', 'd_static', 'd_mut', 'd_struct', 'd_enum', 'd_union', 'd_type', 'd_trait', 'd_mod',
             'd_macro', 'twice')
    found = {name: m.definitions(m.blank(DEFINED)[0], name) for name in names}
    assert found == {**dict.fromkeys(names, 1), 'twice': 2}, f'definition-forms: {found}'


@unit('token-find')
def case_token_find(m, tmp):
    code = 'pub fn\n    r#submit() { x x }'
    assert m.find('fn submit', code)[0] == 4, f'token-find offset: {m.find("fn submit", code)}'
    assert m.holds_sequence(['x', 'x'], code) and not m.holds_sequence(['x', 'x', 'x'], code), 'token-find sequence'


@unit('donor-single-scope')
def case_donor_single_scope(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.commit({'crates/b/src/lib.rs': 'pub fn other() {}\npub fn gamma() {}\n'})
    clean(donor_errors(fixture, [donor(single='gamma', absent=None)], 'gh'), 'donor-single-scope')
    expect(donor_errors(fixture, [donor(single='other', absent=None)], 'gh'),
           'donor r1: single other has 0 production definitions', 'donor-single-scope outside')


@unit('pattern-comment')
def case_pattern_comment(m, tmp):
    fixture = Fixture(m, tmp)
    for kind, row, pattern in (('absent', donor(absent=['fn /* obsolete */ beta']), 'fn /* obsolete */ beta'),
                               ('single', donor(absent=None, single='gamma // old'), 'gamma // old'),
                               ('sequence', donor(absent=None, sequences=[['alpha', '/* x */ gamma']]), '/* x */ gamma')):
        expect(donor_errors(fixture, [row]), f'donor r1: pattern {pattern!r} holds a comment', f'pattern-comment {kind}')
    for pattern in ('1.', '1e-3'):
        expect(donor_errors(fixture, [donor(absent=[pattern])]), f'donor r1: pattern {pattern!r} holds a numeric literal',
               f'pattern-comment number {pattern}')
    errors = donor_errors(fixture, [donor(absent=['"https://host:8080"'])])
    assert not [e for e in errors if 'pattern' in e], f'pattern-comment string: {errors}'


BODIES = {'f': 'f(_: [u8; ({1})])', 'g': 'g() -> [u8; {1} + 1]', 'k': 'k() -> Vec<u8>', 'an': 'an() -> B<{ A > C }>',
          'pt': 'pt(P { x }: P)'}


@unit('function-body-rule')
def case_function_body_rule(m, tmp):
    source = ''.join(f'pub fn {signature} {{\n    a();\n    b();\n}}\n' for signature in BODIES.values())
    source += ('pub trait T {\n    fn decl();\n}\npub fn later() {\n    a();\n    b();\n}\n'
               'macro_rules! m {\n    ($i:item,) => {\n        $i\n    };\n}\nm! {\n    fn h() {\n        shared();\n    }\n,}\n')
    fixture = Fixture(m, tmp, SOURCE + source)
    errors = donor_errors(fixture, [donor(sequences=[['a', 'b']], absent=None)], 'gh')
    for name in [*BODIES, 'later']:
        expect(errors, f'{LIB} fn {name} holds the sequence a -> b', f'function-body-rule {name}')
    assert not [e for e in errors if 'fn decl' in e], f'function-body-rule decl: {errors}'
    clean(donor_errors(fixture, [donor(**{**RETAIN, 'retain': ['fn h'], 'delegates_to': 'shared'})], 'gh'),
          'function-body-rule macro item')
    found = {f['name']: f['test'] for f in m.analyse('#[cfg(test)]\nmod t {\n    fn x() {}\n}\nfn y() {}\n')['fns']}
    assert found == {'x': True, 'y': False}, f'function-body-rule test: {found}'


@unit('macro-signature')
def case_macro_signature(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + 'macro_rules! ty {\n    ($t:ty) => {\n        $t\n    };\n}\n'
                      'pub fn nv() -> ! {\n    alpha();\n    gamma();\n}\n'
                      'pub fn mf() -> ty!{()} {\n    alpha();\n}\npub fn mp() -> ty!(u8) {\n    alpha();\n}\n')
    errors = donor_errors(fixture, [donor(**{**RETAIN, 'retain': ['fn mf'], 'delegates_to': 'alpha'})], 'gh')
    expect(errors, f'donor r2: {LIB} fn mf: macro in a function signature', 'macro-signature')
    assert not [e for e in errors if 'is missing' in e], f'macro-signature missing: {errors}'
    errors = donor_errors(fixture, [donor(sequences=[['alpha', 'gamma']], absent=None)], 'gh')
    expect(errors, f'donor r1: {LIB} fn mp: macro in a function signature', 'macro-signature paren')
    expect(errors, f'{LIB} fn nv holds the sequence alpha -> gamma', 'macro-signature never')


@unit('scanner-ambiguous-allowlist')
def case_scanner_ambiguous(m, tmp):
    fixture = Fixture(m, tmp)
    text = ('mod a {\n    fn scan(_: [u8; {1}]) {\n        const ALLOWED: &[&str] = &["x"];\n    }\n}\nmod b {\n'
            '    fn scan(_: [u8; {1}]) {\n'
            '        const ALLOWED: &[&str] = &["y", "z"];\n    }\n}\n')
    fixture.commit({SCAN: text + 'const SOURCE: &str = include_str!("../src/lib.rs");\n', 'crates/a/tests/plain.rs': text},
                   data=True)
    errors = fixture.tree_errors()
    expect(errors, f'{SCAN}:3 and {SCAN}:8: ambiguous allowlist scan::ALLOWED', 'scanner-ambiguous-allowlist')
    assert not [e for e in errors if 'plain.rs' in e], f'scanner-ambiguous-allowlist plain: {errors}'


@unit('nested-fn-excluded')
def case_nested_fn(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + 'pub fn outer() {\n    fn one() {\n        alpha();\n    }\n    fn two() {\n'
                      '        gamma();\n    }\n    fn three() {\n        alpha();\n        gamma();\n    }\n}\n'
                      'pub fn wrap() {\n    fn inner(_: [u8; {1}]) {\n        shared();\n    }\n}\n')
    errors = donor_errors(fixture, [donor(sequences=[['alpha', 'gamma']], absent=None)], 'gh')
    expect(errors, f'{LIB} fn three holds the sequence', 'nested-fn-excluded')
    assert not [e for e in errors if 'fn outer' in e], f'nested-fn-excluded outer: {errors}'
    expect(donor_errors(fixture, [donor(**{**RETAIN, 'retain': ['fn wrap'], 'delegates_to': 'shared'})], 'gh'),
           f'donor r2: adapter wrap at {LIB} does not reference shared', 'nested-fn-excluded wrap')


@unit('include-import')
def case_include_import(m, tmp):
    fixture = Fixture(m, tmp, SOURCE + 'use std::include as load;\n')
    fixture.commit({SCAN: 'use std::include_str as read;\nconst S: &str = read!(concat!("../src/", "lib.rs"));\n',
                    'crates/a/tests/bytes.rs': 'use std::{include_bytes};\n'}, data=True)
    errors = fixture.tree_errors()
    for where in (f'{LIB}:21', f'{SCAN}:1', 'crates/a/tests/bytes.rs:1'):
        expect(errors, f'{where}: unresolved module form', f'include-import {where}')
    fixture.tables['module_form'] = [{'file': file, 'line': line, 'target': LIB, 'class': 'test'}
                                     for file, line in ((LIB, 21), (SCAN, 1), ('crates/a/tests/bytes.rs', 1))]
    fixture.data()
    clean(fixture.tree_errors(), 'include-import declared')


@unit('scanner-local-allowlists')
def case_scanner_local(m, tmp):
    text = ('fn one() {\n    const ALLOWED: &[&str] = &["a"];\n}\nfn two() {\n    const ALLOWED: &[&str] = &["b", "c"];\n}\n'
            'fn three() {\n    { const ALLOWED: &[&str] = &["d"]; }\n    { const ALLOWED: &[&str] = &["e"]; }\n}\n'
            'fn outer() {\n    fn inner() {\n        const ALLOWED: &[&str] = &["f"];\n    }\n}\n'
            'const ALLOWED: &[&str] = &[];\n')
    found = m.analyse(text)['allowlists']
    assert found == {'one::ALLOWED': 1, 'two::ALLOWED': 2, 'three::ALLOWED': 2, 'inner::ALLOWED': 1, 'ALLOWED': 0}, \
        f'scanner-local-allowlists: {found}'
    assert m.analyse(text)['ambiguous'] == [], f'scanner-local-allowlists ambiguous: {m.analyse(text)["ambiguous"]}'


@unit('scanner-renamed')
def case_scanner_renamed(m, tmp):
    fixture = Fixture(m, tmp)
    row = {'suite': SCAN, 'reads': ['../src/lib.rs'], 'allowlists': {'ALLOWED': 2}}
    fixture.tables['scanner'] = [row]
    parent = fixture.change({SCAN: scan_source('ab')})
    fixture.tables['scanner'] = [{**row, 'suite': 'crates/a/tests/moved.rs'}]
    fixture.change({SCAN: None, 'crates/a/tests/moved.rs': scan_source('ab')})
    expect(fixture.pair_errors(parent), 'pair: crates/a/tests/moved.rs allowlist ALLOWED rose to 2', 'scanner-renamed')


@unit('donor-pair-added')
def case_donor_pair_added(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.tables['donor'] = [donor()]
    parent = fixture.change()
    clean(fixture.pair_errors(), 'donor-pair-added initial')
    fixture.tables['donor'] = [donor(), donor(**{**RETAIN, 'deletes': 'k'})]
    fixture.change()
    expect(fixture.pair_errors(parent), 'pair: donor row r2 added without landing its owner or deletion', 'donor-pair-added')
    fixture.change({LIB: SOURCE.replace('pub fn delta() {}', 'pub fn delta() {\n    alpha()\n}')}, landed=['h'])
    clean(fixture.pair_errors(parent), 'donor-pair-added owner')


@unit('inner-frame-propagation')
def case_inner_frames(m, tmp):
    text = '#![cfg(feature = "mainnet-write")]\n#![cfg(test)]\nfn x() {}\n'
    found = [s['test'] for s in m.analyse(text)['sites']]
    assert found == [True], f'inner-frame-propagation: {found}'


def multi_donors(m, tmp, third=False, deleted=False):
    fixture = Fixture(m, tmp)
    fixture.changes.append(('z', []))
    fixture.tables['donor'] = [donor(owner='h', deletes='g' if deleted else 'z', absent=['gone_beta']),
                              donor(key='r2', owner='k', deletes='z', spans=[f'{LIB}:14'],
                                    symbols=['delta'], absent=['gone_delta'])]
    if third:
        fixture.tables['donor'].append(donor(key='r3', owner='z', deletes='z', spans=[f'{LIB}:12'],
                                             symbols=['gamma'], absent=['gone_gamma']))
    parent = fixture.change()
    for row in fixture.tables['donor']:
        row['summary'] = 'updated'
    return fixture, parent


@unit('multi-donor-accept')
def case_multi_donor_accept(m, tmp):
    fixture, parent = multi_donors(m, tmp)
    fixture.change(landed=['h', 'k'])
    errors = fixture.pair_errors(parent)
    assert errors == [], f'multi-donor-accept: {errors}'


@unit('multi-donor-outsider')
def case_multi_donor_outsider(m, tmp):
    fixture, parent = multi_donors(m, tmp, third=True)
    child = fixture.change(landed=['h', 'k'])
    errors = fixture.pair_errors(parent, child)
    assert errors == [f'pair {parent} -> {child}:',
                      'pair: donor row r3 changed without landing its owner or deletion'], \
        f'multi-donor-outsider: {errors}'


@unit('multi-donor-deleted')
def case_multi_donor_deleted(m, tmp):
    fixture, parent = multi_donors(m, tmp, deleted=True)
    child = fixture.change(landed=['h', 'k'])
    errors = fixture.pair_errors(parent, child)
    assert errors == [f'pair {parent} -> {child}:',
                      'pair: donor row r1 changed after its deletion landed: summary differs'], \
        f'multi-donor-deleted: {errors}'


@unit('multi-r5')
def case_multi_r5(m, tmp):
    fixture = Fixture(m, tmp)
    source = ungate(SOURCE, 'gamma').replace(FEATURE + '\npub fn alpha', 'pub fn alpha', 1)
    source = source.replace('pub fn delta', FEATURE + '\npub fn delta') + FEATURE + '\npub fn epsilon() {}\n'
    retained = [{'crate': A, 'identity': f'{A}:src/lib::fn {name}', 'change': key, 'reason': 'r'}
                for name, key in [('delta', 'k'), ('epsilon', 'h')]]
    fixture.change({LIB: source}, landed=['k', 'h'], ungated=ungated('gamma'), retained=retained)
    errors = fixture.pair_errors()
    assert errors == [], f'multi-r5 accepted: {errors}'
    for row in retained:
        fixture.tables['retained'] = [r for r in retained if r != row]
        child = fixture.change()
        errors = fixture.pair_errors(child=child)
        assert errors == [f'pair {fixture.init} -> {child}:',
                          f'R5: {row["identity"]} is newly gated without a retained row of k, h'], \
            f'multi-r5 missing: {errors}'
    fixture.tables['retained'] = [{**r, 'change': 'g'} for r in retained]
    child = fixture.change()
    errors = fixture.pair_errors(child=child)
    assert errors == [f'pair {fixture.init} -> {child}:'] + [
        f'R5: {r["identity"]} is newly gated without a retained row of k, h' for r in retained], \
        f'multi-r5 old key: {errors}'


@unit('event-diverged')
def case_event_diverged(m, tmp):
    fixture = Fixture(m, tmp)
    fixture.git('branch', 'topic')
    base = fixture.change(landed=['h'])
    fixture.git('checkout', '-q', 'topic')
    fixture.landed = ['g']
    head = fixture.change(landed=['k'])
    fixture.git('checkout', '-q', 'next')
    fixture.git('merge', '-q', '--no-ff', '--no-commit', '-s', 'ours', 'topic')
    fixture.landed = ['g', 'h', 'k']
    fixture.commit(data=True)
    code, output = fixture.main('event', EVENT_NAME='pull_request', BASE_REF='next', BASE_SHA=base, HEAD_SHA=head)
    assert (code, output.splitlines()) == (0, []), f'event-diverged: {output}'


@unit('multi-donor-deletion-added')
def case_multi_donor_deletion_added(m, tmp):
    fixture, _ = multi_donors(m, tmp)
    rows = fixture.tables['donor']
    fixture.tables['donor'] = [{**rows[0], 'owner': 'z', 'deletes': 'h'}]
    parent = fixture.change()
    fixture.tables['donor'] = [{**row, 'owner': 'z', 'deletes': key} for row, key in zip(rows, ['h', 'k'])]
    fixture.tables['donor'][0]['summary'] = 'changed again'
    fixture.change(landed=['h', 'k'])
    errors = fixture.pair_errors(parent)
    assert errors == [], f'multi-donor-deletion-added: {errors}'


@unit('r5-initial-inventory')
def case_r5_initial_inventory(m, tmp):
    fixture = Fixture(m, tmp)
    retained = [{'crate': A, 'identity': f'{A}:src/lib::fn delta', 'change': 'h', 'reason': 'r'}]
    fixture.change({LIB: ungate(SOURCE, 'gamma').replace('pub fn delta', FEATURE + '\npub fn delta')},
                   landed=['h'], ungated=ungated('gamma'), retained=retained)
    errors = fixture.pair_errors(fixture.baseline)
    assert errors == [], f'r5-initial-inventory: {errors}'


def event_range(m, tmp, landed):
    fixture = Fixture(m, tmp)
    fixture.tables['donor'] = [donor()]
    parent = fixture.change()
    fixture.git('branch', 'topic')
    base = fixture.change(landed=['h'])
    fixture.git('checkout', '-q', 'topic')
    fixture.landed = ['g']
    fixture.tables['donor'] = [donor(summary='updated')]
    bad = fixture.change()
    fixture.tables['donor'] = [donor()]
    head = fixture.change(landed=landed)
    fixture.git('checkout', '-q', 'next')
    fixture.git('merge', '-q', '--no-ff', '-s', 'ours', '-m', 'merge', 'topic')
    return fixture, parent, bad, base, head


@unit('event-range-comparison')
def case_event_range_comparison(m, tmp):
    fixture, parent, bad, base, head = event_range(m, tmp, ['h'])
    code, output = fixture.main('event', EVENT_NAME='pull_request', BASE_REF='next', BASE_SHA=base, HEAD_SHA=head)
    assert (code, output.splitlines()) == (1, [f'pair {parent} -> {bad}:',
        'pair: donor row r1 changed without landing its owner or deletion']), f'event-range-comparison: {output}'


@unit('event-range-unchanged')
def case_event_range_unchanged(m, tmp):
    fixture, _, _, base, head = event_range(m, tmp, [])
    code, output = fixture.main('event', EVENT_NAME='pull_request', BASE_REF='next', BASE_SHA=base, HEAD_SHA=head)
    assert (code, output.splitlines()) == (0, []), f'event-range-unchanged: {output}'


@unit('grep-answers')
def case_grep_answers(m, tmp):
    """Only a completed search is an answer; a pattern that git refuses raises its error text."""
    fixture = Fixture(m, tmp)
    # Another pattern type of the user accepts '[', and another locale translates the error text.
    fixture.git('config', 'grep.patternType', 'basic')
    with inside(fixture.root), unittest.mock.patch.dict(os.environ, LC_ALL='C'):
        for tree in (m.Tree(), m.Tree('HEAD')):
            assert tree.grep('no_such_name') == [], 'grep-answers no match'
            try:
                found = tree.grep('[')
            except ValueError as error:
                assert 'fatal: ' in str(error), f'grep-answers text: {error}'
            else:
                raise AssertionError(f'grep-answers refused pattern: {found}')


MUTATIONS = {
    'grep-answers': ('grep-answers', 'answers=(0, 1))', 'answers=range(256))', 'grep-answers refused pattern:'),
    'grep-no-match': ('grep-answers', 'answers=(0, 1))', 'answers=(0,))', 'git grep'),
    'moved-covered': ('moved-delivery', "        covered.add(row['to'])", '        pass', 'moved-delivery:'),
    'landed-multiline-order': ('landed-multiline', 'return set(value) if L(value) else set()',
                              'return value if L(value) else []', 'landed-multiline pull request:'),
    'landed-multiline-parse': ('landed-multiline', "value = tomllib.loads(text[1]).get('landed', [])",
                              "value = [] if 'landed = [\\n' in text[1] else tomllib.loads(text[1]).get('landed', [])",
                              'landed-multiline pull request:'),
    'landed-multiline-addition': ('landed-multiline-addition',
                                 "added = [key for key in donors['landed'] if key not in (old_donors or {}).get('landed', [])]",
                                 "added = donors['landed'][len((old_donors or {}).get('landed', [])):]",
                                 'landed-multiline-addition'),
    **{f'landed-multiline-monotonic-{mode}': (f'landed-multiline-removal-{mode}',
                                            "if key not in donors['landed']:", 'if False:',
                                            f'landed-multiline-removal-{mode}:')
       for mode in ('base', 'push', 'pull-request')},
    'multi-owner': ('multi-donor-accept', "changes = set(added)", 'changes = set(added[:1])', 'multi-donor-accept:'),
    'multi-outsider': ('multi-donor-outsider', "elif row['owner'] not in changes and row['deletes'] not in changes:",
                       'elif False:', 'multi-donor-outsider:'),
    'multi-deleted': ('multi-donor-deleted', "if row['deletes'] in old_donors['landed']:", 'if False:',
                      'multi-donor-deleted:'),
    'multi-retained': ('multi-r5', "for r in retained if r['change'] in changes}",
                       "for r in retained if r['change'] == added[0]}", 'multi-r5 accepted:'),
    'multi-diagnostic': ('multi-r5', '", ".join(added) or None', '", ".join(sorted(added)) or None', 'multi-r5 missing:'),
    'multi-old-key': ('multi-r5', "if key not in (old_donors or {}).get('landed', [])]", ']', 'multi-r5 missing:'),
    'multi-r5-old-key': ('multi-r5', 'changes = set(added)', "changes = set(donors['landed'])", 'multi-r5 old key:'),
    'multi-deletion-added': ('multi-donor-deletion-added', " and row['deletes'] not in changes:", ':',
                             'multi-donor-deletion-added:'),
    'initial-added': ('r5-initial-inventory', "(old_donors or {}).get('landed', [])",
                      "(old_donors or {'landed': donors['landed']}).get('landed', [])", 'r5-initial-inventory:'),
    'event-merge-base': ('event-range-comparison', "base = git('merge-base', env['BASE_SHA'], env['HEAD_SHA']).strip()",
                         "base = env['BASE_SHA']", 'event-range-comparison:'),
    'event-walk-required': ('event-range-comparison', "pairs += first_parent(base, env['HEAD_SHA'])",
                            'pairs += []', 'event-range-comparison:'),
    'event-diverged': ('event-diverged', "base = git('merge-base', env['BASE_SHA'], env['HEAD_SHA']).strip()",
                       "base = env['BASE_SHA']", 'event-diverged:'),
    'event-compare-base': ('event-range-comparison', "if landed(base) != landed(env['HEAD_SHA']):",
                           "if landed(env['BASE_SHA']) != landed(env['HEAD_SHA']):", 'event-range-comparison:'),
    'event-compare-unchanged': ('event-range-unchanged', "if landed(base) != landed(env['HEAD_SHA']):",
                                'if True:', 'event-range-unchanged:'),
    'r5-none-message': ('r5-new-identity', '", ".join(added) or None', '", ".join(added)', 'r5-new-identity:'),
    'polarity-off': ('polarity-negative', 'if never(node, {ATOM: False}):', 'if never(node, {ATOM: True}):',
                     'polarity-negative:'),
    'polarity-on': ('polarity-positive', "        return 'positive'", "        return 'mixed'", 'polarity-positive:'),
    'polarity-mixed': ('polarity-mixed', "    return 'negative' if never(node, {ATOM: True}) else 'mixed'",
                       "    return 'negative'", 'polarity-mixed:'),
    'multiline-end': ('polarity-multiline', "'end': line(end - 1)", "'end': line(start)", 'polarity-multiline:'),
    'doctest-class': ('classes', "else 'doctest' if 'compile_fail' in value", "else 'doctest' if 'compile_fail' in rest",
                      'classes:'),
    'unrecognized-env': ('unrecognized', " or 'CARGO_FEATURE_MAINNET_WRITE' in v]", ']', 'unrecognized:'),
    'variant-field': ('identities', '{"field" if member[2] else "variant"}', 'field', 'identities:'),
    'include-tests': ('test-sites', 'for m in re.finditer(INCLUDE, code):', 'for m in []:',
                      'test-sites:'),
    'required-features': ('required-features', "if FEATURE in entry.get('required-features', []):", 'if False:',
                          'required-features:'),
    'test-only': ('accept-inventory', "return node is not None and never(node, {'test': False})", 'return False',
                  'accept-inventory:'),
    'r1-equality': ('r1-off-by-one', 'if actual != counts:  # A departed member keeps an all-zero row.',
                    'if actual is None:', 'r1-off-by-one'),
    'literal-check': ('literal-counts', 'if literals != BASELINE_LITERALS:', 'if False:', 'literal-counts:'),
    'literal-text': ('baseline-literal-counts', "'literal': text[start:end] == LITERAL", "'literal': True",
                     'baseline-literal-counts:'),
    'baseline-present': ('baseline-missing', "!= 'commit':", "== 'missing':", 'baseline-missing:'),
    'r2-ratchet': ('r2-added-positive', 'if now > was:', 'if now > was + 1:', 'r2-added-positive:'),
    'r2-ungated-row': ('r2-removed-accept', 'if key not in ungated and key not in moved:', 'if key not in moved:',
                       'r2-removed-accept:'),
    'r2-classes': ('r2-mixed', 'RATCHET = CLASSES[:-1]', "RATCHET = ('positive',)", 'r2-mixed:'),
    'r3-ungated': ('r3-missing-ungated', 'if key not in ungated and key not in moved:', 'if False:',
                   'r3-missing-ungated:'),
    'append-only': ('r3-ungated-shrunk', 'if new[:len(old)] != old:', 'if False:', 'r3-ungated-shrunk:'),
    'moved-to': ('r3-moved-accept', "justified |= {(r['crate'], r['to']) for r in new_moves}", 'pass',
                 'r3-moved-accept:'),
    'moved-from': ('r3-moved-ungated-from', "if (row['crate'], row['from']) not in movable:", 'if False:',
                   'r3-moved-ungated-from:'),
    'moved-chain': ('r3-moved-accept', "movable.add((row['crate'], row['to']))", 'pass', 'r3-moved-accept both:'),
    'moved-chain-order': ('r3-moved-accept', 'movable = set(was)',
                          "movable = set(was) | {(r['crate'], r['to']) for r in new_moves}", 'r3-moved-accept reversed:'),
    'moved-crate': ('r3-moved-cross-crate', "if not (row['from'].startswith(row['crate'] + ':') and row['to'].startswith(row['crate'] + ':')):",
                    'if False:', 'r3-moved-cross-crate:'),
    'r4-identity': ('regate-offset', "if site['cls'] != 'doctest' and any(", "if False and any(", 'regate-offset:'),
    'r4-inside': ('regate-descendant', "(site['identity'] == i or site['identity'].startswith(i + '::'))",
                  "site['identity'] == i", 'regate-descendant:'),
    'r4-forms': ('regate-forms', "if site['cls'] != 'doctest' and any(", "if site['cls'] == 'positive' and any(",
                 'regate-forms 0:'),
    'r5-justified': ('r5-new-identity', 'if key not in justified:', 'if False:', 'r5-new-identity:'),
    'r5-retained': ('r5-retained-accept', "justified = {(r['crate'], r['identity']) for r in retained if r['change'] in changes}",
                    'justified = set()', 'r5-retained-accept:'),
    'r5-change': ('r5-retained-other-change', "for r in retained if r['change'] in changes}", 'for r in retained}',
                  'r5-retained-other-change:'),
    'r6-undeclared': ('doctest-fall-undeclared',
                      "            errors.append(f'R6: {crate} doctest count fell from {was} to {now} in {commit}; '\n"
                      "                          'the commit declares no doctests_removed for it')",
                      '            pass', 'doctest-fall-undeclared:'),
    'r6-declared': ('doctest-fall-declared', "if row['key'] in added else ()", 'if False else ()',
                    'doctest-fall-declared:'),
    'r6-mismatch': ('doctest-declared-mismatch', 'elif was > now and declared[crate] != was - now:', 'elif False:',
                    'doctest-declared-mismatch:'),
    'r6-no-fall': ('doctest-declared-no-fall', 'elif was <= now and crate in declared:', 'elif False:',
                   'doctest-declared-no-fall:'),
    'r6-member': ('doctests-removed-malformed', 'if member not in members:', 'if False:',
                  "doctests-removed-malformed {'stellar-agent-zz': 1}:"),
    'r6-count': ('doctests-removed-malformed', 'elif not I(count) or count < 1:', 'elif False:',
                 "doctests-removed-malformed {'stellar-agent-a': 0}:"),
    'variant-split-unit': ('variant-after-unit', "head[head.rfind(',') + 1:]", 'head', 'variant-after-unit:'),
    'variant-split-tuple': ('variant-after-tuple', "head[head.rfind(',') + 1:]", 'head', 'variant-after-tuple:'),
    'member-union': ('member-removed-undeclared', 'parent.members().keys() | child.members().keys() | declared.keys()',
                     'child.members().keys() | declared.keys()', 'member-removed-undeclared:'),
    'departed-row': ('member-removed-declared', 'if actual != counts:  # A departed member keeps an all-zero row.',
                     'if crate not in measured or actual != counts:', 'member-removed-declared:'),
    'renamed-member': ('member-renamed', 'was, now = gated(old_sites), gated(new_sites)',
                       "was, now = gated([s for s in old_sites if s['crate'] in child.members()]), gated(new_sites)",
                       'member-renamed:'),
    'spaced-path': ('declared-spaced-path', "head = re.compile(r'\\s*(?:r#)?(\\w+)\\s*(\\(|=)?')",
                    "head = re.compile(r'(?:r#)?(\\w+)\\s*(\\(|=)?')", 'declared-spaced-path:'),
    'inline-path': ('declared-inline-module', 'or len(stack) > 1 or len(paths) > 1', 'or len(paths) > 1',
                    'declared-inline-module alone:'),
    'declared-twice': ('declared-twice', 'edges.setdefault((path, mod_rs), []).append(((target, child_rs), gated))',
                       'edges[(path, mod_rs)] = [e for e in edges.get((path, mod_rs), []) if e[0][0] != target]'
                       ' + [((target, child_rs), gated)]', 'declared-twice:'),
    'multiline-path': ('route-multiline-path', "head = re.compile(r'\\s*(?:r#)?(\\w+)\\s*(\\(|=)?')",
                       "head = re.compile(r'(?:r#)?(\\w+)\\s*(\\(|=)?')", 'route-multiline-path:'),
    'cfg-attr-path': ('route-cfg-attr-path', "PATH_ARG = re.compile(r'\\bpath\\s*=')", "PATH_ARG = re.compile(r'(?!x)x')",
                      'route-cfg-attr-path:'),
    'include-literal': ('route-include-concat', "            else ('unresolved', None, test, line(m.start())))",
                        "            else ('include', 'missing.rs', test, line(m.start())))", 'route-include-concat:'),
    'form-class': ('module-form-rows-invalid', "* (row['class'] not in ('test', 'production'))", '* False',
                   'module-form-rows-invalid class must be test or production:'),
    'lib-and-main': ('route-lib-and-main', "parts in (['src', 'lib.rs'], ['src', 'main.rs'], ['build.rs'])",
                     "parts in (['src', 'lib.rs'], ['build.rs'])", 'route-lib-and-main:'),
    'path-mod-rs': ('route-path-parent-child', "found = [(posixpath.normpath(posixpath.join(posixpath.dirname(path), value.replace('\\\\', '/'))), test, True)]",
                    "found = [(posixpath.normpath(posixpath.join(posixpath.dirname(path), value.replace('\\\\', '/'))), test, False)]",
                    'route-path-parent-child:'),
    'windows-manifest-path': ('windows-path-routes', "root(posixpath.normpath(f'{directory}/{entry[\"path\"]}'.replace('\\\\', '/')), kind not in ('lib', 'bin'))",
                              "root(os.path.normpath(f'{directory}/{entry[\"path\"]}'), kind not in ('lib', 'bin'))",
                              'windows-path-routes:'),
    'windows-route-path': ('windows-path-routes', "found = [(posixpath.normpath(posixpath.join(posixpath.dirname(path), value.replace('\\\\', '/'))), test, True)]",
                           "found = [(os.path.normpath(os.path.join(os.path.dirname(path), value)), test, True)]",
                           'windows-path-routes:'),
    'spaced-hash': ('candidate-spellings', "TOKEN = re.compile(r'#\\s*!?\\s*\\[|", "TOKEN = re.compile(r'#!?\\[|",
                    'candidate-spellings'),
    'raw-ident': ('candidate-spellings', "r'(mod)\\s+(?:r#)?(\\w+)\\s*$'", "r'(mod)\\s+(\\w+)\\s*$'", 'candidate-spellings'),
    'include-spacing': ('candidate-spellings', "INCLUDE = r'\\binclude\\s*!\\s*[(\\[{]'", "INCLUDE = r'\\binclude!\\('",
                        'candidate-spellings'),
    'attribute-order': ('cfg-attr-after-path', 'if len(paths) < len(marks) or len(stack) > 1', 'if len(stack) > 1',
                        'cfg-attr-after-path:'),
    'every-file': ('unreached-file-forms', "if crate:  # Every member file's unresolved forms count, reached or not.",
                   'if False:', 'unreached-file-forms:'),
    'root-merge': ('root-merge', 'roots[path] = roots.get(path, test) and test', 'roots[path] = test', 'root-merge:'),
    'duplicate-rows': ('module-form-duplicates', 'if form is not None and claimed.count(form) > 1:',
                       'if False:', 'module-form-duplicates:'),
    'every-row': ('module-form-duplicates', 'claimed = [form for _, _, form, _ in checked if form is not None]',
                  'claimed = [form for _, _, form, bad in checked if form is not None and not bad]',
                  'module-form-duplicates:'),
    'lookup-after-validation': ('module-form-lookup-validated', '        if not bad:\n            lookup[form] = row',
                                '        lookup[form] = row', 'module-form-lookup-validated:'),
    'module-path': ('module-form-line-shift', "module = '::'.join([frame[1] for frame in stack[1:]] + [mod[2]])",
                    'module = mod[2]', 'module-form-line-shift module:'),
    'module-hint': ('module-form-line-shift', "hint = f' (module = \"{module}\")' if module else ''", "hint = ''",
                    'module-form-line-shift hint:'),
    'module-plain-marks': ('module-form-not-plain', "plain = not marks and all(", 'plain = all(',
                           'module-form-not-plain path:'),
    'module-plain-frames': ('module-form-not-plain', "all(frame[0] == 'mod' for frame in stack[1:])", 'True',
                            'module-form-not-plain block:'),
    'row-no-form': ('module-form-no-form', "bad.append(f'{where} matches no unresolved module form')", 'pass',
                    'module-form-no-form:'),
    'row-two-forms': ('module-form-two-forms', 'elif len(matches) > 1:', 'elif False:', 'module-form-two-forms:'),
    'row-line-two-forms': ('module-form-line-two-forms', 'elif len(matches) > 1 and by_line:', 'elif False:',
                           'module-form-line-two-forms:'),
    'row-twice': ('module-form-twice', 'if form is not None and claimed.count(form) > 1:', 'if False:',
                  'module-form-twice module:'),
    'row-module-type': ('module-form-module-type', "if by_line else S(row['module']))", 'if by_line else True)',
                        'module-form-module-type rows:'),
    'row-keys': ('module-form-keys', "if by_line == ('module' in row):", 'if False:', 'module-form-keys both:'),
    'lookup-module': ('module-form-sibling-tests', 'row = declared.get((path, line, value))',
                      'row = declared.get((path, line, None))', 'module-form-sibling-tests classes:'),
    'raw-attribute': ('raw-attribute-names', "head = re.compile(r'\\s*(?:r#)?(\\w+)\\s*(\\(|=)?')",
                      "head = re.compile(r'\\s*(\\w+)\\s*(\\(|=)?')", 'raw-attribute-names'),
    'include-space': ('include-space-before-paren', "re.compile(r'include!\\s*\\(\\s*\"[^\"]*\"\\s*\\)')",
                      "re.compile(r'include!\\(\\s*\"[^\"]*\"\\s*\\)')", 'include-space-before-paren'),
    'donor-accept': ('donor-accept', 'path2 == path and first <= last2 and first2 <= last', 'path2 == path',
                     'donor-accept:'),
    'donor-kind': ('donor-refusals', "if row['kind'] not in ('remove', 'retain'):", 'if False:',
                   'donor-refusals donor r1: kind must'),
    'donor-owner': ('donor-refusals', "        for name in ('owner', 'deletes'):\n            if row[name] not in known:",
                    "        for name in ('owner', 'deletes'):\n            if False:", 'donor-refusals donor r1: unknown owner'),
    'donor-retain': ('donor-refusals', "if row['kind'] == 'retain' and not all(", "if False and not all(",
                     'donor-refusals donor r1: a retain row'),
    'donor-pending': ('donor-refusals', "if 'pending_expansion' in row and row['owner'] in landed:", 'if False:',
                      'donor-refusals pending_expansion'),
    'donor-symbol': ('donor-refusals', "if claimed.setdefault(symbol, row['key']) != row['key']:", 'if False:',
                     'donor-refusals symbol beta'),
    'donor-overlap': ('donor-refusals', "if other != row['key'] and path2 == path", "if False and path2 == path",
                      'donor-refusals overlaps'),
    'donor-duplicate': ('donor-refusals', ", ('donor', [r['key'] for r in donors.get('donor', [])])", '',
                        'donor-refusals duplicate donor key'),
    'donor-absent': ('donor-absent-tokens', '    if removal:\n', '    if False:\n', 'donor-absent-tokens:'),
    'donor-deletes-landed': ('donor-accept', "removal = row['kind'] == 'remove' and row['deletes'] in landed",
                             "removal = row['kind'] == 'remove'", 'donor-accept:'),
    'donor-remove-kind': ('donor-absent-tokens', "removal = row['kind'] == 'remove' and ", 'removal = ',
                          'donor-absent-tokens retain:'),
    'donor-production': ('donor-absent-tokens', 'files = [(path, tree.production(path)) for path in',
                         'files = [(path, tree.read(path)) for path in', 'donor-absent-tokens kept:'),
    'donor-single': ('donor-single', 'if count != 1:', 'if count > 1:', 'donor-single nothing:'),
    'donor-sequence': ('donor-sequence', 'if holds_sequence(sequence, body):', 'if False:', 'donor-sequence:'),
    'donor-sequence-single': ('donor-sequence', "if fn['name'] != row.get('single') else []", 'if True else []',
                              'donor-sequence single:'),
    'donor-delegates': ('donor-adapter', "if not find(row['delegates_to'], body):", 'if False:',
                        'donor-adapter:'),
    'donor-adapter-missing': ('donor-adapter', 'for name in sorted(adapters - found):', 'for name in []:',
                              'donor-adapter missing:'),
    'donor-changed': ('donor-pair', "elif row['owner'] not in changes and row['deletes'] not in changes:", 'elif False:',
                      'donor-pair changed:'),
    'donor-deleted': ('donor-pair', "if row['deletes'] in old_donors['landed']:", 'if False:', 'donor-pair deleted:'),
    'rename-faults': ('donor-pair', 'for key, fault in rename_faults(parent, child, closed).items():',
                      'for key, fault in ():', 'donor-pair deleted:'),
    'rename-row': ('donor-rename', 'closed[key] = old.get(key, {}), rows[key]', 'closed[key] = rows[key], rows[key]',
                   'donor-rename undefined:'),
    'rename-fields': ('donor-rename', "('scope', 'absent', 'single', 'sequences', 'retain', 'delegates_to')",
                      "('scope', 'absent', 'single', 'sequences', 'retain')", 'donor-rename:'),
    'rename-flat': ('donor-rename', 'else [len(value), *', 'else [*', 'donor-rename shorter:'),
    'rename-keys': ('donor-rename', 'if old.keys() != new.keys():', 'if False:', 'donor-rename removed field:'),
    'rename-equal': ('donor-rename', 'if old[field] == new[field]:', 'if False:', 'donor-rename:'),
    'rename-other-field': ('donor-rename', 'if field not in RENAMED:', "if field not in (*RENAMED, 'spans'):",
                           'donor-rename spans:'),
    'rename-length': ('donor-rename', 'if before != after:', 'if False:', 'donor-rename shorter:'),
    'rename-scope': ('donor-rename', "[text] if field == 'scope' else lexed(text)", 'lexed(text)', 'donor-rename:'),
    'rename-words': ('donor-rename', "else lexed(text)[0].split('\\0') for text in", 'else [text] for text in',
                     'donor-rename:'),
    'rename-count': ('donor-rename', 'if len(words) != len(others):', 'if False:', 'donor-rename tokens:'),
    'rename-pairs': ('donor-rename', ' if pair[0] != pair[1])', ')', 'donor-rename:'),
    'rename-moved': ('donor-rename', "'--diff-filter=R'", "'--diff-filter=T'", 'donor-rename:'),
    'rename-quoted': ('donor-rename-root', "'-z', parent.rev, *filter(None, [child.rev])).split('\\0')",
                      "parent.rev, *filter(None, [child.rev])).replace('\\t', '\\0').replace('\\n', '\\0').split('\\0')",
                      'donor-rename-root:'),
    'rename-slash-old': ('donor-rename-root', "len(old.rstrip('/'))", 'len(old)', 'donor-rename-root:'),
    'rename-path': ('donor-rename', 'if scoped and {', 'if False and {', 'donor-rename path before:'),
    'rename-path-any': ('donor-rename', '[old])} != {True}:', '[old])} == {False}:', 'donor-rename path absent:'),
    'rename-path-each': ('donor-rename-root', '[old])} != {True}:', '[old])}.isdisjoint({True}):', 'donor-rename-root part:'),
    'rename-names': ('donor-rename', 'in () if scoped else (', 'in (', 'donor-rename:'),
    'rename-kind': ('donor-rename-root', "(field == 'scope', *pair)", '(False, *pair)', 'donor-rename-root:'),
    'rename-identifier': ('donor-rename', 'return name.isidentifier() and any(', 'return any(', 'donor-rename punctuation:'),
    'rename-production': ('donor-rename', 'any(name in tree.read(path) and definitions(tree.production(path), name)',
                          'any(name in tree.read(path)', 'donor-rename nowhere:'),
    'rename-one-to-one': ('donor-rename', 'if sum(scoped == s and (old == a or new == b) for s, a, b in every) > 1:',
                          'if False:', 'donor-rename merged:'),
    'rename-one-old': ('donor-rename-rows', '(old == a or new == b)', 'new == b', 'donor-rename-rows one old:'),
    'rename-one-kind': ('donor-rename-root', 'scoped == s and (', '(', 'donor-rename-root:'),
    'rename-across-rows': ('donor-rename-rows', '    every = set().union(*renames.values())\n'
                           '    for key, scoped, old, new in sorted((key, *pair) for key, pairs in renames.items() for pair in pairs):\n',
                           '    for key, scoped, old, new in sorted((key, *pair) for key, pairs in renames.items() for pair in pairs):\n'
                           '        every = renames[key]\n',
                           'donor-rename-rows one new:'),
    'rename-sides': ('donor-rename', ", (new, 'child', child, parent)):", ',):', 'donor-rename defined before:'),
    'rename-defined': ('donor-rename', 'if not exists(tree, name):', 'if False:', 'donor-rename undefined:'),
    'rename-both': ('donor-rename', 'elif exists(other, name):', 'elif False:', 'donor-rename still defined:'),
    'scanner-unlisted': ('scanner-rows', 'for suite in sorted(found.keys() - rows.keys()):', 'for suite in []:',
                         'scanner-rows:'),
    'scanner-reads': ('scanner-rows', "if sorted(rows[suite]['reads']) != found[suite]['reads']:", 'if False:',
                      'scanner-rows scanner'),
    'scanner-allowlist': ('scanner-rows', 'if count > before.get(name, 0):', 'if False:', 'scanner-rows rose:'),
    'scanner-duplicate': ('scanner-rows', "('scanner', [r['suite'] for r in donors.get('scanner', [])])", "('scanner', [])",
                          'scanner-rows duplicate scanner key'),
    'scanner-rename': ('scanner-renamed', "before = old_scan.get(suite, {}).get('allowlists', {})",
                       "before = old_scan.get(suite, {}).get('allowlists', row['allowlists'])", 'scanner-renamed:'),
    'allowlist-fn-key': ('scanner-local-allowlists', "name = f'{inner[\"name\"]}::{m[1]}' if inner else m[1]", 'name = m[1]',
                         'scanner-local-allowlists:'),
    'allowlist-sum': ('scanner-local-allowlists', "out['allowlists'].get(name, 0) + sum(", 'sum(', 'scanner-local-allowlists:'),
    'allowlist-innermost': ('scanner-local-allowlists', "key=lambda f: f['start'], default=None)",
                            "key=lambda f: -f['start'], default=None)", 'scanner-local-allowlists:'),
    'read-spacing': ('scanner-unresolved-read', "PLAIN_READ = re.compile(r'include_str\\s*!", "PLAIN_READ = re.compile(r'include_str!",
                     'scanner-unresolved-read plain:'),
    'read-delimiter': ('scanner-unresolved-read', "[(\\[{]\\s*\"[^\"]*\"\\s*[)\\]}]')", "\\(\\s*\"[^\"]*\"\\s*\\)')",
                       'scanner-unresolved-read plain:'),
    'single-scope': ('donor-single-scope', "count = sum(definitions(code, row['single']) for _, code in files)",
                     "count = sum(definitions(tree.production(p), row['single']) for p in sorted(tree.routes()[4])"
                     " if p.endswith('.rs'))", 'donor-single-scope:'),
    'pattern-comment': ('pattern-comment', "if FD['rust_code'](pattern)[0] != pattern:", 'if False:',
                        'pattern-comment absent:'),
    'pattern-string': ('pattern-comment', "if FD['rust_code'](pattern)[0] != pattern:", "if re.search(r'//|/\\*', pattern):",
                       'pattern-comment string:'),
    'pattern-single': ('pattern-comment', "+ [row.get('single', '')] +", '+', 'pattern-comment single:'),
    'pattern-sequences': ('pattern-comment', "+ sum(row.get('sequences', []), [])", '', 'pattern-comment sequence:'),
    'pattern-numeric': ('pattern-comment', 'if any(word[0].isdigit() for word in LEX.findall(blank(pattern)[0])):', 'if False:',
                        'pattern-comment number 1.:'),
    'pattern-numeric-string': ('pattern-comment', 'LEX.findall(blank(pattern)[0])', 'LEX.findall(pattern)',
                               'pattern-comment string:'),
    'body-groups': ('function-body-rule', "if code[pos] in '([' or code[pos] == '{' and depth:",
                    "if code[pos] == '{' and depth:", 'function-body-rule f:'),
    'body-paren': ('function-body-rule', "if code[pos] in '([' or", "if code[pos] in '[' or", 'function-body-rule pt:'),
    'body-bracket': ('function-body-rule', "if code[pos] in '([' or", "if code[pos] in '(' or", 'function-body-rule g:'),
    'body-brace-depth': ('function-body-rule', " or code[pos] == '{' and depth:", ':', 'function-body-rule an:'),
    'body-arrow': ('function-body-rule', " and code[pos - 1] != '-')", ')', 'function-body-rule g:'),
    'body-angle': ('function-body-rule', "depth += (code[pos] == '<') -", 'depth += 0 -', 'function-body-rule k:'),
    'body-semicolon': ('function-body-rule', "if code[pos] in '{;':", "if code[pos] == '{':", 'function-body-rule decl:'),
    'body-test': ('function-body-rule', "'test': any(a <= m.start() < b for a, b in tests)", "'test': False",
                  'function-body-rule test:'),
    'ambiguous-signature': ('scanner-ambiguous-allowlist', "if code[pos] in '([' or code[pos] == '{' and depth:",
                            "if code[pos] == '{' and depth:", 'scanner-ambiguous-allowlist:'),
    'body-following-token': ('function-body-rule', "            if fn['test']:\n                continue\n",
                             "            if fn['test']:\n                continue\n"
                             "            if re.compile(r'\\s*[>\\],]').match(code, fn['end']):\n"
                             "                errors.append(f'{where}: {path} fn {fn[\"name\"]} has a brace in its signature')\n"
                             "                continue\n", 'function-body-rule macro item:'),
    'macro-detect': ('macro-signature', "'macro': bool(re.compile(r'\\w\\s*!\\s*(?:[(\\[{]|$)').search(code, m.end(), pos))",
                     "'macro': False", 'macro-signature:'),
    'macro-chosen-body': ('macro-signature', "!\\s*(?:[(\\[{]|$)')", "!\\s*[(\\[{]')", 'macro-signature:'),
    'macro-group': ('macro-signature', "!\\s*(?:[(\\[{]|$)')", "!\\s*(?:$)')", 'macro-signature paren:'),
    'macro-path': ('macro-signature', "re.compile(r'\\w\\s*!\\s*", "re.compile(r'!\\s*", 'macro-signature never:'),
    'macro-sequences': ('macro-signature', "if fn['macro'] and (fn['name'] in adapters or row.get('sequences')):",
                        "if fn['macro'] and (fn['name'] in adapters):", 'macro-signature paren:'),
    'macro-found': ('macro-signature', "                found.add(fn['name'])\n                continue",
                    '                continue', 'macro-signature missing:'),
    'macro-bounds': ('macro-signature', '.search(code, m.end(), pos))', '.search(code, m.end()))', 'macro-signature never:'),
    'nested-signature':('nested-fn-excluded', "if code[pos] in '([' or code[pos] == '{' and depth:",
                         "if code[pos] == '{' and depth:", 'nested-fn-excluded wrap:'),
    'ambiguous-allowlist': ('scanner-ambiguous-allowlist', "if other[0] != (inner and inner['start']):", 'if False:',
                            'scanner-ambiguous-allowlist:'),
    'ambiguous-same-fn': ('scanner-local-allowlists', "if other[0] != (inner and inner['start']):", 'if other:',
                          'scanner-local-allowlists ambiguous:'),
    'ambiguous-reported': ('scanner-ambiguous-allowlist', "for first, second, name in result['ambiguous'] if result['reads']]",
                           'for first, second, name in []]', 'scanner-ambiguous-allowlist:'),
    'ambiguous-scanners-only': ('scanner-ambiguous-allowlist', "in result['ambiguous'] if result['reads']]",
                                "in result['ambiguous']]", 'scanner-ambiguous-allowlist plain:'),
    'nested-blanked': ('nested-fn-excluded', "for inner in (f for f in fns if fn['body'] < f['start'] and f['end'] <= fn['end']):",
                       'for inner in ():', 'nested-fn-excluded outer:'),
    'nested-not-self': ('donor-adapter', "if fn['body'] < f['start'] and", "if fn['start'] <= f['start'] and",
                        'donor-adapter delegates:'),
    'donor-file-set': ('donor-path-target', 'for path in sorted(tree.routes()[4]) if in_scope(path, scope)]',
                       "for path in sorted(tree.routes()[4]) if in_scope(path, scope) and '/src/' in path]", 'donor-path-target:'),
    'donor-single-count': ('donor-single', 'count, pos = count + 1, found[1]', 'count, pos = 1, found[1]', 'donor-single alpha:'),
    'donor-early-return': ('donor-single', "if not removal and row['owner'] not in landed:", 'if not removal:',
                           'donor-single alpha:'),
    'donor-tokens': ('donor-token-spelling', 'if (found := find(pattern, code)):',
                     'if (found := (lambda m: m and (m.start(), 0))(re.search(re.escape(pattern), code))):',
                     'donor-token-spelling fn submit_unauthorized'),
    'lex-path-separator': ('donor-token-spelling', "LEX = re.compile(r'::|", "LEX = re.compile(r'",
                           'donor-token-spelling field:'),
    'lex-punctuation': ('donor-token-spelling', "|(?:r#)?\\w+|\\S')", "|(?:r#)?\\w+')", 'donor-token-spelling field:'),
    'lex-raw-prefix': ('donor-token-spelling', "|(?:r#)?\\w+|\\S')", "|\\w+|\\S')", 'donor-token-spelling fn raw_name'),
    'spans-malformed': ('donor-refusals', '        found = spans(texts)\n    except ValueError as error:',
                        '        found = spans(texts)\n    except KeyError as error:', 'donor-refusals donor r1: malformed'),
    'donor-scope': ('donor-path-target', 'if in_scope(path, scope)]', ']', 'donor-path-target scope:'),
    'donor-removed': ('donor-pair', "errors.append(f'pair: donor row {key} removed')", 'pass', 'donor-pair removed:'),
    'donor-compare': ('donor-pair', 'elif rows[key] != old.get(key):', 'elif rows[key] != rows[key]:', 'donor-pair changed:'),
    'lex-offset':('donor-token-spelling', 'where[at], at = start, at + len(word) + 1', 'where[at], at = 0, at + len(word) + 1',
                   'donor-token-spelling fn submit_unauthorized'),
    'find-end': ('token-find', 'at + len(needle) - 1)', 'at + len(needle))', 'token-find sequence'),
    'sequence-order': ('donor-definitions', '        pos = found[1]\n    return True', '        pos = 0\n    return True',
                       'donor-definitions parameters:'),
    'include-import-path': ('include-import', "INCLUDE_USE = re.compile(r'\\buse\\b[^;]*", "INCLUDE_USE = re.compile(r'\\buse\\b\\s*",
                            'include-import crates/a/src/lib.rs:21:'),
    'allowlist-file-level': ('scanner-local-allowlists', "if inner else m[1]", "if inner else 'x'", 'scanner-local-allowlists:'),
    'allowlist-enclosing': ('scanner-local-allowlists', "if f['body'] <= m.start() < f['end']", "if f['body'] <= m.start()",
                            'scanner-local-allowlists:'),
    'lex-raw': ('donor-token-spelling', "m[0].removeprefix('r#')", 'm[0]', 'donor-token-spelling fn raw_name'),
    'defines-static-mut': ('donor-definitions', "'static', 'static mut', ", "'static', ", 'donor-definitions OWNER:'),
    'defines-macro': ('donor-definitions', "'mod', 'macro_rules !')", "'mod')", 'donor-definitions made:'),
    'donor-body': ('donor-definitions', "body = list(code[fn['body']:fn['end']])", "body = list(code[fn['start']:fn['end']])",
                   'donor-definitions body:'),
    'fn-body-start': ('donor-definitions', "'body': pos,", "'body': m.start(),", 'donor-definitions body:'),
    'include-import': ('include-import', 'for m in INCLUDE_USE.finditer(code):', 'for m in []:',
                       'include-import crates/a/src/lib.rs:21:'),
    'include-import-str': ('include-import', 'include(?:_str|_bytes)?', 'include(?:_bytes)?',
                           'include-import crates/a/tests/scan.rs:1:'),
    'include-import-bytes': ('include-import', 'include(?:_str|_bytes)?', 'include(?:_str)?',
                             'include-import crates/a/tests/bytes.rs:1:'),
    'donor-added-rows': ('donor-pair-added', 'for key in sorted(old.keys() | (rows.keys() if old else set())):',
                         'for key in sorted(old.keys()):', 'donor-pair-added:'),
    'donor-initialization': ('donor-pair-added', '(rows.keys() if old else set())', '(rows.keys())',
                             'donor-pair-added initial:'),
    'donor-added-owner': ('donor-pair-added', 'row, verb = old.get(key, rows.get(key)), ',
                          "row, verb = old.get(key, {'owner': '', 'deletes': ''}), ", 'donor-pair-added owner:'),
    'donor-added-verb': ('donor-pair-added', "'changed' if key in old else 'added'", "'changed'", 'donor-pair-added:'),
    'b5-removed': ('donor-refusals', '    check_donor_rows(tree, donors, known, landed, base, errors)\n', '',
                   'donor-refusals donor r1: unknown owner'),
    'raw-candidate': ('raw-attribute-names', "\\[\\s*(?:r#)?(path|cfg_attr)\\b|' + INCLUDE", "\\[\\s*(path|cfg_attr)\\b|' + INCLUDE",
                      'raw-attribute-names candidate:'),
    'scanner-unread': ('scanner-unresolved-read', "out['unread'].append(line(m.start()))", 'pass',
                       'scanner-unresolved-read 1:'),
    'inner-frames': ('inner-frame-propagation', "'frames': list(stack)", "'frames': [list(f) for f in stack]",
                     'inner-frame-propagation:'),
    'r6-kept': ('r6-retained-doctest-accept', 'if was > now and crate not in declared:',
                'if was >= now and crate not in declared:', 'r6-retained-doctest-accept:'),
    'variant-scope': ('variant-fields', "named = ('variant', variant[1]) if variant else ('block', None)",
                      "named = ('block', None)", 'variant-fields:'),
    'variant-members': ('variant-field-transfer', "if top in ('struct', 'enum', 'union', 'variant') and member:",
                        "if top in ('struct', 'enum', 'union') and member:", 'variant-field-transfer:'),
    'later-attributes': ('test-attribute-order', 'later |= test_only(', 'later |= False and test_only(',
                         'test-attribute-order:'),
    'trailing-comma': ('predicate-trailing-comma', "if tokens[-1:] == [',']:\n        tokens.pop()",
                       "if False:\n        tokens.pop()", 'predicate-trailing-comma:'),
    'retained-content': ('r5-retained-inserted',
                         "retained = [r for r in gates.get('retained', []) if r not in old_gates.get('retained', [])]",
                         "retained = gates.get('retained', [])[len(old_gates.get('retained', [])):]",
                         'r5-retained-inserted:'),
    'closure': ('closure-unassigned', 'if CLOSURE in landed and unassigned:', 'if False:', 'closure-unassigned:'),
    'owner-eof': ('owner-span-past-eof', "if text is None or last > text.count('\\n') + (not text.endswith('\\n')):",
                  'if text is None:', 'owner-span-past-eof:'),
    'owner-spans': ('owner-span-past-eof', "found = baseline_spans(base, row['spans'], where, errors)",
                    "found = spans(row['spans'])", 'owner-span-past-eof:'),
    'donor-spans': ('donor-refusals', "in baseline_spans(base, row['spans'], where, errors):", "in spans(row['spans']):",
                    'donor-refusals donor r1: malformed'),
    'owner-treatment': ('owner-rows-invalid', "if row['treatment'] not in ('migrate', 'retain'):", 'if False:',
                        'owner-rows-invalid treatment must be migrate or retain:'),
    'parent-pair': ('parent-inventory-malformed',
                    "if quiet or (parent.read(DONORS) is None) != (parent.read(GATES) is None):", 'if quiet:',
                    'parent-inventory-malformed single:'),
    'moved-append-only': ('r3-moved-shrunk', "for table in ('ungated', 'moved'):", "for table in ('ungated',):",
                          'r3-moved-shrunk:'),
    'landed-duplicates': ('manifest-tree', "(('change', keys), ('landed', donors['landed']), ", "(('change', keys), ",
                          'manifest-tree duplicate landed key g:'),
    'merge-result': ('event-merge-result', "pairs = [('HEAD^1', 'HEAD')]", 'pairs = []', 'event-merge-result:'),
    'base-tree': ('base-no-pair', "            if not pairs:\n                check_tree(Tree(), errors)\n        elif argv[1:] == ['event']:",
                  "            if not pairs:\n                pass\n        elif argv[1:] == ['event']:", 'base-no-pair:'),
    'owner-site': ('owner-span-no-site', "if not any(s['path'] == path and s['line'] <= last and first <= s['end'] for s in base_sites):",
                   'if False:', 'owner-span-no-site:'),
    'owner-covered': ('owner-unassigned', "and s['identity'] not in covered)", ')', 'owner-unassigned:'),
    'owner-migrate': ('owner-migrate-remaining', "if row['treatment'] == 'migrate' and set(changes) <= landed:",
                      'if False:', 'owner-migrate-remaining:'),
    'unassigned-pair': ('unassigned-rose', "if row['unassigned'] > old_rows.get(row['name'], row['unassigned']):",
                        'if False:', 'unassigned-rose:'),
    'manifest-depends': ('manifest-tree', 'if key not in known:\n                errors.append', 'if False:\n                errors.append',
                         'manifest-tree change g: unknown depends key z:'),
    'manifest-landed-depends': ('manifest-tree',
                               "errors.append(f'{DONORS}: landed {key} depends on unlanded {dep}')", 'pass',
                               'manifest-tree landed dependencies:'),
    'manifest-unlanded-depends': ('manifest-tree', "for row in donors['change'] if row['key'] in landed)",
                                 "for row in donors['change'])", 'manifest-tree unlanded dependencies:'),
    'manifest-unknown-depends': ('manifest-tree', 'dep in known and dep not in landed',
                                'dep not in landed', 'manifest-tree change g: unknown depends key z:'),
    'manifest-landed': ('manifest-pair', "if key not in donors['landed']:", 'if False:', 'manifest-pair landed:'),
    'base-pairs': ('base-pairs', "for a, b in first_parent(base, 'HEAD')]", 'for a, b in []]', 'base-pairs:'),
    'base-dirty': ('base-dirty', "pairs.append((Tree('HEAD'), Tree()))", 'pass', 'base-dirty:'),
    'event-push': ('event-push', "pairs = first_parent(env['BEFORE_SHA'], env['AFTER_SHA'])", 'pairs = []',
                   'event-push:'),
    'event-stack': ('event-stack', "if landed(base) != landed(env['HEAD_SHA']):", 'if False:',
                    'event-stack:'),
}
DEFINES_LINE = "DEFINES = ('fn', 'const', 'static', 'static mut', 'struct', 'enum', 'union', 'type', 'trait', 'mod', 'macro_rules !')"
MUTATIONS.update({f'defines-{kind}': ('definition-forms', DEFINES_LINE,
                                      DEFINES_LINE.replace(f"'{kind}', ", '').replace(f", '{kind}')", ')'), 'definition-forms:')
                  for kind in ('fn', 'const', 'static', 'struct', 'enum', 'union', 'type', 'trait', 'mod')})


def run_case(script, checker, case):
    return subprocess.run([sys.executable, str(script), '--case', case, '--checker', str(checker)],
                          text=True, encoding='utf-8', capture_output=True,
                          env={**os.environ, 'PYTHONIOENCODING': 'utf-8'})


def named_mutations(checker, directory):
    source = checker.read_text(encoding='utf-8')
    shutil.copy(checker.parent / 'check-feature-discipline.py', directory / 'check-feature-discipline.py')
    assert set(UNITS) <= {case for case, *_ in MUTATIONS.values()}, \
        f'cases without a mutation: {sorted(set(UNITS) - {case for case, *_ in MUTATIONS.values()})}'
    for name, (case, needle, replacement, diagnostic) in MUTATIONS.items():
        assert source.count(needle) == 1, f'{name}: mutation target differs'
        path = directory / 'check-consolidation.py'
        path.write_text(source.replace(needle, replacement, 1), encoding='utf-8', newline='\n')
        path.touch()
        result = run_case(pathlib.Path(__file__), path, case)
        assert result.returncode == 1 and 'FAIL ' + diagnostic in result.stderr, \
            f'{name}: expected assertion does not fail: {result.stdout}\n{result.stderr}'
        print(f'ok mutation-{name}: {result.stderr.strip().splitlines()[-1][:160]}')
        path.write_text(source, encoding='utf-8', newline='\n')
        assert hashlib.md5(path.read_bytes()).digest() == hashlib.md5(source.encode()).digest(), 'restore differs'
        path.touch()
        result = run_case(pathlib.Path(__file__), path, case)
        assert result.returncode == 0, f'{name}: control fails: {result.stdout}\n{result.stderr}'
        print(f'ok control-{name}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mutations', action='store_true')
    parser.add_argument('--case')
    parser.add_argument('--checker', type=pathlib.Path, default=HERE / 'check-consolidation.py')
    args = parser.parse_args()
    if args.case and args.case not in UNITS:
        print(f'FAIL unknown case {args.case}', file=sys.stderr)
        return 2
    m = load(args.checker.resolve())
    try:
        with tempfile.TemporaryDirectory() as scratch:
            tmp = pathlib.Path(scratch)
            for name, case in UNITS.items():
                if not args.case or args.case == name:
                    directory = tmp / 'units' / name
                    directory.mkdir(parents=True)
                    case(m, directory)
                    print(f'ok {name}')
            if args.mutations:
                (tmp / 'mutants').mkdir()
                named_mutations(args.checker.resolve(), tmp / 'mutants')
    except (AssertionError, ValueError, OSError, subprocess.CalledProcessError) as error:
        print(f'FAIL {error}', file=sys.stderr)
        return 1
    print('consolidation tests passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
