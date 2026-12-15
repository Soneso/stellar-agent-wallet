#!/usr/bin/env python3
"""Fixture and byte-restored mutation tests for serial-key order."""

import argparse
import contextlib
import io
import itertools
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
CASES = {}


def case(name):
    def register(function):
        CASES[name] = function
        return function
    return register


def fixture(checker, files, refusal=False):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        for path, text in {'Cargo.toml': '[package]\nname="fixture"\nversion="0.0.0"\n', **files}.items():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding='utf-8', newline='\n')
        errors = checker['check'](root)
        assert bool(errors) == refusal, (files, errors, refusal)
        return errors


@case('order')
def order(checker):
    for keys in itertools.permutations(('keyring', 'mainnet_clock', 'default')):
        for attrs in ('\n'.join(f'#[serial({key})]' for key in keys),
                      '#[serial_test::serial(' + ','.join(keys) + ')]',
                      '#[cfg_attr(test, serial(' + ','.join(keys) + '))]'):
            fixture(checker, {'tests/keys.rs': '#[test]\n' + attrs + '\nfn sample() {}'},
                    keys != ('keyring', 'mainnet_clock', 'default'))
    fixture(checker, {'tests/keys.rs': '#[test] #[serial] #[serial(keyring)] fn f() {}'}, True)
    fixture(checker, {'tests/keys.rs': '#[test] #[serial()] #[serial(keyring)] fn f() {}'}, True)


@case('order-diagnostic')
def order_diagnostic(checker):
    errors = fixture(checker, {'tests/keys.rs':
                     '#[test]\n#[serial(mainnet_clock,keyring)]\nfn sample() {}'}, True)
    assert 'tests/keys.rs:3: serial keys must follow keyring > mainnet_clock > default' in errors, errors


@case('classic')
def classic(checker):
    for body in ('ClassicRun;', 'super::ClassicRun::new();', 'use crate::tools::ClassicRun;',
                 'ClassicRun { field: 1 };', 'ClassicRun::deliver_consent();'):
        for path in ('tests/newly_named.rs', 'crates/a/src/lib.rs'):
            for key in ('', '#[serial_test::serial(mainnet_clock)]'):
                files = {path: '#[tokio::test]\n' + key + '\nasync fn moved_name() {' + body + '}'}
                fixture(checker, files, not key)
    fixture(checker, {'tests/x.rs': '#[test] fn arbitrary_name() { ClassicRun; }'}, True)
    fixture(checker, {'tests/x.rs': '#[cfg_attr(test, tokio::test)] fn conditional() { ClassicRun; }'}, True)
    fixture(checker, {'tests/x.rs': '#[test] #[unrelated::serial(mainnet_clock)] fn f() { ClassicRun; }'}, True)


@case('literals')
def literals(checker):
    fixture(checker, {'tests/x.rs': '''
        #[test] fn no_clock() {
            // ClassicRun::new();
            /* nested /* ClassicRun */ comment */
            let _ = "ClassicRun";
            let _ = r###"ClassicRun { value: 1 }"###;
            let _ = b"ClassicRun";
        }
        fn helper() { ClassicRun::new(); }
        fn lifetime<'a>(a: &'a str) { ClassicRun::new(); }
    '''})


@case('macro')
def macro(checker):
    for key in ('', '#[serial(mainnet_clock)]'):
        fixture(checker, {'tests/x.rs': 'macro_rules! make { ($name:ident) => { #[test] '
                 + key + ' fn $name() { ClassicRun::new(); } }; }'}, not key)


@case('mint')
def mint(checker):
    for name in ('mint_caps_at_the_record_execution_expiry', 'consent_keeps_waiting_until_first_mint'):
        for key in ('', '#[serial(mainnet_clock)]'):
            fixture(checker, {'crates/stellar-agent-network/src/policy_state/approvals/mint_tests.rs':
                             '#[test]' + key + 'fn ' + name + '() {}'}, not key)


@case('routes')
def routes(checker):
    for declaration, child in (('mod child;', 'tests/child.rs'),
                               ('#[path = "elsewhere.rs"] mod child;', 'tests/elsewhere.rs'),
                               ('#[path = "elsewhere.rs"] pub(crate) mod child;', 'tests/elsewhere.rs'),
                               ('#[path = "elsewhere.rs"] pub(super) mod child;', 'tests/elsewhere.rs'),
                               ('include!("included.rs");', 'tests/included.rs'),
                               ('mod nested { mod child; }', 'tests/nested/child.rs')):
        for key in ('', '#[serial(mainnet_clock)]'):
            fixture(checker, {'tests/a.rs': declaration,
                             child: '#[test]' + key + 'fn included() { ClassicRun::deliver_consent(); }'}, not key)
        # Contradiction only exists when both files share one binary.
        fixture(checker, {'tests/a.rs': '#[test] #[serial(alpha,beta)] fn a() {}' + declaration,
                         child: '#[test] #[serial(beta,alpha)] fn b() {}'}, True)
    fixture(checker, {'tests/a.rs': '#[test] #[serial(alpha,beta)] fn a() {}',
                     'tests/b.rs': '#[test] #[serial(beta,alpha)] fn b() {}'})


@case('mint-presence')
def mint_presence(checker):
    path = 'crates/stellar-agent-network/src/policy_state/approvals/mint_tests.rs'
    names = ('mint_caps_at_the_record_execution_expiry', 'consent_keeps_waiting_until_first_mint')
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        target = root / path
        target.parent.mkdir(parents=True)
        for absent in ('file', *names, None):
            if absent != 'file':
                target.write_text('\n'.join('#[test] #[serial(mainnet_clock)] fn ' + name + '() {}'
                                            for name in names if name != absent), encoding='utf-8', newline='\n')
            output = io.StringIO()
            with patch.object(sys, 'argv', ['check-serial-order.py', '--root', str(root)]), \
                    contextlib.redirect_stdout(output):
                refused = checker['main']()
            assert bool(refused) == (absent is not None), (absent, output.getvalue())
            if absent is not None:
                message = (f'{path}: required mint test file is missing' if absent == 'file' else
                           f'{path}: required mint test {absent} is missing')
                assert message in output.getvalue(), output.getvalue()


MUTATIONS = {
    'classic-token': ('classic', "'ClassicRun' in body", 'False'),
    'first-mint': ('mint', "'mint_caps_at_the_record_execution_expiry', ", ''),
    'waiting-mint': ('mint', ", 'consent_keeps_waiting_until_first_mint'", ''),
    'clock-required': ('classic', "if needs_clock and 'mainnet_clock' not in keys:", 'if False:'),
    'order': ('order', "ORDER = ('keyring', 'mainnet_clock', 'default')", 'ORDER = ()'),
    'order-diagnostic': ('order-diagnostic', 'if known != sorted(known):', 'if False:'),
    'visibility-attributes': ('routes', "if word == 'pub' and", "if word == 'absent' and"),
    'mint-file-presence': ('mint-presence',
                           "errors.append(f'{MINT_PATH}: required mint test file is missing')", 'pass'),
    'mint-test-presence': ('mint-presence', 'sorted(MINT_NAMES - names)', '()'),
    'cycle': ('routes', 'if any(cycle(key, set(), set()) for key in graph):', 'if False:'),
    'test-attribute': ('classic', 'test = True', 'test = False'),
    'serial-attribute': ('order', "if word == 'serial' and", "if word == 'absent' and"),
    'empty-serial': ('order', " or ['default']", ''),
    'serial-path': ('classic', "words[i - 2:i] == ['serial_test', '::']", "words[i - 1] == '::'"),
    'module-edges': ('routes', "if kind == 'mod':", "if kind == 'absent':"),
    'literal-edges': ('routes', 'queue.append((target, target.parent))', 'pass'),
    'macro-function': ('macro', "if word == 'fn':", "if word == 'fn' and tokens[i + 1][0] != '$':"),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--checker', type=Path, default=HERE / 'check-serial-order.py')
    parser.add_argument('--case', choices=CASES)
    parser.add_argument('--mutations', action='store_true')
    args = parser.parse_args()
    checker = runpy.run_path(str(args.checker))
    for name in [args.case] if args.case else CASES:
        CASES[name](checker)
        print('ok', name)
    if args.mutations:
        original = args.checker.read_bytes()
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            for name in ('check-consolidation.py', 'check-feature-discipline.py'):
                shutil.copyfile(HERE / name, directory / name)
            target = directory / 'check-serial-order.py'
            for name, (case_name, old, new) in MUTATIONS.items():
                assert original.decode().count(old) == 1, name
                target.write_text(original.decode().replace(old, new, 1), encoding='utf-8', newline='\n')
                command = [sys.executable, __file__, '--checker', str(target), '--case', case_name]
                env = {**os.environ, 'PYTHONIOENCODING': 'utf-8'}
                result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', env=env)
                assert result.returncode != 0 and 'AssertionError' in result.stderr, (name, result)
                target.write_bytes(original)
                result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', env=env)
                assert result.returncode == 0, (name, result)
                print(f'ok mutation {name}: red, restored behavior green')


if __name__ == '__main__':
    main()
