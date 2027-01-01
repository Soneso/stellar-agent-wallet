#!/usr/bin/env python3
"""Probe EXIT cleanup with the selected Bash, using isolated copied scripts."""

import argparse
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
TARGETS = {
    'package-skill.sh': ['--check'],
    'test-check-binary-marker.sh': [],
    'check-packaged-markers.sh': ['target/fixture', 'started', 'true', '1.2.3'],
    'rebuild-vendored-wasm.sh': ['--list-toolchains'],
    'check-no-direct-sasignersetbaselined-emit.sh': [],
    'preflight.sh': ['--quick', '--list'],
    'release/verify-archive.sh': ['archives', '1.2.3', 'x86_64-unknown-linux-gnu', 'true'],
    'release/verify-install.sh': ['v1.2.3', 'true'],
}


def probe(bash, name, args, source, mode):
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        script = root / '.github/scripts' / name
        script.parent.mkdir(parents=True)
        sentinel = 'PREFLIGHT_DONE' if name == 'preflight.sh' else 'DONE'
        injection = {'unset': ': "${SENTINEL_UNSET_probe}"', 'failure': 'exit 7',
                     'masked': 'exit 0', 'success': f'{sentinel}=1; exit 0'}[mode]
        text, count = re.subn(r"(?m)^(\s*trap .* EXIT)$", r'\1\n' + injection, source)
        assert count == 1, (name, 'one EXIT trap required')
        script.write_text(text, encoding='utf-8', newline='\n')
        for directory in ('scratch', 'bin', 'target/tmp', 'skills/stellar-agent-wallet',
                          'skills/stellar-agent-wallet-setup',
                          'crates/stellar-agent-smart-account/src/managers', 'target/fixture/debug'):
            (root / directory).mkdir(parents=True, exist_ok=True)
        (root / 'crates/stellar-agent-smart-account/src/managers/signers.rs').touch()
        (root / 'started').touch()
        os.utime(root / 'started', (1, 1))
        (root / 'target/fixture/debug/stellar-agent').touch()
        for tool in ('zip', 'unzip', 'zipinfo', 'shasum', 'python3', 'git'):
            stub = root / 'bin' / tool
            body = 'printf "%s\\n" ' + shlex.quote(str(root)) if tool == 'git' else 'exit 0'
            stub.write_text('#!' + bash + '\n' + body + '\n', encoding='utf-8', newline='\n')
            stub.chmod(0o755)
        env = dict(os.environ, PATH=str(root / 'bin') + os.pathsep + os.environ['PATH'],
                   TMPDIR=str(root / 'scratch'), RUNNER_TEMP=str(root / 'scratch'))
        env.pop('SENTINEL_UNSET_probe', None)
        result = subprocess.run([bash, str(script), *args], cwd=root, env=env,
                                capture_output=True, text=True, encoding='utf-8', timeout=15)
        assert not list((root / 'scratch').iterdir()), (name, mode, 'scratch cleanup', result)
        assert not list((root / 'target/tmp').iterdir()), (name, mode, 'target cleanup', result)
        return result


def check(bash, name):
    path = ROOT / '.github/scripts' / name
    original = path.read_bytes()
    source = original.decode()
    version = subprocess.check_output([bash, '-c', 'printf "%s" "$BASH_VERSION"'], text=True, encoding='utf-8')
    for mode, expected in (('success', 0), ('failure', 7), ('masked', 70), ('unset', None)):
        result = probe(bash, name, TARGETS[name], source, mode)
        if expected is None:
            assert result.returncode == 70 if version.startswith('3.2.') else result.returncode != 0, (name, mode, result)
            assert 'SENTINEL_UNSET_probe' in result.stderr, (name, mode, result)
        else:
            assert result.returncode == expected, (name, mode, result)
    # A masked status probes the fallback on modern Bash as well as Bash 3.2.
    guard = re.search(r'; \[ "\$rc" -ne 0 \].*?\|\| rc=70', source).group()
    with tempfile.TemporaryDirectory() as temporary:
        copy = Path(temporary) / 'script.sh'
        copy.write_text(source.replace(guard, '', 1), encoding='utf-8', newline='\n')
        result = probe(bash, name, TARGETS[name], copy.read_text(encoding='utf-8'), 'masked')
        assert result.returncode == 0, (name, 'mutant must lose the expected 70', result)
        copy.write_bytes(original)
        assert probe(bash, name, TARGETS[name], copy.read_text(encoding='utf-8'), 'masked').returncode == 70
    assert path.read_bytes() == original
    print(f'ok {name}: unset/success/exit7/cleanup; fallback red, restored behavior green')


def wrapper_parent_runs(bash):
    wrapper = ROOT / '.github/scripts/test-rebuild-vendored-wasm.sh'
    prefix = wrapper.read_text(encoding='utf-8').split('REAL_GIT=', 1)[0]
    # Execute argument parsing and probe selection, stopping before fixture setup.
    script = 'python3() { printf "probe\\n"; }\n' + prefix
    for args, expected in (([], 'probe\n'), (['--mutations'], 'probe\n'),
                           (['--mutations', 'row_output_deletion'], '')):
        result = subprocess.run([bash, '-c', script, str(wrapper), *args],
                                capture_output=True, text=True, encoding='utf-8', timeout=15)
        assert result.returncode == 0 and result.stdout == expected, (args, result)
    print('ok vendored-wasm wrapper: one probe per parent, none in mutation children')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bash', default=shutil.which('bash'))
    parser.add_argument('--target', choices=TARGETS)
    args = parser.parse_args()
    for name in [args.target] if args.target else TARGETS:
        check(args.bash, name)
    if not args.target:
        wrapper_parent_runs(args.bash)


if __name__ == '__main__':
    main()
