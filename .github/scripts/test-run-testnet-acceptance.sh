#!/usr/bin/env bash
# Offline checks of run-testnet-acceptance.sh. Sources the driver for its
# suite lists and functions, and checks execution with Cargo and binary stubs.
# No live suite or provider request runs.
#
# (a) every live test file on disk, a *testnet* file or a
#     *_browser_acceptance file, has a SUITES entry for its crate and target,
#     and every SUITES entry names an existing test file;
# (b) every browser suite is a SUITES entry;
# (c) suite_features adds mainnet-write only under MAINNET_WRITE=on and only
#     for a crate whose manifest declares the feature;
# (d) a MAINNET_WRITE value other than on or off fails the run before the
#     first suite, with a message that names the variable; (d2) the empty
#     value is such a value;
# (e) run_suite passes the feature list of suite_features to cargo;
# (j) the MCP suites that compile the shared child driver first run the
#     paired CLI and MCP prebuild with the suite's flags in both feature
#     states, a failed prebuild stops the suite with status 3, and every
#     other suite keeps its single cargo call;
# (i) STELLAR_AGENT_TEST_KEYRING: unset keeps the headless default with a
#     fresh key and a preset backend; platform leaves both keyring variables
#     unset; any other value fails the run before the first suite, with a
#     message that names the variable.
# (k) browser trust: the trusted suites are the suites that compile the
#     trusted browser fixture; each attempt of one gets a fresh private
#     directory with a trusted and an untrusted chain, their openssl pins,
#     and two NSS databases holding only the trusted authority; cargo alone
#     receives the directory, with HOME unchanged, and the remote crate
#     builds with mainnet-write under MAINNET_WRITE=on; a failed setup
#     returns 3 before cargo, as does an attempt log that cannot be
#     created; the attempt removes its directory when it ends; any other
#     suite prepares nothing.
# (l) is_listed finds the first and the last entry of a list of several
#     thousand, and neither a part of an entry nor an absent one.
set -uo pipefail

if (($# != 0)); then
  if (($# != 2)) || [[ "$1" != --case ]] ||
    [[ ! "$2" =~ ^(payment|workflow|binary|records|inventory|roots|platform-selection|aux-environments|session-root|session-cleanup|consolidation-runtime|session-normal|session-term|session-int|session-hup|session-worker-failure|session-validation-refusal|session-validation-marker|session-unlock-failure|session-daemon-failure|session-teardown-failure|session-daemon-exit|session-daemon-exit-worker|session-bus-failure|session-bus-timeout|attempts|parser)$ ]]; then
    echo 'usage: test-run-testnet-acceptance.sh [--case payment|workflow|binary|records|inventory|roots|platform-selection|aux-environments|session-root|session-cleanup|consolidation-runtime|session-normal|session-term|session-int|session-hup|session-worker-failure|session-validation-refusal|session-validation-marker|session-unlock-failure|session-daemon-failure|session-teardown-failure|session-daemon-exit|session-daemon-exit-worker|session-bus-failure|session-bus-timeout|attempts|parser]' >&2
    exit 2
  fi
fi

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DRIVER="$ROOT/.github/scripts/run-testnet-acceptance.sh"
cd "$ROOT" || exit 2

# These contracts use source text, fixture files, and local shell arithmetic.
check_contracts() {
  python3 - "$@" <<'CONTRACTS'
from pathlib import Path
import datetime
import hashlib
import itertools
import json
import os
import re
import select
import shlex
import signal
import subprocess
import sys
import tempfile
import time

root = Path.cwd()

# Stored-material slots that the harness refuses when present.
RETIRED_SLOTS = (
    'STELLAR_AGENT_ACCEPTANCE_OWNER_SECRET_REF', 'STELLAR_AGENT_ACCEPTANCE_OWNER_SEED',
    'STELLAR_AGENT_ACCEPTANCE_SIGNER_SECRET_REF', 'STELLAR_AGENT_ACCEPTANCE_SIGNER_SEED',
    'STELLAR_AGENT_ACCEPTANCE_TLS_SECRET_REF', 'STELLAR_AGENT_ACCEPTANCE_TLS_BUNDLE',
)
def auxiliary_environment_case():
    import shutil
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        sentinels = {key: 'sentinel-' + key for key in (
            'STELLAR_AGENT_ACCEPTANCE_PRIMARY_CREDENTIAL', 'STELLAR_AGENT_ACCEPTANCE_SECONDARY_CREDENTIAL',
            'STELLAR_AGENT_ACCEPTANCE_ORACLE_CREDENTIAL', 'ACCEPTANCE_APPROVAL_PIN', 'ACCEPTANCE_BROWSER_CHROMIUM_TMP',
            'AMBIENT_UNALLOWLISTED_SENTINEL')}
        commands = ('mkdir', 'tee', 'grep', 'tail', 'sed', 'awk', 'mktemp', 'sleep', 'cat', 'rm', 'python3')
        tools = base / 'tools'
        tools.mkdir()
        calls = base / 'auxiliary-calls'
        violations = base / 'auxiliary-violations'
        for name in commands:
            executable = tools / name
            real = shutil.which(name)
            assert real, name
            executable.write_text('#!' + sys.executable + '\nimport os, pathlib, sys\n'
                + f'bad = bool(set({list(sentinels)!r}) & set(os.environ))\n'
                + f'if bad: pathlib.Path({str(violations)!r}).touch()\n'
                + 'assert not bad, "auxiliary credentials leaked"\n'
                + 'assert os.environ["TMPDIR"] == os.environ["TESTNET_ATTEMPT_DIR"], "ambient TMPDIR retained"\n'
                + f'with pathlib.Path({str(calls)!r}).open("a") as output: output.write({name!r} + "\\n")\n'
                + f'if len(sys.argv) > 1: os.execv({real!r}, [{real!r}, *sys.argv[1:]])\n')
            executable.chmod(0o700)
        script = root / '.github/scripts/run-testnet-attempt.sh'
        for name in commands:
            result = subprocess.run(['bash', '-euc', '. "$1"; run_aux "$2"', 'aux', str(script), name],
                env=dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'], TESTNET_ATTEMPT_DIR=str(base), **sentinels),
                text=True, capture_output=True)
            assert result.returncode == 0, (name, result)
        result = subprocess.run(['bash', '-euc', '. "$1"; run_harness /usr/bin/env', 'harness', str(script)],
            env={'PATH': os.environ['PATH'], 'TESTNET_ATTEMPT_DIR': str(base),
                 'ACCEPTANCE_APPROVAL_PIN': 'ef' * 32,
                 'ACCEPTANCE_BROWSER_CHROMIUM_TMP': '/tmp/sa-0123456789ab', **{slot: 'retired-sentinel' for slot in RETIRED_SLOTS}},
            text=True, capture_output=True)
        assert result.returncode == 0, result
        assert 'ACCEPTANCE_APPROVAL_PIN=' + 'ef' * 32 in result.stdout, 'harness lost the generated pin'
        assert 'ACCEPTANCE_BROWSER_CHROMIUM_TMP=/tmp/sa-0123456789ab' in result.stdout, 'harness lost the parent-owned directory'
        assert not any(slot + '=' in result.stdout for slot in RETIRED_SLOTS), 'harness inherited a retired slot'
        # Sourcing uses builtins; an executable dirname must never run.
        dirname = tools / 'dirname'
        dirname.write_text('#!/bin/sh\nexit 99\n')
        dirname.chmod(0o700)
        result = subprocess.run(['bash', '-euc', '. "$1"', 'source', str(script)],
            env=dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'], **sentinels))
        assert result.returncode == 0
        calls.write_text('')
        for variant, harness_name, target in (
            ('platform', 'platform-provisioning', 'platform_provisioning_testnet_acceptance'),
            ('browser', 'browser-origin', 'browser_origin_testnet_acceptance'),
        ):
            artifact = base / (variant + '-bundle')
            artifact.mkdir()
            harness = artifact / harness_name
            harness.write_text('#!/bin/sh\n[ -z "${ACCEPTANCE_BROWSER_CHROMIUM_TMP+x}" ] || { echo inherited-directory; exit 1; }\n[ -z "${ACCEPTANCE_APPROVAL_PIN+x}" ] || { echo inherited-pin; exit 1; }\nprintf "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured;\\n"\nexit 1\n')
            harness.chmod(0o700)
            child = artifact / 'stellar-agent'
            child.write_bytes(harness.read_bytes())
            manifest = dict(schema=1, revision='a' * 40, mainnet_write=False, share='', filter='', selected=True,
                cli=dict(path=child.name, sha256=hashlib.sha256(child.read_bytes()).hexdigest()),
                harness=dict(path=harness.name, sha256=hashlib.sha256(harness.read_bytes()).hexdigest()))
            (artifact / 'manifest.json').write_text(json.dumps(manifest))
            records = base / (variant + '-records')
            result = subprocess.run(['bash', str(script), '--' + variant + '-prebuilt'],
                env=dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                    STELLAR_AGENT_ACCEPTANCE_BUNDLE=str(artifact), TESTNET_ATTEMPT_DIR=str(records),
                    EXPECTED_REVISION='a' * 40, MAINNET_WRITE='off', SHARE='', FILTER='',
                    RETRY_COOLDOWN='0', BROWSER_RETRY_COOLDOWN='0', **sentinels),
                text=True, capture_output=True)
            assert result.returncode == 1, (variant, result)
            assert 'inherited-pin' not in result.stdout + result.stderr, 'parent must discard an ambient pin'
            assert 'inherited-directory' not in result.stdout + result.stderr, 'parent must discard an ambient Chromium directory'
            assert len(list(records.glob(target + '.attempt-*.status'))) == (2 if variant == 'platform' else 3)
            # A present stored-material slot fails the entrance before any harness attempt.
            for slot in RETIRED_SLOTS:
                refused_records = base / (variant + '-refused-' + slot.lower())
                result = subprocess.run(['bash', str(script), '--' + variant + '-prebuilt'],
                    env=dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                        STELLAR_AGENT_ACCEPTANCE_BUNDLE=str(artifact), TESTNET_ATTEMPT_DIR=str(refused_records),
                        EXPECTED_REVISION='a' * 40, MAINNET_WRITE='off', SHARE='', FILTER='',
                        RETRY_COOLDOWN='0', BROWSER_RETRY_COOLDOWN='0', **{slot: ''}, **sentinels),
                    text=True, capture_output=True)
                assert result.returncode == 1, (variant, slot, result)
                assert f'retired acceptance slot present: {slot}' in result.stderr, (variant, slot, result.stderr)
                logs = list(refused_records.glob(target + '.attempt-*.log'))
                assert len(logs) == 1 and 'prebuilt prerequisite failed' in logs[0].read_text(), (variant, slot)
        assert not violations.exists(), 'a production auxiliary call inherited credentials'
        assert set(calls.read_text().splitlines()) == set(commands), 'production auxiliary census is incomplete'
    print('ok aux-environments')

def session_contract_cases(root_only=False):
    import io
    from unittest.mock import patch
    source = (root / '.github/scripts/run-testnet-attempt.sh').read_text().split("<<'PYSESSION'\n", 1)[1].split('\nPYSESSION\n', 1)[0]
    failures = ('none', 'terminate', 'wait', 'kill', 'close', 'worker-cleanup', 'cleanup', 'cancel', 'cancel-marker') if not root_only else ('missing', 'system', 'outside', 'tls-outside', 'symlink-tmp')
    for variant in ('platform', 'browser'):
        for failure in failures:
            if root_only and variant == 'platform' and failure in ('missing', 'tls-outside'):
                continue
            with tempfile.TemporaryDirectory() as temporary:
                base = Path(temporary)
                attempt = base / 'attempt'
                attempt.mkdir()
                home = attempt / 'home'
                home.mkdir()
                executable = base / 'harness'
                executable.touch()
                env = {'PATH': os.environ['PATH'], 'STELLAR_AGENT_HOME': str(home),
                    'ACCEPTANCE_BROWSER_ATTEMPT_ROOT': str(attempt), 'TMPDIR': str(base),
                    'ACCEPTANCE_APPROVAL_PIN': 'ef' * 32,
                    'ACCEPTANCE_BROWSER_CHROMIUM_TMP': '/tmp/sa-0123456789ab',
                    **{slot: 'retired-sentinel' for slot in RETIRED_SLOTS}}
                selected_root = attempt
                if failure == 'missing': env.pop('ACCEPTANCE_BROWSER_ATTEMPT_ROOT')
                if failure == 'system':
                    env['ACCEPTANCE_BROWSER_ATTEMPT_ROOT'] = str(base)
                    system_home = base / 'home'
                    system_home.mkdir()
                    env['STELLAR_AGENT_HOME'] = str(system_home)
                if failure == 'outside':
                    env['STELLAR_AGENT_HOME'] = str(base) if variant == 'browser' else str(base / 'missing')
                if failure == 'tls-outside': env['ACCEPTANCE_BROWSER_TLS_DIR'] = str(base)
                if failure == 'symlink-tmp': (selected_root / 'tmp').symlink_to(base, target_is_directory=True)
                marker = variant + '-prerequisites-validated'
                worker_slot = 'ACCEPTANCE_' + variant.upper() + '_WORKER'
                events, owners, callbacks, worker_waits = [], [], [], []
                real_touch = Path.touch
                def touch(path, *args, **kwargs):
                    if failure == 'cancel-marker' and path.name == 'session-cleanup-failed':
                        raise OSError('injected marker write failure')
                    return real_touch(path, *args, **kwargs)
                real_temporary = tempfile.TemporaryDirectory
                class SessionDirectory(real_temporary):
                    def __init__(self, *args, **kwargs):
                        super().__init__(*args, **kwargs)
                        owners.append(self)
                    def cleanup(self):
                        if failure == 'cleanup': raise OSError('injected cleanup failure')
                        super().cleanup()
                class Output(io.BytesIO):
                    def close(self):
                        if failure == 'close': raise OSError('injected close failure')
                        super().close()
                class Process:
                    def __init__(self, command, **kwargs):
                        child_env = kwargs['env']
                        assert Path(child_env['TMPDIR']).is_relative_to(selected_root)
                        assert child_env['TMPDIR'] != str(base)
                        # Both workers get the pin;
                        # no child gets a seed or a stored-material slot.
                        assert not set(RETIRED_SLOTS) & set(child_env), 'a stored-material slot reached a child'
                        if command[0] == str(executable):
                            assert not list(home.iterdir()), 'session storage polluted the fresh wallet home'
                            assert child_env.get('ACCEPTANCE_APPROVAL_PIN') == 'ef' * 32, 'pin missing at a worker'
                            expected_tmp = '/tmp/sa-0123456789ab' if variant == 'browser' else None
                            assert child_env.get('ACCEPTANCE_BROWSER_CHROMIUM_TMP') == expected_tmp, 'Chromium directory must reach only the browser worker'
                            self.role = 'validation' if child_env[worker_slot] == 'validate-only' else 'worker'
                        else:
                            assert 'ACCEPTANCE_APPROVAL_PIN' not in child_env, 'pin reached a session service'
                            assert 'ACCEPTANCE_BROWSER_CHROMIUM_TMP' not in child_env, 'Chromium directory reached a session service'
                            self.role = 'bus' if command[0] == 'dbus-daemon' else 'daemon'
                            if self.role == 'daemon':
                                assert '--foreground' in command and '--unlock' in command
                                class Password(io.BytesIO):
                                    def close(self):
                                        value = self.getvalue().decode()
                                        assert len(value) >= 48
                                        assert value not in str(command) and value not in str(child_env)
                                        (Path(child_env['GNOME_KEYRING_CONTROL']) / 'control').touch()
                                        super().close()
                                self.stdin = Password()
                        events.append(self.role)
                        self.returncode = None
                        self.stdout = Output(b'unix:path=offline\n')
                    def poll(self): return self.returncode
                    def communicate(self, **kwargs):
                        self.returncode = 0
                        return marker.encode(), b''
                    def terminate(self):
                        if failure in ('terminate', 'cancel-marker') and self.role == 'daemon': raise OSError('injected terminate failure')
                        self.returncode = 0
                    def kill(self):
                        if failure == 'kill' and self.role == 'daemon': raise OSError('injected kill failure')
                        self.returncode = 0
                    def wait(self, timeout=None):
                        if self.role == 'daemon' and failure in ('wait', 'kill'):
                            raise subprocess.TimeoutExpired('fixture', timeout)
                        if self.role == 'worker':
                            worker_waits.append(timeout)
                            self.returncode = 7
                            if failure in ('cancel', 'cancel-marker'): callbacks[0](None, None)
                            if failure == 'worker-cleanup': (home / 'failure.json').write_text('{"cleanup_failed":true}')
                        else: self.returncode = 0
                        return self.returncode
                arguments = ['session', str(executable), 'test', worker_slot, marker, 'session-', variant, '1' if variant == 'browser' else '0', str(base)]
                with patch.dict(os.environ, env, clear=True), patch.object(sys, 'argv', arguments), \
                    patch('subprocess.Popen', Process), patch('select.select', lambda readers, *args: (readers, [], [])), \
                    patch('signal.signal', lambda event, callback: callbacks.append(callback)), \
                    patch.object(Path, 'touch', touch), patch('tempfile.TemporaryDirectory', SessionDirectory):
                    try: exec(compile(source, 'run-testnet-attempt.sh:PYSESSION', 'exec'), {})
                    except SystemExit as result: status = result.code
                if root_only:
                    assert status == 1 and not events, (variant, failure, status, events)
                else:
                    assert status == (3 if failure == 'cancel-marker' else 1 if failure == 'cancel' else 7), (variant, failure, status)
                    assert events == ['validation', 'bus', 'daemon', 'worker']
                    # The payment_limit of the acceptance harness.
                    assert min(worker_waits) > 658, 'the session ends a worker that waits for its payment'
                    assert owners and not owners[0]._finalizer.alive, 'implicit session finalizer remains armed'
                    assert Path(owners[0].name).exists() == (failure not in ('none', 'cancel')), (variant, failure)
                    assert (selected_root / 'session-cleanup-failed').exists() == (failure not in ('none', 'cancel', 'cancel-marker'))
    print('ok session-root' if root_only else 'ok session-cleanup')

def consolidation_runtime_case():
    import runpy
    import tomllib
    checker = runpy.run_path(str(root / '.github/scripts/check-consolidation.py'))
    source = (root / 'crates/stellar-agent-cli/tests/acceptance/browser.rs').read_text()
    measured = checker['analyse'](source)
    rows = tomllib.loads((root / '.github/scripts/consolidation-donors.toml').read_text())['scanner']
    row = next(row for row in rows if row['suite'] == 'crates/stellar-agent-cli/tests/acceptance/browser.rs')
    assert row['reads'] == measured['reads']
    assert row['allowlists'] == measured['allowlists'] == {}, 'runtime environments are not scanner exceptions'
    print('ok consolidation-runtime')
selected = sys.argv[1:] or ["payment", "workflow", "binary", "records", "inventory", "roots", "platform-selection", "aux-environments", "session-root", "session-cleanup", "consolidation-runtime", "session-normal", "session-term", "session-int", "session-hup", "session-worker-failure", "session-validation-refusal", "session-validation-marker", "session-unlock-failure", "session-daemon-failure", "session-teardown-failure", "session-daemon-exit", "session-daemon-exit-worker","session-bus-failure", "session-bus-timeout"]
# Linux uses a real private bus; missing prerequisites fail rather than skip.
session_cases = [name for name in selected if name.startswith('session-') and name not in ('session-root', 'session-cleanup')]
if 'aux-environments' in selected: auxiliary_environment_case()
if 'session-root' in selected: session_contract_cases(root_only=True)
if 'session-cleanup' in selected: session_contract_cases()
if 'consolidation-runtime' in selected: consolidation_runtime_case()
if session_cases:
    import ctypes
    import shutil
    assert sys.platform == 'linux', 'platform session self-tests require Linux'
    for prerequisite in ('dbus-daemon', 'dbus-send'):
        assert shutil.which(prerequisite), f'missing prerequisite: {prerequisite}'
    real_bus = shutil.which('dbus-daemon')
    # Reap descendants even when a deliberately broken session exits too early.
    assert ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0
    script = root / '.github/scripts/run-testnet-attempt.sh'
    sessions = set()
    for name in session_cases + (['session-normal'] if 'session-normal' in session_cases else []):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            tools = base / 'tools'
            tools.mkdir()
            events = base / 'events'
            events.touch()
            ready = base / 'ready'
            home = base / 'home'
            home.mkdir(mode=0o700)
            sentinel_creds = {
                'STELLAR_AGENT_ACCEPTANCE_OWNER_SECRET_REF': 'session-owner-ref',
                'STELLAR_AGENT_ACCEPTANCE_SIGNER_SECRET_REF': 'session-signer-ref',
                'STELLAR_AGENT_ACCEPTANCE_OWNER_SEED': 'sentinel-owner-seed',
                'STELLAR_AGENT_ACCEPTANCE_SIGNER_SEED': 'sentinel-signer-seed',
                'STELLAR_AGENT_ACCEPTANCE_PRIMARY_CREDENTIAL': 'sentinel-primary-cred',
                'STELLAR_AGENT_ACCEPTANCE_SECONDARY_CREDENTIAL': 'sentinel-secondary-cred',
                'STELLAR_AGENT_ACCEPTANCE_ORACLE_CREDENTIAL': 'sentinel-oracle-cred',
                'STELLAR_AGENT_ACCEPTANCE_TLS_SECRET_REF': 'sentinel-tls-ref',
                'STELLAR_AGENT_ACCEPTANCE_TLS_BUNDLE': 'sentinel-tls-bundle',
                'AMBIENT_UNALLOWLISTED_SENTINEL': 'sentinel-ambient',
            }
            common = (
                "import json, os, pathlib, signal, subprocess, sys, time\n"
                f"EVENTS_PATH = {str(events)!r}\n"
                f"CASE_NAME = {name!r}\n"
                f"REAL_BUS = {real_bus!r}\n"
                f"READY_PATH = {str(ready)!r}\n"
                f"DAEMON_FORBIDDEN = {sorted([*sentinel_creds.keys(), 'ACCEPTANCE_APPROVAL_PIN'])!r}\n"
                f"RETIRED = {RETIRED_SLOTS!r}\n"
                "def record(**row):\n"
                "    with open(EVENTS_PATH, 'a') as output:\n"
                "        output.write(json.dumps(dict(row, pid=os.getpid(), parent=os.getppid())) + '\\n')\n"
                "def live_bus():\n"
                "    subprocess.run(['dbus-send', '--session', '--dest=org.freedesktop.DBus', '--print-reply', '/', 'org.freedesktop.DBus.ListNames'], check=True, stdout=subprocess.DEVNULL, timeout=5)\n"
                "def assert_no_forbidden(keys):\n"
                "    leaked = [k for k in keys if k in os.environ]\n"
                "    assert not leaked, f'credential/ambient env leaked: {leaked}'\n"
            )
            bus = tools / 'dbus-daemon'
            bus.write_text('#!/usr/bin/env python3\n' + common + """
assert_no_forbidden(DAEMON_FORBIDDEN)
record(role='bus')
assert '--session' in sys.argv and '--nofork' in sys.argv
assert '--print-address=1' in sys.argv
address = next(arg for arg in sys.argv if arg.startswith('--address='))
directory = pathlib.Path(address.split('unix:path=', 1)[1]).parent
assert directory.stat().st_mode & 0o777 == 0o700
assert pathlib.Path(os.environ['TMPDIR']).parent == directory
if CASE_NAME == 'session-bus-failure': sys.exit(1)
if CASE_NAME == 'session-bus-timeout': time.sleep(30)
os.execv(REAL_BUS, [REAL_BUS, *sys.argv[1:]])
""")
            daemon = tools / 'gnome-keyring-daemon'
            daemon.write_text('#!/usr/bin/env python3\n' + common + """
assert_no_forbidden(DAEMON_FORBIDDEN)
control = pathlib.Path(os.environ['GNOME_KEYRING_CONTROL'])
if '--foreground' in sys.argv:
    record(role='keyring', control=str(control))
    live_bus()
    assert '--unlock' in sys.argv and '--components=secrets' in sys.argv
    if CASE_NAME == 'session-daemon-failure': sys.exit(1)
    value = sys.stdin.buffer.read()
    assert len(value) >= 48
    assert value.decode() not in str(sys.argv) and value.decode() not in str(dict(os.environ))
    record(unlock_stdin=True)
    if CASE_NAME == 'session-unlock-failure': sys.exit(1)
    def stopped(signum, frame):
        live_bus()
        rows = [json.loads(line) for line in pathlib.Path(EVENTS_PATH).read_text().splitlines()]
        for row in rows:
            if row.get('role') == 'worker':
                try: os.kill(row['pid'], 0)
                except ProcessLookupError: pass
                else: raise AssertionError('keyring stopped before worker was reaped')
        record(keyring_stopped_with_live_bus=True)
        if CASE_NAME == 'session-teardown-failure': sys.exit(9)
        sys.exit(0)
    signal.signal(signal.SIGTERM, stopped)
    (control / 'control').touch()
    if CASE_NAME in ('session-daemon-exit', 'session-daemon-exit-worker'):
        # The keyring exits on its own after worker cleanup, before teardown begins.
        while 'worker_cleaned_with_live_bus' not in pathlib.Path(EVENTS_PATH).read_text():
            time.sleep(0.05)
        record(keyring_exited_early=True)
        sys.exit(0)
    time.sleep(30)
""")
            worker = base / 'session-harness'
            worker.write_text('#!/usr/bin/env python3\n' + common + """
assert_no_forbidden(['AMBIENT_UNALLOWLISTED_SENTINEL', *RETIRED])
assert os.environ.get('ACCEPTANCE_APPROVAL_PIN') == 'ab' * 32, 'pin missing at a platform worker'
if os.environ['ACCEPTANCE_PLATFORM_WORKER'] == 'validate-only':
    record(role='validation')
    if CASE_NAME != 'session-validation-marker':
        print('platform-prerequisites-validated')
    if CASE_NAME == 'session-validation-refusal': sys.exit(1)
else:
    def cleaned():
        live_bus()
        rows = [json.loads(line) for line in pathlib.Path(EVENTS_PATH).read_text().splitlines()]
        keyring = next(row for row in rows if row.get('role') == 'keyring')
        os.kill(keyring['pid'], 0)
        record(worker_cleaned_with_live_bus=True)
    def stopped(signum, frame):
        time.sleep(1)
        cleaned()
        record(worker_term=True)
        sys.exit(0)
    signal.signal(signal.SIGTERM, stopped)
    record(role='worker', bus=os.environ['DBUS_SESSION_BUS_ADDRESS'], control=os.environ['GNOME_KEYRING_CONTROL'])
    pathlib.Path(READY_PATH).touch()
    if CASE_NAME in ('session-term', 'session-int', 'session-hup'):
        time.sleep(30)
    cleaned()
    if CASE_NAME in ('session-daemon-exit', 'session-daemon-exit-worker'):
        # Exit only after the keyring has exited, so the session sees it before teardown.
        keyring = next(json.loads(line) for line in pathlib.Path(EVENTS_PATH).read_text().splitlines() if json.loads(line).get('role') == 'keyring')
        stat = pathlib.Path(f"/proc/{keyring['pid']}/stat")
        while stat.exists() and stat.read_text().rsplit(')', 1)[1].split()[0] != 'Z':
            time.sleep(0.05)
    print('offline-session-only')
    if CASE_NAME in ('session-worker-failure', 'session-daemon-exit-worker'): sys.exit(7)
""")
            for path in (bus, daemon, worker):
                path.chmod(0o700)
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                       TMPDIR=tempfile.gettempdir(), STELLAR_AGENT_HOME=str(home), DBUS_SESSION_BUS_ADDRESS='unix:path=/nonexistent-ambient-bus',
                       ACCEPTANCE_APPROVAL_PIN='ab' * 32, **sentinel_creds)
            started = time.monotonic()
            process = subprocess.Popen(['bash', 'run-testnet-attempt.sh', '--platform-session', str(worker)],
                                       cwd=root / '.github/scripts', env=env, text=True,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            try:
                if name in ('session-term', 'session-int', 'session-hup'):
                    deadline = time.monotonic() + 15
                    while not ready.exists():
                        assert process.poll() is None and time.monotonic() < deadline, ('worker did not become ready', process.communicate(timeout=5))
                        time.sleep(0.05)
                    event = {'session-term': signal.SIGTERM, 'session-int': signal.SIGINT,
                             'session-hup': signal.SIGHUP}[name]
                    process.send_signal(event)
                stdout, stderr = process.communicate(timeout=25)
                if name == 'session-bus-timeout':
                    assert time.monotonic() - started >= 14, 'bus startup must allow its 15-second readiness interval'
                expected = 0 if name == 'session-normal' else 7 if name in ('session-worker-failure', 'session-daemon-exit-worker') else 1
                assert process.returncode == expected, (name, process.returncode, stdout, stderr, events.read_text())
                rows = [json.loads(line) for line in events.read_text().splitlines()]
                roles = [row['role'] for row in rows if 'role' in row]
                assert roles[0] == 'validation'
                assert all(row['parent'] == process.pid for row in rows), 'session must replace the attempt PID'
                if name.startswith('session-validation-'):
                    assert roles == ['validation'], 'validation must precede bus and keyring allocation'
                elif name.startswith('session-bus-'):
                    assert roles == ['validation', 'bus'], 'bus failure must precede keyring startup'
                elif name in ('session-daemon-failure', 'session-unlock-failure'):
                    assert roles == ['validation', 'bus', 'keyring'], 'daemon failure must precede worker'
                    if name == 'session-unlock-failure':
                        assert sum(row.get('unlock_stdin', False) for row in rows) == 1
                else:
                    assert sum(row.get('unlock_stdin', False) for row in rows) == 1
                    if name in ('session-daemon-exit', 'session-daemon-exit-worker'):
                        assert any(row.get('keyring_exited_early') for row in rows), 'keyring must exit before teardown'
                        assert not any(row.get('keyring_stopped_with_live_bus') for row in rows), 'an exited keyring receives no teardown'
                        assert not (home.parent / 'session-cleanup-failed').exists(), 'an exit before teardown is a primary failure'
                        assert 'session cleanup_failed=true' not in stderr, 'an exit before teardown is not a cleanup failure'
                    else:
                        assert any(row.get('keyring_stopped_with_live_bus') for row in rows), 'bus must outlive keyring teardown'
                    assert roles == ['validation', 'bus', 'keyring', 'worker']
                    session = next(row for row in rows if row.get('role') == 'worker')
                    identity = (session['bus'], session['control'])
                    assert identity not in sessions, 'each attempt needs a distinct bus and keyring directory'
                    sessions.add(identity)
                    assert any(row.get('worker_cleaned_with_live_bus') for row in rows), 'worker cleanup needs live services'
                    if name in ('session-term', 'session-int', 'session-hup'):
                        assert any(row.get('worker_term') for row in rows), 'signal must reach worker'
                    else:
                        assert 'offline-session-only' in stdout
                    assert 'protected-testnet-platform-ready' not in stdout
                for pid in {process.pid, *(row['pid'] for row in rows)}:
                    try:
                        os.kill(pid, 0)
                    except ProcessLookupError:
                        pass
                    else:
                        raise AssertionError(f'{name}: process {pid} survived session exit')
                for row in rows:
                    if 'control' in row:
                        if name == 'session-teardown-failure':
                            assert Path(row['control']).parent.exists(), 'failed teardown retains session state'
                            assert (home.parent / 'session-cleanup-failed').exists()
                        else:
                            assert not Path(row['control']).parent.exists(), 'confirmed teardown removes owned session state'
            finally:
                # A red mutation must also leave no running or unreaped fixture.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()
                while True:
                    try:
                        os.waitpid(-process.pid, 0)
                    except ChildProcessError:
                        break
            print('ok ' + name)
    if 'session-normal' in session_cases:
        import contextlib
        with tempfile.TemporaryDirectory() as temporary, contextlib.ExitStack() as cleanup:
            # Chromium's socket path needs a short directory, owned by this case.
            chromium_tmp = cleanup.enter_context(
                tempfile.TemporaryDirectory(prefix='sa-', dir='/tmp'))
            base = Path(temporary)
            tools = base / 'tools'
            tools.mkdir()
            events = base / 'events'
            events.touch()
            # Keep the session bus socket within its platform path limit.
            attempt_root = base / 'a'
            attempt_root.mkdir(mode=0o700)
            browser_home = attempt_root / 'home'
            browser_home.mkdir(mode=0o700)
            browser_sentinels = {
                'STELLAR_AGENT_ACCEPTANCE_OWNER_SECRET_REF': 'session-owner-ref',
                'STELLAR_AGENT_ACCEPTANCE_SIGNER_SECRET_REF': 'session-signer-ref',
                'STELLAR_AGENT_ACCEPTANCE_OWNER_SEED': 'sentinel-owner-seed',
                'STELLAR_AGENT_ACCEPTANCE_SIGNER_SEED': 'sentinel-signer-seed',
                'STELLAR_AGENT_ACCEPTANCE_PRIMARY_CREDENTIAL': 'sentinel-primary-cred',
                'STELLAR_AGENT_ACCEPTANCE_SECONDARY_CREDENTIAL': 'sentinel-secondary-cred',
                'STELLAR_AGENT_ACCEPTANCE_ORACLE_CREDENTIAL': 'sentinel-oracle-cred',
                'STELLAR_AGENT_ACCEPTANCE_TLS_SECRET_REF': 'secret-ref-must-strip',
                'STELLAR_AGENT_ACCEPTANCE_TLS_BUNDLE': 'secret-bundle-must-strip',
                'AMBIENT_UNALLOWLISTED_SENTINEL': 'sentinel-ambient',
            }
            common = (
                "import json, os, pathlib, signal, subprocess, sys, time\n"
                f"EVENTS_PATH = {str(events)!r}\n"
                f"REAL_BUS = {real_bus!r}\n"
                f"ATTEMPT_ROOT = pathlib.Path({str(attempt_root)!r}).resolve()\n"
                f"CHROMIUM_TMP = {chromium_tmp!r}\n"
                f"DAEMON_FORBIDDEN = {sorted([*browser_sentinels.keys(), 'ACCEPTANCE_APPROVAL_PIN', 'ACCEPTANCE_BROWSER_CHROMIUM_TMP'])!r}\n"
                f"RETIRED = {RETIRED_SLOTS!r}\n"
                "def record(**row):\n"
                "    with open(EVENTS_PATH, 'a') as output:\n"
                "        output.write(json.dumps(dict(row, pid=os.getpid(), parent=os.getppid())) + '\\n')\n"
                "def live_bus():\n"
                "    subprocess.run(['dbus-send', '--session', '--dest=org.freedesktop.DBus', '--print-reply', '/', 'org.freedesktop.DBus.ListNames'], check=True, stdout=subprocess.DEVNULL, timeout=5)\n"
                "def assert_no_forbidden(keys):\n"
                "    leaked = [k for k in keys if k in os.environ]\n"
                "    assert not leaked, f'credential/ambient env leaked: {leaked}'\n"
            )
            bus = tools / 'dbus-daemon'
            bus.write_text('#!/usr/bin/env python3\n' + common + """
assert_no_forbidden(DAEMON_FORBIDDEN)
address = next(arg for arg in sys.argv if arg.startswith('--address='))
directory = pathlib.Path(address.split('unix:path=', 1)[1]).parent.resolve()
assert directory.parent == ATTEMPT_ROOT, (directory, ATTEMPT_ROOT)
record(role='bus')
os.execv(REAL_BUS, [REAL_BUS, *sys.argv[1:]])
""")
            daemon = tools / 'gnome-keyring-daemon'
            daemon.write_text('#!/usr/bin/env python3\n' + common + """
assert_no_forbidden(DAEMON_FORBIDDEN)
control = pathlib.Path(os.environ['GNOME_KEYRING_CONTROL'])
assert ATTEMPT_ROOT in control.resolve().parents, (control, ATTEMPT_ROOT)
if '--foreground' in sys.argv:
    record(role='keyring', control=str(control))
    live_bus()
    assert '--unlock' in sys.argv and '--components=secrets' in sys.argv
    value = sys.stdin.buffer.read()
    assert len(value) >= 48
    assert value.decode() not in str(sys.argv) and value.decode() not in str(dict(os.environ))
    signal.signal(signal.SIGTERM, lambda s, f: sys.exit(0))
    (control / 'control').touch()
    time.sleep(30)
""")
            worker = base / 'browser-session-harness'
            worker.write_text('#!/usr/bin/env python3\n' + common + """
assert_no_forbidden(['AMBIENT_UNALLOWLISTED_SENTINEL', *RETIRED])
assert os.environ.get('ACCEPTANCE_APPROVAL_PIN') == 'cd' * 32, 'pin missing at a browser worker'
assert os.environ.get('ACCEPTANCE_BROWSER_CHROMIUM_TMP') == CHROMIUM_TMP, 'Chromium directory missing at a browser worker'
assert pathlib.Path(CHROMIUM_TMP).stat().st_mode & 0o7777 == 0o700
assert os.environ['TMPDIR'] != CHROMIUM_TMP, 'only Chromium may use its short directory'
if os.environ['ACCEPTANCE_BROWSER_WORKER'] == 'validate-only':
    record(role='validation')
    print('browser-prerequisites-validated')
else:
    assert os.environ['ACCEPTANCE_BROWSER_WORKER'] == 'fresh-owned-home'
    live_bus()
    record(role='worker', control=os.environ['GNOME_KEYRING_CONTROL'])
    print('offline-browser-session-only')
""")
            for path in (bus, daemon, worker):
                path.chmod(0o700)
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                       TMPDIR=tempfile.gettempdir(), DBUS_SESSION_BUS_ADDRESS='unix:path=/nonexistent-ambient-bus',
                       ACCEPTANCE_BROWSER_ATTEMPT_ROOT=str(attempt_root),
                       ACCEPTANCE_BROWSER_CHROMIUM_TMP=chromium_tmp,
                       STELLAR_AGENT_HOME=str(browser_home),
                       ACCEPTANCE_APPROVAL_PIN='cd' * 32,
                       **browser_sentinels)
            process = subprocess.Popen(['bash', 'run-testnet-attempt.sh', '--browser-session', str(worker)],
                                       cwd=root / '.github/scripts', env=env, text=True,
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
            try:
                stdout, stderr = process.communicate(timeout=25)
                assert process.returncode == 0, (process.returncode, stdout, stderr)
                rows = [json.loads(line) for line in events.read_text().splitlines()]
                assert [row['role'] for row in rows if 'role' in row] == ['validation', 'bus', 'keyring', 'worker']
                assert all(row['parent'] == process.pid for row in rows)
                assert 'offline-browser-session-only' in stdout
                assert Path(chromium_tmp).is_dir(), 'the parent owns Chromium directory cleanup'
                assert not list(Path(chromium_tmp).iterdir()), 'session material escaped into Chromium TMPDIR'
                assert 'secret-bundle-must-strip' not in stdout + stderr
                for row in rows:
                    if 'control' in row:
                        assert not Path(row['control']).parent.exists()
            finally:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()
                while True:
                    try:
                        os.waitpid(-process.pid, 0)
                    except ChildProcessError:
                        break
            print('ok browser-session-normal')
if "roots" in selected:
    driver = root / '.github/scripts/run-testnet-acceptance.sh'
    script = '''. "$1"
printf '%s\\n' "$REPO_ROOT" "$storage_root" "$trust_root"
prepare_legacy_home
test -f "$STELLAR_AGENT_HOME/.stellar-agent-test-sandbox"
'''
    for state in ('off', 'on'):
        result = subprocess.run(['bash', '-uc', script, 'roots', str(driver)], text=True, capture_output=True,
                                env={**os.environ, 'MAINNET_WRITE': state, 'STELLAR_AGENT_TEST_KEYRING': 'platform'})
        assert result.returncode == 0 and not result.stderr, result
        assert result.stdout.splitlines() == [str(root), str(root / 'target/tmp/test-sandboxes'), str(root / 'target/tmp/browser-trust')]
    print('ok legacy storage and browser trust roots are available before preparation')
    # The touch stub writes nothing, so a home that was not created leaves no marker elsewhere.
    script = '''. "$1"
storage_root=$2 failing=$3
mkdir() { [ "$failing" != mkdir ] && command mkdir "$@"; }
mktemp() { [ "$failing" != mktemp ] && command mktemp "$@"; }
touch() { [ "$failing" != touch ]; }
prepare_legacy_home
printf '%s\\n' "$?" "${STELLAR_AGENT_HOME-unset}" ${TEMP_PATHS[@]+"${TEMP_PATHS[@]}"}
'''
    env = {key: value for key, value in os.environ.items() if key != 'STELLAR_AGENT_HOME'}
    with tempfile.TemporaryDirectory() as temporary:
        storage = f'{temporary}/test-sandboxes'
        for failing in ('mkdir', 'mktemp', 'touch'):
            result = subprocess.run(['bash', '-uc', script, 'roots', str(driver), storage, failing],
                                    env={**env, 'STELLAR_AGENT_TEST_KEYRING': 'platform'}, text=True, capture_output=True)
            status, home, *created = result.stdout.splitlines()
            assert (status, home, len(created)) == ('3', 'unset', int(failing == 'touch')), (failing, result)
            named = {'mkdir': storage, 'mktemp': f'a directory below {storage}',
                     'touch': f'{"".join(created)}/.stellar-agent-test-sandbox'}[failing]
            assert result.stderr == f'error: cannot create {named}\n', (failing, result)
            assert not os.path.isdir(storage) or not os.listdir(storage), (failing, 'a created home remains')
    print('ok a legacy home that cannot be created stops the preparation with status 3')
if "platform-selection" in selected:
    script = root / '.github/scripts/run-testnet-attempt.sh'
    for state in ('off', 'on'):
        for missing in ('SHARE', 'FILTER'):
            env = dict(os.environ, EXPECTED_REVISION='a' * 40, MAINNET_WRITE=state, SHARE='', FILTER='',
                       STELLAR_AGENT_ACCEPTANCE_BUNDLE=str(root / 'target/tmp/unset-selection-no-bundle'),
                       TESTNET_ATTEMPT_DIR=str(root / 'target/tmp/unset-selection-no-attempts'))
            env.pop(missing, None)
            result = subprocess.run(['bash', '-u', str(script), '--platform-once'], env=env, text=True, capture_output=True)
            assert result.returncode == 1 and result.stderr.strip() == 'platform prebuilt prerequisite failed', (missing, result)
            driver = root / '.github/scripts/run-testnet-acceptance.sh'
            source = '''. "$1"
unset "$2"
mktemp() { printf '%s\\n' 'unexpected bundle allocation' >&2; return 1; }
run_suite stellar-agent-cli testnet-acceptance,live-platform-keyring platform_provisioning_testnet_acceptance
'''
            result = subprocess.run(['bash', '-uc', source, 'selection', str(driver), missing], env={**env, 'STELLAR_AGENT_TEST_KEYRING': 'platform'}, text=True, capture_output=True)
            assert result.returncode == 1 and result.stderr.strip() == 'platform prebuilt prerequisite failed', (missing, result)
            result = subprocess.run(['bash', '-u', str(script), '--browser-once'], env=env, text=True, capture_output=True)
            assert result.returncode == 1 and result.stderr.strip() == 'browser prebuilt prerequisite failed', (missing, result)
            browser_source = '''. "$1"
unset "$2"
mktemp() { printf '%s\\n' 'unexpected bundle allocation' >&2; return 1; }
run_suite stellar-agent-cli testnet-acceptance,live-platform-keyring browser_origin_testnet_acceptance
'''
            result = subprocess.run(['bash', '-uc', browser_source, 'selection', str(driver), missing], env={**env, 'STELLAR_AGENT_TEST_KEYRING': 'platform'}, text=True, capture_output=True)
            assert result.returncode == 1 and result.stderr.strip() == 'browser prebuilt prerequisite failed', (missing, result)
    print('ok unset platform and browser selection refuse through the prerequisite path')
if "inventory" in selected:
    with tempfile.TemporaryDirectory() as temporary:
        base = Path(temporary)
        caller = base / "caller"
        caller.mkdir()
        driver = root / ".github/scripts/run-testnet-acceptance.sh"
        script = '''. "$1"
REPO_ROOT=$2
SUITES=("fixture testnet-acceptance registered_testnet_acceptance")
check_suite_completeness
status=$?
printf '%s\\n' "$PWD"
exit "$status"
'''
        for name in ("tests/fixtures-checkout", "tests/checkout", "fixtures-checkout", "checkout"):
            repository = base / name
            for path in ("tests/registered_testnet_acceptance.rs",
                         "tests/fixtures/ignored_testnet_acceptance.rs",
                         "src/ignored_testnet.rs", "src/ignored_browser_acceptance.rs"):
                file = repository / "crates/fixture" / path
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text("")
            for state in ("off", "on"):
                result = subprocess.run(["bash", "-c", script, "inventory", str(driver), str(repository)],
                                        cwd=caller, text=True, capture_output=True,
                                        env={**os.environ, "MAINNET_WRITE": state,
                                             "STELLAR_AGENT_TEST_KEYRING": "platform"})
                assert result.returncode == 0 and result.stderr == "", (name, state, result)
                assert result.stdout == str(caller.resolve()) + "\n", "inventory preserves caller cwd"
            for target in ("unlisted_testnet_acceptance", "unlisted_browser_acceptance"):
                file = repository / f"crates/fixture/tests/{target}.rs"
                file.write_text("")
            for state in ("off", "on"):
                result = subprocess.run(["bash", "-c", script, "inventory", str(driver), str(repository)],
                                        cwd=caller, text=True, capture_output=True,
                                        env={**os.environ, "MAINNET_WRITE": state,
                                             "STELLAR_AGENT_TEST_KEYRING": "platform"})
                assert result.returncode == 1, (name, state, "unlisted suites must fail", result)
                assert result.stdout == str(caller.resolve()) + "\n", "inventory preserves caller cwd"
                assert result.stderr.splitlines() == [
                    f"ERROR: crates/fixture/tests/{target}.rs is not listed in SUITES; add it, or rename it away from the *testnet* and *_browser_acceptance patterns if it is not a live suite"
                    for target in ("unlisted_browser_acceptance", "unlisted_testnet_acceptance")
                ], (name, state, result)
        # A failed directory change must not scan the caller's crates instead.
        unrelated = caller / "crates/fixture/tests/unlisted_testnet_acceptance.rs"
        unrelated.parent.mkdir(parents=True)
        unrelated.write_text("")
        for state in ("off", "on"):
            result = subprocess.run(["bash", "-c", script, "inventory", str(driver), str(base / "missing-checkout")],
                                    cwd=caller, text=True, capture_output=True,
                                    env={**os.environ, "MAINNET_WRITE": state,
                                         "STELLAR_AGENT_TEST_KEYRING": "platform"})
            assert result.returncode != 0, (state, result)
            assert "missing-checkout" in result.stderr, result
            assert "error: suite discovery failed in " in result.stderr, (state, result)
            assert "ERROR:" not in result.stderr, "failed root lookup must not scan caller files"
            assert result.stdout == str(caller.resolve()) + "\n", "inventory preserves caller cwd"
        # A failed listing refuses; a successful empty listing remains valid.
        for name in ("missing-crates", "empty-crates"):
            repository = base / name
            repository.mkdir()
            if name == "empty-crates":
                (repository / "crates").mkdir()
            for state in ("off", "on"):
                result = subprocess.run(["bash", "-c", script, "inventory", str(driver), str(repository)],
                                        cwd=caller, text=True, capture_output=True,
                                        env={**os.environ, "MAINNET_WRITE": state,
                                             "STELLAR_AGENT_TEST_KEYRING": "platform"})
                if name == "missing-crates":
                    assert result.returncode != 0, (name, state, result)
                    assert f"error: suite discovery failed in {repository}\n" in result.stderr, (name, state, result)
                    assert "ERROR:" not in result.stderr, "failed listing must not check an empty filename"
                else:
                    assert result.returncode == 0 and result.stderr == "", (name, state, result)
                assert result.stdout == str(caller.resolve()) + "\n", "inventory preserves caller cwd"
    print("ok repository-relative suite inventory and caller directory")
if "records" in selected:
    with tempfile.TemporaryDirectory() as temp:
        base = Path(temp)
        caller = base / "caller"
        caller.mkdir()
        driver = root / ".github/scripts/run-testnet-acceptance.sh"
        script = f'. "{driver}"\nREPO_ROOT="{base}"\n' + """
run_suite() { echo fixture-log; LAST_SECONDS=7; LAST_SKIPS=2; return 0; }
LAST_SECONDS=99
LAST_SKIPS=99
ATTEMPT_STATUSES=""
record_attempt fixture feature fixture
status=$?
printf 'status:%s seconds:%s skips:%s\\n' "$LAST_STATUS" "$LAST_SECONDS" "$LAST_SKIPS"
exit "$status"
"""
        def run(extra):
            return subprocess.run(["bash"], input=script, cwd=caller,
                                  env={**os.environ, **extra}, capture_output=True, text=True)
        environment = dict(os.environ)
        environment.pop("TESTNET_ATTEMPT_DIR", None)
        result = subprocess.run(["bash"], input=script, cwd=caller, env=environment,
                                capture_output=True, text=True)
        default = base / "target/tmp/testnet-attempts"
        assert (default / "fixture.attempt-1.status").is_file(), "default attempt directory"
        assert not (caller / "target/tmp/testnet-attempts").exists(), "default attempt directory follows REPO_ROOT"
        assert result.returncode == 0 and (default / "fixture.attempt-1.status").read_text() == "0\n", result
        result = run({"TESTNET_ATTEMPT_DIR": ""})
        assert result.returncode == 0 and (default / "fixture.attempt-2.status").is_file(), "empty override uses the default"
        directory = base / "records"
        directory.mkdir()
        first, second = directory / "fixture.attempt-1.log", directory / "fixture.attempt-2.status"
        first.write_text("retained-log")
        second.write_text("retained-status")
        result = run({"TESTNET_ATTEMPT_DIR": str(directory)})
        assert result.returncode == 0, result.stderr
        assert first.read_text() == "retained-log" and second.read_text() == "retained-status"
        assert (directory / "fixture.attempt-3.log").is_file(), "attempt log retained"
        assert (directory / "fixture.attempt-3.status").is_file(), "attempt status retained"
        assert (directory / "fixture.attempt-3.log").read_text() == "fixture-log\n"
        assert (directory / "fixture.attempt-3.status").read_text() == "0\n"
        assert (directory / "fixture.attempt-3.metrics").read_text() == "7 2\n"
        assert result.stdout == "fixture-log\nstatus:0 seconds:7 skips:2\n", "recording preserves duration and skips"
        (directory / "fixture.attempt-4.metrics").write_text("retained-metrics")
        result = run({"TESTNET_ATTEMPT_DIR": str(directory)})
        assert result.returncode == 0 and (directory / "fixture.attempt-5.status").read_text() == "0\n"
        assert (directory / "fixture.attempt-4.metrics").read_text() == "retained-metrics"
        blocker = base / "not-a-directory"
        blocker.write_text("retain")
        result = run({"TESTNET_ATTEMPT_DIR": str(blocker)})
        assert result.returncode == 3 and "fixture-log" not in result.stdout
        assert result.stdout == "status:3 seconds:0 skips:0\n", "failed record setup resets the duration and skips"
        assert f"attempt directory setup failed: {blocker}" in result.stderr
        race = base / "race"
        collision = script.replace('ATTEMPT_STATUSES=""', """
set() {
  printf competing-log > "$TESTNET_ATTEMPT_DIR/fixture.attempt-1.log"
  builtin set "$@"
}
ATTEMPT_STATUSES=""
""")
        result = subprocess.run(["bash"], input=collision, cwd=base,
                                env={**os.environ, "TESTNET_ATTEMPT_DIR": str(race)},
                                capture_output=True, text=True)
        assert result.returncode == 3, result
        assert (race / "fixture.attempt-1.log").read_text() == "competing-log"
        assert "attempt record reservation failed:" in result.stderr
        # A handshake proves output reaches the caller before the attempt ends.
        streaming = script.replace(
            'echo fixture-log; LAST_SECONDS=7; LAST_SKIPS=2; return 0;',
            'echo stream-ready; read -r ack; echo "$ack"; LAST_SECONDS=7; LAST_SKIPS=2; return 0;')
        with subprocess.Popen(["bash", "-c", streaming], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, cwd=base,
                              env={**os.environ, "TESTNET_ATTEMPT_DIR": str(base / "stream")}) as child:
            try:
                assert select.select([child.stdout], [], [], 5)[0], "attempt output must stream before completion"
                assert child.stdout.readline() == "stream-ready\n"
            finally:
                tail, errors = child.communicate("stream-ack\n", timeout=5)
            assert child.returncode == 0, errors
            assert tail == "stream-ack\nstatus:0 seconds:7 skips:2\n"
        assert (base / "stream/fixture.attempt-1.log").read_text() == "stream-ready\nstream-ack\n"
        # The parts of a record that can be missing. The attempts whose status is
        # 1 would be repeated if they counted.
        cut_record = ("attempt ended before it recorded its status and measurements: "
                      "{record}.status or {record}.metrics")
        unrecorded = [
            ("ended", "run_suite() { exit 1; }\n", cut_record),
            ("cut-status", """run_suite() {
  printf() { if [ "$1" = '%s\\n' ]; then builtin printf %s "$2"; else builtin printf "$@"; fi; }
  return 1
}
""", cut_record),
            ("cut-metrics", """run_suite() {
  printf() { if [ "$1" = '%s %s\\n' ]; then builtin printf '%s %s' "$2" "$3"; else builtin printf "$@"; fi; }
  LAST_SECONDS=7; LAST_SKIPS=2; return 1
}
""", cut_record),
            ("no-skips", "run_suite() { LAST_SKIPS=; return 1; }\n", cut_record),
            ("lost-payment", """run_suite() { echo ' field=payment_sent '; return 1; }
tee() { grep -v payment_sent; return 1; }
""", "attempt log could not be written: {record}.log"),
        ]
        for label, setup, message in unrecorded:
            directory = base / f"direct-{label}"
            message = message.format(record=directory / "fixture.attempt-1")
            result = subprocess.run(
                ["bash"], input=script.replace("record_attempt fixture", setup + "record_attempt fixture"),
                cwd=base, env={**os.environ, "TESTNET_ATTEMPT_DIR": str(directory)},
                capture_output=True, text=True)
            assert result.returncode == 3 and message in result.stderr, (label, result)
            assert result.stdout == "status:3 seconds:0 skips:0\n", (label, result)
        # Exercise main as well: record failures are share failures with their own notes.
        main_script = f'. "{driver}"\n' + """
SUITES=("stellar-agent-cli testnet-acceptance claim_testnet_acceptance")
FILTER=''
SHARE=''
build_acceptance_binary() { return 0; }
check_suite_completeness() { return 0; }
suite_features() { echo testnet-acceptance; }
run_suite() { echo unexpected-suite; return 0; }
main
"""
        for label, setup, directory, message in [
            ("mkdir", "", blocker, "attempt directory setup failed:"),
            *[(suffix, 'set() { printf competing > "$TESTNET_ATTEMPT_DIR/claim_testnet_acceptance.attempt-1.'
               + suffix + '"; builtin set "$@"; }\n', base / suffix, "attempt record reservation failed:")
              for suffix in ("log", "status", "metrics")],
            *[(label, setup, base / label,
               message.format(record=base / label / "claim_testnet_acceptance.attempt-1"))
              for label, setup, message in unrecorded],
        ]:
            summary = base / f"summary-{label}"
            result = subprocess.run(["bash"], input=main_script.replace("main\n", setup + "main\n"),
                                    cwd=base, text=True, capture_output=True,
                                    env={**os.environ, "TESTNET_ATTEMPT_DIR": str(directory),
                                         "GITHUB_STEP_SUMMARY": str(summary), "MAINNET_WRITE": "off",
                                         "RETRY_COOLDOWN": "0"})
            assert result.returncode == 1, result
            assert not list(directory.glob("*.attempt-2.*")), "record failures cannot trigger a retry"
            assert "unexpected-suite" not in result.stdout
            assert message in result.stderr and message in result.stdout, result
            assert f"| stellar-agent-cli/claim_testnet_acceptance | FAIL ({message}" in summary.read_text()
            assert ", 0 s) | 0 |" in summary.read_text(), summary.read_text()
            assert ", ," not in summary.read_text(), "record failure has no empty attempt note"
            if label in ("log", "status", "metrics"):
                assert (directory / f"claim_testnet_acceptance.attempt-1.{label}").read_text() == "competing"
        browser = main_script.replace(
            'stellar-agent-cli testnet-acceptance claim_testnet_acceptance',
            'stellar-agent-approval-remote operator-enroll-browser-acceptance operator_enroll_browser_acceptance')
        browser = browser.replace('echo unexpected-suite; return 0;',
                                  'echo first-failure; LAST_SECONDS=9; LAST_SKIPS=0; return 1;')
        browser = browser.replace('main\n', """
sleep() { :; }
mkdir() {
  if [ -e "$TESTNET_ATTEMPT_DIR/operator_enroll_browser_acceptance.attempt-1.status" ]; then return 1; fi
  command mkdir "$@"
}
main
""")
        summary = base / "browser-summary"
        result = subprocess.run(["bash"], input=browser, cwd=base, text=True, capture_output=True,
                                env={**os.environ, "TESTNET_ATTEMPT_DIR": str(base / "browser"),
                                     "GITHUB_STEP_SUMMARY": str(summary), "MAINNET_WRITE": "off"})
        assert result.returncode == 1 and result.stderr.count("attempt directory setup failed:") == 1, result
        assert "retrying once more" not in result.stdout, "record failures cannot trigger a browser retry"
        assert "attempt directory setup failed:" in summary.read_text()
        assert "attempt 1: 1, 0 s, 9 s total" in summary.read_text(), summary.read_text()
    print("ok attempt defaults, override, sparse records and directory refusal")
if "binary" in selected:
    files = {
        "caps": ["h1_16th_signer_refused", "h2_6th_policy_refused"],
        "list_rules": ["h3_cli_envelope_shape_on_testnet"],
        "session_rule_horizon": ["h_a_install_horizon_exceeded", "h_b_update_horizon_exceeded"],
    }
    for target, tests in files.items():
        source = (root / f"crates/stellar-agent-smart-account/tests/smart_account_{target}_testnet_acceptance.rs").read_text()
        assert '\nmod acceptance;' in source and '#[path =' not in source
        assert (root / 'crates/stellar-agent-smart-account/tests/acceptance/mod.rs').is_file()
        for test in tests:
            body = source.split(f"async fn {test}() {{\n", 1)[1]
            assert re.match(
                r'    stellar_agent_test_support::keyring_mock::install\(\).expect\("install the in-memory keyring"\);\n'
                r'    let binary = acceptance::require_acceptance_binary\(', body
            ), f"{test}: binary check must immediately follow keyring installation"
    print("ok binary preconditions precede network access")
    source = (root / ".github/scripts/test-run-testnet-acceptance.sh").read_text()
    build_check = source.split('  if [ "$want_rc" -eq 0 ] && [ "$count" -gt 0 ]; then\n', 1)[1].split('\n  fi\n}', 1)[0]
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        for state, features in (("off", "test-helpers"), ("on", "mainnet-write,test-helpers")):
            expected = ("build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features "
                        f"--features {features} --features stellar-agent-network/test-helpers\n")
            for label, calls, output in (
                    ("one correct build", expected, ""),
                    ("build before suite", expected + "test --test fixture\n", ""),
                    ("build after suite", "test --test fixture\n" + expected, f"(g) exactly one {state} binary build precedes all suites in share 1/2\n"),
                    ("wrong build", "build wrong\n", f"(g) exactly one {state} binary build precedes all suites in share 1/2\n"),
                    ("duplicate build", expected * 2, f"(g) exactly one {state} binary build precedes all suites in share 1/2\n"),
                    ("missing build", "", f"(g) exactly one {state} binary build precedes all suites in share 1/2\n")):
                (directory / "args").write_text(calls)
                fixture = 'STUB=$1; state=$2; share=1/2\nfail() { printf "%s\\n" "$*"; }\ncheck() {\n' + build_check + '\n}\ncheck\n'
                result = subprocess.run(["bash", "-c", fixture, "fixture", str(directory), state],
                                        capture_output=True, text=True)
                assert result.returncode == 0 and result.stdout == output, (label, state, result)
    print("ok selection build assertion rejects wrong, duplicate and missing builds")
if "payment" in selected:
    names = [
        "pay_with_approval_commits_and_submits_on_testnet",
        "pay_v1_engine_commit_records_matching_leg_content_on_testnet",
        "pay_v1_per_period_cap_second_payment_denied_by_persisted_window_on_testnet",
        "gated_toolset_first_invoke_and_policy_consent_testnet",
        "pay_v1_per_tx_cap_denies_over_cap_and_submits_under_cap",
    ]
    def rows(test, execution="live-testnet"):
        dimensions = [["native", "issued"], ["G", "M0", "Mmax"]]
        if test != names[-1]:
            dimensions.append(["allow", "approval"])
        return [dict(schema=1, test=test, execution=execution, revision="a" * 40,
                     feature_state="on", case="/".join(case), envelope_hash="b" * 64,
                     transaction_hash="c" * 64, audit_destination_sha256=hashlib.sha256(b"destination").hexdigest(),
                     destination="destination", ledger=1, amount_stroops="1", send_count=1,
                     debit_count=1, receipt={"transaction_hash": "c" * 64}, asset=case[0])
                for case in itertools.product(*dimensions)]
    payment_cases = []
    def check(label, tests=names, options=(), mutate=None, error=None, execution="live-testnet"):
        files = {}
        for test in tests:
            data = rows(test, execution)
            files[f"{test}.jsonl"] = mutate(data) if mutate else data
        payment_cases.append([label, files, list(options), error, execution])
    check("share 1", names[:4], ["--share", "1/2"])
    check("share 2", names[4:], ["--share", "2/2"])
    check("full live set")
    for field in rows(names[0])[0]:
        check(f"missing {field}", mutate=lambda data, field=field:
              [{key: value for key, value in data[0].items() if key != field}, *data[1:]],
              error=f"missing {field}")
    for field in ("schema", "ledger", "send_count", "debit_count", "amount_stroops"):
        check(f"boolean {field}", mutate=lambda data, field=field: [{**data[0], field: True}, *data[1:]],
              error=field)
    for field, value in (("schema", 2), ("test", "unknown"), ("execution", "unknown"),
                         ("envelope_hash", "bad"), ("transaction_hash", "bad"),
                         ("audit_destination_sha256", "bad"), ("ledger", 0),
                         ("amount_stroops", "0"), ("send_count", 2), ("debit_count", 2),
                         ("destination", "different"), ("asset", "")):
        check(f"invalid {field}", mutate=lambda data, field=field, value=value:
              [{**data[0], field: value}, *data[1:]], error="test differs" if field == "test" else field)
    check("receipt mismatch", mutate=lambda data: [{**data[0], "receipt": {"transaction_hash": "d" * 64}}, *data[1:]],
          error="receipt.transaction_hash")
    check("missing receipt hash", mutate=lambda data: [{**data[0], "receipt": {}}, *data[1:]],
          error="receipt: missing transaction_hash")
    check("unknown test", mutate=lambda data: [{**row, "test": "unknown"} for row in data], error="unknown test")
    for field in ("test", "destination", "case", "envelope_hash", "transaction_hash", "audit_destination_sha256"):
        check(f"invalid type {field}", mutate=lambda data, field=field:
              [{**data[0], field: []}, *data[1:]], error=field)
    for field in ("schema", "ledger", "send_count", "debit_count"):
        check(f"float {field}", mutate=lambda data, field=field: [{**data[0], field: 1.0}, *data[1:]], error=field)
    for amount in (None, "one", -1):
        check("invalid amount conversion", mutate=lambda data, amount=amount:
              [{**data[0], "amount_stroops": amount}, *data[1:]], error="amount_stroops")
    with tempfile.TemporaryDirectory() as temporary:
        fixture = Path(temporary)
        checker = fixture / "check-payment-evidence.py"
        checker.write_text((root / ".github/scripts/check-payment-evidence.py").read_text())
        (fixture / "run-testnet-acceptance.sh").write_text("# no suite registry\n")
        for optimization in ([], ["-O"]):
            result = subprocess.run([sys.executable, *optimization, str(checker), str(fixture),
                                     "--execution", "live-testnet", "--expected-revision", "a" * 40,
                                     "--expected-feature-state", "on"], capture_output=True, text=True)
            assert result.returncode != 0 and "the acceptance driver registry is missing" in result.stderr, result
    check("valid off state", options=["--expected-feature-state", "off"],
          mutate=lambda data: [{**row, "feature_state": "off"} for row in data])
    check("another expected revision", options=["--expected-revision", "d" * 40],
          mutate=lambda data: [{**row, "revision": "d" * 40} for row in data])
    check("local selection unchanged", ["direct_and_cross_route_payment_matrix_with_local_rpc"],
          options=["--filter", "pay_commit"], execution="local-fixture")
    check("local share", names[:4], ["--share", "1/2"], execution="local-fixture")
    check("revision", mutate=lambda data: [{**row, "revision": "d" * 40} for row in data],
          error=f".jsonl: row 1: revision differs: expected {'a' * 40!r}, found {'d' * 40!r}")
    check("state", mutate=lambda data: [{**row, "feature_state": "off"} for row in data],
          error=".jsonl: row 1: feature state differs: expected 'on', found 'off'")
    check("later revision", mutate=lambda data: [data[0], {**data[1], "revision": "bad"}, *data[2:]],
          error=f".jsonl: row 2: revision differs: expected {'a' * 40!r}, found 'bad'")
    check("later state", mutate=lambda data: [data[0], {**data[1], "feature_state": "invalid"}, *data[2:]],
          error=".jsonl: row 2: feature state differs: expected 'on', found 'invalid'")
    for omitted in names:
        check(f"missing {omitted}", [name for name in names if name != omitted],
              error=f"missing executed tests: ['{omitted}']")
    check("missing case", mutate=lambda data: data[:-1], error="incomplete payment matrix")
    check("duplicate case", mutate=lambda data: data + data[:1], error="duplicate case")
    check("empty files", mutate=lambda data: [], error="zero cases executed")
    check("no files", [], error="no payment evidence files")
    check("no payment filter", [], ["--filter", "stellar-agent-pool"])
    check("filtered live", names[:3], ["--filter", "pay_commit"])
    check("filtered missing", [], ["--filter", "pay_commit"], error="no payment evidence files")
    check("nonpayment share", [], ["--share", "2/2", "--filter", "pay_commit"])
    for invalid in ["0/2", "3/2", "1/0", "a/b", "1/2/3"]:
        check("invalid share", [], ["--share", invalid], error="--share must be")
    check("invalid expected revision", options=["--expected-revision", "bad"],
          error="--expected-revision must be")
    check("invalid expected state", options=["--expected-feature-state", "invalid"], error="invalid choice")
    with tempfile.TemporaryDirectory() as temp:
        for missing, supplied in [
                ("--expected-revision", ["--expected-feature-state", "on"]),
                ("--expected-feature-state", ["--expected-revision", "a" * 40])]:
            result = subprocess.run([sys.executable, ".github/scripts/check-payment-evidence.py",
                                     temp, "--execution", "live-testnet", *supplied],
                                    capture_output=True, text=True)
            assert result.returncode and missing in result.stderr
        result = subprocess.run([sys.executable, ".github/scripts/check-payment-evidence.py",
                                 str(Path(temp) / "missing"), "--execution", "live-testnet",
                                 "--expected-revision", "a" * 40, "--expected-feature-state", "on"],
                                capture_output=True, text=True)
        assert result.returncode and "no payment evidence files" in result.stderr
    # Each child runs every fixture through fresh script globals. Both normal
    # and optimized interpreters must enforce every validation condition.
    batch = '''
import contextlib, io, json, pathlib, runpy, sys, tempfile
script = sys.argv[1]
for label, files, options, error, execution in json.load(sys.stdin):
    with tempfile.TemporaryDirectory(prefix="payment-") as temporary:
        directory = pathlib.Path(temporary)
        for name, rows in files.items():
            (directory / name).write_text("".join(json.dumps(row) + "\\n" for row in rows))
        sys.argv = [script, str(directory), "--execution", execution,
                    "--expected-revision", "a" * 40, "--expected-feature-state", "on", *options]
        output = io.StringIO()
        failed = False
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            try:
                runpy.run_path(script, run_name="__main__")
            except BaseException as failure:
                failed = True
                print(f"{type(failure).__name__}: {failure}", file=sys.stderr)
        if failed != (error is not None) or (error and error not in output.getvalue()):
            raise RuntimeError(f"{label}: expected {error!r}, failed={failed}: {output.getvalue()}")
'''
    for optimization in ([], ["-O"]):
        result = subprocess.run([sys.executable, *optimization, "-c", batch,
                                 str(root / ".github/scripts/check-payment-evidence.py")],
                                input=json.dumps(payment_cases), capture_output=True, text=True)
        assert result.returncode == 0, (optimization, result.stdout, result.stderr)
    print("ok bound payment evidence and complete selections")
if "workflow" in selected:
    text = (root / ".github/workflows/testnet.yml").read_text()
    installation = ("        timeout-minutes: 5\n"
                    "        run: bash .github/scripts/install-packages.sh "
                    "libudev-dev pkg-config libnss3-tools gnome-keyring dbus\n")
    assert text.count(installation) == 2, "legacy jobs retain their bounded merged package set"
    assert text.count("run: bash .github/scripts/install-packages.sh ") == 8
    assert text.count("run: bash .github/scripts/install-packages.sh libudev-dev pkg-config\n") == 4
    assert text.count("run: bash .github/scripts/install-packages.sh gnome-keyring dbus\n") == 1
    assert text.count("run: bash .github/scripts/install-packages.sh libnss3-tools gnome-keyring dbus\n") == 1
    assert not any("apt-get" in line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert re.search(r"mainnet_write:\n(?:(?!      \w).*\n)*?        default: true\n", text)
    assert re.search(r"full_run:\n(?:(?!      \w).*\n)*?        default: false\n", text)
    config = text.split("  config:\n", 1)[1].split("  acceptance-1:\n", 1)[0]
    assert "checkout@" not in config
    assert "feature_state: ${{ steps.mode.outputs.feature_state }}" in config
    assert "EVENT_NAME: ${{ github.event_name }}" in config
    assert "MAINNET_WRITE: ${{ inputs.mainnet_write }}" in config
    script = config.split("        run: |\n", 1)[1]
    script = "\n".join(line[10:] for line in script.splitlines())
    assert "${{ inputs." not in script and "GITHUB_" + "ENV" not in script
    roles = ('PRIMARY', 'SECONDARY', 'ORACLE')
    references = {f'TESTNET_ACCEPTANCE_{role}_SECRET_REF': '' for role in roles}
    def run_config(environment, refs):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'output'
            output.touch()
            result = subprocess.run(['bash'], input=script + '\nif shopt -q nocasematch; then exit 7; fi\n', text=True, capture_output=True,
                                    env={**os.environ, **refs, 'EVENT_NAME': 'workflow_dispatch',
                                         'MAINNET_WRITE': 'false', 'GITHUB_OUTPUT': str(output),
                                         'ACCEPTANCE_ENVIRONMENT': environment})
            return result, output.read_text()
    refusals = [('TESTNET_ACCEPTANCE_ENVIRONMENT', value, 'names the signing environment')
                for value in ('release-signing', 'Release-Signing')]
    refusals.append(('TESTNET_ACCEPTANCE_ENVIRONMENT', 'bad environment', 'invalid name'))
    refusals += [(name, value, 'names a signing secret') for name in references
                 for value in ('APPLE_KEY', 'apple_key', 'ApPlE_Key')]
    refusals += [(name, value, 'invalid secret name') for name in references
                 for value in ('SAFE\nenvironment=release-signing', 'SAFE\r', 'A B', '1ABC')]
    for name, value, reason in refusals:
        environment = value if name == 'TESTNET_ACCEPTANCE_ENVIRONMENT' else 'offline-maintained'
        refs = {**references, **({name: value} if name in references else {})}
        result, output = run_config(environment, refs)
        assert result.returncode == 1, ('acceptance config signing boundary', name, value)
        assert result.stderr == f'{name}: {reason}\n', ('acceptance config signing boundary', name, result.stderr)
        assert value not in result.stderr
        assert output == '', ('acceptance config signing boundary', name, output)
    for environment, value in [('offline-maintained', ''), ('release-signing-2', ''), ('my-release-signing', ''),
                               ('offline-maintained', 'PINEAPPLE_KEY'), ('offline-maintained', 'APPLEKEY'),
                               ('offline-maintained', 'MY_APPLE_KEY')]:
        result, output = run_config(environment, dict.fromkeys(references, value))
        assert result.returncode == 0 and result.stderr == '', result.stderr
        assert dict(line.split('=', 1) for line in output.splitlines()) == {
            'environment': environment, 'feature_state': 'off',
            **{role.lower() + '_secret_ref': value for role in roles}}
    distinct = {name: 'REFERENCE_' + role for name, role in zip(references, roles)}
    result, output = run_config('offline-maintained', distinct)
    assert result.returncode == 0 and result.stderr == '', result.stderr
    assert dict(line.split('=', 1) for line in output.splitlines()) == {
        'environment': 'offline-maintained', 'feature_state': 'off',
        **{role.lower() + '_secret_ref': distinct[f'TESTNET_ACCEPTANCE_{role}_SECRET_REF'] for role in roles}}
    monday = int(datetime.datetime(2026, 11, 23, tzinfo=datetime.timezone.utc).timestamp())
    for epoch, event, value, expected in [
        (monday - 1, "schedule", "", "off"), (monday, "schedule", "", "on"),
        (monday + 3 * 86400, "schedule", "", "on"), (monday + 7 * 86400, "schedule", "", "off"),
        (monday, "workflow_dispatch", "true", "on"), (monday, "workflow_dispatch", "false", "off"),
    ]:
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "output"
            result = subprocess.run(["bash"], input=f"date() {{ echo {epoch}; }}\n" + script,
                                    env={**os.environ, **references, "EVENT_NAME": event, "MAINNET_WRITE": value,
                                         "GITHUB_OUTPUT": str(output), "ACCEPTANCE_ENVIRONMENT": "offline-maintained"}, text=True, capture_output=True)
            assert result.returncode == 0, result.stderr
            assert output.read_text() == ("".join(f"{role.lower()}_secret_ref=\n" for role in roles)
                                          + f"environment=offline-maintained\nfeature_state={expected}\n"), (epoch, output.read_text())
    guard = "github.event_name != 'schedule' || (vars.TESTNET_SCHEDULE != 'off' && github.ref == 'refs/heads/main')"
    assert f"    if: {guard}\n" in config
    assert re.findall(r"^  ([a-z0-9-]+):$", text.split('\njobs:\n', 1)[1], re.M) == [
        "config", "acceptance-1", "acceptance-2", "provider-build", "oracle-build", "provider-execution",
        "platform-build", "platform-execution", "browser-build", "browser-execution", "acceptance-complete"]
    jobs = re.findall(r"^  (acceptance-[12]):\n(.*?)(?=^  [a-z].*:\n|\Z)", text, re.M | re.S)
    assert [name for name, _ in jobs] == ["acceptance-1", "acceptance-2"]
    manifest_line = "          STELLAR_AGENT_ACCEPTANCE_PROVIDERS: ${{ vars.TESTNET_ACCEPTANCE_PROVIDERS_V2 }}"
    assert all(manifest_line in body for _, body in jobs), "secondary manifest in both shares"
    old_names = ["TESTNET_" + "SECONDARY_RPC_URL", "STELLAR_AGENT_TESTNET_" + "SECONDARY_RPC_URL"]
    for path in (".github/workflows/testnet.yml", ".github/scripts/run-testnet-acceptance.sh",
                 "docs/maintainers/building.md", "crates/stellar-agent-test-support/src/lib.rs",
                 "crates/stellar-agent-smart-account/tests/smart_account_multicall_testnet_acceptance.rs"):
        assert not any(name in (root / path).read_text() for name in old_names), path
    second = "${{ !cancelled() && needs.config.result == 'success' && (" + guard + ") && (needs.acceptance-1.result == 'success' || (inputs.full_run && needs.acceptance-1.result == 'failure')) }}"
    for index, (_, body) in enumerate(jobs, 1):
        assert f"          SHARE: {index}/2\n" in body
        for value in [
            "    timeout-minutes: 360\n", "          FILTER: ${{ inputs.filter }}\n",
            "          MAINNET_WRITE: ${{ needs.config.outputs.feature_state }}\n",
            "          PAYMENT_FILTER: ${{ inputs.filter }}\n",
            "          EXPECTED_REVISION: ${{ github.sha }}\n",
            "          EXPECTED_FEATURE_STATE: ${{ needs.config.outputs.feature_state }}\n",
            "          ref: ${{ github.sha }}\n",
            'run: test "$(git rev-parse HEAD)" = "$EXPECTED_REVISION"',
            "          prefix-key: testnet\n          shared-key: testnet-${{ needs.config.outputs.feature_state }}",
            "            target/tmp/testnet-attempts/\n",
            manifest_line,
        ]:
            assert value in body, (index, value)
        command = (f'run: python3 .github/scripts/check-payment-evidence.py target/tmp/payment-evidence --execution live-testnet --share {index}/2 --filter "$PAYMENT_FILTER" --expected-revision "$EXPECTED_REVISION" --expected-feature-state "$EXPECTED_FEATURE_STATE"')
        assert command in body, f"share {index} checker arguments"
        assert body.index("Verify checked-out revision") < body.index("Run testnet acceptance suites")
        assert f"name: payment-evidence-share-{index}-mainnet-${{{{ needs.config.outputs.feature_state }}}}-attempt-${{{{ github.run_attempt }}}}" in body
        assert body.count("        if: always()\n") == 2
        assert "Setup Chromium" in body and "actions/setup-node@" in body
    assert f"    if: {guard}\n" in jobs[0][1] and "    needs: config\n" in jobs[0][1]
    assert f"    if: {second}\n" in jobs[1][1] and "    needs: [config, acceptance-1]\n" in jobs[1][1]
    expression = second[3:-3]
    for event, switch, ref, config_result, first, full, canceled in itertools.product(
            ["schedule", "workflow_dispatch"], ["on", "off"], ["refs/heads/main", "refs/heads/next"],
            ["success", "failure"], ["success", "failure", "skipped", "cancelled"], [True, False], [True, False]):
        values = {"github.event_name": event, "vars.TESTNET_SCHEDULE": switch, "github.ref": ref,
                  "needs.config.result": config_result, "needs.acceptance-1.result": first,
                  "inputs.full_run": full, "cancelled()": canceled}
        expanded = expression
        for key, value in values.items():
            expanded = expanded.replace(key, repr(value))
        actual = eval(expanded.replace("!=", "<>").replace("&&", " and ").replace("||", " or ").replace("!", " not ").replace("<>", "!=").strip())
        expected = (not canceled and config_result == "success"
                    and (event != "schedule" or switch != "off" and ref == "refs/heads/main")
                    and (first == "success" or full and first == "failure"))
        assert actual == expected, values
    keys = [re.search(r"shared-key: (.+)", body)[1] for _, body in jobs]
    assert keys[0] == keys[1]
    assert keys[0].replace("${{ needs.config.outputs.feature_state }}", "on") != keys[1].replace("${{ needs.config.outputs.feature_state }}", "off")
    assert re.search(r"^concurrency:\n  group: testnet-acceptance\n  cancel-in-progress: false$", text, re.M)
    def acceptance_driver_registers_provider_preflight():
        import yaml
        document = yaml.safe_load(text)
        jobs = document['jobs']
        for role in roles:
            name = role.lower() + '_secret_ref'
            assert jobs['config']['outputs'][name] == '${{ steps.mode.outputs.' + name + ' }}'
        for job in jobs.values():
            for step in job.get('steps', []):
                used = re.findall(r'secrets\[vars.TESTNET_ACCEPTANCE_([A-Z]+)_SECRET_REF\]', str(step.get('env', {})))
                for role in used:
                    validated = f'VALIDATED_{role}_SECRET_REF'
                    assert step['env'].get(validated) == '${{ needs.config.outputs.' + role.lower() + '_secret_ref }}', validated
                    comparison = f'[[ "$STELLAR_AGENT_ACCEPTANCE_{role}_SECRET_REF" == "${validated}" ]] || exit 1'
                    assert comparison in step['run'], comparison
                    assert step['run'].index(comparison) < step['run'].index('bash .github/scripts/')
                    comparisons = '\n'.join(line for line in step['run'].splitlines() if 'VALIDATED_' in line)
                    empty = {prefix + item + '_SECRET_REF': '' for item in used
                             for prefix in ('STELLAR_AGENT_ACCEPTANCE_', 'VALIDATED_')}
                    for actual, checked, expected in [('ACTUAL', 'CHECKED', 1), ('SAME', 'SAME', 0), ('', '', 0)]:
                        result = subprocess.run(['bash'], input=comparisons + '\necho comparisons-passed\n',
                                                env={**os.environ, **empty, validated: checked,
                                                     f'STELLAR_AGENT_ACCEPTANCE_{role}_SECRET_REF': actual},
                                                text=True, capture_output=True)
                        assert result.returncode == expected, (role, actual, checked)
                        assert result.stdout == ('' if expected else 'comparisons-passed\n')
        assert {'provider-build', 'provider-execution', 'acceptance-complete'} <= jobs.keys(), 'provider handoff jobs are mandatory'
        target = 'provider_preflight_testnet_acceptance'
        live = (root / f'crates/stellar-agent-cli/tests/{target}.rs').read_text()
        assert 'providers::live().await' in live and '#[ignore]' not in live
        cargo = (root / 'crates/stellar-agent-cli/Cargo.toml').read_text()
        assert f'name = "{target}"\nrequired-features = ["testnet-acceptance"]' in cargo
        build = jobs['provider-build']
        execute = jobs['provider-execution']
        assert 'environment' not in build and 'secrets' not in str(build)
        assert execute['environment'] == '${{ needs.config.outputs.environment }}'
        assert 'provider-build' in execute['needs'] and 'acceptance-2' in execute['needs']
        assert execute['if'] == "${{ !cancelled() && needs.provider-build.result == 'success' && needs.oracle-build.result == 'success' && (needs.acceptance-2.result == 'success' || (inputs.full_run && needs.acceptance-2.result == 'failure')) }}"
        assert 'oracle-build' in execute['needs']
        oracle_target = 'oracle_outcome_testnet_acceptance'
        oracle_live = (root / f'crates/stellar-agent-network/tests/{oracle_target}.rs').read_text()
        assert 'confirm_oracle_failure_for_test' in oracle_live and '#[ignore]' not in oracle_live
        network_cargo = (root / 'crates/stellar-agent-network/Cargo.toml').read_text()
        assert f'name = "{oracle_target}"\nrequired-features = ["testnet-acceptance", "test-hooks"]' in network_cargo
        assert f'"stellar-agent-network testnet-acceptance,test-hooks {oracle_target}"' in (root / '.github/scripts/run-testnet-acceptance.sh').read_text()
        oracle_build = jobs['oracle-build']
        assert 'environment' not in oracle_build and 'secrets' not in str(oracle_build)
        oracle_build_step = next(step for step in oracle_build['steps'] if step.get('name') == 'Build oracle outcome acceptance')
        assert ' --build-oracle-outcome' in oracle_build_step['run'] and 'SHARE' not in oracle_build_step['env']
        oracle_run = next(step for step in execute['steps'] if step.get('name') == 'Execute oracle outcome acceptance')
        assert 'run-oracle-outcome.sh' in oracle_run['run'] and 'run-testnet-acceptance.sh' not in oracle_run['run']
        assert 'SHARE' not in oracle_run['env']
        assert oracle_run['env']['STELLAR_AGENT_ACCEPTANCE_PROVIDERS'] == '${{ vars.TESTNET_ACCEPTANCE_PROVIDERS_V2 }}'
        for role in ('PRIMARY', 'ORACLE'):
            assert oracle_run['env'][f'STELLAR_AGENT_ACCEPTANCE_{role}_CREDENTIAL'] == '${{ secrets[vars.TESTNET_ACCEPTANCE_' + role + '_SECRET_REF] }}'
        build_step = next(step for step in build['steps'] if step.get('name') == 'Build provider preflight')
        assert ' --build-provider-preflight' in build_step['run']
        assert build_step['env']['SHARE'] == '2/2'
        run = next(step for step in execute['steps'] if step.get('name') == 'Execute provider preflight')
        assert 'run-provider-preflight.sh' in run['run'] and 'run-testnet-acceptance.sh' not in run['run']
        assert run['env']['STELLAR_AGENT_ACCEPTANCE_PROVIDERS'] == '${{ vars.TESTNET_ACCEPTANCE_PROVIDERS_V2 }}'
        for role in ('PRIMARY', 'SECONDARY', 'ORACLE'):
            assert run['env'][f'STELLAR_AGENT_ACCEPTANCE_{role}_SECRET_REF'] == '${{ vars.TESTNET_ACCEPTANCE_' + role + '_SECRET_REF }}'
            assert run['env'][f'STELLAR_AGENT_ACCEPTANCE_{role}_CREDENTIAL'] == '${{ secrets[vars.TESTNET_ACCEPTANCE_' + role + '_SECRET_REF] }}'
        for step in execute['steps']:
            assert not any(word in str(step) for word in ('rust-toolchain', 'rust-cache', 'cargo ', 'install-packages'))
        assert '--delegate-provider-preflight' in str(jobs['acceptance-2'])
        assert '--delegate-provider-preflight' in str(jobs['acceptance-1'])
        platform_build = jobs['platform-build']
        platform_run = jobs['platform-execution']
        assert 'environment' not in platform_build and 'secrets' not in str(platform_build)
        assert platform_run['environment'] == '${{ needs.config.outputs.environment }}'
        assert set(platform_run['needs']) == {'config', 'acceptance-2', 'provider-execution', 'platform-build'}
        assert 'run-testnet-attempt.sh --platform-prebuilt' in str(platform_run)
        assert not any(word in str(platform_run) for word in ('rust-toolchain', 'rust-cache', 'cargo ', 'run-testnet-acceptance.sh'))
        assert 'testnet-acceptance,live-platform-keyring platform_provisioning_testnet_acceptance' in (root / '.github/scripts/run-testnet-acceptance.sh').read_text()
        browser_build = jobs['browser-build']
        browser_run = jobs['browser-execution']
        assert 'environment' not in browser_build and 'secrets' not in str(browser_build)
        assert browser_run['environment'] == '${{ needs.config.outputs.environment }}'
        assert set(browser_run['needs']) == {'config', 'acceptance-2', 'provider-execution', 'platform-execution', 'browser-build'}
        assert 'run-testnet-attempt.sh --browser-prebuilt' in str(browser_run)
        assert not any(word in str(browser_run) for word in ('rust-toolchain', 'rust-cache', 'cargo ', 'run-testnet-acceptance.sh'))
        # Each attempt generates its TLS, owner and signer material.
        browser_step = next(step for step in browser_run['steps'] if step.get('name') == 'Execute protected browser origin')
        platform_step = next(step for step in platform_run['steps'] if step.get('name') == 'Execute protected provisioning')
        platform_build_step = next(step for step in platform_build['steps'] if step.get('name') == 'Build protected provisioning bundle')
        browser_build_step = next(step for step in browser_build['steps'] if step.get('name') == 'Build protected browser origin bundle')
        # A rerun of the failed jobs uses the bundles of the builds that succeeded in an earlier attempt.
        bundles = [
            ('provider-share-2-${{ github.sha }}', '${{ runner.temp }}/provider-preflight', 'PROVIDER_ARTIFACT',
             'provider-build', build_step, 'provider-execution', run),
            ('oracle-outcome-${{ github.sha }}', '${{ runner.temp }}/oracle-outcome', 'ORACLE_ARTIFACT',
             'oracle-build', oracle_build_step, 'provider-execution', oracle_run),
            ('platform-share-1-${{ github.sha }}', '${{ runner.temp }}/platform-provisioning', 'STELLAR_AGENT_ACCEPTANCE_BUNDLE',
             'platform-build', platform_build_step, 'platform-execution', platform_step),
            ('browser-share-2-${{ github.sha }}', '${{ runner.temp }}/browser-origin', 'STELLAR_AGENT_ACCEPTANCE_BUNDLE',
             'browser-build', browser_build_step, 'browser-execution', browser_step)]
        uploads, downloads = ([(job, index, step.get('with', {})) for job, body in jobs.items()
                               for index, step in enumerate(body['steps']) if step.get('uses', '').startswith(f'actions/{action}-artifact@')]
                              for action in ('upload', 'download'))
        for executor in ('provider-execution', 'platform-execution', 'browser-execution'):
            actual = [inputs for job, _, inputs in downloads if job == executor]
            assert actual == [{'name': row[0], 'path': row[1]} for row in bundles if row[5] == executor], (executor, actual)
        for name, path, variable, builder, built, executor, execution in bundles:
            fetched = [(job, index) for job, index, inputs in downloads if inputs.get('name') == name]
            assert [job for job, _ in fetched] == [executor], (name, fetched)
            assert fetched[0][1] < jobs[executor]['steps'].index(execution), (name, 'download must precede its execution step')
            sent = [(job, inputs) for job, _, inputs in uploads if inputs.get('name') == name]
            assert [job for job, _ in sent] == [builder], (name, sent)
            assert sent[0][1].get('overwrite') is True, (name, sent)
            paths = [built['env'][variable], sent[0][1]['path'].rstrip('/'), execution['env'][variable]]
            assert paths == [path] * 3, (name, paths)
        for step in (browser_step, platform_step):
            assert step['env']['STELLAR_AGENT_ACCEPTANCE_PROVIDERS'] == '${{ vars.TESTNET_ACCEPTANCE_PROVIDERS_V2 }}'
            assert step['env']['STELLAR_AGENT_ACCEPTANCE_PLATFORM'] == '${{ vars.TESTNET_ACCEPTANCE_PLATFORM_V2 }}'
            assert not set(RETIRED_SLOTS) & set(step['env']), step['env']
            assert not re.search(r'TESTNET_ACCEPTANCE_(OWNER|SIGNER|TLS)_SECRET_REF', str(step)), step
        for job, name in ((platform_run, 'platform'), (browser_run, 'browser')):
            upload = next(step for step in job['steps'] if step.get('name') == f'Retain {name} attempts')
            assert '!${{ runner.temp }}/' + name + '-attempts/**/sa-att-*/**' in upload['with']['path'].splitlines()
        assert 'testnet-acceptance,live-platform-keyring browser_origin_testnet_acceptance' in (root / '.github/scripts/run-testnet-acceptance.sh').read_text()
        for job, packages in [('oracle-build', 'libudev-dev pkg-config'),
                              ('platform-build', 'libudev-dev pkg-config'), ('platform-execution', 'gnome-keyring dbus'),
                              ('browser-build', 'libudev-dev pkg-config'), ('browser-execution', 'libnss3-tools gnome-keyring dbus')]:
            calls = [step for step in jobs[job]['steps'] if 'install-packages.sh' in step.get('run', '')]
            assert len(calls) == 1 and calls[0]['timeout-minutes'] == 5
            assert calls[0]['run'] == 'bash .github/scripts/install-packages.sh ' + packages

        complete = jobs['acceptance-complete']
        assert set(complete['needs']) == {'config', 'acceptance-1', 'acceptance-2', 'provider-build', 'oracle-build', 'provider-execution', 'platform-build', 'platform-execution', 'browser-build', 'browser-execution'}
        assert complete['if'] == f"always() && ({jobs['config']['if']})"
        for event, switch, ref in itertools.product(
                ['schedule', 'workflow_dispatch'], ['on', 'off'], ['refs/heads/main', 'refs/heads/next']):
            condition = complete['if']
            for key, value in {'always()': True, 'github.event_name': event,
                               'vars.TESTNET_SCHEDULE': switch, 'github.ref': ref}.items():
                condition = condition.replace(key, repr(value))
            assert eval(condition.replace('&&', ' and ').replace('||', ' or ')) == (
                event != 'schedule' or switch != 'off' and ref == 'refs/heads/main')
        keyring = 'STELLAR_AGENT_TEST_KEYRING'
        forwarded = {name: [step['env'][keyring] for step in job.get('steps', [])
                            if keyring in step.get('env', {})]
                     for name, job in jobs.items()
                     if any(keyring in step.get('env', {}) for step in job.get('steps', []))}
        assert forwarded == {name: ["${{ inputs.keyring || 'headless' }}"] for name in (
            'acceptance-1', 'acceptance-2', 'provider-build', 'oracle-build')} | {
            'provider-execution': ["${{ inputs.keyring || 'headless' }}"] * 2} | {name: ['platform'] for name in ('platform-build', 'platform-execution', 'browser-build', 'browser-execution')}, forwarded
        assert 'default: headless' in text
        completion = complete['steps'][0]['run']
        for results, expected in [('success,' * 9 + 'success', 0), ('success,' * 8 + 'success', 1), ('success,' * 9 + 'failure', 1), ('success,' * 9 + 'skipped', 1), ('success,' * 9 + 'cancelled', 1)]:
            result = subprocess.run(['bash'], input=completion, env={**os.environ, 'RESULTS': results}, text=True, capture_output=True)
            assert result.returncode == expected, results
        runner = root / '.github/scripts/run-provider-preflight.sh'
        for path in (runner, root / '.github/scripts/run-oracle-outcome.sh', root / '.github/scripts/run-testnet-acceptance.sh'):
            assert '\n. "$REPO_ROOT/.github/scripts/run-testnet-attempt.sh"\n' in path.read_text(), 'attempt helper must have a literal repository path'
        closure = runner.read_text() + (root / '.github/scripts/run-testnet-attempt.sh').read_text()
        assert not re.search(r'\bcargo\s+(test|build|check)|rust-toolchain|install-packages', closure)
        registry_read = '  run_aux python3 - "$ATTEMPT_SCRIPT_DIR/run-testnet-acceptance.sh" <<' + chr(39) + 'PYBUNDLE' + chr(39)
        assert [line for line in closure.splitlines() if 'run-testnet-acceptance.sh' in line] == [registry_read]
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            artifact = base / 'artifact'
            artifact.mkdir()
            binary = artifact / 'provider-preflight'
            count = base / 'calls'
            fake = """#!/usr/bin/env bash
printf 'call\\n' >> "$FAKE_CALLS"
case "$FAKE_MODE" in
 pass) echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;' ;;
 missing) echo 'provider prerequisite refused'; echo 'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured;'; exit 1 ;;
 zero) echo 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured;' ;;
 skip) echo 'SKIP missing prerequisite'; echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;' ;;
 retry) if [ "$(wc -l < "$FAKE_CALLS")" -eq 1 ]; then echo 'test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured;'; exit 1; fi
        echo 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;' ;;
esac
"""
            binary.write_text(fake)
            binary.chmod(0o700)
            number = 0
            for state in ('off', 'on'):
                fields = ['a' * 40, state, '2/2', '', 'yes', target]
                for mode, expected, attempts in [('pass', 0, 1), ('missing', 1, 2), ('zero', 2, 1), ('skip', 1, 2), ('retry', 1, 2)]:
                    number += 1
                    records = base / str(number)
                    count.write_text('')
                    (artifact / 'metadata').write_text('\n'.join(fields) + '\n')
                    env = {**os.environ, 'EXPECTED_REVISION': fields[0], 'MAINNET_WRITE': state,
                           'SHARE': '2/2', 'FILTER': '', 'STELLAR_AGENT_TEST_KEYRING': 'headless',
                           'STELLAR_AGENT_ACCEPTANCE_ENVIRONMENT': 'offline-maintained',
                           'PROVIDER_ARTIFACT': 'artifact', 'TESTNET_ATTEMPT_DIR': str(number),
                           'RETRY_COOLDOWN': '0', 'FAKE_MODE': mode, 'FAKE_CALLS': str(count)}
                    result = subprocess.run(['bash', str(runner)], cwd=base, env=env, text=True, capture_output=True)
                    assert result.returncode == expected, (state, mode, result)
                    assert len(list(records.glob('*.status'))) == attempts
                    assert len(count.read_text().splitlines()) == attempts
                    assert not list(records.glob('output.*')), 'temporary attempt output must be removed'
                    if mode == 'retry':
                        assert sorted(p.read_text() for p in records.glob('*.status')) == ['0\n', '1\n']
                for index in range(6):
                    number += 1
                    wrong = fields.copy()
                    wrong[index] = 'wrong'
                    (artifact / 'metadata').write_text('\n'.join(wrong) + '\n')
                    count.write_text('')
                    env['TESTNET_ATTEMPT_DIR'] = str(base / str(number))
                    result = subprocess.run(['bash', str(runner)], cwd=base, env=env, text=True, capture_output=True)
                    assert result.returncode == 1 and count.read_text() == '', (index, result)
                (artifact / 'metadata').rename(artifact / 'retained-metadata')
                result = subprocess.run(['bash', str(runner)], cwd=base, env=env, text=True, capture_output=True)
                assert result.returncode == 1 and count.read_text() == ''
                (artifact / 'retained-metadata').rename(artifact / 'metadata')
                (artifact / 'metadata').write_text('\n'.join(fields) + '\n')
                env['FAKE_MODE'] = 'pass'
                for missing in ('PROVIDER_ARTIFACT', 'TESTNET_ATTEMPT_DIR', 'FILTER'):
                    for empty in ((False,) if missing == 'FILTER' else (False, True)):
                        number += 1
                        records = base / str(number)
                        absent = env.copy()
                        absent['TESTNET_ATTEMPT_DIR'] = str(number)
                        if empty:
                            absent[missing] = ''
                        else:
                            absent.pop(missing)
                        result = subprocess.run(['bash', str(runner)], cwd=base, env=absent, text=True, capture_output=True)
                        assert result.returncode == 1, (missing, empty, result)
                        refusal = 'provider prebuilt prerequisite failed\n'
                        if not absent.get('TESTNET_ATTEMPT_DIR'):
                            assert result.stderr == refusal and result.stdout == '', (missing, empty, result)
                            assert not (base / 'target/tmp/testnet-attempts').exists(), 'unset attempt directory must not write the default'
                        else:
                            assert (records / f'{target}.attempt-1.status').read_text() == '1\n'
                            assert (records / f'{target}.attempt-1.log').read_text() == refusal
                        assert 'unbound variable' not in result.stderr
                        assert count.read_text() == '', 'missing input must refuse before execution'
            # Exercise the actual build entry with a Cargo stub, never a compiler.
            tools = base / 'tools'
            tools.mkdir()
            stub = tools / 'cargo'
            import shlex
            stub.write_text("""#!/usr/bin/env bash
printf '%s\\n' "$*" >> "$FAKE_ARGS"
printf '%s\\n' """ + shlex.quote(json.dumps({'executable': str(binary), 'target': {'name': target}})) + '\n')
            stub.chmod(0o700)
            for state in ('off', 'on'):
                output = base / ('build-' + state)
                args = base / ('args-' + state)
                build_env = {**os.environ, 'PATH': str(tools) + os.pathsep + os.environ['PATH'],
                             'PROVIDER_ARTIFACT': output.name, 'EXPECTED_REVISION': 'a' * 40,
                             'MAINNET_WRITE': state, 'SHARE': '2/2', 'FILTER': target,
                             'PACE': '0', 'RETRY_COOLDOWN': '0',
                             'STELLAR_AGENT_TEST_KEYRING': 'headless', 'FAKE_ARGS': str(args)}
                result = subprocess.run(['bash', str(root / '.github/scripts/run-testnet-acceptance.sh'), '--build-provider-preflight'], cwd=base, env=build_env, text=True, capture_output=True)
                assert result.returncode == 0, result
                assert result.stderr == '', 'repository discovery must work from the caller directory'
                features = ('mainnet-write,' if state == 'on' else '') + 'testnet-acceptance'
                assert args.read_text() == f'test -p stellar-agent-cli --no-default-features --features {features} --test {target} --no-run --message-format=json\n'
                assert (output / 'provider-preflight').read_bytes() == binary.read_bytes()
                assert (output / 'metadata').read_text() == '\n'.join(['a' * 40, state, '2/2', target, 'yes', target]) + '\n'
                # Both entries resolve the same relative artifact from the caller's directory.
                count.write_text('')
                records = base / ('paired-' + state)
                execute_env = {**build_env, 'TESTNET_ATTEMPT_DIR': records.name,
                               'STELLAR_AGENT_ACCEPTANCE_ENVIRONMENT': 'offline-maintained',
                               'FAKE_MODE': 'pass', 'FAKE_CALLS': str(count)}
                executed = subprocess.run(['bash', str(runner)], cwd=base, env=execute_env,
                                          text=True, capture_output=True)
                assert executed.returncode == 0, (state, executed)
                assert count.read_text() == 'call\n', 'the built relative artifact must execute once'
                assert (records / f'{target}.attempt-1.status').read_text() == '0\n'
                assert (records / f'{target}.attempt-1.log').read_text() == (
                    'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;\n')
                assert not list(records.glob('output.*')), 'paired execution cleans temporary output'
                source = f'. "{root / ".github/scripts/run-testnet-acceptance.sh"}"\n'
                source += ('suite_features stellar-agent-cli testnet-acceptance claim_testnet_acceptance\n'
                           'printf "%s\\n" "$storage_root" "$PWD"\n')
                native = subprocess.run(['bash'], input=source, cwd=base, text=True, capture_output=True,
                                        env={**build_env, 'STELLAR_AGENT_TEST_KEYRING': 'platform'})
                assert native.returncode == 0 and native.stderr == '', native
                assert native.stdout.splitlines() == [features + ',live-platform-keyring',
                                                       str(root / 'target/tmp/test-sandboxes'), str(base.resolve())]
                args.write_text('')
                delegated = subprocess.run(
                    ['bash', str(root / '.github/scripts/run-testnet-acceptance.sh'), '--delegate-provider-preflight'],
                    env=build_env, text=True, capture_output=True)
                assert delegated.returncode == 0, delegated
                assert f'delegated: stellar-agent-cli/{target} (credentialed prebuilt execution required)' in delegated.stdout
                assert 'legacy suites passed; delegated result required' in delegated.stdout
                assert 'all suites passed' not in delegated.stdout
                assert 'result: stellar-agent-cli/' + target not in delegated.stdout
                assert args.read_text() == '', 'delegation alone does not compile a local wallet'
        # Integration-only artifact selection uses both compiler records and clears operator inputs.
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            tools = base / 'tools'
            tools.mkdir()
            source_binary = base / 'compiled'
            source_binary.write_bytes(b'offline compiler artifact')
            stub = tools / 'cargo'
            stub.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
assert not any(key.startswith('STELLAR_AGENT_ACCEPTANCE_') for key in os.environ)
assert pathlib.Path.cwd().resolve() == pathlib.Path(os.environ['FAKE_ROOT']).resolve()
pathlib.Path(os.environ['FAKE_ARGS']).write_text(' '.join(sys.argv[1:]))
features = sorted(sys.argv[sys.argv.index('--features') + 1].split(',') + ['test-helpers'])
rows = [dict(reason='compiler-artifact', executable=os.environ['FAKE_BINARY'], features=features, target=dict(name=name, kind=[kind]), profile=dict(test=test)) for name, kind, test in [('stellar-agent','bin',False),('platform_provisioning_testnet_acceptance','test',True)]]
mode = os.environ.get('FAKE_MODE','')
if mode == 'missing-cli': rows.pop(0)
if mode == 'missing-harness': rows.pop()
if mode == 'duplicate-cli': rows.append(rows[0])
if mode == 'duplicate-harness': rows.append(rows[1])
if mode == 'unit-cli': rows[0]['profile']['test'] = True
if mode == 'features': rows[0]['features'] = []
for row in rows: print(json.dumps(row))
''')
            stub.chmod(0o700)
            revision = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
            for state in ('off', 'on'):
                for mode in ('', 'missing-cli', 'missing-harness', 'duplicate-cli', 'duplicate-harness', 'unit-cli', 'features', 'revision'):
                    bundle = base / (state + '-' + (mode or 'success'))
                    args = base / 'args'
                    args.write_text('')
                    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                               STELLAR_AGENT_ACCEPTANCE_BUNDLE=str(bundle),
                               STELLAR_AGENT_ACCEPTANCE_OWNER_SEED='offline-environment-sentinel',
                               EXPECTED_REVISION='0' * 40 if mode == 'revision' else revision,
                               MAINNET_WRITE=state, SHARE='1/2', FILTER='platform_provisioning_testnet_acceptance',
                               STELLAR_AGENT_TEST_KEYRING='platform', FAKE_ARGS=str(args),
                               FAKE_BINARY=str(source_binary), FAKE_MODE=mode, FAKE_ROOT=str(root))
                    result = subprocess.run(['bash', str(root / '.github/scripts/run-testnet-acceptance.sh'), '--build-platform-provisioning'], env=env, text=True, capture_output=True)
                    assert (result.returncode == 0) == (mode == ''), (state, mode, result)
                    if mode == 'revision':
                        assert args.read_text() == '', 'wrong checkout refuses before compiling'
                        continue
                    features = ('mainnet-write,' if state == 'on' else '') + 'testnet-acceptance,live-platform-keyring'
                    assert args.read_text() == f'test -p stellar-agent-cli --no-default-features --features {features} --test platform_provisioning_testnet_acceptance --no-run --message-format=json'
                    assert 'offline-environment-sentinel' not in result.stdout + result.stderr
                    if mode == '':
                        manifest = json.loads((bundle / 'manifest.json').read_text())
                        assert manifest['revision'] == revision and manifest['mainnet_write'] == (state == 'on')
                        for role in ('cli', 'harness'):
                            artifact = bundle / manifest[role]['path']
                            assert artifact.read_bytes() == source_binary.read_bytes()
                            assert manifest[role]['sha256'] == hashlib.sha256(artifact.read_bytes()).hexdigest()
                outside_bundle = base / ('outside-' + state)
                outside_env = dict(env, STELLAR_AGENT_ACCEPTANCE_BUNDLE=outside_bundle.name,
                                   EXPECTED_REVISION=revision, FAKE_MODE='')
                outside = subprocess.run(['bash', str(root / '.github/scripts/run-testnet-acceptance.sh'), '--build-platform-provisioning'],
                                         cwd=base, env=outside_env, text=True, capture_output=True)
                assert outside.returncode == 0 and (outside_bundle / 'manifest.json').is_file(), outside
                slashless_bundle = base / ('slashless-' + state)
                slashless_env = dict(outside_env, STELLAR_AGENT_ACCEPTANCE_BUNDLE=str(slashless_bundle))
                slashless = subprocess.run(['bash', 'run-testnet-acceptance.sh', '--build-platform-provisioning'],
                                           cwd=root / '.github/scripts', env=slashless_env, text=True, capture_output=True)
                assert slashless.returncode == 0 and (slashless_bundle / 'manifest.json').is_file(), slashless
        # Cargo-free platform artifact execution: the fake harness is offline evidence only.
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            fixture_path = base / 'harness-fixture.json'
            def run_harness_fixture(*args, **kwargs):
                fixture_path.write_text(json.dumps({key: value for key, value in kwargs['env'].items() if key.startswith('FAKE_')}))
                return subprocess.run(*args, **kwargs)
            artifact = base / 'bundle'
            artifact.mkdir()
            count = base / 'calls'
            harness = artifact / 'platform-provisioning'
            harness.write_text("""#!/usr/bin/env python3
import json, os, pathlib, sys
fixture = json.loads(pathlib.Path(FIXTURE_PATH).read_text())
assert pathlib.Path(os.environ['STELLAR_AGENT_ACCEPTANCE_BUNDLE']).is_absolute()
assert pathlib.Path(os.environ['STELLAR_AGENT_ACCEPTANCE_CLI']).is_absolute()
if fixture.get('FAKE_ROOT'):
    assert pathlib.Path.cwd().resolve() == pathlib.Path(fixture['FAKE_ROOT']).resolve()
count = pathlib.Path(fixture['FAKE_CALLS'])
with count.open('a') as output: output.write('call\\n')
mode = fixture['FAKE_MODE']
if mode == 'retry' and len(count.read_text().splitlines()) > 1: mode = 'pass'
if mode == 'pass': print('{"evidence":"protected-testnet-platform-ready"}')
if mode == 'skip': print('SKIP unavailable')
passed = 0 if mode in ('zero', 'retry', 'fail') else 1
failed = 1 if mode in ('retry', 'fail') else 0
print(f'test result: ok. {passed} passed; {failed} failed; 0 ignored; 0 measured;')
sys.exit(failed)
""".replace("FIXTURE_PATH", repr(str(fixture_path))))
            harness.chmod(0o700)
            child = artifact / 'stellar-agent'
            child.write_bytes(harness.read_bytes())
            script = root / '.github/scripts/run-testnet-attempt.sh'
            for state in ('off', 'on'):
                manifest = dict(schema=1, revision='a' * 40, mainnet_write=state == 'on',
                                target='x86_64-unknown-linux-gnu', test_features=['live-platform-keyring', 'test-helpers', 'testnet-acceptance'],
                                share='1/2', filter='', selected=True,
                                cli=dict(path=child.name, sha256=hashlib.sha256(child.read_bytes()).hexdigest()),
                                harness=dict(path=harness.name, sha256=hashlib.sha256(harness.read_bytes()).hexdigest()))
                for mode, status, attempts in [('pass', 0, 1), ('zero', 2, 1), ('skip', 1, 2), ('fail', 1, 2), ('retry', 1, 2)]:
                    count.write_text('')
                    records = base / (state + mode)
                    (artifact / 'manifest.json').write_text(json.dumps(manifest))
                    env = dict(os.environ, EXPECTED_REVISION='a' * 40, MAINNET_WRITE=state,
                               SHARE='1/2', FILTER='', STELLAR_AGENT_ACCEPTANCE_BUNDLE=str(artifact),
                               TESTNET_ATTEMPT_DIR=str(records), RETRY_COOLDOWN='0', FAKE_MODE=mode,
                               FAKE_CALLS=str(count), FAKE_ROOT=str(root))
                    result = run_harness_fixture(['bash', str(script), '--platform-prebuilt'], env=env, text=True, capture_output=True)
                    assert result.returncode == status, (mode, result)
                    assert len(list(records.glob('*.status'))) == attempts
                    assert len(count.read_text().splitlines()) == attempts
                    assert not list(records.glob('platform-output.*')), 'raw output logs must be removed after every outcome'
                    if mode == 'retry':
                        assert sorted(path.read_text() for path in records.glob('*.status')) == ['0\n', '1\n']
                # Relative paths from outside the checkout and slashless runs from .github/scripts both work.
                (artifact / 'manifest.json').write_text(json.dumps(manifest))
                outside_records = base / f'outside-{state}'
                outside_env = dict(env, STELLAR_AGENT_ACCEPTANCE_BUNDLE=artifact.name,
                                   TESTNET_ATTEMPT_DIR=outside_records.name, FAKE_MODE='pass')
                count.write_text('')
                outside = run_harness_fixture(['bash', str(script), '--platform-prebuilt'],
                                         cwd=base, env=outside_env, text=True, capture_output=True)
                assert outside.returncode == 0, outside
                assert len(list(outside_records.glob('*.status'))) == 1
                assert not list(outside_records.glob('platform-output.*'))
                slashless_records = base / f'slashless-{state}'
                slashless_env = dict(env, STELLAR_AGENT_ACCEPTANCE_BUNDLE=str(artifact),
                                     TESTNET_ATTEMPT_DIR=str(slashless_records), FAKE_MODE='pass')
                count.write_text('')
                slashless = run_harness_fixture(['bash', 'run-testnet-attempt.sh', '--platform-prebuilt'],
                                           cwd=root / '.github/scripts', env=slashless_env, text=True, capture_output=True)
                assert slashless.returncode == 0, slashless
                assert len(list(slashless_records.glob('*.status'))) == 1
                assert not list(slashless_records.glob('platform-output.*'))
                # The local bundle belongs to one attempt, including a failed build.
                local_script = '''. "$1"
build_platform_provisioning() {
  printf '%s\\n' "$STELLAR_AGENT_ACCEPTANCE_BUNDLE" > "$FAKE_BUNDLE_LOG"
  cp -a "$FAKE_BUNDLE_SOURCE/." "$STELLAR_AGENT_ACCEPTANCE_BUNDLE/"
  [ "$FAKE_MODE" != build-fail ]
}
run_suite stellar-agent-cli testnet-acceptance,live-platform-keyring platform_provisioning_testnet_acceptance
'''
                for mode, status in [('pass', 0), ('fail', 1), ('build-fail', 3)]:
                    (artifact / 'manifest.json').write_text(json.dumps(manifest))
                    bundle_log = base / f'owned-bundle-{state}-{mode}'
                    local_records = base / f'local-{state}-{mode}'
                    local_env = dict(env, TESTNET_ATTEMPT_DIR=str(local_records), FAKE_MODE=mode,
                                     FAKE_BUNDLE_SOURCE=str(artifact), FAKE_BUNDLE_LOG=str(bundle_log),
                                     STELLAR_AGENT_TEST_KEYRING='platform', TMPDIR=str(base))
                    result = run_harness_fixture(['bash', '-uc', local_script, 'local', str(root / '.github/scripts/run-testnet-acceptance.sh')], env=local_env, text=True, capture_output=True)
                    assert result.returncode == status, (mode, result)
                    assert not Path(bundle_log.read_text().strip()).exists(), 'attempt bundle must be removed'
                    assert not list(local_records.glob('platform-output.*')), 'single-attempt logs must be removed'
                    if mode != 'build-fail':
                        assert local_records.is_dir(), 'platform-once must create a missing attempt directory'
                # Empty selection means all suites; missing selection never means empty.
                manifest['share'] = ''
                (artifact / 'manifest.json').write_text(json.dumps(manifest))
                once_records = base / f'once-{state}'
                empty_env = dict(env, SHARE='', FILTER='', TESTNET_ATTEMPT_DIR=str(once_records), FAKE_MODE='pass')
                result = run_harness_fixture(['bash', str(script), '--platform-once'], env=empty_env, text=True, capture_output=True)
                assert result.returncode == 0, result
                assert once_records.is_dir() and not list(once_records.glob('platform-output.*'))
                for missing in ('SHARE', 'FILTER'):
                    absent = dict(empty_env)
                    absent.pop(missing)
                    count.write_text('')
                    result = run_harness_fixture(['bash', str(script), '--platform-once'], env=absent, text=True, capture_output=True)
                    assert result.returncode == 1 and not count.read_text(), (missing, result)
                manifest['share'] = '1/2'
                for field in ('revision', 'mainnet_write', 'share', 'filter', 'selected'):
                    invalid = dict(manifest)
                    invalid[field] = not manifest[field] if isinstance(manifest[field], bool) else 'wrong'
                    (artifact / 'manifest.json').write_text(json.dumps(invalid))
                    count.write_text('')
                    result = run_harness_fixture(['bash', str(script), '--platform-prebuilt'], env=env, text=True, capture_output=True)
                    assert result.returncode != 0 and not count.read_text(), field
                # Under bash -euo pipefail, expected nonzero manifest and attempt results still
                # run status handling, retries, and retained records.
                (artifact / 'manifest.json').write_text(json.dumps(manifest))
                for mode, status, attempts in [('retry', 1, 2), ('zero', 2, 1), ('fail', 1, 2)]:
                    count.write_text('')
                    records = base / f'platform-errexit-{state}-{mode}'
                    ee_env = dict(env, TESTNET_ATTEMPT_DIR=str(records), FAKE_MODE=mode)
                    result = run_harness_fixture(['bash', '-euo', 'pipefail', str(script), '--platform-prebuilt'], env=ee_env, text=True, capture_output=True)
                    assert result.returncode == status, ('platform-errexit', state, mode, result)
                    assert len(list(records.glob('*.status'))) == attempts, ('platform-errexit', state, mode, attempts)
                    assert len(count.read_text().splitlines()) == attempts, ('platform-errexit', state, mode, attempts)
                    assert 'platform provisioning:' in result.stdout, ('platform-errexit summary', state, mode, result.stdout)
                unselected = dict(manifest, share='2/2', selected=False)
                (artifact / 'manifest.json').write_text(json.dumps(unselected))
                count.write_text('')
                unselected_records = base / f'platform-errexit-unselected-{state}'
                unselected_env = dict(env, SHARE='2/2', TESTNET_ATTEMPT_DIR=str(unselected_records))
                result = run_harness_fixture(['bash', '-euo', 'pipefail', str(script), '--platform-prebuilt'], env=unselected_env, text=True, capture_output=True)
                assert result.returncode == 0 and 'platform target not selected by share/filter' in result.stdout and not count.read_text(), result
                manifest['cli']['sha256'] = '0' * 64
                (artifact / 'manifest.json').write_text(json.dumps(manifest))
                bad_records = base / f'platform-errexit-bad-{state}'
                bad_env = dict(env, TESTNET_ATTEMPT_DIR=str(bad_records))
                result = run_harness_fixture(['bash', '-euo', 'pipefail', str(script), '--platform-prebuilt'], env=bad_env, text=True, capture_output=True)
                assert result.returncode == 1 and not count.read_text(), result
                assert (bad_records / 'platform_provisioning_testnet_acceptance.attempt-1.status').read_text().strip() == '1'
                assert 'platform prebuilt prerequisite failed' in (bad_records / 'platform_provisioning_testnet_acceptance.attempt-1.log').read_text()
        print('ok platform prebuilt mandatory attempts, feature states, errexit handling and artifact refusal')
        # Browser-origin secret-free build and 3-attempt prebuilt execution with retained failure.
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            fixture_path = base / 'harness-fixture.json'
            def run_harness_fixture(*args, **kwargs):
                fixture_path.write_text(json.dumps({key: value for key, value in kwargs['env'].items() if key.startswith('FAKE_')}))
                return subprocess.run(*args, **kwargs)
            tools = base / 'tools'
            tools.mkdir()
            source_binary = base / 'compiled-browser'
            source_binary.write_bytes(b'offline browser compiler artifact')
            stub = tools / 'cargo'
            stub.write_text('''#!/usr/bin/env python3
import json, os, pathlib, sys
assert not any(key.startswith('STELLAR_AGENT_ACCEPTANCE_') for key in os.environ)
pathlib.Path(os.environ['FAKE_ARGS']).write_text(' '.join(sys.argv[1:]))
features = sorted(sys.argv[sys.argv.index('--features') + 1].split(',') + ['test-helpers'])
rows = [dict(reason='compiler-artifact', executable=os.environ['FAKE_BINARY'], features=features, target=dict(name=name, kind=[kind]), profile=dict(test=test)) for name, kind, test in [('stellar-agent','bin',False),('browser_origin_testnet_acceptance','test',True)]]
for row in rows: print(json.dumps(row))
''')
            stub.chmod(0o700)
            revision = subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip()
            for state in ('off', 'on'):
                bundle = base / ('browser-build-' + state)
                args = base / ('browser-args-' + state)
                build_env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                                 STELLAR_AGENT_ACCEPTANCE_BUNDLE=str(bundle),
                                 STELLAR_AGENT_ACCEPTANCE_TLS_SECRET_REF='tls-ref-sentinel',
                                 STELLAR_AGENT_ACCEPTANCE_TLS_BUNDLE='tls-bundle-sentinel',
                                 EXPECTED_REVISION=revision, MAINNET_WRITE=state, SHARE='2/2',
                                 FILTER='browser_origin_testnet_acceptance',
                                 STELLAR_AGENT_TEST_KEYRING='platform', FAKE_ARGS=str(args),
                                 FAKE_BINARY=str(source_binary))
                result = run_harness_fixture(['bash', str(root / '.github/scripts/run-testnet-acceptance.sh'), '--build-browser-origin'], env=build_env, text=True, capture_output=True)
                assert result.returncode == 0, (state, result)
                features = ('mainnet-write,' if state == 'on' else '') + 'testnet-acceptance,live-platform-keyring'
                assert args.read_text() == f'test -p stellar-agent-cli --no-default-features --features {features} --test browser_origin_testnet_acceptance --no-run --message-format=json'
                assert 'tls-bundle-sentinel' not in result.stdout + result.stderr
                manifest = json.loads((bundle / 'manifest.json').read_text())
                assert manifest['selected'] is True and manifest['harness']['path'] == 'browser-origin'
            artifact = base / 'browser-bundle'
            artifact.mkdir()
            count = base / 'browser-calls'
            sleeps = base / 'browser-sleeps'
            sleep_stub = tools / 'sleep'
            sleep_stub.write_text('#!/usr/bin/env bash\nprintf "%s\\n" "$1" >> ' + shlex.quote(str(sleeps)) + '\n')
            sleep_stub.chmod(0o700)
            harness = artifact / 'browser-origin'
            harness.write_text("""#!/usr/bin/env python3
import json, os, pathlib, sys
fixture = json.loads(pathlib.Path(FIXTURE_PATH).read_text())
count = pathlib.Path(fixture['FAKE_CALLS'])
with count.open('a') as output: output.write('call\\n')
attempt = len(count.read_text().splitlines())
mode = fixture['FAKE_MODE']
if mode == 'retry2' and attempt >= 2: mode = 'pass'
if mode == 'retry3' and attempt >= 3: mode = 'pass'
if mode == 'pass': print('{"evidence":"protected-testnet-browser-origin-delivered"}')
if mode == 'skip': print('SKIP unavailable')
if mode == 'sent': print('test t ... browser prerequisite failed: role=platform field=payment_sent code=chain_unreported cleanup_failed=false')
passed = 0 if mode in ('zero', 'retry2', 'retry3', 'fail', 'sent') else 1
failed = 1 if mode in ('retry2', 'retry3', 'fail', 'sent') else 0
print(f'test result: ok. {passed} passed; {failed} failed; 0 ignored; 0 measured;')
sys.exit(failed)
""".replace("FIXTURE_PATH", repr(str(fixture_path))))
            harness.chmod(0o700)
            child = artifact / 'stellar-agent'
            child.write_bytes(harness.read_bytes())
            script = root / '.github/scripts/run-testnet-attempt.sh'
            for state in ('off', 'on'):
                manifest = dict(schema=1, revision='b' * 40, mainnet_write=state == 'on',
                                target='x86_64-unknown-linux-gnu', test_features=['live-platform-keyring', 'test-helpers', 'testnet-acceptance'],
                                share='2/2', filter='', selected=True,
                                cli=dict(path=child.name, sha256=hashlib.sha256(child.read_bytes()).hexdigest()),
                                harness=dict(path=harness.name, sha256=hashlib.sha256(harness.read_bytes()).hexdigest()))
                (artifact / 'manifest.json').write_text(json.dumps(manifest))
                for mode, status, attempts, want_sleeps in [
                    ('pass', 0, 1, []),
                    ('zero', 2, 1, []),
                    ('missing-evidence', 1, 3, ['11', '22']),
                    ('skip', 1, 3, ['11', '22']),
                    ('fail', 1, 3, ['11', '22']),
                    ('sent', 3, 1, []),
                    ('retry2', 1, 2, ['11']),
                    ('retry3', 1, 3, ['11', '22']),
                ]:
                    count.write_text('')
                    sleeps.write_text('')
                    records = base / f'browser-{state}-{mode}'
                    env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                               EXPECTED_REVISION='b' * 40, MAINNET_WRITE=state,
                               SHARE='2/2', FILTER='', STELLAR_AGENT_ACCEPTANCE_BUNDLE=str(artifact),
                               TESTNET_ATTEMPT_DIR=str(records), RETRY_COOLDOWN='11',
                               BROWSER_RETRY_COOLDOWN='22', FAKE_MODE=mode,
                               FAKE_CALLS=str(count), FAKE_SLEEPS=str(sleeps))
                    result = run_harness_fixture(['bash', str(script), '--browser-prebuilt'], env=env, text=True, capture_output=True)
                    assert result.returncode == status, (state, mode, result)
                    assert len(list(records.glob('*.status'))) == attempts, (state, mode, attempts)
                    assert len(count.read_text().splitlines()) == attempts, (state, mode, attempts)
                    assert sleeps.read_text().splitlines() == want_sleeps, (state, mode, sleeps.read_text())
                    assert not list(records.glob('browser-output.*'))
                    if mode == 'retry3':
                        statuses = [path.read_text().strip() for path in sorted(records.glob('*.status'))]
                        assert statuses == ['1', '1', '0'], statuses
                bad = dict(manifest, share='1/2')
                (artifact / 'manifest.json').write_text(json.dumps(bad))
                count.write_text('')
                result = run_harness_fixture(['bash', str(script), '--browser-prebuilt'], env=env, text=True, capture_output=True)
                assert result.returncode == 1 and not count.read_text()
                # Under bash -euo pipefail, expected nonzero manifest and attempt results still
                # run status handling, retries, cooldowns, and retained records.
                (artifact / 'manifest.json').write_text(json.dumps(manifest))
                for mode, status, attempts, want_sleeps in [
                    ('pass', 0, 1, []),
                    ('zero', 2, 1, []),
                    ('retry2', 1, 2, ['11']),
                    ('retry3', 1, 3, ['11', '22']),
                    ('fail', 1, 3, ['11', '22']),
                ]:
                    count.write_text('')
                    sleeps.write_text('')
                    records = base / f'browser-errexit-{state}-{mode}'
                    ee_env = dict(env, TESTNET_ATTEMPT_DIR=str(records), FAKE_MODE=mode)
                    result = run_harness_fixture(['bash', '-euo', 'pipefail', str(script), '--browser-prebuilt'], env=ee_env, text=True, capture_output=True)
                    assert result.returncode == status, ('errexit', state, mode, result)
                    assert len(list(records.glob('*.status'))) == attempts, ('errexit', state, mode, attempts)
                    assert len(count.read_text().splitlines()) == attempts, ('errexit', state, mode, attempts)
                    assert sleeps.read_text().splitlines() == want_sleeps, ('errexit', state, mode, sleeps.read_text())
                    assert 'browser origin:' in result.stdout, ('errexit summary', state, mode, result.stdout)
                    if mode == 'retry3':
                        statuses = [path.read_text().strip() for path in sorted(records.glob('*.status'))]
                        assert statuses == ['1', '1', '0'], statuses
                unselected = dict(manifest, share='1/2', selected=False)
                (artifact / 'manifest.json').write_text(json.dumps(unselected))
                count.write_text('')
                unselected_records = base / f'browser-errexit-unselected-{state}'
                unselected_env = dict(env, SHARE='1/2', TESTNET_ATTEMPT_DIR=str(unselected_records))
                result = run_harness_fixture(['bash', '-euo', 'pipefail', str(script), '--browser-prebuilt'], env=unselected_env, text=True, capture_output=True)
                assert result.returncode == 0 and 'browser target not selected by share/filter' in result.stdout and not count.read_text(), result
                bad_records = base / f'browser-errexit-bad-{state}'
                bad_env = dict(env, TESTNET_ATTEMPT_DIR=str(bad_records))
                (artifact / 'manifest.json').write_text(json.dumps(bad))
                count.write_text('')
                result = run_harness_fixture(['bash', '-euo', 'pipefail', str(script), '--browser-prebuilt'], env=bad_env, text=True, capture_output=True)
                assert result.returncode == 1 and not count.read_text(), result
                assert (bad_records / 'browser_origin_testnet_acceptance.attempt-1.status').read_text().strip() == '1'
                assert 'browser prebuilt prerequisite failed' in (bad_records / 'browser_origin_testnet_acceptance.attempt-1.log').read_text()
        print('ok browser prebuilt 3-attempt policy, secret-free build, errexit handling and artifact refusal')
        print('ok acceptance_driver_registers_provider_preflight')
    acceptance_driver_registers_provider_preflight()
    print("ok run form, Monday parity, share conditions and config consumers")
CONTRACTS
}

check_parser() {
  python3 - <<'PARSER'
from pathlib import Path
import subprocess
import tempfile

source = Path(".github/scripts/test-run-testnet-acceptance.sh").read_text()
prefix = source.split("ROOT=$(", 1)[0]
dispatch = source.split("# Dispatch the selected checks.\n", 1)[1].split("# shellcheck source-path", 1)[0]
fixture = prefix + '''check_contracts() { printf 'contracts:%s\\n' "$*"; }
check_parser() { echo parser; }
''' + dispatch + 'echo attempts\n'
with tempfile.TemporaryDirectory() as temporary:
    script = Path(temporary) / "dispatcher.sh"
    script.write_text(fixture)
    for args in (["--case"], ["--case", "unknown"], ["--case", "payment", "extra"], ["payment"], ["--other", "payment"]):
        result = subprocess.run(["bash", str(script), *args], capture_output=True, text=True)
        assert result.returncode == 2 and "usage:" in result.stderr and not result.stdout, (args, result)
    for name in ("payment", "workflow", "binary", "records", "inventory", "roots", "platform-selection", "aux-environments", "session-root", "session-cleanup", "consolidation-runtime", "session-normal", "session-term", "session-int", "session-hup", "session-worker-failure", "session-validation-refusal", "session-validation-marker", "session-unlock-failure", "session-daemon-failure", "session-teardown-failure", "session-daemon-exit", "session-daemon-exit-worker","session-bus-failure", "session-bus-timeout", "attempts", "parser", None):
        args = [] if name is None else ["--case", name]
        result = subprocess.run(["bash", str(script), *args], capture_output=True, text=True)
        expected = ("parser\n" if name == "parser" else
                    f"contracts:{name}\n" if name in ("payment", "workflow", "binary", "records", "inventory", "roots", "platform-selection", "aux-environments", "session-root", "session-cleanup", "consolidation-runtime", "session-normal", "session-term", "session-int", "session-hup", "session-worker-failure", "session-validation-refusal", "session-validation-marker", "session-unlock-failure", "session-daemon-failure", "session-teardown-failure", "session-daemon-exit", "session-daemon-exit-worker","session-bus-failure", "session-bus-timeout") else
                    "contracts:\nparser\nattempts\n")
        assert result.returncode == 0 and result.stdout == expected, (args, result.stdout, result.stderr)
print("ok strict argument parser and routing")
PARSER
}

# Dispatch the selected checks.
if [ "${1:-}" = --case ] && [ "$2" = parser ]; then
  check_parser
  exit $?
fi
if [ "${1:-}" = --case ] && [ "$2" != attempts ]; then
  check_contracts "$2"
  exit $?
fi
check_contracts || exit 1
check_parser || exit 1

# shellcheck source-path=SCRIPTDIR source=run-testnet-acceptance.sh
# shellcheck disable=SC1091 # The gate omits -x; the driver is sourced dynamically.
source "$DRIVER"

test_failures=0
fail() {
  echo "FAIL $*" >&2
  test_failures=$((test_failures + 1))
}
pass() {
  echo "ok   $*"
}

# Succeeds when SUITES holds an entry whose crate and target match.
has_entry() {
  local crate="$1" target="$2"
  printf '%s\n' "${SUITES[@]}" | awk -v c="$crate" -v t="$target" \
    '$1 == c && $3 == t { found = 1 } END { exit !found }'
}

# Succeeds when SUITES holds an entry for the target in any crate.
has_target() {
  printf '%s\n' "${SUITES[@]}" | awk -v t="$1" '$3 == t { found = 1 } END { exit !found }'
}

# (a) The files on disk against the suite list, in both directions.
files=0
while IFS= read -r f; do
  files=$((files + 1))
  crate=$(printf '%s\n' "$f" | cut -d/ -f2)
  target=$(basename "$f" .rs)
  if has_entry "$crate" "$target"; then
    pass "(a) $f has a SUITES entry"
  else
    fail "(a) $f has no SUITES entry for crate $crate and target $target"
  fi
done < <(find crates -path 'crates/*/tests/*' \( -name '*testnet*.rs' -o -name '*_browser_acceptance.rs' \) \
  -not -path '*fixtures*' | sort)
if [ "$files" -eq 0 ]; then
  fail "(a) no live test file found under crates/*/tests"
fi
for line in "${SUITES[@]}"; do
  read -r crate _ target extra <<< "$line"
  if [ -z "${target:-}" ] || [ -n "${extra:-}" ]; then
    fail "(a) SUITES entry '$line' is not '<crate> <feature> <target>'"
  elif [ -f "crates/$crate/tests/$target.rs" ]; then
    pass "(a) SUITES entry $crate/$target names an existing file"
  else
    fail "(a) SUITES entry $crate/$target names no file crates/$crate/tests/$target.rs"
  fi
done

# (b) Every browser suite is run by the driver.
for target in "${BROWSER_SUITE_TARGETS[@]}"; do
  if has_target "$target"; then
    pass "(b) browser suite $target is a SUITES entry"
  else
    fail "(b) browser suite $target is not a SUITES entry"
  fi
done

# (c) The feature list per crate and MAINNET_WRITE value. The pool crate is
# the case without a mainnet-write feature; the premise is checked so the
# case cannot pass on a manifest that changed under it.
if ! grep -qE '^mainnet-write *=' crates/stellar-agent-cli/Cargo.toml; then
  fail "(c) premise: crates/stellar-agent-cli/Cargo.toml declares no mainnet-write feature"
fi
if grep -qE '^mainnet-write *=' crates/stellar-agent-pool/Cargo.toml; then
  fail "(c) premise: crates/stellar-agent-pool/Cargo.toml declares a mainnet-write feature"
fi
expect_features() {
  local mainnet_write="$1" crate="$2" want="$3" got
  local target=claim_testnet_acceptance
  [ "$crate" != stellar-agent-pool ] || target=pool_testnet_init
  [ "$crate" != stellar-agent-approval-remote ] || target=presence_browser_acceptance
  got=$(MAINNET_WRITE="$mainnet_write" suite_features "$crate" testnet-acceptance "$target")
  if [ "$got" = "$want" ]; then
    pass "(c) MAINNET_WRITE=$mainnet_write $crate builds with $want"
  else
    fail "(c) MAINNET_WRITE=$mainnet_write $crate builds with '$got', expected '$want'"
  fi
}
expect_features on stellar-agent-cli mainnet-write,testnet-acceptance
expect_features on stellar-agent-pool testnet-acceptance
expect_features off stellar-agent-cli testnet-acceptance
expect_features off stellar-agent-pool testnet-acceptance

# (d) The value check runs before the first suite. The filter matches no
# suite, so a driver without the check reaches the no-match error instead;
# the control run shows that error for a valid value.
NO_MATCH="no suite matches this filter"
run_driver() {
  MAINNET_WRITE="$1" FILTER="$NO_MATCH" PACE=0 RETRY_COOLDOWN=0 BROWSER_RETRY_COOLDOWN=0 \
    bash "$DRIVER" 2>&1
}
out=$(run_driver maybe)
rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q 'MAINNET_WRITE must be on or off' \
  && ! printf '%s\n' "$out" | grep -qE '^::group::|no suite matched'; then
  pass "(d) MAINNET_WRITE=maybe fails before the first suite (exit $rc)"
else
  fail "(d) MAINNET_WRITE=maybe: exit $rc, output:"
  printf '%s\n' "$out" >&2
fi
out=$(run_driver '')
rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q "MAINNET_WRITE must be on or off, not ''" \
  && ! printf '%s\n' "$out" | grep -qE '^::group::|no suite matched'; then
  pass "(d2) an empty MAINNET_WRITE fails before the first suite (exit $rc)"
else
  fail "(d2) empty MAINNET_WRITE: exit $rc, output:"
  printf '%s\n' "$out" >&2
fi
out=$(run_driver off)
rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q 'no suite matched' \
  && ! printf '%s\n' "$out" | grep -q 'MAINNET_WRITE'; then
  pass "(d) control: MAINNET_WRITE=off reaches the suite loop (exit $rc)"
else
  fail "(d) control: MAINNET_WRITE=off: exit $rc, output:"
  printf '%s\n' "$out" >&2
fi

# (e) A stub cargo first on PATH records its arguments and reports one
# passed test, so run_suite counts the suite as passed without a build.
mkdir -p "$ROOT/target/tmp"
STUB=$(mktemp -d "$ROOT/target/tmp/test-run-testnet-acceptance.XXXXXX")
trap 'cleanup_temporary_paths; rm -rf -- "$STUB"' EXIT
export TESTNET_ATTEMPT_DIR="$STUB/attempts"
# A suite log of a direct run_suite call goes with the stub directory: no
# attempt ends there to remove it.
export TMPDIR="$STUB"
cat > "$STUB/cargo" <<'STUB_EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$(dirname "$0")/args"
echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
STUB_EOF
chmod +x "$STUB/cargo"
# Every driver run below prepares browser trust for the trusted browser
# suites. A stub certutil records its arguments, and fails when
# STUB_CERTUTIL is fail; a stub uname keeps the Linux path on any host.
cat > "$STUB/certutil" <<'STUB_EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$(dirname "$0")/certutil-args"
[ "${STUB_CERTUTIL:-}" != fail ]
STUB_EOF
cat > "$STUB/uname" <<'STUB_EOF'
#!/usr/bin/env bash
echo Linux
STUB_EOF
chmod +x "$STUB/certutil" "$STUB/uname"
expect_cargo() {
  local mainnet_write="$1" want="$2" args rc
  : > "$STUB/args"
  (MAINNET_WRITE="$mainnet_write" PATH="$STUB:$PATH" \
    run_suite stellar-agent-cli testnet-acceptance claim_testnet_acceptance > /dev/null 2>&1)
  rc=$?
  args=$(cat "$STUB/args")
  if [ "$rc" -eq 0 ] && [[ "$args" == *"--no-default-features --features $want --test "* ]]; then
    pass "(e) MAINNET_WRITE=$mainnet_write run_suite calls cargo with --features $want"
  else
    fail "(e) MAINNET_WRITE=$mainnet_write run_suite: exit $rc, cargo arguments '$args', expected --features $want"
  fi
}
expect_cargo on mainnet-write,testnet-acceptance
expect_cargo off testnet-acceptance
# (j) The paired prebuild. CHILD_DRIVER_SUITES lists exactly the MCP live
# suites that compile the shared tests/common module.
expected_children=$(grep -lE '^mod common;' crates/stellar-agent-mcp/tests/*testnet*.rs \
  | xargs -n1 basename | sed 's/\.rs$//' | sort | tr '\n' ' ')
listed_children=$(printf '%s\n' "${CHILD_DRIVER_SUITES[@]}" | sort | tr '\n' ' ')
if [ -n "$expected_children" ] && [ "$listed_children" = "$expected_children" ]; then
  pass "(j) CHILD_DRIVER_SUITES lists the suites that compile tests/common: $listed_children"
else
  fail "(j) CHILD_DRIVER_SUITES is '$listed_children', the suites that compile tests/common are '$expected_children'"
fi
# Each feature state runs the broad paired build, then the suite's own
# selection with the same flags.
expect_prebuild() {
  local mainnet_write="$1" want="$2" target="$3" args rc expected
  : > "$STUB/args"
  (MAINNET_WRITE="$mainnet_write" PATH="$STUB:$PATH" \
    run_suite stellar-agent-mcp testnet-acceptance "$target" > /dev/null 2>&1)
  rc=$?
  args=$(cat "$STUB/args")
  expected="test -p stellar-agent-cli -p stellar-agent-mcp --no-default-features --features $want --no-run
test -p stellar-agent-mcp --no-default-features --features $want --test $target -- --include-ignored --test-threads=1 --nocapture"
  if [ "$rc" -eq 0 ] && [ "$args" = "$expected" ]; then
    pass "(j) MAINNET_WRITE=$mainnet_write $target runs the paired prebuild, then the suite"
  else
    fail "(j) MAINNET_WRITE=$mainnet_write $target: exit $rc, cargo calls '$args', expected '$expected'"
  fi
}
for target in "${CHILD_DRIVER_SUITES[@]}"; do
  expect_prebuild on mainnet-write,testnet-acceptance "$target"
  expect_prebuild off testnet-acceptance "$target"
done
# Suites outside the list keep their single cargo call.
for entry in "stellar-agent-mcp claim_commit_testnet_acceptance" "stellar-agent-cli claim_testnet_acceptance" \
  "stellar-agent-stablecoin trustline_testnet_acceptance"; do
  read -r crate target <<< "$entry"
  : > "$STUB/args"
  (MAINNET_WRITE=off PATH="$STUB:$PATH" run_suite "$crate" testnet-acceptance "$target" > /dev/null 2>&1)
  rc=$?
  args=$(cat "$STUB/args")
  if [ "$rc" -eq 0 ] && [ "$args" = "test -p $crate --no-default-features --features testnet-acceptance --test $target -- --include-ignored --test-threads=1 --nocapture" ]; then
    pass "(j) $crate/$target runs without a prebuild"
  else
    fail "(j) $crate/$target: exit $rc, cargo calls '$args'"
  fi
done
# A failed prebuild returns the deterministic status and never runs the suite.
cat > "$STUB/cargo" <<'STUB_EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$(dirname "$0")/args"
case " $* " in
  *' --no-run '*) echo 'error: could not compile `fixture`'; exit 101 ;;
esac
echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
STUB_EOF
for mainnet_write in on off; do
  : > "$STUB/args"
  (MAINNET_WRITE="$mainnet_write" PATH="$STUB:$PATH" \
    run_suite stellar-agent-mcp testnet-acceptance "${CHILD_DRIVER_SUITES[0]}" > /dev/null 2>&1)
  rc=$?
  calls=$(wc -l < "$STUB/args" | tr -d ' ')
  if [ "$rc" -eq 3 ] && [ "$calls" -eq 1 ] && grep -q -- '--no-run' "$STUB/args"; then
    pass "(j) MAINNET_WRITE=$mainnet_write a failed prebuild returns 3 before the suite"
  else
    fail "(j) MAINNET_WRITE=$mainnet_write failed prebuild: exit $rc after $calls cargo call(s)"
  fi
done
# (f) Cargo and sleep stubs exercise attempts without network or waiting.
cat > "$STUB/cargo" <<'STUB_EOF'
#!/usr/bin/env bash
root=$(dirname "$0")
echo "$*" >> "$root/args"
if [ "$1" = build ]; then [ "$STUB_MODE" != binary-fail ]; exit $?; fi
count=$(grep -c '^test ' "$root/args")
case "$STUB_MODE" in
  build) echo 'error: could not compile fixture'; exit 101 ;;
  zero) echo 'test result: ok. 0 passed; 0 failed; 0 ignored'; exit 0 ;;
  partial|no-row) if [ "$count" -eq 1 ]; then
    python3 - "$STUB_MODE" "$TESTNET_ATTEMPT_DIR/evidence" <<'EVIDENCE'
from pathlib import Path
import hashlib
import json
import sys
mode, directory = sys.argv[1], Path(sys.argv[2])
directory.mkdir()
row = dict(schema=1, test="pay_v1_per_tx_cap_denies_over_cap_and_submits_under_cap",
           execution="live-testnet", revision="a" * 40, feature_state="off", case="native/G",
           envelope_hash="b" * 64, transaction_hash="c" * 64,
           audit_destination_sha256=hashlib.sha256(b"destination").hexdigest(),
           destination="destination", ledger=1, amount_stroops="1", send_count=1,
           debit_count=1, receipt={"transaction_hash": "c" * 64}, asset="native")
data = json.dumps(row) + "\n" if mode == "partial" else ""
(directory / "payment.jsonl").write_text(data)
print(data, end="")
EVIDENCE
    echo 'test result: FAILED. 0 passed; 1 failed'; exit 101
  fi ;;
  retry) if [ "$count" -eq 1 ]; then
    echo 'test result: FAILED. 0 passed; 1 failed'; exit 101
  fi ;;
  browser) if [ "$count" -le 2 ]; then echo 'test result: FAILED. 0 passed; 1 failed'; exit 101; fi ;;
  fail) echo 'test result: FAILED. 0 passed; 1 failed'; exit 101 ;;
esac
echo 'SKIP fixture prerequisite'
echo 'test result: ok. 1 passed; 0 failed; 0 ignored'
STUB_EOF
cat > "$STUB/sleep" <<'STUB_EOF'
#!/usr/bin/env bash
echo "$*" >> "$(dirname "$0")/sleeps"
STUB_EOF
chmod +x "$STUB/sleep"
run_main_with_stubs() {
  local mode="$1"
  local -a SUITES=("stellar-agent-cli testnet-acceptance claim_testnet_acceptance"
                   "stellar-agent-approval-remote operator-enroll-browser-acceptance operator_enroll_browser_acceptance")
  local -x PATH="$STUB:$PATH" STUB_MODE="$mode" GITHUB_STEP_SUMMARY="$STUB/summary"
  local -x TESTNET_ATTEMPT_DIR="$STUB/attempts-$mode"
  # shellcheck disable=SC2034 # The sourced driver's main reads these local overrides.
  local FILTER='' MAINNET_WRITE=off
  if [ "$mode" = browser ]; then SUITES=("${SUITES[1]}"); fi
  # shellcheck disable=SC2317,SC2329 # The sourced driver's main calls this fixture override.
  check_suite_completeness() { return 0; }
  main
}
for mode in build zero retry browser fail pass partial no-row binary-fail; do
  : > "$STUB/args"
  : > "$STUB/sleeps"
  : > "$STUB/summary"
  out=$(run_main_with_stubs "$mode")
  rc=$?
  calls=$(wc -l < "$STUB/args" | tr -d ' ')
  [ "$(head -1 "$STUB/args")" = 'build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features test-helpers --features stellar-agent-network/test-helpers' ] \
    || fail '(f) isolated build precedes attempts with the exact off features'
  sleeps=$(tr '\n' ',' < "$STUB/sleeps")
  case "$mode" in
    build) want_rc=1; want_calls=3; want_sleeps='30,'; note='setup, build, or target error' ;;
    zero) want_rc=1; want_calls=3; want_sleeps='30,'; note='vacuous: zero tests executed' ;;
    retry|partial|no-row) want_rc=1; want_calls=4; want_sleeps='60,30,'; note='attempt 1: 1, attempt 2: 0' ;;
    browser) want_rc=1; want_calls=4; want_sleeps='60,90,'; note='attempt 1: 1, attempt 2: 1, attempt 3: 0' ;;
    fail) want_rc=1; want_calls=6; want_sleeps='60,30,60,90,'; note='FAIL' ;;
    pass) want_rc=0; want_calls=3; want_sleeps='30,'; note='1 skip marker(s)' ;;
    binary-fail)
      if [ "$rc/$calls/$sleeps" = '3/1/' ] && [ ! -e "$STUB/attempts-binary-fail" ]; then
        pass '(f) failed isolated build runs no suite'
      else
        fail '(f) failed isolated build'
      fi
      continue ;;
  esac
  if [ "$rc/$calls/$sleeps" = "$want_rc/$want_calls/$want_sleeps" ] \
    && [[ "$out" == *"$note"* && "$out" == *'leg wall time:'* ]] \
    && grep -q '| suite | result | seconds |' "$STUB/summary" \
    && grep -q 'mainnet-write off' "$STUB/summary" \
    && grep -Fq "$note" "$STUB/summary" \
    && grep -q 'Leg wall time: [0-9]* s.' "$STUB/summary" \
    && grep -qE ' [0-9]+ s' "$STUB/summary"; then
    pass "(f) $mode attempts, pacing, cooldowns, continuation and summaries"
  else
    fail "(f) $mode: rc/calls/sleeps=$rc/$calls/$sleeps; output: $out"
  fi
  if ! python3 - "$STUB/attempts-$mode" "$mode" "$STUB/summary" <<'ATTEMPTS'
from pathlib import Path
import json
import subprocess
import sys
directory, mode, summary = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3]).read_text()
statuses = sorted(directory.glob('*.status'))
expected = {'build': [3, 3], 'zero': [2, 2], 'retry': [1, 0, 0],
            'partial': [1, 0, 0], 'no-row': [1, 0, 0], 'browser': [1, 1, 0],
            'fail': [1, 1, 1, 1, 1], 'pass': [0, 0]}[mode]
assert [int(p.read_text()) for p in statuses] == expected, statuses
assert all(p.with_suffix('.log').read_text() for p in statuses)
for target in sorted({p.name.split('.attempt-')[0] for p in statuses}):
    attempts = sorted(directory.glob(f'{target}.attempt-*.status'))
    row = next(line for line in summary.splitlines() if f'/{target} |' in line)
    values = [int(p.read_text()) for p in attempts]
    if values[0] == 0:
        assert 'pass (1 skip marker(s),' in row, row
    else:
        note = {2: 'vacuous: zero tests executed', 3: 'setup, build, or target error'}.get(values[0])
        assert 'FAIL (' in row and (note is None or note in row), row
        assert ', '.join(f'attempt {i}: {value}' for i, value in enumerate(values, 1)) in row, row
if mode in ('partial', 'no-row'):
    evidence = directory / 'evidence/payment.jsonl'
    data = evidence.read_text()
    first_log = (directory / 'claim_testnet_acceptance.attempt-1.log').read_text()
    if mode == 'partial':
        assert len(data.splitlines()) == 1 and json.loads(data)['case'] == 'native/G'
        assert data in first_log, 'partial first-attempt row must be retained in its log'
    else:
        assert data == '' and '"case"' not in first_log, 'no-row failure retains empty evidence'
    result = subprocess.run([sys.executable, '.github/scripts/check-payment-evidence.py',
                             str(evidence.parent), '--execution', 'live-testnet',
                             '--filter', 'pay_policy_v1', '--expected-revision', 'a' * 40,
                             '--expected-feature-state', 'off'], capture_output=True, text=True)
    error = 'incomplete payment matrix' if mode == 'partial' else 'zero cases executed'
    assert result.returncode != 0 and f'payment.jsonl: {error}' in result.stderr, result
elif mode == 'retry':
    assert not (directory / 'evidence').exists(), 'retry-only fixture has no evidence artifact'
ATTEMPTS
  then fail "(f) $mode retained attempts"; fi
done
# A second invocation retains the bytes of both the first status and log.
first_log="$STUB/attempts-pass/claim_testnet_acceptance.attempt-1.log"
first_status="${first_log%.log}.status"
before=$(cksum "$first_log" "$first_status")
out=$(run_main_with_stubs pass)
rc=$?
if [ "$rc" -eq 0 ] && [ "$before" = "$(cksum "$first_log" "$first_status")" ] \
  && [ -s "$STUB/attempts-pass/claim_testnet_acceptance.attempt-2.log" ]; then
  pass '(f) repeated invocations never overwrite attempt records'
else
  fail '(f) repeated invocation lost or replaced attempt records'
fi
if [ "${1:-}" = --case ] && [ "$2" = attempts ]; then
  [ "$test_failures" -eq 0 ]
  exit $?
fi
# (g) Run the real registry through every share and compare ordered targets.
selection_case() {
  local share="$1" filter="$2" want_rc="$3" state="${4:-off}" delegation="${5:-}" needs_platform=0 index crate target expected='' actual out rc count=0
  : > "$STUB/args"; : > "$STUB/sleeps"; : > "$STUB/summary"
  for index in "${!SUITES[@]}"; do
    read -r crate _ target <<< "${SUITES[$index]}"
    if [ -n "$share" ] && [ "$((index % ${share#*/}))" -ne "$((${share%/*} - 1))" ]; then continue; fi
    [[ "$crate/$target" == *"$filter"* ]] || continue
    if [ -n "$delegation" ] && [[ "$target" = provider_preflight_testnet_acceptance || "$target" = platform_provisioning_testnet_acceptance || "$target" = browser_origin_testnet_acceptance || "$target" = oracle_outcome_testnet_acceptance ]]; then continue; fi
    if [[ "$target" = platform_provisioning_testnet_acceptance || "$target" = browser_origin_testnet_acceptance ]]; then needs_platform=1; fi
    expected="${expected}${target} "
    count=$((count + 1))
  done
  if [ "$needs_platform" -eq 1 ]; then want_rc=2; expected=''; count=0; fi
  out=$(SHARE="$share" FILTER="$filter" MAINNET_WRITE="$state" STUB_MODE=pass \
    PATH="$STUB:$PATH" GITHUB_STEP_SUMMARY="$STUB/summary" bash "$DRIVER" ${delegation:+"$delegation"} 2>&1)
  rc=$?
  actual=$(awk '{ for (i=1; i<=NF; i++) if ($i == "--test") printf "%s ", $(i+1) }' "$STUB/args")
  if [ "$rc" -eq "$want_rc" ] && [ "$actual" = "$expected" ] \
    && { [ "$rc" -ne 0 ] || { [[ "$out" == *"($count suites, share ${share:-all}, mainnet-write $state)"* ]] \
      && grep -q "($count suites, share ${share:-all}, mainnet-write $state)" "$STUB/summary" \
      && [ "$(grep -c '^| stellar-agent' "$STUB/summary")" -eq "$count" ]; }; }; then
    pass "(g) share ${share:-all}, filter '$filter': $count ordered suites, exit $rc"
  else
    fail "(g) share $share filter '$filter': exit $rc, targets '$actual', expected '$expected'; $out"
  fi
  if [ "$want_rc" -eq 0 ] && [ "$count" -gt 0 ]; then
    local features=test-helpers
    [ "$state" != on ] || features=mainnet-write,test-helpers
    local expected_build="build --locked --release -p stellar-agent-cli --bin stellar-agent --no-default-features --features $features --features stellar-agent-network/test-helpers"
    if [ "$(head -1 "$STUB/args")" != "$expected_build" ] || [ "$(grep -c '^build ' "$STUB/args")" -ne 1 ]; then
      fail "(g) exactly one $state binary build precedes all suites in share $share"
    fi
  fi
}
for denominator in 2 3; do
  for ((numerator=1; numerator<=denominator; numerator++)); do
    selection_case "$numerator/$denominator" '' 0
    selection_case "$numerator/$denominator" "$NO_MATCH" 2
  done
done
selection_case '' '' 2
for state in off on; do
  selection_case '' '' 0 "$state" --delegate-provider-preflight
  selection_case 1/2 platform_provisioning_testnet_acceptance 0 "$state" --delegate-provider-preflight
  selection_case 1/2 platform_provisioning_testnet_acceptance 2 "$state"
  selection_case 2/2 browser_origin_testnet_acceptance 0 "$state" --delegate-provider-preflight
  selection_case 2/2 browser_origin_testnet_acceptance 2 "$state"
done
# acceptance_driver_registers_provider_preflight: appended target follows normal selection.
for state in off on; do
  selection_case '' provider_preflight_testnet_acceptance 0 "$state"
  selection_case 1/2 provider_preflight_testnet_acceptance 0 "$state"
  selection_case 2/2 provider_preflight_testnet_acceptance 0 "$state"
  selection_case '' oracle_outcome_testnet_acceptance 0 "$state"
  selection_case 1/2 oracle_outcome_testnet_acceptance 0 "$state"
  selection_case 2/2 oracle_outcome_testnet_acceptance 0 "$state"
  selection_case 1/2 oracle_outcome_testnet_acceptance 0 "$state" --delegate-provider-preflight
done
# The first registered target belongs only to share 1/2.
read -r _ _ first_target <<< "${SUITES[0]}"
selection_case '1/2' "$first_target" 0
selection_case '2/2' "$first_target" 0
selection_case '1/2' "$first_target" 0 on
selection_case '2/2' "$first_target" 0 on
for share in 0/2 3/2 1/0 a/b 1/2/3; do
  : > "$STUB/args"
  out=$(SHARE="$share" MAINNET_WRITE=off STUB_MODE=pass PATH="$STUB:$PATH" bash "$DRIVER" 2>&1)
  rc=$?
  if [ "$rc" -eq 2 ] && [ ! -s "$STUB/args" ] \
    && [[ "$out" == "SHARE must be k/N with 1 <= k <= N, got '$share'" ]]; then
    pass "(g) invalid share '$share' refuses before cargo"
  else
    fail "(g) invalid share '$share': exit $rc; $out"
  fi
done
# Unset SHARE selects the full registry, including browser entries.
# shellcheck source-path=SCRIPTDIR source=run-testnet-acceptance.sh
# shellcheck disable=SC1091 # The gate omits -x; the driver is sourced dynamically.
if (unset SHARE; source "$DRIVER"; check_share && in_share 61); then
  pass '(g) unset SHARE selects every entry'
else
  fail '(g) unset SHARE rejects a registered entry'
fi
# (i) The keyring selection, read after sourcing the driver in a fresh shell
# whose keyring variables are the given assignments only. Prints the exported
# backend and key, each "unset" when absent.
keyring_env() {
  # shellcheck disable=SC2016 # The inner shell expands its own arguments.
  env -u STELLAR_AGENT_KEYRING_BACKEND -u STELLAR_AGENT_HEADLESS_KEYRING_KEY \
    -u STELLAR_AGENT_TEST_KEYRING "$@" bash -c '
      . "$1"
      printf "%s|%s\n" "$(printenv STELLAR_AGENT_KEYRING_BACKEND || echo unset)" \
        "$(printenv STELLAR_AGENT_HEADLESS_KEYRING_KEY || echo unset)"
    ' keyring "$DRIVER"
}
first=$(keyring_env)
second=$(keyring_env)
if [[ "$first" =~ ^headless-env\|[A-Za-z0-9_-]{43}$ ]] && [[ "$second" =~ ^headless-env\|[A-Za-z0-9_-]{43}$ ]] \
  && [ "$first" != "$second" ]; then
  pass '(i) unset STELLAR_AGENT_TEST_KEYRING selects headless-env with a fresh key per run'
else
  fail "(i) unset STELLAR_AGENT_TEST_KEYRING: '$first' then '$second'"
fi
got=$(keyring_env STELLAR_AGENT_KEYRING_BACKEND=headless-dpapi)
if [ "$got" = 'headless-dpapi|unset' ]; then
  pass '(i) a preset STELLAR_AGENT_KEYRING_BACKEND stays'
else
  fail "(i) a preset STELLAR_AGENT_KEYRING_BACKEND gave '$got'"
fi
got=$(keyring_env STELLAR_AGENT_TEST_KEYRING=platform)
if [ "$got" = 'unset|unset' ]; then
  pass '(i) STELLAR_AGENT_TEST_KEYRING=platform leaves both keyring variables unset'
else
  fail "(i) STELLAR_AGENT_TEST_KEYRING=platform gave '$got'"
fi
got=$(keyring_env STELLAR_AGENT_TEST_KEYRING=platform STELLAR_AGENT_KEYRING_BACKEND=headless-env \
  STELLAR_AGENT_HEADLESS_KEYRING_KEY=preset-key)
if [ "$got" = 'unset|unset' ]; then
  pass '(i) STELLAR_AGENT_TEST_KEYRING=platform unsets a preset backend and key'
else
  fail "(i) STELLAR_AGENT_TEST_KEYRING=platform with a preset backend gave '$got'"
fi
# The value check runs before the first suite, as in (d).
run_keyring_driver() {
  env -u STELLAR_AGENT_KEYRING_BACKEND -u STELLAR_AGENT_HEADLESS_KEYRING_KEY \
    STELLAR_AGENT_TEST_KEYRING="$1" MAINNET_WRITE=off FILTER="$NO_MATCH" PACE=0 RETRY_COOLDOWN=0 \
    BROWSER_RETRY_COOLDOWN=0 bash "$DRIVER" 2>&1
}
for value in unknown ''; do
  out=$(run_keyring_driver "$value")
  rc=$?
  if [ "$rc" -ne 0 ] \
    && printf '%s\n' "$out" | grep -qF "STELLAR_AGENT_TEST_KEYRING must be headless, platform or unset, not '$value'" \
    && ! printf '%s\n' "$out" | grep -qE '^::group::|no suite matched'; then
    pass "(i) STELLAR_AGENT_TEST_KEYRING='$value' fails before the first suite (exit $rc)"
  else
    fail "(i) STELLAR_AGENT_TEST_KEYRING='$value': exit $rc, output:"
    printf '%s\n' "$out" >&2
  fi
done
out=$(run_keyring_driver platform)
rc=$?
if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q 'no suite matched' \
  && ! printf '%s\n' "$out" | grep -q 'STELLAR_AGENT_TEST_KEYRING'; then
  pass "(i) control: STELLAR_AGENT_TEST_KEYRING=platform reaches the suite loop (exit $rc)"
else
  fail "(i) control: STELLAR_AGENT_TEST_KEYRING=platform: exit $rc, output:"
  printf '%s\n' "$out" >&2
fi
# Each registered suite has an independently reviewed storage label.
expected_storage=$(cat <<'MATRIX'
stellar-agent-sep10 sep10_round_trip_testnet_acceptance no-keyring
stellar-agent-sep10 sep10_replay_adversarial no-keyring
stellar-agent-sep43 sep43_sdk_v17_interop_testnet_acceptance no-keyring
stellar-agent-sep48 sep48_preview_testnet_acceptance no-keyring
stellar-agent-sep7 sep7_testnet_acceptance no-keyring
stellar-agent-anchor anchor_testnet_acceptance no-keyring
stellar-agent-x402-identity sep10_gate_testnet_acceptance no-keyring
stellar-agent-pool pool_testnet_init fixture
stellar-agent-pool pool_concurrent_testnet fixture
stellar-agent-pool load_testnet fixture
stellar-agent-stablecoin trustline_testnet_acceptance no-keyring
stellar-agent-x402 x402_exact_testnet_acceptance no-keyring
stellar-agent-mpp sponsored_testnet_acceptance fixture
stellar-agent-dex dex_swap_testnet_acceptance no-keyring
stellar-agent-defindex defindex_vault_testnet_acceptance no-keyring
stellar-agent-defindex defindex_deposit_submit_testnet_acceptance no-keyring
stellar-agent-mcp pay_commit_testnet_acceptance fixture
stellar-agent-mcp create_account_testnet_acceptance fixture
stellar-agent-mcp trustline_classic_testnet_acceptance fixture
stellar-agent-mcp policy_value_descriptor_testnet_acceptance fixture
stellar-agent-mcp rule_create_commit_testnet_acceptance fixture
stellar-agent-mcp sep43_sign_and_submit_transaction_testnet_acceptance fixture
stellar-agent-mcp toolset_sign_payment_gated_testnet_acceptance fixture
stellar-agent-mcp x402_create_payment_testnet_acceptance fixture
stellar-agent-mcp x402_authenticated_payment_testnet_acceptance fixture
stellar-agent-mcp claim_commit_testnet_acceptance fixture
stellar-agent-mcp approve_serve_testnet_acceptance fixture
stellar-agent-mcp dex_quote_wire_testnet_acceptance fixture
stellar-agent-cli claim_testnet_acceptance native-capable
stellar-agent-cli pay_policy_v1_testnet_acceptance native-capable
stellar-agent-cli pay_timeout_reconcile_testnet_acceptance native-capable
stellar-agent-cli cli_submit_only_network_binding_testnet_acceptance native-capable
stellar-agent-cli profile_init_enroll_signer_testnet_acceptance native-capable
stellar-agent-cli smart_account_execute_testnet_acceptance native-capable
stellar-agent-cli smart_account_multicall_cli_testnet_acceptance fixture
stellar-agent-cli cap85_external_ref_cli_testnet_acceptance native-capable
stellar-agent-smart-account deploy_c_testnet_acceptance no-keyring
stellar-agent-smart-account quorum_authorization_info_testnet_acceptance fixture
stellar-agent-smart-account smart_account_caps_testnet_acceptance fixture
stellar-agent-smart-account smart_account_signers_testnet_acceptance fixture
stellar-agent-smart-account smart_account_rules_testnet_acceptance fixture
stellar-agent-smart-account smart_account_rules_pinning_testnet_acceptance fixture
stellar-agent-smart-account smart_account_list_rules_testnet_acceptance fixture
stellar-agent-smart-account smart_account_policy_mutators_testnet_acceptance fixture
stellar-agent-smart-account smart_account_session_rule_expiry_testnet_acceptance fixture
stellar-agent-smart-account smart_account_session_rule_horizon_testnet_acceptance fixture
stellar-agent-smart-account smart_account_sim_audit_testnet_acceptance fixture
stellar-agent-smart-account smart_account_migrate_verifier_testnet_acceptance fixture
stellar-agent-smart-account-acceptance cap85_external_ref_testnet_acceptance fixture
stellar-agent-smart-account smart_account_multicall_testnet_acceptance fixture
stellar-agent-smart-account smart_account_timelock_testnet_acceptance fixture
stellar-agent-smart-account-acceptance smart_account_rules_webauthn_testnet_acceptance fixture
stellar-agent-smart-account smart_account_delegation_testnet_acceptance fixture
stellar-agent-smart-account-acceptance smart_account_policy_observability_testnet_acceptance fixture
stellar-agent-smart-account-acceptance smart_account_ergonomics_testnet_acceptance fixture
stellar-agent-approval-remote operator_enroll_browser_acceptance fixture
stellar-agent-approval-remote presence_browser_acceptance fixture
stellar-agent-approval-remote remote_approval_browser_testnet_acceptance fixture
stellar-agent-approval-remote rule_proposal_remote_browser_testnet_acceptance fixture
stellar-agent-cli provider_preflight_testnet_acceptance no-keyring
stellar-agent-cli platform_provisioning_testnet_acceptance native-capable
stellar-agent-cli browser_origin_testnet_acceptance native-capable
stellar-agent-network oracle_outcome_testnet_acceptance no-keyring
stellar-agent-cli status_receipt_testnet_acceptance fixture
stellar-agent-mcp transaction_status_testnet_acceptance fixture
MATRIX
)
while read -r crate target expected; do
  actual=$(suite_storage "$crate" "$target")
  if [ "$actual" = "$expected" ]; then pass "storage label $crate/$target $expected";
  else fail "storage label $crate/$target: $actual, expected $expected"; fi
done <<< "$expected_storage"
if suite_features stellar-agent-cli testnet-acceptance unclassified_fixture >/dev/null 2>&1; then
  fail "unclassified suite must refuse"
else pass "unclassified suite refuses"; fi
# shellcheck disable=SC2317,SC2329 # The sourced driver's suite_features calls this failing grep stub.
if (grep() { return 1; }; STELLAR_AGENT_TEST_KEYRING=platform suite_features stellar-agent-cli testnet-acceptance claim_testnet_acceptance) >/dev/null 2>&1; then
  fail "native route without its feature must refuse"
else pass "native route without its feature refuses"; fi
# (j) Every suite receives a marked home below target/tmp/test-sandboxes;
# the platform leg receives its permit and each declared live feature.
cat > "$STUB/cargo" <<'STUB_EOF'
#!/usr/bin/env bash
root=$(cd "$(dirname "$0")/../../.." && pwd)
case "${STELLAR_AGENT_HOME-}" in
  "$root"/target/tmp/test-sandboxes/*) ;;
  *) echo 'error: could not compile fixture: sandbox root missing'; exit 101 ;;
esac
if [ ! -f "$STELLAR_AGENT_HOME/.stellar-agent-test-sandbox" ]; then
  echo 'error: could not compile fixture: sandbox marker missing'; exit 101
fi
if [ "${STELLAR_AGENT_TEST_KEYRING-}" = platform ]; then
  if [ "${STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING-}" != real-platform-keyring ]; then
    echo 'error: could not compile fixture: live permit missing'; exit 101
  fi
  suite_crate='' target='' next=''
  for arg in "$@"; do
    case "$next" in crate) suite_crate=$arg ;; target) target=$arg ;; esac
    next=''
    case "$arg" in -p) next=crate ;; --test) next=target ;; esac
  done
  # Independent expected matrix: these eight CLI targets are native-capable; protected execution is delegated below.
  want_native=0
  case "$suite_crate/$target" in
    stellar-agent-cli/claim_testnet_acceptance) want_native=1 ;;
    stellar-agent-cli/pay_policy_v1_testnet_acceptance) want_native=1 ;;
    stellar-agent-cli/pay_timeout_reconcile_testnet_acceptance) want_native=1 ;;
    stellar-agent-cli/cli_submit_only_network_binding_testnet_acceptance) want_native=1 ;;
    stellar-agent-cli/profile_init_enroll_signer_testnet_acceptance) want_native=1 ;;
    stellar-agent-cli/smart_account_execute_testnet_acceptance) want_native=1 ;;
    stellar-agent-cli/cap85_external_ref_cli_testnet_acceptance) want_native=1 ;;
    stellar-agent-cli/platform_provisioning_testnet_acceptance) want_native=1 ;;
    stellar-agent-cli/browser_origin_testnet_acceptance) want_native=1 ;;
  esac
  got_native=0
  case "$*" in *live-platform-keyring*) got_native=1 ;; esac
  if [ "$got_native" != "$want_native" ]; then
    echo "error: could not compile fixture: native route mismatch $suite_crate/$target"; exit 101
  fi
fi
echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
STUB_EOF
for mainnet_write in off on; do
  for keyring in headless platform; do
    for share in '' 1/2 2/2; do
    if [ "$keyring" = platform ]; then
      out=$(env -u STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING PATH="$STUB:$PATH" \
        STELLAR_AGENT_TEST_KEYRING=platform MAINNET_WRITE="$mainnet_write" FILTER='' SHARE="$share" \
        PACE=0 RETRY_COOLDOWN=0 BROWSER_RETRY_COOLDOWN=0 bash "$DRIVER" --delegate-provider-preflight 2>&1)
    else
      out=$(env -u STELLAR_AGENT_TEST_KEYRING -u STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING \
        PATH="$STUB:$PATH" STELLAR_AGENT_TEST_KEYRING=headless MAINNET_WRITE="$mainnet_write" FILTER='' SHARE="$share" \
        PACE=0 RETRY_COOLDOWN=0 BROWSER_RETRY_COOLDOWN=0 bash "$DRIVER" --delegate-provider-preflight 2>&1)
    fi
    rc=$?
    expected=0
    # Count the parent's registry, split before excluding delegated suites.
    # shellcheck disable=SC2031
    for index in "${!SUITES[@]}"; do
      if [ -n "$share" ] && [ "$((index % ${share#*/}))" -ne "$((${share%/*} - 1))" ]; then continue; fi
      read -r _ _ target <<< "${SUITES[$index]}"
      case "$target" in
        provider_preflight_testnet_acceptance|platform_provisioning_testnet_acceptance|browser_origin_testnet_acceptance|oracle_outcome_testnet_acceptance) continue ;;
      esac
      expected=$((expected + 1))
    done
    labels=$(printf '%s\n' "$out" | grep -c '^::group::.* \[storage=')
    if [ "$rc" -eq 0 ] && [ "$labels" -eq "$expected" ]; then
      pass "(j) every suite receives labelled storage and the selected permit/features: $mainnet_write $keyring ${share:-all}"
    else
      fail "(j) suite storage contract: $mainnet_write $keyring exit $rc: $out"
    fi
    done
  done
done
# (k) Browser trust. The trusted suites are exactly the suites that compile
# the shared trusted browser fixture, and each is a browser suite.
expected_trusted=$(grep -lE '^mod trusted_browser;' crates/*/tests/*_browser_acceptance.rs \
  | xargs -n1 basename | sed 's/\.rs$//' | sort | tr '\n' ' ')
# The parent retains the constants from its own driver source.
# shellcheck disable=SC2031
listed_trusted=$(printf '%s\n' "${TRUSTED_BROWSER_SUITES[@]}" | sort | tr '\n' ' ')
if [ -n "$expected_trusted" ] && [ "$listed_trusted" = "$expected_trusted" ]; then
  pass "(k) TRUSTED_BROWSER_SUITES lists the suites that compile the trusted browser fixture: $listed_trusted"
else
  fail "(k) TRUSTED_BROWSER_SUITES is '$listed_trusted', the fixture's suites are '$expected_trusted'"
fi
# shellcheck disable=SC2031
for target in "${TRUSTED_BROWSER_SUITES[@]}"; do
  if is_browser_suite "$target"; then
    pass "(k) trusted suite $target is a browser suite"
  else
    fail "(k) trusted suite $target is not in BROWSER_SUITE_TARGETS"
  fi
done
if is_browser_suite browser_origin_testnet_acceptance && ! needs_browser_trust browser_origin_testnet_acceptance; then
  pass "(k) browser_origin_testnet_acceptance is a browser suite distinct from generated-trust fixtures"
else
  fail "(k) browser_origin_testnet_acceptance browser/trust classification differs"
fi
# The remote approval crate forwards mainnet-write, so its suites build
# with the feature under MAINNET_WRITE=on.
if ! grep -qE '^mainnet-write *=' crates/stellar-agent-approval-remote/Cargo.toml; then
  fail "(k) premise: crates/stellar-agent-approval-remote/Cargo.toml declares no mainnet-write feature"
fi
expect_features on stellar-agent-approval-remote mainnet-write,testnet-acceptance
expect_features off stellar-agent-approval-remote testnet-acceptance
# A stub cargo records its arguments and the trust variable and HOME it sees.
cat > "$STUB/cargo" <<'STUB_EOF'
#!/usr/bin/env bash
root=$(dirname "$0")
printf '%s\n' "$*" >> "$root/args"
printf '%s|%s\n' "${STELLAR_AGENT_BROWSER_TRUST_DIR-unset}" "$HOME" >> "$root/env"
echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
STUB_EOF
# run_suite runs in this shell, so a variable it leaked would remain here.
trust_case() {
  local mainnet_write="$1" target="$2"
  : > "$STUB/args"; : > "$STUB/env"; : > "$STUB/certutil-args"
  MAINNET_WRITE="$mainnet_write" PATH="$STUB:$PATH" \
    run_suite stellar-agent-approval-remote operator-enroll-browser-acceptance "$target" > /dev/null 2>&1
}
trust_dirs=''
for mainnet_write in on off; do
  want=operator-enroll-browser-acceptance
  [ "$mainnet_write" = on ] && want="mainnet-write,$want"
  trust_case "$mainnet_write" presence_browser_acceptance
  rc=$?
  IFS='|' read -r dir home < "$STUB/env"
  trust_dirs="$trust_dirs $dir"
  problems=''
  [ "$rc" -eq 0 ] || problems="$problems exit $rc;"
  [[ "$(cat "$STUB/args")" == *"--no-default-features --features $want --test presence_browser_acceptance "* ]] \
    || problems="$problems features '$(cat "$STUB/args")';"
  [ "$home" = "$HOME" ] || problems="$problems cargo HOME '$home';"
  [ -z "${STELLAR_AGENT_BROWSER_TRUST_DIR+set}" ] || problems="$problems the trust variable leaked;"
  case "$dir" in
    "$ROOT"/target/tmp/browser-trust/attempt.*) ;;
    *) problems="$problems trust directory '$dir';" ;;
  esac
  for name in trusted-chain.pem trusted-key.pem untrusted-chain.pem untrusted-key.pem trusted.pin untrusted.pin; do
    [ -s "$dir/$name" ] || problems="$problems $name missing;"
  done
  for name in trusted-key.pem untrusted-key.pem trusted-ca-key.pem untrusted-ca-key.pem; do
    [ "$(stat -c %a "$dir/$name" 2> /dev/null || stat -f %Lp "$dir/$name")" = 600 ] \
      || problems="$problems $name is not 0600;"
  done
  pin=$(openssl x509 -in "$dir/trusted-leaf.pem" -pubkey -noout | openssl pkey -pubin -outform DER \
    | openssl dgst -sha256 -r | cut -c1-64)
  [ "$(cat "$dir/trusted.pin")" = "$pin" ] || problems="$problems trusted.pin differs from the leaf;"
  openssl verify -CAfile "$dir/trusted-ca.pem" "$dir/trusted-leaf.pem" > /dev/null 2>&1 \
    || problems="$problems the trusted leaf does not verify;"
  ! openssl verify -CAfile "$dir/trusted-ca.pem" "$dir/untrusted-leaf.pem" > /dev/null 2>&1 \
    || problems="$problems the untrusted leaf verifies against the trusted authority;"
  # shellcheck disable=SC2031
  openssl x509 -in "$dir/trusted-leaf.pem" -noout -ext subjectAltName 2> /dev/null \
    | grep -qF "DNS:$BROWSER_TRUST_HOST, DNS:$BROWSER_TRUST_FOREIGN_HOST" \
    || problems="$problems the leaf lacks DNS:$BROWSER_TRUST_HOST and DNS:$BROWSER_TRUST_FOREIGN_HOST;"
  expected_certutil=''
  for db in "$dir/home/.pki/nssdb" "$dir/home/.local/share/pki/nssdb"; do
    expected_certutil="${expected_certutil}-N --empty-password -d sql:$db
-A -d sql:$db -n stellar-agent-test-ca -t C,, -i $dir/trusted-ca.pem
"
  done
  [ "$(cat "$STUB/certutil-args")" = "${expected_certutil%$'\n'}" ] \
    || problems="$problems certutil calls '$(cat "$STUB/certutil-args")';"
  if [ -z "$problems" ]; then
    pass "(k) MAINNET_WRITE=$mainnet_write the presence browser suite gets fresh private trust and --features $want"
  else
    fail "(k) MAINNET_WRITE=$mainnet_write trust setup:$problems"
  fi
done
read -r first_dir second_dir <<< "$trust_dirs"
if [ -n "$first_dir" ] && [ "$first_dir" != "$second_dir" ]; then
  pass '(k) each attempt gets its own trust directory'
else
  fail "(k) attempts share the trust directory '$first_dir'"
fi
# A failed setup stops the suite before cargo, with the deterministic status.
STUB_CERTUTIL=fail trust_case off operator_enroll_browser_acceptance
rc=$?
if [ "$rc" -eq 3 ] && [ ! -s "$STUB/args" ] && [ -s "$STUB/certutil-args" ]; then
  pass '(k) a failed trust setup returns 3 before any cargo call'
else
  fail "(k) failed trust setup: exit $rc, cargo calls '$(cat "$STUB/args")'"
fi
# A trust directory that cannot be created stops the suite before the trust
# setup, and an attempt log that cannot be created stops it before cargo.
# shellcheck disable=SC2031,SC2154 # The sourced driver sets trust_root.
for entry in "stellar-agent-approval-remote operator-enroll-browser-acceptance presence_browser_acceptance|\
error: cannot create a directory below $trust_root
error: the browser trust setup for stellar-agent-approval-remote/presence_browser_acceptance failed; the suite does not run" \
  "stellar-agent-cli testnet-acceptance claim_testnet_acceptance|\
error: cannot create the log of stellar-agent-cli/claim_testnet_acceptance below ${TMPDIR:-/tmp}; the suite does not run"; do
  read -r crate feature target <<< "${entry%%|*}"
  want=${entry#*|}
  : > "$STUB/args"
  # shellcheck disable=SC2317,SC2329 # The sourced driver's run_suite calls these stubs.
  output=$(
    mktemp() { return 1; }
    prepare_browser_trust() { echo "unexpected trust setup"; }
    MAINNET_WRITE=off PATH="$STUB:$PATH" run_suite "$crate" "$feature" "$target" 2>&1
  )
  rc=$?
  if [ "$rc" -eq 3 ] && [ "$output" = "$want" ] && [ ! -s "$STUB/args" ]; then
    pass "(k) $target without its temporary path returns 3 before any cargo call"
  else
    fail "(k) $target without its temporary path: exit $rc, output '$output', cargo calls '$(cat "$STUB/args")'"
  fi
done
# An attempt removes its trust directory when it ends, also when its log
# cannot be created. The wallet home stays for the next suite.
for want in 0 3; do
  : > "$STUB/certutil-args"
  problems=$(
    trust_root="$STUB/attempt-trust"
    storage_root="$STUB/attempt-home"
    prepare_legacy_home 2>&1 || echo "no wallet home prepared;"
    # Only the log is a file; the directories are created with -d.
    # shellcheck disable=SC2317,SC2329 # The sourced driver's run_suite calls this stub.
    mktemp() { if [ "$want" -eq 3 ] && [ "$1" != -d ]; then return 1; fi; command mktemp "$@"; }
    MAINNET_WRITE=off PATH="$STUB:$PATH" record_attempt stellar-agent-approval-remote \
      operator-enroll-browser-acceptance presence_browser_acceptance > /dev/null 2>&1
    rc=$?
    [ "$rc" -eq "$want" ] || echo "exit $rc;"
    [ -s "$STUB/certutil-args" ] || echo "no trust setup;"
    remains=$(ls -A "$trust_root") || echo "no trust root;"
    [ -z "$remains" ] || echo "$remains remains;"
    # shellcheck disable=SC2031 # prepare_legacy_home exports it in this subshell.
    [ -f "${STELLAR_AGENT_HOME:-}/.stellar-agent-test-sandbox" ] || echo "the wallet home is gone;"
  )
  if [ -z "$problems" ]; then
    pass "(k) an attempt with status $want removes its trust directory and keeps the wallet home"
  else
    fail "(k) an attempt with status $want: $problems"
  fi
done
# Another suite never prepares trust and never sees the variable.
: > "$STUB/args"; : > "$STUB/env"; : > "$STUB/certutil-args"
(MAINNET_WRITE=off PATH="$STUB:$PATH" run_suite stellar-agent-cli testnet-acceptance claim_testnet_acceptance \
  > /dev/null 2>&1)
rc=$?
if [ "$rc" -eq 0 ] && [ ! -s "$STUB/certutil-args" ] && [ "$(cut -d'|' -f1 "$STUB/env")" = unset ]; then
  pass '(k) a suite outside TRUSTED_BROWSER_SUITES runs without trust setup'
else
  fail "(k) claim_testnet_acceptance: exit $rc, certutil '$(cat "$STUB/certutil-args")', env '$(cat "$STUB/env")'"
fi
rm -f "$STUB/sleep" "$STUB/sleeps" "$STUB/summary"
rm -f "$STUB/cargo" "$STUB/args" "$STUB/env" "$STUB/certutil" "$STUB/certutil-args" "$STUB/uname"

# (l) A list long enough that a writer into an early-ending reader still writes.
LONG_LIST=(first_suite)
for ((i = 0; i < 5000; i++)); do
  LONG_LIST+=("suite_${i}_testnet_acceptance")
done
for case in 0:first_suite 0:suite_4999_testnet_acceptance 1:suite_4999 1:absent_suite; do
  rc=0
  is_listed "${case#*:}" "${LONG_LIST[@]}" || rc=$?
  if [ "$rc" -eq "${case%%:*}" ]; then
    pass "(l) is_listed ${case#*:} returns $rc"
  else
    fail "(l) is_listed ${case#*:}: exit $rc, expected ${case%%:*}"
  fi
done

if [ "$test_failures" -gt 0 ]; then
  echo "$test_failures testnet acceptance driver check(s) failed" >&2
  exit 1
fi
echo "testnet acceptance driver checks passed"
