#!/usr/bin/env bash
# Shared attempt records, test-harness result classification, and the prebuilt
# platform and browser-origin executions. Sourced by the testnet acceptance
# driver, run-provider-preflight.sh and run-oracle-outcome.sh.

case "${BASH_SOURCE[0]}" in
  */*) ATTEMPT_SCRIPT_DIR=${BASH_SOURCE[0]%/*} ;;
  *) ATTEMPT_SCRIPT_DIR=. ;;
esac
ATTEMPT_SCRIPT_DIR=$(cd "$ATTEMPT_SCRIPT_DIR" && pwd) || exit 1
REPO_ROOT=$(cd "$ATTEMPT_SCRIPT_DIR/../.." && pwd) || exit 1

# Unsets every exported variable outside the allowlist of role $1. For role
# auxiliary the second group goes too, which holds the acceptance slots, so a
# helper that run_aux starts receives no credential. No shell function stays
# exported.
clear_execution_environment() {
  local role="$1" name
  while IFS= read -r name; do
    case "$name" in
      PATH|LANG|LC_ALL|LC_CTYPE|LD_LIBRARY_PATH|EXPECTED_REVISION|MAINNET_WRITE|SHARE|FILTER|TESTNET_ATTEMPT_DIR|BUNDLE_TARGET|BUNDLE_HARNESS|BUNDLE_LABEL|STELLAR_AGENT_ACCEPTANCE_BUNDLE) ;;
      HOME|USER|LOGNAME|SSL_CERT_FILE|CHROMIUM|CHROME|FONTCONFIG_FILE|FONTCONFIG_PATH|RUST_LOG|RUST_BACKTRACE|STELLAR_AGENT_HOME|STELLAR_AGENT_TEST_KEYRING|STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING|STELLAR_AGENT_ACCEPTANCE_CLI|STELLAR_AGENT_ACCEPTANCE_ENVIRONMENT|STELLAR_AGENT_ACCEPTANCE_PROVIDERS|STELLAR_AGENT_ACCEPTANCE_PLATFORM|STELLAR_AGENT_ACCEPTANCE_PRIMARY_SECRET_REF|STELLAR_AGENT_ACCEPTANCE_PRIMARY_CREDENTIAL|STELLAR_AGENT_ACCEPTANCE_SECONDARY_SECRET_REF|STELLAR_AGENT_ACCEPTANCE_SECONDARY_CREDENTIAL|STELLAR_AGENT_ACCEPTANCE_ORACLE_SECRET_REF|STELLAR_AGENT_ACCEPTANCE_ORACLE_CREDENTIAL|ACCEPTANCE_BROWSER_TLS_DIR|ACCEPTANCE_BROWSER_ATTEMPT_ROOT|ACCEPTANCE_BROWSER_CHROMIUM_TMP|ACCEPTANCE_APPROVAL_PIN)
        if [ "$role" = auxiliary ]; then unset "$name"; fi ;;
      TMPDIR) ;;
      *) unset "$name" ;;
    esac
  done < <(compgen -e)
  # shellcheck disable=SC2163 # -f takes the function that name holds.
  while IFS= read -r name; do export -n -f "$name"; done < <(compgen -A function)
}

run_aux() (
  TMPDIR=${ACCEPTANCE_BROWSER_ATTEMPT_ROOT:-${STELLAR_AGENT_HOME:-${TESTNET_ATTEMPT_DIR:-$REPO_ROOT/target/tmp/testnet-attempts}}}
  export TMPDIR
  clear_execution_environment auxiliary
  "$@"
)

run_harness() (
  # shellcheck disable=SC2030 # The harness gets a TMPDIR of its own.
  TMPDIR=${ACCEPTANCE_BROWSER_ATTEMPT_ROOT:-${STELLAR_AGENT_HOME:-$TESTNET_ATTEMPT_DIR}}
  export TMPDIR
  clear_execution_environment harness
  "$@"
)

# Stored TLS, owner and signer slots. The harness generates that material per
# attempt, so a present slot fails the entrance instead of being dropped.
RETIRED_ACCEPTANCE_SLOTS=(
  STELLAR_AGENT_ACCEPTANCE_OWNER_SECRET_REF STELLAR_AGENT_ACCEPTANCE_OWNER_SEED
  STELLAR_AGENT_ACCEPTANCE_SIGNER_SECRET_REF STELLAR_AGENT_ACCEPTANCE_SIGNER_SEED
  STELLAR_AGENT_ACCEPTANCE_TLS_SECRET_REF STELLAR_AGENT_ACCEPTANCE_TLS_BUNDLE
)

retired_slot_present() {
  local slot
  for slot in "${RETIRED_ACCEPTANCE_SLOTS[@]}"; do
    if [ "${!slot+x}" = x ]; then
      echo "retired acceptance slot present: $slot" >&2
      return 0
    fi
  done
  return 1
}

absolutize_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "${PWD%/}" "$1" ;;
  esac
}

# Paths that the current shell removes when it ends. A shell that fills the list
# must set cleanup_temporary_paths as its EXIT trap.
TEMP_PATHS=()
cleanup_temporary_paths() {
  if [ "${#TEMP_PATHS[@]}" -gt 0 ]; then
    run_aux rm -rf -- "${TEMP_PATHS[@]}"
  fi
}

# Reports $1 as the RECORD_ERROR of an attempt without a usable record. The
# LAST_* values are numbers, because the callers calculate with them, and
# status 3 is never retried: an attempt without a record can have paid.
refuse_record() {
  RECORD_ERROR="$1"
  LAST_STATUS=3
  LAST_SECONDS=0
  LAST_SKIPS=0
  echo "error: $RECORD_ERROR" >&2
  return "$LAST_STATUS"
}

# Runs run_suite for one suite, streams its output, and records the log, status
# and metrics under the next free attempt number, so no earlier record is
# replaced. Returns the suite's status. Returns 3 with RECORD_ERROR set when the
# directory or the record reservation fails, when the log cannot be written, or
# when the attempt ends before its record is complete.
# run_suite must return and must not exit: the subshell writes the status and
# the metrics only after it.
record_attempt() {
  local crate="$1" feature="$2" target="$3" number=1 log status metrics rc logged
  local directory="${TESTNET_ATTEMPT_DIR:-$REPO_ROOT/target/tmp/testnet-attempts}"
  LAST_SECONDS=0
  LAST_SKIPS=0
  RECORD_ERROR=""
  if ! run_aux mkdir -p "$directory"; then
    refuse_record "attempt directory setup failed: $directory"
    return
  fi
  while [ -e "$directory/$target.attempt-$number.log" ] || [ -e "$directory/$target.attempt-$number.status" ] || [ -e "$directory/$target.attempt-$number.metrics" ]; do
    number=$((number + 1))
  done
  log="$directory/$target.attempt-$number.log"
  status="$directory/$target.attempt-$number.status"
  metrics="$directory/$target.attempt-$number.metrics"
  # Noclobber also refuses a collision with another writer.
  if ! (set -C; : > "$log" && : > "$status" && : > "$metrics"); then
    refuse_record "attempt record reservation failed: $log, $status or $metrics"
    return
  fi
  # The metrics file carries the measurements out of the subshell. The subshell is
  # explicit, because Bash 3.2 skips an EXIT trap at the end of a group. It starts
  # with an empty list, so the attempt removes its own temporary paths and not
  # those of the caller.
  (
    TEMP_PATHS=()
    trap cleanup_temporary_paths EXIT
    trap 'exit 1' HUP INT TERM
    rc=0
    run_suite "$crate" "$feature" "$target" || rc=$?
    printf '%s\n' "$rc" >> "$status"
    printf '%s %s\n' "$LAST_SECONDS" "$LAST_SKIPS" >> "$metrics"
  ) 2>&1 | run_aux tee "$log"
  logged=${PIPESTATUS[1]}
  # A log with a gap can lack the line that says that a payment was sent.
  if [ "$logged" -ne 0 ]; then
    refuse_record "attempt log could not be written: $log"
    return
  fi
  # A signal or a full disk can leave these files empty or cut. `read` fails on
  # a line without its newline.
  if ! read -r LAST_STATUS < "$status" || ! read -r LAST_SECONDS LAST_SKIPS < "$metrics" \
    || ! [[ "$LAST_STATUS $LAST_SECONDS $LAST_SKIPS" =~ ^[0-9]+\ [0-9]+\ [0-9]+$ ]]; then
    refuse_record "attempt ended before it recorded its status and measurements: $status or $metrics"
    return
  fi
  ATTEMPT_STATUSES="${ATTEMPT_STATUSES:+$ATTEMPT_STATUSES, }attempt $number: $LAST_STATUS"
  return "$LAST_STATUS"
}

# Classifies one harness log and its exit status $2. Returns 0 for a pass, 1 for
# a failure, 2 for a zero exit whose log shows no executed test, and 3 for a
# compile, target or feature error, which a retry cannot change.
# Sets LAST_SKIPS to the number of log lines that hold the word SKIP.
assess_attempt() {
  local log="$1" status="$2" crate="$3" target="$4" summary executed deterministic
  # Last harness summary line, e.g.:
  #   test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; ...
  summary=$(run_aux grep -E '^test result:' "$log" | run_aux tail -1 || true)
  # shellcheck disable=SC2016 # $1 and $2 belong to awk.
  executed=$(printf '%s\n' "$summary" | run_aux sed -nE 's/^test result: [^.]+\. ([0-9]+) passed; ([0-9]+) failed.*/\1 \2/p' \
    | run_aux awk '{ print $1 + $2 }' || true)
  LAST_SKIPS=$(run_aux grep -cE '\bSKIP\b' "$log" || true)
  LAST_SKIPS=${LAST_SKIPS:-0}
  deterministic=0
  if run_aux grep -qE '^error(\[E[0-9]+\])?: (could not compile|no test target)|does not contain (this|these) feature' "$log"; then
    deterministic=1
  fi
  if [ "$status" -ne 0 ]; then
    if [ "$deterministic" -eq 1 ]; then
      return 3
    fi
    return 1
  fi
  if [ -z "${executed:-}" ] || [ "$executed" -eq 0 ]; then
    echo "error: $crate/$target passed but executed zero tests (broken feature gating?)" >&2
    return 2
  fi
  return 0
}

# Fixed Linux session adapter. Public validation and actual provider probes run
# before session storage is allocated. No manifest value is a command or path.
run_private_session() {
  # shellcheck disable=SC2031 # This reads the TMPDIR of the caller, not of a subshell.
  local ambient_tmp=${TMPDIR:-/tmp}
  TMPDIR=${ACCEPTANCE_BROWSER_ATTEMPT_ROOT:-${STELLAR_AGENT_HOME-}}
  export TMPDIR
  clear_execution_environment session
  exec python3 - "$1" "$2" "$3" "$4" "$5" "$6" "$7" "$ambient_tmp" <<'PYSESSION'
import json, os, pathlib, secrets, select, signal, subprocess, sys, tempfile, time
bus = daemon = worker = directory_owner = None
cancelled = False
cleanup_failed = False
attempt_root_path = None
def cancel(signum, frame):
    global cancelled, cleanup_failed
    cancelled = True
    if worker is not None and worker.poll() is None:
        try:
            worker.terminate()
        except OSError:
            cleanup_failed = True
for event in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
    signal.signal(event, cancel)
status = 1
label = sys.argv[6]
try:
    path = pathlib.Path(sys.argv[1])
    test_name, worker_env, marker, prefix, _, strip_tls = sys.argv[2:8]
    if not path.is_absolute() or not path.is_file():
        raise RuntimeError(f'{label} setup prerequisite failed')
    daemon_allowlist = (
        'PATH', 'HOME', 'USER', 'LOGNAME', 'LANG', 'LC_ALL', 'LC_CTYPE',
        'TMPDIR', 'LD_LIBRARY_PATH',
    )
    worker_extra_allowlist = (
        'SSL_CERT_FILE', 'CHROMIUM', 'CHROME', 'FONTCONFIG_FILE', 'FONTCONFIG_PATH',
        'EXPECTED_REVISION', 'MAINNET_WRITE', 'SHARE', 'FILTER',
        'RUST_LOG', 'RUST_BACKTRACE', 'TESTNET_ATTEMPT_DIR',
        'STELLAR_AGENT_HOME', 'STELLAR_AGENT_TEST_KEYRING',
        'STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING',
        'STELLAR_AGENT_ACCEPTANCE_BUNDLE', 'STELLAR_AGENT_ACCEPTANCE_CLI',
        'STELLAR_AGENT_ACCEPTANCE_ENVIRONMENT', 'STELLAR_AGENT_ACCEPTANCE_PROVIDERS',
        'STELLAR_AGENT_ACCEPTANCE_PLATFORM',
        'STELLAR_AGENT_ACCEPTANCE_PRIMARY_SECRET_REF', 'STELLAR_AGENT_ACCEPTANCE_PRIMARY_CREDENTIAL',
        'STELLAR_AGENT_ACCEPTANCE_SECONDARY_SECRET_REF', 'STELLAR_AGENT_ACCEPTANCE_SECONDARY_CREDENTIAL',
        'STELLAR_AGENT_ACCEPTANCE_ORACLE_SECRET_REF', 'STELLAR_AGENT_ACCEPTANCE_ORACLE_CREDENTIAL',
        'ACCEPTANCE_BROWSER_TLS_DIR', 'ACCEPTANCE_BROWSER_ATTEMPT_ROOT', 'ACCEPTANCE_APPROVAL_PIN',
    )
    if strip_tls == '1':
        worker_extra_allowlist += ('ACCEPTANCE_BROWSER_CHROMIUM_TMP',)
    daemon_env = {key: os.environ[key] for key in daemon_allowlist if key in os.environ}
    worker_base = {
        key: os.environ[key]
        for key in (*daemon_allowlist, *worker_extra_allowlist)
        if key in os.environ
    }
    platform_home = os.environ.get('STELLAR_AGENT_HOME')
    attempt_root = os.environ.get('ACCEPTANCE_BROWSER_ATTEMPT_ROOT') if strip_tls == '1' else str(pathlib.Path(platform_home).parent) if platform_home else None
    if not attempt_root:
        raise RuntimeError(f'{label} attempt root missing')
    attempt_root_path = pathlib.Path(attempt_root)
    if not attempt_root_path.is_absolute() or not attempt_root_path.is_dir() or attempt_root_path.is_symlink():
        raise RuntimeError(f'{label} attempt root invalid')
    attempt_root_path = attempt_root_path.resolve(strict=True)
    if attempt_root_path in {pathlib.Path(p).resolve() for p in ('/tmp', '/var/tmp', '/usr/tmp', sys.argv[8])}:
        raise RuntimeError(f'{label} system temporary root refused')
    home = pathlib.Path(os.environ.get('STELLAR_AGENT_HOME', str(attempt_root_path))).resolve(strict=True)
    if not home.is_relative_to(attempt_root_path):
        raise RuntimeError(f'{label} home outside attempt root')
    if strip_tls == '1':
        tls = pathlib.Path(os.environ.get('ACCEPTANCE_BROWSER_TLS_DIR', str(attempt_root_path))).resolve(strict=True)
        if not tls.is_relative_to(attempt_root_path):
            raise RuntimeError(f'{label} TLS outside attempt root')
    temporary = attempt_root_path / 'tmp'
    temporary.mkdir(mode=0o700, exist_ok=True)
    if temporary.is_symlink() or not temporary.is_dir():
        raise RuntimeError(f'{label} temporary directory invalid')
    worker_base['TMPDIR'] = str(temporary)
    daemon_env['TMPDIR'] = str(temporary)
    command = [str(path), test_name, '--exact', '--test-threads=1', '--nocapture']
    validate_env = dict(worker_base)
    validate_env[worker_env] = 'validate-only'
    worker = subprocess.Popen(command, env=validate_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if cancelled:
        raise RuntimeError('session cancelled')
    output, _ = worker.communicate(timeout=90)
    if worker.returncode or marker.encode() not in output or cancelled:
        raise RuntimeError(f'{label} public prerequisites or provider preflight failed')
    worker = None
    directory_owner = tempfile.TemporaryDirectory(prefix='s-', dir=str(attempt_root_path))
    directory = directory_owner.name
    root = pathlib.Path(directory)
    control = root / 'control'
    control.mkdir(mode=0o700)
    runtime = root / 'runtime'
    runtime.mkdir(mode=0o700)
    session_tmp = root / 'tmp'
    session_tmp.mkdir(mode=0o700)
    daemon_env['TMPDIR'] = str(session_tmp)
    worker_base['TMPDIR'] = str(session_tmp)
    # Python owns the bus until worker cleanup and keyring teardown finish.
    bus = subprocess.Popen(
        ['dbus-daemon', '--session', '--nofork', '--address=unix:path=' + str(root / 'bus'), '--print-address=1'],
        env=daemon_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    readable, _, _ = select.select([bus.stdout], [], [], 15)
    if not readable or cancelled:
        raise RuntimeError('session bus unavailable')
    address = bus.stdout.readline().decode().strip()
    if not address or bus.poll() is not None:
        raise RuntimeError('session bus unavailable')
    keyring_env = dict(
        daemon_env,
        DBUS_SESSION_BUS_ADDRESS=address,
        XDG_DATA_HOME=str(root / 'data'),
        XDG_RUNTIME_DIR=str(runtime),
        GNOME_KEYRING_CONTROL=str(control),
    )
    daemon = subprocess.Popen(
        ['gnome-keyring-daemon', '--foreground', '--unlock', '--components=secrets', '--control-directory', str(control)],
        env=keyring_env,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    # Fresh per-attempt randomness exists only in this process and daemon stdin.
    unlock = secrets.token_urlsafe(48).encode()
    try:
        daemon.stdin.write(unlock)
        daemon.stdin.close()
    finally:
        del unlock
    deadline = time.monotonic() + 15
    while not (control / 'control').exists():
        if cancelled or daemon.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError('session unavailable')
        time.sleep(0.05)
    env = dict(
        worker_base,
        DBUS_SESSION_BUS_ADDRESS=address,
        XDG_DATA_HOME=str(root / 'data'),
        XDG_RUNTIME_DIR=str(runtime),
        GNOME_KEYRING_CONTROL=str(control),
    )
    env[worker_env] = 'fresh-owned-home'
    worker = subprocess.Popen(command, env=env)
    if cancelled:
        raise RuntimeError('session cancelled')
    status = worker.wait(timeout=1800)
    failure_record = home / 'failure.json'
    if failure_record.exists():
        try:
            cleanup_failed |= json.loads(failure_record.read_text()).get('cleanup_failed', False) is True
        except (OSError, ValueError, AttributeError):
            cleanup_failed = True
except (OSError, RuntimeError, subprocess.TimeoutExpired):
    print(f'{label} session prerequisite or teardown failed', file=sys.stderr)
    status = 1
finally:
    # Keep both services alive while the worker removes its keyring entries.
    all_terminated = True
    for process in (worker, daemon, bus):
        if process is not None:
            try:
                exited_before_teardown = process.poll() is not None
                if not exited_before_teardown:
                    process.terminate()
                # The worker waits for a payment that may have been sent.
                result = process.wait(timeout=900 if process is worker else 120)
                if process is not worker:
                    if exited_before_teardown:
                        # A service that exited before teardown began is a primary failure.
                        if status == 0:
                            status = 1
                    elif result not in (0, -signal.SIGTERM):
                        # A service that fails while it is torn down retains its state.
                        cleanup_failed = True
            except (OSError, subprocess.TimeoutExpired):
                cleanup_failed = True
                try:
                    process.kill()
                    process.wait(timeout=15)
                except (OSError, subprocess.TimeoutExpired):
                    all_terminated = False
    if bus is not None:
        try:
            bus.stdout.close()
        except OSError:
            cleanup_failed = True
    if directory_owner is not None:
        # No implicit finalizer may delete retained session state at interpreter exit.
        directory_owner._finalizer.detach()
        if all_terminated and not cleanup_failed:
            try:
                directory_owner.cleanup()
            except OSError:
                cleanup_failed = True
    if cleanup_failed or not all_terminated:
        print(f'{label} session cleanup_failed=true', file=sys.stderr)
        if status == 0:
            status = 1
        try:
            if attempt_root_path is None:
                raise OSError('attempt root unavailable')
            (attempt_root_path / 'session-cleanup-failed').touch(mode=0o600)
        except OSError:
            # The parent also treats this fixed exit code as unconfirmed cleanup.
            status = 3
if cancelled and status != 3:
    status = 1
raise SystemExit(status)
PYSESSION
}

platform_session() {
  run_private_session "$1" protected_testnet_platform_provisioning_is_ready ACCEPTANCE_PLATFORM_WORKER platform-prerequisites-validated platform-session- platform 0
}

browser_session() {
  run_private_session "$1" protected_testnet_browser_origin_delivers_consent ACCEPTANCE_BROWSER_WORKER browser-prerequisites-validated browser-session- browser 1
}

platform_prerequisite_failure() {
  if [ "${1-}" = once ] || [ -z "${TESTNET_ATTEMPT_DIR-}" ]; then
    echo 'platform prebuilt prerequisite failed' >&2
    return 1
  fi
  run_suite() { echo 'platform prebuilt prerequisite failed'; return 1; }
  ATTEMPT_STATUSES=''
  record_attempt stellar-agent-cli '' platform_provisioning_testnet_acceptance || true
  return 1
}

browser_prerequisite_failure() {
  if [ "${1-}" = once ] || [ -z "${TESTNET_ATTEMPT_DIR-}" ]; then
    echo 'browser prebuilt prerequisite failed' >&2
    return 1
  fi
  run_suite() { echo 'browser prebuilt prerequisite failed'; return 1; }
  ATTEMPT_STATUSES=''
  record_attempt stellar-agent-cli '' browser_origin_testnet_acceptance || true
  return 1
}

# Checks that a bundle fits this run: revision, mainnet state, selection and
# file hashes. A matching manifest does not prove who built the bundle. The
# caller must supply its own build, or the bundle that the trusted build job of
# this workflow run made.
verify_bundle_manifest() {
  export BUNDLE_TARGET="$1" BUNDLE_HARNESS="$2" BUNDLE_LABEL="$3"
  local checked=0
  if
  run_aux python3 - "$ATTEMPT_SCRIPT_DIR/run-testnet-acceptance.sh" <<'PYBUNDLE'
import hashlib, json, os, pathlib, re, sys
label = os.environ['BUNDLE_LABEL']
try:
    target = os.environ['BUNDLE_TARGET']
    harness = os.environ['BUNDLE_HARNESS']
    root = pathlib.Path(os.environ['STELLAR_AGENT_ACCEPTANCE_BUNDLE']).resolve(strict=True)
    row = json.loads((root / 'manifest.json').read_text())
    # Read the single literal registry without executing its compiler-capable driver.
    source = pathlib.Path(sys.argv[1]).read_text()
    registry = re.search(r'^SUITES=\(\n(.*?)^\)', source, re.M | re.S)
    assert registry is not None
    rows = [line.strip().strip(chr(34)).split() for line in registry[1].splitlines() if line.strip().startswith(chr(34))]
    indexes = [index for index, row in enumerate(rows) if row == ['stellar-agent-cli', 'testnet-acceptance,live-platform-keyring', target]]
    assert len(indexes) == 1
    share = os.environ.get('SHARE', '')
    selected = os.environ.get('FILTER', '') in f'stellar-agent-cli/{target}'
    if share:
        numerator, denominator = map(int, share.split('/'))
        assert 1 <= numerator <= denominator
        selected = selected and indexes[0] % denominator == numerator - 1
    assert row['schema'] == 1 and row['revision'] == os.environ['EXPECTED_REVISION']
    assert row['mainnet_write'] == (os.environ['MAINNET_WRITE'] == 'on')
    assert row['share'] == os.environ.get('SHARE', '') and row['filter'] == os.environ.get('FILTER', '') and row['selected'] == selected
    if not selected:
        raise SystemExit(2)
    for role, name in [('cli', 'stellar-agent'), ('harness', harness)]:
        item = row[role]
        path = (root / name).resolve(strict=True)
        assert item['path'] == name and path.parent == root
        assert hashlib.sha256(path.read_bytes()).hexdigest() == item['sha256']
        path.chmod(path.stat().st_mode | 0o100)
except (OSError, ValueError, KeyError, AssertionError, TypeError):
    raise SystemExit(f'{label} artifact prerequisite failed')
PYBUNDLE
  then
    checked=0
  else
    checked=$?
  fi
  unset BUNDLE_TARGET BUNDLE_HARNESS BUNDLE_LABEL
  return "$checked"
}

# Runs the platform harness of a checked bundle with the credentials, once or
# with recorded attempts.
platform_prebuilt() {
  if [ -n "${STELLAR_AGENT_ACCEPTANCE_BUNDLE-}" ]; then
    STELLAR_AGENT_ACCEPTANCE_BUNDLE=$(absolutize_path "$STELLAR_AGENT_ACCEPTANCE_BUNDLE")
  fi
  if [ -n "${TESTNET_ATTEMPT_DIR-}" ]; then
    TESTNET_ATTEMPT_DIR=$(absolutize_path "$TESTNET_ATTEMPT_DIR")
  fi
  [[ "${EXPECTED_REVISION-}" =~ ^[0-9a-f]{40}$ && "${MAINNET_WRITE-}" =~ ^(off|on)$ ]] || { platform_prerequisite_failure "${1-}" || return 1; return 1; }
  [[ "${SHARE+x}" = x && "${FILTER+x}" = x && "$SHARE" =~ ^([1-9][0-9]*/[1-9][0-9]*)?$ && "$FILTER" =~ ^[a-zA-Z0-9_./-]{0,128}$ ]] || { platform_prerequisite_failure "${1-}" || return 1; return 1; }
  [ -n "${STELLAR_AGENT_ACCEPTANCE_BUNDLE-}" ] && [ -n "${TESTNET_ATTEMPT_DIR-}" ] || { platform_prerequisite_failure "${1-}" || return 1; return 1; }
  ! retired_slot_present || { platform_prerequisite_failure "${1-}" || return 1; return 1; }
  export STELLAR_AGENT_ACCEPTANCE_BUNDLE
  local checked=0
  verify_bundle_manifest platform_provisioning_testnet_acceptance platform-provisioning platform || checked=$?
  if [ "$checked" -eq 2 ]; then echo 'platform target not selected by share/filter'; return 0; fi
  [ "$checked" -eq 0 ] || { platform_prerequisite_failure "${1-}" || return 1; return 1; }
  export STELLAR_AGENT_ACCEPTANCE_CLI="$STELLAR_AGENT_ACCEPTANCE_BUNDLE/stellar-agent"
  export STELLAR_AGENT_TEST_KEYRING=platform STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING=real-platform-keyring
  unset STELLAR_AGENT_KEYRING_BACKEND STELLAR_AGENT_HEADLESS_KEYRING_KEY ACCEPTANCE_PLATFORM_WORKER ACCEPTANCE_APPROVAL_PIN ACCEPTANCE_BROWSER_CHROMIUM_TMP
  # An empty CI slot means an absent binding. A nonempty slot stays set, and the
  # harness refuses one that the manifest declares public.
  local role kind slot
  for role in PRIMARY SECONDARY ORACLE; do
    for kind in SECRET_REF CREDENTIAL; do
      slot="STELLAR_AGENT_ACCEPTANCE_${role}_${kind}"
      if [ "${!slot-}" = '' ]; then unset "$slot"; fi
    done
  done
  run_suite() {
    local start=$SECONDS status=0 assessed=0
    run_aux mkdir -p "$TESTNET_ATTEMPT_DIR" || return 3
    PLATFORM_ATTEMPT_LOG=$(run_aux mktemp "$TESTNET_ATTEMPT_DIR/platform-output.XXXXXX") || return 3
    trap 'run_aux rm -f -- "$PLATFORM_ATTEMPT_LOG"' EXIT
    trap 'exit 1' HUP INT TERM
    run_harness "$STELLAR_AGENT_ACCEPTANCE_BUNDLE/platform-provisioning" protected_testnet_platform_provisioning_is_ready --exact --test-threads=1 --nocapture > "$PLATFORM_ATTEMPT_LOG" 2>&1 || status=$?
    run_aux cat "$PLATFORM_ATTEMPT_LOG"
    LAST_SECONDS=$((SECONDS - start))
    assess_attempt "$PLATFORM_ATTEMPT_LOG" "$status" "$1" "$3" || assessed=$?
    if [ "$assessed" -ne 0 ]; then return "$assessed"; fi
    if [ "$LAST_SKIPS" -ne 0 ] || ! run_aux grep -q '"evidence":"protected-testnet-platform-ready"' "$PLATFORM_ATTEMPT_LOG"; then
      return 1
    fi
    return 0
  }
  if [ "${1-}" = once ]; then
    local once_status=0
    run_suite stellar-agent-cli '' platform_provisioning_testnet_acceptance || once_status=$?
    return "$once_status"
  fi
  ATTEMPT_STATUSES=''
  local first=0
  record_attempt stellar-agent-cli '' platform_provisioning_testnet_acceptance || first=$?
  if [ "$first" -eq 1 ]; then
    run_aux sleep "${RETRY_COOLDOWN:-60}"
    record_attempt stellar-agent-cli '' platform_provisioning_testnet_acceptance || true
  fi
  echo "platform provisioning: $ATTEMPT_STATUSES"
  return "$first"
}

# Runs the browser-origin harness of a checked bundle in the same way.
browser_prebuilt() {
  if [ -n "${STELLAR_AGENT_ACCEPTANCE_BUNDLE-}" ]; then
    STELLAR_AGENT_ACCEPTANCE_BUNDLE=$(absolutize_path "$STELLAR_AGENT_ACCEPTANCE_BUNDLE")
  fi
  if [ -n "${TESTNET_ATTEMPT_DIR-}" ]; then
    TESTNET_ATTEMPT_DIR=$(absolutize_path "$TESTNET_ATTEMPT_DIR")
  fi
  [[ "${EXPECTED_REVISION-}" =~ ^[0-9a-f]{40}$ && "${MAINNET_WRITE-}" =~ ^(off|on)$ ]] || { browser_prerequisite_failure "${1-}" || return 1; return 1; }
  [[ "${SHARE+x}" = x && "${FILTER+x}" = x && "$SHARE" =~ ^([1-9][0-9]*/[1-9][0-9]*)?$ && "$FILTER" =~ ^[a-zA-Z0-9_./-]{0,128}$ ]] || { browser_prerequisite_failure "${1-}" || return 1; return 1; }
  [ -n "${STELLAR_AGENT_ACCEPTANCE_BUNDLE-}" ] && [ -n "${TESTNET_ATTEMPT_DIR-}" ] || { browser_prerequisite_failure "${1-}" || return 1; return 1; }
  ! retired_slot_present || { browser_prerequisite_failure "${1-}" || return 1; return 1; }
  export STELLAR_AGENT_ACCEPTANCE_BUNDLE
  local checked=0
  verify_bundle_manifest browser_origin_testnet_acceptance browser-origin browser || checked=$?
  if [ "$checked" -eq 2 ]; then echo 'browser target not selected by share/filter'; return 0; fi
  [ "$checked" -eq 0 ] || { browser_prerequisite_failure "${1-}" || return 1; return 1; }
  export STELLAR_AGENT_ACCEPTANCE_CLI="$STELLAR_AGENT_ACCEPTANCE_BUNDLE/stellar-agent"
  export STELLAR_AGENT_TEST_KEYRING=platform STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING=real-platform-keyring
  unset STELLAR_AGENT_KEYRING_BACKEND STELLAR_AGENT_HEADLESS_KEYRING_KEY ACCEPTANCE_BROWSER_WORKER ACCEPTANCE_BROWSER_TLS_DIR ACCEPTANCE_BROWSER_ATTEMPT_ROOT ACCEPTANCE_BROWSER_CHROMIUM_TMP ACCEPTANCE_BROWSER_READINESS_CHILD ACCEPTANCE_BROWSER_READINESS_PROFILE ACCEPTANCE_APPROVAL_PIN
  # An empty CI slot means an absent binding. A nonempty slot stays set, and the
  # harness refuses one that the manifest declares public.
  local role kind slot
  for role in PRIMARY SECONDARY ORACLE; do
    for kind in SECRET_REF CREDENTIAL; do
      slot="STELLAR_AGENT_ACCEPTANCE_${role}_${kind}"
      if [ "${!slot-}" = '' ]; then unset "$slot"; fi
    done
  done
  run_suite() {
    local start=$SECONDS status=0 assessed=0
    run_aux mkdir -p "$TESTNET_ATTEMPT_DIR" || return 3
    BROWSER_ATTEMPT_LOG=$(run_aux mktemp "$TESTNET_ATTEMPT_DIR/browser-output.XXXXXX") || return 3
    trap 'run_aux rm -f -- "$BROWSER_ATTEMPT_LOG"' EXIT
    trap 'exit 1' HUP INT TERM
    run_harness "$STELLAR_AGENT_ACCEPTANCE_BUNDLE/browser-origin" protected_testnet_browser_origin_delivers_consent --exact --test-threads=1 --nocapture > "$BROWSER_ATTEMPT_LOG" 2>&1 || status=$?
    run_aux cat "$BROWSER_ATTEMPT_LOG"
    LAST_SECONDS=$((SECONDS - start))
    # A payment that was sent and not proven must not be repeated.
    if [ "$status" -ne 0 ] && run_aux grep -q ' field=payment_sent ' "$BROWSER_ATTEMPT_LOG"; then return 3; fi
    assess_attempt "$BROWSER_ATTEMPT_LOG" "$status" "$1" "$3" || assessed=$?
    if [ "$assessed" -ne 0 ]; then return "$assessed"; fi
    if [ "$LAST_SKIPS" -ne 0 ] || ! run_aux grep -q '"evidence":"protected-testnet-browser-origin-delivered"' "$BROWSER_ATTEMPT_LOG"; then
      return 1
    fi
    return 0
  }
  if [ "${1-}" = once ]; then
    local once_status=0
    run_suite stellar-agent-cli '' browser_origin_testnet_acceptance || once_status=$?
    return "$once_status"
  fi
  ATTEMPT_STATUSES=''
  local first=0
  record_attempt stellar-agent-cli '' browser_origin_testnet_acceptance || first=$?
  if [ "$first" -eq 1 ]; then
    run_aux sleep "${RETRY_COOLDOWN:-60}"
    local second=0
    record_attempt stellar-agent-cli '' browser_origin_testnet_acceptance || second=$?
    if [ "$second" -eq 1 ]; then
      run_aux sleep "${BROWSER_RETRY_COOLDOWN:-90}"
      record_attempt stellar-agent-cli '' browser_origin_testnet_acceptance || true
    fi
  fi
  echo "browser origin: $ATTEMPT_STATUSES"
  return "$first"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main() {
    if [ -n "${STELLAR_AGENT_ACCEPTANCE_BUNDLE-}" ]; then
      STELLAR_AGENT_ACCEPTANCE_BUNDLE=$(absolutize_path "$STELLAR_AGENT_ACCEPTANCE_BUNDLE")
      export STELLAR_AGENT_ACCEPTANCE_BUNDLE
    fi
    if [ -n "${STELLAR_AGENT_ACCEPTANCE_CLI-}" ]; then
      STELLAR_AGENT_ACCEPTANCE_CLI=$(absolutize_path "$STELLAR_AGENT_ACCEPTANCE_CLI")
      export STELLAR_AGENT_ACCEPTANCE_CLI
    fi
    if [ -n "${TESTNET_ATTEMPT_DIR-}" ]; then
      TESTNET_ATTEMPT_DIR=$(absolutize_path "$TESTNET_ATTEMPT_DIR")
      export TESTNET_ATTEMPT_DIR
    fi
    cd "$REPO_ROOT" || return 1
    case "${1-}" in
      --platform-session) platform_session "${2-}" ;;
      --platform-prebuilt) platform_prebuilt ;;
      --platform-once) platform_prebuilt once ;;
      --browser-session) browser_session "${2-}" ;;
      --browser-prebuilt) browser_prebuilt ;;
      --browser-once) browser_prebuilt once ;;
      *) echo 'unknown attempt entry' >&2; exit 1 ;;
    esac
  }
  main "$@"
fi
