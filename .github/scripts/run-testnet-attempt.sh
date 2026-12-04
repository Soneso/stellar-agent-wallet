#!/usr/bin/env bash
# Shared retained attempts and test-harness result classification.

ATTEMPT_SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd) || exit 1
REPO_ROOT=$(cd "$ATTEMPT_SCRIPT_DIR/../.." && pwd) || exit 1

absolutize_path() {
  case "$1" in
    /*) printf '%s\n' "$1" ;;
    *) printf '%s/%s\n' "${PWD%/}" "$1" ;;
  esac
}

record_attempt() {
  local crate="$1" feature="$2" target="$3" number=1 log status metrics
  local directory="${TESTNET_ATTEMPT_DIR:-$REPO_ROOT/target/tmp/testnet-attempts}"
  LAST_SECONDS=0
  LAST_SKIPS=0
  RECORD_ERROR=""
  if ! mkdir -p "$directory"; then
    RECORD_ERROR="attempt directory setup failed: $directory"
    echo "error: $RECORD_ERROR" >&2
    return 3
  fi
  while [ -e "$directory/$target.attempt-$number.log" ] || [ -e "$directory/$target.attempt-$number.status" ] || [ -e "$directory/$target.attempt-$number.metrics" ]; do
    number=$((number + 1))
  done
  log="$directory/$target.attempt-$number.log"
  status="$directory/$target.attempt-$number.status"
  metrics="$directory/$target.attempt-$number.metrics"
  # Noclobber also refuses a collision with another writer.
  if ! (set -C; : > "$log" && : > "$status" && : > "$metrics"); then
    RECORD_ERROR="attempt record reservation failed: $log, $status or $metrics"
    echo "error: $RECORD_ERROR" >&2
    return 3
  fi
  # The pipeline streams output; the sidecar carries its subshell's measurements.
  {
    run_suite "$crate" "$feature" "$target"
    printf '%s\n' "$?" >> "$status"
    printf '%s %s\n' "$LAST_SECONDS" "$LAST_SKIPS" >> "$metrics"
  } 2>&1 | tee "$log"
  read -r LAST_STATUS < "$status"
  read -r LAST_SECONDS LAST_SKIPS < "$metrics"
  ATTEMPT_STATUSES="${ATTEMPT_STATUSES:+$ATTEMPT_STATUSES, }attempt $number: $LAST_STATUS"
  return "$LAST_STATUS"
}


assess_attempt() {
  local log="$1" status="$2" crate="$3" target="$4" summary executed deterministic
  # Last harness summary line, e.g.:
  #   test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; ...
  summary=$(grep -E '^test result:' "$log" | tail -1)
  executed=$(echo "$summary" | sed -nE 's/^test result: [^.]+\. ([0-9]+) passed; ([0-9]+) failed.*/\1 \2/p' \
    | awk '{ print $1 + $2 }')
  LAST_SKIPS=$(grep -cE '\bSKIP\b' "$log")
  deterministic=0
  if grep -qE '^error(\[E[0-9]+\])?: (could not compile|no test target)|does not contain (this|these) feature' "$log"; then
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
platform_session() {
  exec python3 - "$1" <<'PYSESSION'
import os, pathlib, secrets, select, signal, subprocess, sys, tempfile, time
bus = daemon = worker = directory_owner = None
cancelled = False
def cancel(signum, frame):
    global cancelled
    cancelled = True
    if worker is not None and worker.poll() is None:
        worker.terminate()
for event in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
    signal.signal(event, cancel)
status = 1
try:
    path = pathlib.Path(sys.argv[1])
    if not path.is_absolute() or not path.is_file():
        raise RuntimeError('platform setup prerequisite failed')
    command = [str(path), 'protected_testnet_platform_provisioning_is_ready', '--exact', '--test-threads=1', '--nocapture']
    worker = subprocess.Popen(command, env=dict(os.environ, ACCEPTANCE_PLATFORM_WORKER='validate-only'), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if cancelled:
        raise RuntimeError('session cancelled')
    output, _ = worker.communicate(timeout=90)
    if worker.returncode or b'platform-prerequisites-validated' not in output or cancelled:
        raise RuntimeError('platform public prerequisites or provider preflight failed')
    worker = None
    directory_owner = tempfile.TemporaryDirectory(prefix='platform-session-')
    directory = directory_owner.name
    root = pathlib.Path(directory)
    control = root / 'control'
    control.mkdir(mode=0o700)
    runtime = root / 'runtime'
    runtime.mkdir(mode=0o700)
    # Python owns the bus until worker cleanup and keyring teardown finish.
    bus = subprocess.Popen(['dbus-daemon', '--session', '--nofork', '--address=unix:path=' + str(root / 'bus'), '--print-address=1'], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    readable, _, _ = select.select([bus.stdout], [], [], 15)
    if not readable or cancelled:
        raise RuntimeError('session bus unavailable')
    address = bus.stdout.readline().decode().strip()
    if not address or bus.poll() is not None:
        raise RuntimeError('session bus unavailable')
    env = dict(os.environ, DBUS_SESSION_BUS_ADDRESS=address, XDG_DATA_HOME=str(root / 'data'), XDG_RUNTIME_DIR=str(runtime), GNOME_KEYRING_CONTROL=str(control), ACCEPTANCE_PLATFORM_WORKER='fresh-owned-home')
    daemon = subprocess.Popen(['gnome-keyring-daemon', '--foreground', '--components=secrets', '--control-directory', str(control)], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 15
    while not (control / 'control').exists():
        if cancelled or daemon.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError('session unavailable')
        time.sleep(0.05)
    # Fresh per-attempt randomness exists only in this process and daemon stdin.
    unlock = secrets.token_urlsafe(48).encode()
    try:
        worker = subprocess.Popen(['gnome-keyring-daemon', '--unlock', '--control-directory', str(control)], env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if cancelled:
            raise RuntimeError('session cancelled')
        worker.communicate(input=unlock, timeout=15)
    finally:
        del unlock
    if worker.returncode or cancelled:
        raise RuntimeError('session unavailable')
    worker = subprocess.Popen(command, env=env)
    if cancelled:
        raise RuntimeError('session cancelled')
    status = worker.wait(timeout=1800)
    daemon.terminate()
    if daemon.wait(timeout=15) not in (0, -signal.SIGTERM):
        status = 1
    daemon = None
except (OSError, RuntimeError, subprocess.TimeoutExpired):
    print('platform session prerequisite or teardown failed', file=sys.stderr)
    status = 1
finally:
    # Keep both services alive while the worker removes its keyring entries.
    for process in (worker, daemon, bus):
        if process is not None:
            try:
                if process.poll() is None:
                    process.terminate()
                result = process.wait(timeout=120)
                if process is not worker and result not in (0, -signal.SIGTERM):
                    status = 1
            except (OSError, subprocess.TimeoutExpired):
                status = 1
                process.kill()
                process.wait()
    if bus is not None:
        bus.stdout.close()
    if directory_owner is not None:
        try:
            directory_owner.cleanup()
        except OSError:
            print('platform session cleanup failed', file=sys.stderr)
            status = 1
if cancelled:
    status = 1
raise SystemExit(status)
PYSESSION
}

platform_prerequisite_failure() {
  if [ "${1-}" = once ] || [ -z "${TESTNET_ATTEMPT_DIR-}" ]; then
    echo 'platform prebuilt prerequisite failed' >&2
    return 1
  fi
  run_suite() { echo 'platform prebuilt prerequisite failed'; return 1; }
  ATTEMPT_STATUSES=''
  record_attempt stellar-agent-cli '' platform_provisioning_testnet_acceptance
  return 1
}

# The credentialed entrance uses only the current run's checked bundle.
platform_prebuilt() {
  if [ -n "${STELLAR_AGENT_ACCEPTANCE_BUNDLE-}" ]; then
    STELLAR_AGENT_ACCEPTANCE_BUNDLE=$(absolutize_path "$STELLAR_AGENT_ACCEPTANCE_BUNDLE")
  fi
  if [ -n "${TESTNET_ATTEMPT_DIR-}" ]; then
    TESTNET_ATTEMPT_DIR=$(absolutize_path "$TESTNET_ATTEMPT_DIR")
  fi
  [[ "${EXPECTED_REVISION-}" =~ ^[0-9a-f]{40}$ && "${MAINNET_WRITE-}" =~ ^(off|on)$ ]] || { platform_prerequisite_failure "${1-}"; return 1; }
  [[ "${SHARE+x}" = x && "${FILTER+x}" = x && "$SHARE" =~ ^([1-9][0-9]*/[1-9][0-9]*)?$ && "$FILTER" =~ ^[a-zA-Z0-9_./-]{0,128}$ ]] || { platform_prerequisite_failure "${1-}"; return 1; }
  [ -n "${STELLAR_AGENT_ACCEPTANCE_BUNDLE-}" ] && [ -n "${TESTNET_ATTEMPT_DIR-}" ] || { platform_prerequisite_failure "${1-}"; return 1; }
  export STELLAR_AGENT_ACCEPTANCE_BUNDLE
  python3 - "$ATTEMPT_SCRIPT_DIR/run-testnet-acceptance.sh" <<'PYBUNDLE'
import hashlib, json, os, pathlib, re, sys
try:
    root = pathlib.Path(os.environ['STELLAR_AGENT_ACCEPTANCE_BUNDLE']).resolve(strict=True)
    row = json.loads((root / 'manifest.json').read_text())
    # Read the single literal registry without executing its compiler-capable driver.
    source = pathlib.Path(sys.argv[1]).read_text()
    registry = re.search(r'^SUITES=\(\n(.*?)^\)', source, re.M | re.S)
    assert registry is not None
    rows = [line.strip().strip(chr(34)).split() for line in registry[1].splitlines() if line.strip().startswith(chr(34))]
    indexes = [index for index, row in enumerate(rows) if row == ['stellar-agent-cli', 'testnet-acceptance,live-platform-keyring', 'platform_provisioning_testnet_acceptance']]
    assert len(indexes) == 1
    share = os.environ.get('SHARE', '')
    selected = os.environ.get('FILTER', '') in 'stellar-agent-cli/platform_provisioning_testnet_acceptance'
    if share:
        numerator, denominator = map(int, share.split('/'))
        assert 1 <= numerator <= denominator
        selected = selected and indexes[0] % denominator == numerator - 1
    assert row['schema'] == 1 and row['revision'] == os.environ['EXPECTED_REVISION']
    assert row['mainnet_write'] == (os.environ['MAINNET_WRITE'] == 'on')
    assert row['share'] == os.environ.get('SHARE', '') and row['filter'] == os.environ.get('FILTER', '') and row['selected'] == selected
    if not selected:
        raise SystemExit(2)
    for role, name in [('cli', 'stellar-agent'), ('harness', 'platform-provisioning')]:
        item = row[role]
        path = (root / name).resolve(strict=True)
        assert item['path'] == name and path.parent == root
        assert hashlib.sha256(path.read_bytes()).hexdigest() == item['sha256']
        path.chmod(path.stat().st_mode | 0o100)
except (OSError, ValueError, KeyError, AssertionError, TypeError):
    raise SystemExit('platform artifact prerequisite failed')
PYBUNDLE
  local checked=$?
  if [ "$checked" -eq 2 ]; then echo 'platform target not selected by share/filter'; return 0; fi
  [ "$checked" -eq 0 ] || { platform_prerequisite_failure "${1-}"; return 1; }
  export STELLAR_AGENT_ACCEPTANCE_CLI="$STELLAR_AGENT_ACCEPTANCE_BUNDLE/stellar-agent"
  export STELLAR_AGENT_TEST_KEYRING=platform STELLAR_AGENT_TEST_LIVE_PLATFORM_KEYRING=real-platform-keyring
  unset STELLAR_AGENT_KEYRING_BACKEND STELLAR_AGENT_HEADLESS_KEYRING_KEY ACCEPTANCE_PLATFORM_WORKER
  # Empty CI slots represent absent bindings. Nonempty public-role bindings refuse.
  local role kind slot
  for role in PRIMARY SECONDARY ORACLE; do
    for kind in SECRET_REF CREDENTIAL; do
      slot="STELLAR_AGENT_ACCEPTANCE_${role}_${kind}"
      if [ "${!slot-}" = '' ]; then unset "$slot"; fi
    done
  done
  run_suite() {
    local start=$SECONDS status
    mkdir -p "$TESTNET_ATTEMPT_DIR" || return 3
    PLATFORM_ATTEMPT_LOG=$(mktemp "$TESTNET_ATTEMPT_DIR/platform-output.XXXXXX") || return 3
    trap 'rm -f -- "$PLATFORM_ATTEMPT_LOG"' EXIT
    trap 'exit 1' HUP INT TERM
    "$STELLAR_AGENT_ACCEPTANCE_BUNDLE/platform-provisioning" protected_testnet_platform_provisioning_is_ready --exact --test-threads=1 --nocapture > "$PLATFORM_ATTEMPT_LOG" 2>&1
    status=$?
    cat "$PLATFORM_ATTEMPT_LOG"
    LAST_SECONDS=$((SECONDS - start))
    assess_attempt "$PLATFORM_ATTEMPT_LOG" "$status" "$1" "$3" || return $?
    [ "$LAST_SKIPS" -eq 0 ] && grep -q '"evidence":"protected-testnet-platform-ready"' "$PLATFORM_ATTEMPT_LOG"
  }
  if [ "${1-}" = once ]; then
    run_suite stellar-agent-cli '' platform_provisioning_testnet_acceptance
    return $?
  fi
  ATTEMPT_STATUSES=''
  record_attempt stellar-agent-cli '' platform_provisioning_testnet_acceptance
  local first=$?
  if [ "$first" -eq 1 ]; then
    sleep "${RETRY_COOLDOWN:-60}"
    record_attempt stellar-agent-cli '' platform_provisioning_testnet_acceptance
  fi
  echo "platform provisioning: $ATTEMPT_STATUSES"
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
      *) echo 'unknown attempt entry' >&2; exit 1 ;;
    esac
  }
  main "$@"
fi
