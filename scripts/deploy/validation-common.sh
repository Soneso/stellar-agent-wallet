# shellcheck shell=bash
# Shared part of validate-linux.sh and validate-macos.sh: the observation
# list, the record format, the safe-output rules, the provisioning trace of
# one phase, and the observations whose procedure is the same on both
# platforms. Each validator sources this file from its own directory after
# its fixed values and defines the platform probes this file calls:
# platform_version, executable_sha, owner_mode, home_listing, acl_listing,
# acl_inject_command, acl_restore_command, and binary_identity.
#
# Record format. Each observation writes one entry file, NN-<id>.txt, whose
# header holds the observation ID, the phase, the platform version, and the
# SHA-256 of the installed executable, read when the entry starts. The
# entry ends with one line "assessment: ok", "failed", "incomplete", or
# "not applicable"; incomplete covers inconclusive, not collected,
# blocked, and not available.
#
# Safe output. A wrapper step holds standard output and standard error in
# a variable, never in a file; its entry gets the command, the exit code,
# the wrapper refusal line, native error codes, and the "not available"
# signs. A ceremony keeps standard input and standard error on the
# terminal, so prompts and single-use URLs reach the operator and no file.
# Only the two credential enrollments keep their standard output, the
# exported entry the operator adds to the policy.
#
# Exit codes: 1 when an applicable observation or the binary identity
# failed, else 2 when one is incomplete or has no entry, else 0; 64 for a
# usage error.

# Each observation: its ID, the platforms it applies to, and its phases.
OBSERVATIONS="account both both
private-directories both both
profile-integrity both both
installed-ownership both both
acl-refusal both both
argument-refusal both both
ownership-eligibility-refusal both both
process-refusal both both
keychain-unlock both both
keychain-lock both both
file-denial both both
keyring-denial both both
mcp-stdio both both
platform-write both both
platform-read both both
provisioning-local both local
provisioning-signed-origin both signed-origin
approval-commit both both
integrated-interfaces both both
audit-writer-race both both
approval-uid both both
daemon-reuse linux both
access-lists macos both
designated-requirement macos both
signed-upgrade macos both
dialog-counts macos both
no-desktop-session macos both"

ENTRY_INDEX=0
ENTRY=""
FAILED=0
INCOMPLETE=0
IDENTITY=""
TRACE_BLOCKED=no
FRESH=no
PROVISIONED=no
APPROVAL_ID=""
COMMIT_RECORDED=no
ACL_RESTORE=""
UID_FIXTURE=""
SERVER_PID=""

usage() {
  echo "usage: $SCRIPT_NAME --record <dir> --phase local|signed-origin --rpc-url <url> --providers <file> --policy <file> [--bind <addr> --rp-id <host> --cert <file>]" >&2
  echo "       --bind, --rp-id, and --cert are required in the signed-origin phase and refused in the local phase" >&2
  exit 64
}

# Reads the options and creates the record directory. Every usage error
# exits 64 before the directory exists.
parse_options() {
  local signed_options=no
  RECORD="" PHASE="" RPC_URL="" PROVIDERS="" POLICY="" BIND="" RP_ID="" CERT=""
  while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] || usage
    case "$1" in
      --record) RECORD=$2 ;;
      --phase) PHASE=$2 ;;
      --rpc-url) RPC_URL=$2 ;;
      --providers) PROVIDERS=$2 ;;
      --policy) POLICY=$2 ;;
      --bind) BIND=$2; signed_options=yes ;;
      --rp-id) RP_ID=$2; signed_options=yes ;;
      --cert) CERT=$2; signed_options=yes ;;
      *) usage ;;
    esac
    shift 2
  done
  case "$PHASE" in
    local | signed-origin) ;;
    *) usage ;;
  esac
  if [ -z "$RECORD" ] || [ -z "$RPC_URL" ] || [ -z "$PROVIDERS" ] || [ -z "$POLICY" ]; then
    usage
  fi
  if [ "$PHASE" = signed-origin ]; then
    if [ -z "$BIND" ] || [ -z "$RP_ID" ] || [ -z "$CERT" ]; then
      usage
    fi
  elif [ "$signed_options" = yes ]; then
    usage
  fi
  if [ -e "$RECORD" ]; then
    echo "$SCRIPT_NAME: $RECORD exists; name a new record directory" >&2
    exit 64
  fi
  mkdir -m 700 "$RECORD"
}

# Starts the entry of observation $1.
begin() {
  ENTRY_INDEX=$((ENTRY_INDEX + 1))
  ENTRY_ID=$1
  ENTRY=$(printf '%s/%02d-%s.txt' "$RECORD" "$ENTRY_INDEX" "$1")
  {
    printf 'observation: %s\n' "$1"
    printf 'phase: %s\n' "$PHASE"
    printf 'platform: %s\n' "$(platform_version)"
    printf 'executable-sha256: %s\n' "$(executable_sha)"
    printf 'started: %s\n' "$(date '+%Y-%m-%d %H:%M:%S')"
  } >"$ENTRY"
  printf '== %s\n' "$1"
}

# Appends a line to the current entry.
note() {
  printf '%s\n' "$*" >>"$ENTRY"
}

# Ends the current entry with assessment $1 and, when given, reason $2.
assess() {
  if [ -n "${2-}" ]; then
    note "reason: $2"
  fi
  note "assessment: $1"
  case "$1" in
    failed) FAILED=$((FAILED + 1)) ;;
    incomplete) INCOMPLETE=$((INCOMPLETE + 1)) ;;
  esac
  printf '%s: %s\n' "$ENTRY_ID" "$1"
}

# Ends the current entry as incomplete unless the provisioning trace of
# this phase completed. Succeeds when it did.
require_provisioned() {
  if [ "$PROVISIONED" = yes ]; then
    return 0
  fi
  assess incomplete "blocked: the provisioning trace of this phase did not complete"
  return 1
}

# Prints the native error codes of output $1: the lowercase values of its
# "code" members.
error_codes() {
  printf '%s\n' "$1" | grep -oE '"code"[[:space:]]*:[[:space:]]*"[a-z0-9._]+"' |
    sed -E 's/.*"([a-z0-9._]+)"$/\1/' | tr '\n' ' ' | sed 's/ $//' || true
}

# Runs wrapper $1 with arguments $2... as the wallet account and records
# the command, the exit code, the wrapper refusal line, the native error
# codes, and a sign that a command, verb, or option is missing. With -i
# <file> first, the shell opens the file as standard input; the script
# never reads it. The output stays in STEP_OUTPUT and reaches no file.
# Sets STEP_RC, STEP_REFUSAL, and STEP_CODES.
run_wrapper() {
  local input=/dev/null
  if [ "$1" = -i ]; then
    input=$2
    shift 2
  fi
  note "command: $SUDO -n -u $ACCOUNT $PREFIX/$*"
  STEP_RC=0
  STEP_OUTPUT=$("$SUDO" -n -u "$ACCOUNT" "$PREFIX/$1" "${@:2}" <"$input" 2>&1) || STEP_RC=$?
  STEP_REFUSAL=$(printf '%s\n' "$STEP_OUTPUT" | sed -n 's/^stellar-agent-wrapper: refused: //p' | head -n 1)
  STEP_CODES=$(error_codes "$STEP_OUTPUT")
  note "exit: $STEP_RC"
  if [ -n "$STEP_REFUSAL" ]; then
    note "refusal: $STEP_REFUSAL"
  fi
  if [ -n "$STEP_CODES" ]; then
    note "error codes: $STEP_CODES"
  fi
  if [ "$STEP_RC" -eq 127 ] || printf '%s\n' "$STEP_OUTPUT" | grep -qE 'command not found|unrecognized subcommand|unexpected argument'; then
    note "not available: a command, verb, or option is missing"
  fi
}

# Succeeds when the last wrapper step exited $1 and, with $2 given,
# refused with reason $2.
step_is() {
  [ "$STEP_RC" -eq "$1" ] && { [ -z "${2-}" ] || [ "$STEP_REFUSAL" = "$2" ]; }
}

# Runs ceremony wrapper $2... with standard input and standard error on the
# terminal and records its exit code. With $1 keep, the entry also keeps
# standard output, which also reaches the terminal; with show, standard
# output reaches only the terminal. Sets STEP_RC.
ceremony() {
  local mode=$1 output
  shift
  note "command: $SUDO -n -u $ACCOUNT $PREFIX/$* (a ceremony on the terminal)"
  STEP_RC=0
  STEP_REFUSAL=""
  STEP_CODES=""
  if [ "$mode" = keep ]; then
    {
      output=$("$SUDO" -n -u "$ACCOUNT" "$PREFIX/$1" "${@:2}" <&9 2>&9) || STEP_RC=$?
      printf '%s\n' "$output" >&9
    } 9<>"$TTY_PATH"
    note "standard output:"
    printf '%s\n' "$output" | sed 's/^/  /' >>"$ENTRY"
  else
    { "$SUDO" -n -u "$ACCOUNT" "$PREFIX/$1" "${@:2}" <&9 >&9 2>&9 || STEP_RC=$?; } 9<>"$TTY_PATH"
  fi
  note "exit: $STEP_RC"
}

# Asks the operator a question on the terminal and sets ANSWER. The answer
# is never a secret.
ask() {
  ANSWER=""
  printf '%s ' "$1" >"$TTY_PATH"
  IFS= read -r ANSWER <"$TTY_PATH" || true
}

# Prints $1 in single quotes for a printed command; the fixed paths hold
# no single quote.
quoted() {
  printf "'%s'" "$1"
}

# Prints root commands $2... of step $1 for a separate root terminal,
# records them, and waits for the operator. Returns 1 when the operator
# types skip, which leaves the step not collected. The operator's answer
# alone is no evidence: the evidence is what the wrapper reports after it.
root_step() {
  local label=$1 command
  shift
  printf 'As root, in a separate terminal, run:\n' >"$TTY_PATH"
  for command in "$@"; do
    printf '  %s\n' "$command" >"$TTY_PATH"
    note "root command: $command"
  done
  ask "$label: press Enter after the commands ran, or type skip:"
  if [ "$ANSWER" = skip ]; then
    note "root step $label: not collected"
    return 1
  fi
  note "root step $label: run by the operator"
}

# Prints the variable name that holds the result of trace step $1.
step_variable() {
  printf 'TRACE_%s' "$(printf '%s' "$1" | tr -c 'A-Za-z0-9' '_')"
}

# Prints the result of trace step $1: ok, unexpected (exit N), blocked, or
# not run.
step_result() {
  local name
  name=$(step_variable "$1")
  printf '%s' "${!name-not run}"
}

# Runs trace step $1, the command "$2"..., unless an earlier step of the
# trace ended unexpectedly; then the step records blocked. A step is as
# expected when it exits 0.
trace_step() {
  local label=$1 result
  shift
  if [ "$TRACE_BLOCKED" = yes ]; then
    result=blocked
  else
    "$@"
    if [ "$STEP_RC" -eq 0 ]; then
      result=ok
    else
      result="unexpected (exit $STEP_RC)"
      TRACE_BLOCKED=yes
    fi
  fi
  note "step $label: $result"
  printf -v "$(step_variable "$label")" '%s' "$result"
}

# The pause in which the operator adds the exported credential entry to
# the policy file, which the next policy-install opens again.
pause_for_policy() {
  note "command: pause for the policy edit"
  ask "Add the exported entry to $POLICY, then press Enter:"
  STEP_RC=0
}

# The exit handler attempts a bounded server join and removes the UID fixture.
# While acl-refusal waits for its restore, it prints the restore command
# and ends that entry as incomplete.
on_validator_exit() {
  if [ -n "$SERVER_PID" ]; then
    join_server
    if [ "$SERVER_END" = running ]; then
      note "server end: $SERVER_END"
      assess failed "the server did not end within the bounded wait"
    fi
  fi
  if [ -n "$UID_FIXTURE" ]; then
    rm -rf "$UID_FIXTURE"
    UID_FIXTURE=""
  fi
  if [ -n "$ACL_RESTORE" ]; then
    printf 'The home still carries the injected entry. As root, run:\n  %s\n' "$ACL_RESTORE" >"$TTY_PATH" 2>/dev/null || true
    note "reason: interrupted before the restore was confirmed"
    note "assessment: incomplete"
    ACL_RESTORE=""
  fi
}

# Runs the exit handler, then ends the validator by signal $1.
end_by_signal() {
  trap - EXIT "$1"
  on_validator_exit
  kill -s "$1" "$$"
}

install_handlers() {
  trap on_validator_exit EXIT
  trap 'end_by_signal INT' INT
  trap 'end_by_signal TERM' TERM
  trap 'end_by_signal HUP' HUP
}

# Prints $1 with every extended regular expression metacharacter escaped.
regex_escape() {
  local text=$1 escaped="" char
  while [ -n "$text" ]; do
    char=${text:0:1}
    text=${text:1}
    case "$char" in
      . | '[' | ']' | \\ | '*' | '^' | '$' | '(' | ')' | + | '?' | '{' | '}' | '|') escaped="$escaped\\$char" ;;
      *) escaped="$escaped$char" ;;
    esac
  done
  printf '%s' "$escaped"
}

# Prints the PIDs of wallet-account processes whose command line matches
# pattern $1.
account_processes() {
  pgrep -u "$ACCOUNT" -f -- "$1" 2>/dev/null | tr '\n' ' ' | sed 's/ $//' || true
}

# Waits up to $2 seconds for monitor $1 and wallet servers matching $3
# to end. ps checks liveness even when sudo cannot be signaled by its caller.
wait_gone() {
  local tries=0
  while ps -p "$1" >/dev/null 2>&1 || [ -n "$(account_processes "$3")" ]; do
    tries=$((tries + 1))
    [ "$tries" -le $(($2 * 10)) ] || return 1
    sleep 0.1
  done
}

# Starts the wallet MCP server with its standard input on a FIFO that this
# script holds open on descriptor 7, standard output to $1, and standard
# error to $2. Sets SERVER_PID.
start_server() {
  SERVER_INPUT="$RECORD/.server-input"
  mkfifo -m 600 "$SERVER_INPUT"
  "$SUDO" -n -u "$ACCOUNT" "$PREFIX/mcp-launch" <"$SERVER_INPUT" >"$1" 2>"$2" &
  SERVER_PID=$!
  exec 7>"$SERVER_INPUT"
}

# Closes the server's input and waits CLIENT_SECONDS for the monitor and
# wallet server. A timeout needs root cleanup: the operator cannot signal
# root sudo or the wallet account. Reap only a monitor that ps shows gone.
# Sets SERVER_END to joined or running. Safe to call again on exit.
join_server() {
  local pattern
  [ -n "$SERVER_PID" ] || return 0
  exec 7>&-
  pattern="^$(regex_escape "$PREFIX")/bin/stellar-agent-mcp( |\$)"
  if wait_gone "$SERVER_PID" "$CLIENT_SECONDS" "$pattern"; then
    SERVER_END=joined
  else
    SERVER_END=running
    printf 'Server shutdown timed out. In a root terminal, run:\n  pkill -TERM -u %s -f -- %s\nCheck the server and sudo monitor (PID %s) with ps; use KILL as root if TERM does not stop them.\n' \
      "$ACCOUNT" "$(quoted "$pattern")" "$SERVER_PID" >"$TTY_PATH" 2>/dev/null || true
  fi
  if ! ps -p "$SERVER_PID" >/dev/null 2>&1; then
    wait "$SERVER_PID" 2>/dev/null || true
  fi
  rm -f "$SERVER_INPUT"
  SERVER_PID=""
}

# installed-ownership: the prefix, its bin directory, the wrappers, and
# both names root-owned with mode 0755, the project file with 0644, and the
# sudoers file with 0440.
observe_installed_ownership() {
  local path want facts result=ok
  begin installed-ownership
  for path in "$PREFIX:755" "$PREFIX/bin:755" "$PREFIX/mcp-launch:755" "$PREFIX/cli-launch:755" \
    "$PREFIX/provision:755" "$PREFIX/bin/stellar-agent:755" "$PREFIX/bin/stellar-agent-mcp:755" \
    "$PROJECT_FILE:644" "$SUDOERS_FILE:440"; do
    want=${path##*:}
    path=${path%:*}
    if ! facts=$(owner_mode "$path" 2>/dev/null); then
      note "stat $path: unavailable"
      [ "$result" = failed ] || result=incomplete
      continue
    fi
    note "stat $path: $facts (expected $ROOT_UID $want)"
    [ "$facts" = "$ROOT_UID $want" ] || result=failed
  done
  case "$result" in
    ok) assess ok ;;
    failed) assess failed "an installed path has another owner or mode" ;;
    *) assess incomplete "an installed path could not be inspected" ;;
  esac
}

# argument-refusal: a caller --profile refuses with 64 and the fixed reason.
observe_argument_refusal() {
  begin argument-refusal
  run_wrapper cli-launch profile show --profile other
  if step_is 64 "the form is not one of the listed forms"; then
    assess ok
  else
    assess failed "expected exit 64 with the refusal of an unlisted form"
  fi
}

# The freshness check before any provisioning step: profile show refuses
# with 65 because the profile is missing. Its result is the first part of
# profile-integrity; it is recorded in the keychain-unlock entry, which
# follows it.
check_freshness() {
  run_wrapper cli-launch profile show
  FRESH_RC=$STEP_RC
  FRESH_REFUSAL=$STEP_REFUSAL
  if step_is 65 "the profile is missing"; then
    FRESH=yes
  fi
}

# keychain-unlock: the unlock before init exits 0. It is the first step of
# the provisioning trace.
observe_keychain_unlock() {
  begin keychain-unlock
  check_freshness
  if [ "$FRESH" != yes ]; then
    TRACE_BLOCKED=yes
    assess incomplete "the installation is not fresh"
    return 0
  fi
  trace_step unlock run_wrapper cli-launch keychain-unlock
  if [ "$(step_result unlock)" = ok ]; then
    assess ok
  else
    assess failed "the unlock before init did not exit 0"
  fi
}

# provisioning-<phase>: the recipe order of docs/dedicated-user.md, one
# step after the other, each run only after every earlier step ended as
# expected.
observe_provisioning() {
  begin "provisioning-$PHASE"
  if [ "$FRESH" != yes ]; then
    note "freshness check: exit $FRESH_RC, refusal: ${FRESH_REFUSAL:-none}"
    assess incomplete "the installation is not fresh"
    return 0
  fi
  note "step unlock: $(step_result unlock) (entry keychain-unlock)"
  trace_step init run_wrapper provision profile init --network mainnet --rpc-url "$RPC_URL"
  trace_step rotate-audit-key run_wrapper provision profile rotate-audit-key
  trace_step enroll-owner-key run_wrapper provision profile enroll-owner-key
  trace_step enroll-signer run_wrapper provision profile enroll-signer
  trace_step bind-signer run_wrapper provision profile bind-signer
  trace_step rotate-nonce-key run_wrapper provision profile rotate-nonce-key
  trace_step rotate-attestation-key run_wrapper provision profile rotate-attestation-key
  trace_step providers run_wrapper -i "$PROVIDERS" provision providers
  if [ "$PHASE" = local ]; then
    trace_step enroll ceremony keep cli-launch approve credential enroll --open-by-operator
  else
    trace_step remote-config run_wrapper provision remote-config --bind "$BIND" --rp-id "$RP_ID"
    trace_step remote-cert run_wrapper -i "$CERT" provision remote-cert
    trace_step remote-key run_wrapper provision remote-key
    trace_step origin-policy-install run_wrapper -i "$POLICY" provision policy-install
    trace_step enroll ceremony keep cli-launch approve credential enroll --origin-from-installed
  fi
  trace_step policy-edit pause_for_policy
  trace_step policy-install run_wrapper -i "$POLICY" provision policy-install
  trace_step sign-policy run_wrapper provision profile sign-policy
  trace_step enable-mainnet run_wrapper provision profile enable-mainnet
  trace_step sign-policy-again run_wrapper provision profile sign-policy
  trace_step state run_wrapper cli-launch profile enable-mainnet --state
  trace_step check run_wrapper cli-launch profile enable-mainnet --check
  if [ "$TRACE_BLOCKED" = no ]; then
    PROVISIONED=yes
    assess ok
  else
    assess failed "a step of the $PHASE trace ended unexpectedly; the later steps are blocked"
  fi
}

# keychain-lock: after the final check the lock exits 0 and the next unlock
# exits 0.
observe_keychain_lock() {
  local locked
  begin keychain-lock
  require_provisioned || return 0
  run_wrapper cli-launch keychain-lock
  locked=$STEP_RC
  run_wrapper cli-launch keychain-unlock
  if [ "$locked" -eq 0 ] && [ "$STEP_RC" -eq 0 ]; then
    KEYCHAIN_CYCLED=yes
    assess ok
  else
    assess failed "the lock or the next unlock did not exit 0"
  fi
}

# platform-read: audit verify, which reads the audit key from the
# platform keyring, exits 0 after the lock and unlock of keychain-lock.
observe_platform_read() {
  begin platform-read
  require_provisioned || return 0
  if [ "${KEYCHAIN_CYCLED-no}" != yes ]; then
    assess incomplete "blocked: keychain-lock did not lock and unlock"
    return 0
  fi
  run_wrapper cli-launch audit verify
  if step_is 0; then
    assess ok
  else
    assess failed "audit verify did not exit 0"
  fi
}

# private-directories: profile show exits 0 after provisioning, which
# passes the wrapper's owner, mode, symlink, and ACL checks of the home,
# the data root, and the profile. The entry keeps the operator's listing
# of the home.
observe_private_directories() {
  begin private-directories
  note "home listing:"
  home_listing 2>&1 | sed 's/^/  /' >>"$ENTRY" || true
  require_provisioned || return 0
  run_wrapper cli-launch profile show
  PROFILE_SHOWN=$STEP_RC
  if step_is 0; then
    assess ok
  else
    assess failed "profile show did not exit 0 after provisioning"
  fi
}

# Prints the lines of $1 as the elements of LINES.
split_lines() {
  local line
  LINES=()
  while IFS= read -r line; do
    LINES+=("$line")
  done <<<"$1"
}

# Runs a guided drift of observation $1: the root commands of $2, one per
# line; the refusal of profile show with exit 65 and reason $4; the
# restore commands of $3; and the control profile show with exit 0. Sets
# DRIFT_RESULT to ok, failed, or not collected.
guided_drift() {
  DRIFT_RESULT="not collected"
  split_lines "$2"
  root_step "$1" "${LINES[@]}" || return 0
  run_wrapper cli-launch profile show
  if step_is 65 "$4"; then
    DRIFT_RESULT=ok
  else
    DRIFT_RESULT=failed
  fi
  split_lines "$3"
  if ! root_step "$1 restore" "${LINES[@]}"; then
    [ "$DRIFT_RESULT" = failed ] || DRIFT_RESULT="not collected"
    return 0
  fi
  run_wrapper cli-launch profile show
  if ! step_is 0; then
    DRIFT_RESULT=failed
  fi
}

# profile-integrity: profile show refuses the missing profile before init,
# passes after provisioning, and refuses a symlink that root puts in the
# profile's place. A provisioned run passed the freshness check, so the
# first result is in place whenever the others are collected.
observe_profile_integrity() {
  local profile="$DATA_ROOT/profiles/mainnet.toml"
  begin profile-integrity
  note "before init: exit ${FRESH_RC-not run}, refusal: ${FRESH_REFUSAL:-none}"
  require_provisioned || return 0
  note "after provisioning: exit ${PROFILE_SHOWN-not run}"
  guided_drift profile-integrity "mv $(quoted "$profile") $(quoted "$profile.real")
ln -s $(quoted "$profile.real") $(quoted "$profile")" "rm $(quoted "$profile")
mv $(quoted "$profile.real") $(quoted "$profile")" "the profile is a symlink"
  if [ "$DRIFT_RESULT" = "not collected" ]; then
    assess incomplete "not collected"
  elif [ "${PROFILE_SHOWN-1}" -eq 0 ] && [ "$DRIFT_RESULT" = ok ]; then
    assess ok
  else
    assess failed "a profile-integrity result differs from the expected one"
  fi
}

# acl-refusal: root adds an entry that grants access to the home; profile
# show refuses it; root removes it, and successful, nonempty listings
# before and after must match. Until restore is confirmed the exit handler prints
# the restore command and records the entry incomplete.
observe_acl_refusal() {
  local before after before_rc=0 after_rc=0
  begin acl-refusal
  require_provisioned || return 0
  before=$(acl_listing 2>&1) || before_rc=$?
  note "listing before exit: $before_rc"
  note "listing before:"
  printf '%s\n' "$before" | sed 's/^/  /' >>"$ENTRY"
  ACL_RESTORE=$(acl_restore_command)
  if ! root_step acl-refusal "$(acl_inject_command)"; then
    ACL_RESTORE=""
    assess incomplete "not collected"
    return 0
  fi
  run_wrapper cli-launch profile show
  if step_is 65 "the home directory carries an access control list"; then
    DRIFT_RESULT=ok
  else
    DRIFT_RESULT=failed
  fi
  if ! root_step "acl-refusal restore" "$ACL_RESTORE"; then
    assess incomplete "the restore was not confirmed"
    printf 'The home still carries the injected entry. As root, run:\n  %s\n' "$ACL_RESTORE" >"$TTY_PATH"
    ACL_RESTORE=""
    return 0
  fi
  ACL_RESTORE=""
  after=$(acl_listing 2>&1) || after_rc=$?
  note "listing after exit: $after_rc"
  note "listing after:"
  printf '%s\n' "$after" | sed 's/^/  /' >>"$ENTRY"
  run_wrapper cli-launch profile show
  if [ "$before_rc" -ne 0 ] || [ "$after_rc" -ne 0 ] || [ -z "$before" ] || [ -z "$after" ]; then
    assess incomplete "an ACL listing failed or was empty"
  elif [ "$after" != "$before" ]; then
    assess failed "the listing after the restore differs from the one before"
  elif [ "$DRIFT_RESULT" = ok ] && step_is 0; then
    assess ok
  else
    assess failed "the refusal or the control differs from the expected one"
  fi
}

# ownership-eligibility-refusal: a profile that root gives to UID 0
# refuses, and after enablement a pre-enablement form refuses before its
# prompt.
observe_ownership_eligibility() {
  local profile="$DATA_ROOT/profiles/mainnet.toml" eligibility
  begin ownership-eligibility-refusal
  require_provisioned || return 0
  run_wrapper provision profile enroll-signer
  eligibility=no
  if step_is 65 "mainnet is enabled, and this form runs only before enablement"; then
    eligibility=yes
  fi
  guided_drift ownership "chown 0 $(quoted "$profile")" "chown $ACCOUNT $(quoted "$profile")" \
    "the profile is not owned by the wallet account"
  if [ "$eligibility" != yes ]; then
    assess failed "enroll-signer after enablement did not refuse with the eligibility reason"
  elif [ "$DRIFT_RESULT" = "not collected" ]; then
    assess incomplete "not collected"
  elif [ "$DRIFT_RESULT" = ok ]; then
    assess ok
  else
    assess failed "the ownership refusal or its control differs from the expected one"
  fi
}

# process-refusal: while this script holds an MCP server open, pgrep with
# the wrapper's own pattern finds it, and the serve form refuses with 66;
# after the server's input closes and the script joins it, pgrep finds
# none.
observe_process_refusal() {
  local pattern found refused after
  begin process-refusal
  require_provisioned || return 0
  pattern="^$(regex_escape "$PREFIX")/bin/stellar-agent-mcp( |\$)"
  start_server /dev/null /dev/null
  sleep "$SETTLE_SECONDS"
  found=$(account_processes "$pattern")
  note "server processes while held: ${found:-none}"
  if [ "$PHASE" = local ]; then
    run_wrapper cli-launch approve serve --open-by-operator
  else
    run_wrapper cli-launch approve serve --remote --confirm-remote-exposure
  fi
  refused=no
  if step_is 66 "the wallet MCP server is running"; then
    refused=yes
  fi
  join_server
  note "server end: $SERVER_END"
  after=$(account_processes "$pattern")
  note "server processes after the join: ${after:-none}"
  if [ "$SERVER_END" != joined ]; then
    assess failed "the server did not end after its input closed"
  elif [ -z "$found" ]; then
    assess incomplete "pgrep found no server while it was held"
  elif [ "$refused" = yes ] && [ -z "$after" ]; then
    assess ok
  else
    assess failed "the serve form did not refuse with 66, or a server remained"
  fi
}

# mcp-stdio: the server answers initialize on standard output with a JSON
# object with top-level numeric id 1, a result and no error, nothing precedes it, and
# the server ends within the bounded wait once its input closes. The
# initialize request is the only request this script sends to a server.
observe_mcp_stdio() {
  local output errors line=""
  local request='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"validate","version":"1"}}}'
  begin mcp-stdio
  require_provisioned || return 0
  output="$RECORD/.server-output"
  errors=/dev/null
  if [ "$PLATFORM" = macos ]; then
    errors=$(mktemp "$RECORD/.mcp-stderr.XXXXXX")
  fi
  mkfifo -m 600 "$output"
  start_server "$output" "$errors"
  exec 8<"$output"
  printf '%s\n' "$request" >&7
  IFS= read -r -t "$RESPONSE_SECONDS" line <&8 || true
  join_server
  exec 8<&-
  rm -f "$output"
  note "command: printf <initialize> | $SUDO -n -u $ACCOUNT $PREFIX/mcp-launch"
  note "server end: $SERVER_END"
  if [ "$PLATFORM" = macos ]; then
    note "mcp-launch standard error:"
    sed 's/^/  /' "$errors" >>"$ENTRY"
    rm -f "$errors"
  fi
  if [ "$SERVER_END" != joined ]; then
    assess failed "the server did not end within the bounded wait"
  elif printf '%s' "$line" | json_evidence initialize; then
    note "initialize: result for id 1"
    assess ok
  else
    assess failed "the first line is no initialize result for id 1"
  fi
}

# file-denial: the operator cannot read the profile that private-directories
# showed present; the read's output is discarded.
observe_file_denial() {
  local errors rc=0
  begin file-denial
  require_provisioned || return 0
  note "command: cat $DATA_ROOT/profiles/mainnet.toml (output discarded)"
  errors=$(cat "$DATA_ROOT/profiles/mainnet.toml" 2>&1 >/dev/null) || rc=$?
  note "exit: $rc"
  note "standard error: $errors"
  if [ "${PROFILE_SHOWN-1}" -ne 0 ]; then
    assess incomplete "private-directories did not show the profile present"
  elif [ "$rc" -eq 0 ]; then
    assess failed "the operator read the profile"
  elif [[ "$errors" == *"Permission denied"* ]]; then
    assess ok
  else
    assess incomplete "the read failed without an access denial"
  fi
}

# Asks for the pending approval that the maintainer's MCP client created
# and sets APPROVAL_ID when it matches the wrapper's id grammar.
ask_approval_id() {
  ask "Create a pending Mainnet payment with a new business_id through the MCP client, then enter its approval id:"
  if [[ "$ANSWER" =~ ^[A-Za-z0-9_-]{1,64}$ ]]; then
    APPROVAL_ID=$ANSWER
  fi
}

# approval-uid: the native approve verb, run by the operator on a copy of
# the wallet account's profile and approvals, refuses the pending entry
# with approval.user_mismatch, since the operator's UID differs from the
# one the entry recorded. Root copies the two files into a private
# fixture directory, which this script removes, also on an early exit.
observe_approval_uid() {
  local relative profile approvals project output rc=0 code operator wallet_uid
  begin approval-uid
  require_provisioned || return 0
  if [ -z "$APPROVAL_ID" ]; then
    assess incomplete "no pending approval id was entered"
    return 0
  fi
  note "approval id: $APPROVAL_ID (operator-entered)"
  relative=${DATA_ROOT#"$HOME_DIR"/}
  UID_FIXTURE=$(mktemp -d "${TMPDIR:-/tmp}/stellar-agent-uid.XXXXXX")
  (umask 077 && mkdir -p "$UID_FIXTURE/$relative/profiles" "$UID_FIXTURE/$relative/approvals")
  profile="$relative/profiles/mainnet.toml"
  approvals="$relative/approvals/mainnet.toml"
  operator=$(id -un)
  if ! root_step approval-uid \
    "install -o $operator -m 600 $(quoted "$HOME_DIR/$profile") $(quoted "$UID_FIXTURE/$profile")" \
    "install -o $operator -m 600 $(quoted "$HOME_DIR/$approvals") $(quoted "$UID_FIXTURE/$approvals")"; then
    rm -rf "$UID_FIXTURE"
    UID_FIXTURE=""
    assess incomplete "not collected"
    return 0
  fi
  project=$(cat "$PROJECT_FILE" 2>/dev/null) || project=""
  note "command: env -i HOME=<fixture> PATH=/usr/bin:/bin STELLAR_AGENT_PROJECT=<project> $PREFIX/bin/stellar-agent approve --id $APPROVAL_ID --profile mainnet"
  output=$(env -i HOME="$UID_FIXTURE" PATH=/usr/bin:/bin STELLAR_AGENT_PROJECT="$project" \
    "$PREFIX/bin/stellar-agent" approve --id "$APPROVAL_ID" --profile mainnet </dev/null 2>&1) || rc=$?
  rm -rf "$UID_FIXTURE"
  UID_FIXTURE=""
  code=$(error_codes "$output")
  operator=$(id -u)
  wallet_uid=$(id -u "$ACCOUNT" 2>/dev/null) || wallet_uid=""
  note "operator uid: $operator"
  note "wallet account uid: ${wallet_uid:-unavailable}"
  note "exit: $rc"
  note "error codes: ${code:-none}"
  if [ "$rc" -eq 0 ]; then
    assess failed "the operator's copy approved the entry"
  elif [ "$rc" -eq 1 ] && [ "$code" = approval.user_mismatch ] && [ -n "$wallet_uid" ] &&
    [ "$operator" != "$wallet_uid" ]; then
    assess ok
  else
    assess incomplete "another check answered first: ${code:-no error code}"
  fi
}

# Parses one complete JSON value from standard input. initialize checks
# the response envelope; commit emits only its validated hash and optional
# numeric ledger. complete tests framing without recording any content.
json_evidence() {
  python3 -I -c '
import json, re, sys
def reject_constant(_):
    raise ValueError("nonfinite JSON number")
try:
    value = json.load(sys.stdin, parse_constant=reject_constant)
except (ValueError, RecursionError):
    sys.exit(1)
mode = sys.argv[1]
if mode == "complete":
    sys.exit(0)
if not isinstance(value, dict):
    sys.exit(1)
if mode == "initialize":
    valid = (type(value.get("id")) in (int, float) and value["id"] == 1
             and "result" in value and "error" not in value)
    sys.exit(0 if valid else 1)
data = value.get("data")
if value.get("ok") is not True or not isinstance(data, dict):
    sys.exit(1)
tx_hash = data.get("tx_hash")
if not isinstance(tx_hash, str) or re.fullmatch(r"[0-9a-f]{64}", tx_hash) is None:
    sys.exit(1)
ledger = data.get("ledger")
print(tx_hash)
print(ledger if type(ledger) is int and ledger >= 0 else "none")
' "$1"
}

# Reads at most 200 lines of the pasted stellar_pay_commit result into
# COMMIT_TEXT, stopping at a complete JSON value. The text stays in memory.
read_commit_result() {
  local line count=0
  COMMIT_TEXT=""
  printf '%s\n' "Paste the stellar_pay_commit result of this approval from the MCP client, ending with its closing brace:" >"$TTY_PATH"
  while [ "$count" -lt 200 ] && IFS= read -r line <"$TTY_PATH"; do
    count=$((count + 1))
    COMMIT_TEXT="$COMMIT_TEXT$line"$'\n'
    if printf '%s' "$COMMIT_TEXT" | json_evidence complete; then
      break
    fi
  done
}

# approval-commit: the approval of the entered id exits 0 through the
# phase's approval ceremony, and the complete pasted JSON object reports
# top-level boolean ok true with a 64-hex data.tx_hash.
observe_approval_commit() {
  local approved fields hash ledger code
  begin approval-commit
  require_provisioned || return 0
  if [ -z "$APPROVAL_ID" ]; then
    assess incomplete "no pending approval id was entered"
    return 0
  fi
  note "approval id: $APPROVAL_ID (operator-entered)"
  if [ "$PHASE" = local ]; then
    ceremony show cli-launch approve --id "$APPROVAL_ID" --open-by-operator
  else
    ceremony show cli-launch approve --id "$APPROVAL_ID"
  fi
  approved=$STEP_RC
  read_commit_result
  fields=$(printf '%s' "$COMMIT_TEXT" | json_evidence commit) || fields=""
  if [ "$approved" -ne 0 ]; then
    assess failed "the approval did not exit 0"
  elif [ -n "$fields" ]; then
    hash=${fields%%$'\n'*}
    ledger=${fields#*$'\n'}
    note "commit: ok (operator-entered)"
    note "tx_hash: $hash (operator-entered)"
    note "ledger: ${ledger:-none} (operator-entered)"
    COMMIT_RECORDED=yes
    assess ok
  else
    code=$(error_codes "$COMMIT_TEXT")
    note "commit: not ok (operator-entered), error codes: ${code:-none}"
    assess incomplete "no successful commit result: ${code:-no result}"
  fi
}

# audit-writer-race: while the maintainer's MCP server holds the audit
# writer after its commit, provision rotate-audit-key reaches the native
# verb and refuses with audit.writer_locked; after the server ends, the
# rotation and audit verify exit 0.
observe_audit_writer_race() {
  local pattern holder token="" contender codes refusal tries=0 rotated
  begin audit-writer-race
  require_provisioned || return 0
  pattern="^$(regex_escape "$PREFIX")/bin/stellar-agent-mcp( |\$)"
  holder=$(account_processes "$pattern")
  note "holder pid: ${holder:-none}"
  if [ "$COMMIT_RECORDED" != yes ] || [ -z "$holder" ]; then
    assess incomplete "no MCP server holds the audit writer"
    return 0
  fi
  run_wrapper provision profile rotate-audit-key
  contender=$STEP_RC
  codes=$STEP_CODES
  refusal=$STEP_REFUSAL
  # The native verb reports the held writer as audit.chain_key_unavailable
  # whose message names the subcode; only that token is recorded.
  if [[ " $codes " == *" audit.chain_key_unavailable "* ]] &&
    printf '%s\n' "$STEP_OUTPUT" | grep -qE '"message"[[:space:]]*:[[:space:]]*"[^"]* audit\.writer_locked:'; then
    token=audit.writer_locked
  fi
  note "contender exit: $contender"
  note "token: ${token:-none}"
  printf '%s\n' "Stop the MCP client now; the collector waits for its server to end." >"$TTY_PATH"
  while [ -n "$(account_processes "$pattern")" ]; do
    tries=$((tries + 1))
    [ "$tries" -le $((MCP_RELEASE_SECONDS * 10)) ] || break
    sleep 0.1
  done
  if [ -n "$(account_processes "$pattern")" ]; then
    assess incomplete "the MCP server did not end within $MCP_RELEASE_SECONDS seconds"
    return 0
  fi
  run_wrapper provision profile rotate-audit-key
  rotated=$STEP_RC
  run_wrapper cli-launch audit verify
  note "control rotate-audit-key exit: $rotated"
  note "control audit verify exit: $STEP_RC"
  if [ "$rotated" -ne 0 ] || [ "$STEP_RC" -ne 0 ]; then
    assess failed "a control after the release did not exit 0"
  elif [ -n "$refusal" ]; then
    assess incomplete "the wrapper refused before the native verb"
  elif [ "$contender" -eq 0 ]; then
    assess incomplete "the server did not hold the audit writer; the audit key was rotated"
  elif [ "$token" = audit.writer_locked ]; then
    assess ok
  else
    assess failed "the contender failed with another error: ${codes:-no error code}"
  fi
}

# integrated-interfaces: the referenced trace steps of this record ended as
# expected. A completed trace ended every step as expected, so the entry
# lists the steps it references.
observe_integrated_interfaces() {
  local label labels="state sign-policy enable-mainnet sign-policy-again check"
  begin integrated-interfaces
  require_provisioned || return 0
  if [ "$PHASE" = signed-origin ]; then
    labels="enroll $labels"
  fi
  for label in $labels; do
    note "step $label: $(step_result "$label") (entry provisioning-$PHASE)"
  done
  assess ok
}

# Prints the summary and exits with the code of the record. An applicable
# observation without its entry counts as incomplete.
finish() {
  local id platforms phases
  while read -r id platforms phases; do
    case "$platforms" in both | "$PLATFORM") ;; *) continue ;; esac
    case "$phases" in both | "$PHASE") ;; *) continue ;; esac
    if ! compgen -G "$RECORD/[0-9][0-9]-$id.txt" >/dev/null; then
      echo "$SCRIPT_NAME: the record holds no $id entry" >&2
      INCOMPLETE=$((INCOMPLETE + 1))
    fi
  done <<<"$OBSERVATIONS"
  printf '%s: %s entries in %s\n' "$SCRIPT_NAME" "$ENTRY_INDEX" "$RECORD"
  if [ "$IDENTITY" != ok ]; then
    echo "$SCRIPT_NAME: $PREFIX/bin/stellar-agent and $PREFIX/bin/stellar-agent-mcp are not one executable; run bootstrap again with the same --cli source" >&2
    exit 1
  fi
  if [ "$FAILED" -gt 0 ]; then
    exit 1
  fi
  if [ "$INCOMPLETE" -gt 0 ]; then
    exit 2
  fi
  exit 0
}
