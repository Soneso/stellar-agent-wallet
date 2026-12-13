#!/bin/bash
# Records the dedicated-account deployment on a Linux host, one provisioning
# phase per invocation.
# Requires Python 3 to parse JSON evidence.
#
# Usage: validate-linux.sh --record <dir> --phase local|signed-origin
#          --rpc-url <url> --providers <file> --policy <file>
#          [--bind <addr> --rp-id <host> --cert <file>]
#
# --bind, --rp-id, and --cert are required in the signed-origin phase and
# refused in the local phase. A missing or refused option exits 64 before
# the record directory exists.
#
# Runs as an unprivileged operator account on a freshly bootstrapped host.
# It reaches the wallet account only through "sudo -n -u stellar-agent
# <wrapper>" and reads no secret itself: the wrappers prompt on the
# terminal, also for the remote key of the signed-origin phase. Root
# actions are printed for a separate root terminal; the evidence of each
# is the wrapper's exit code and refusal reason afterwards. The record
# directory must not exist; each observation writes one entry file there.
# The two phases need two invocations with a host reset between them.
#
# The observations are those of validation-common.sh for Linux:
# daemon-reuse is the Linux-only one. A read attempt on the wallet
# account's keyring is denied only on an access-denial error of D-Bus or
# the Secret Service on the wallet account's bus, after this run enrolled
# the signer item; a read that succeeds fails the observation, and any
# other failure, such as a missing socket, an authentication error, or a
# D-Bus autolaunch failure, is inconclusive.
#
# Exit codes: 1 when an observation or the binary identity failed, 2 when
# one is incomplete, 0 when every observation is ok, 64 for a usage error.
set -euo pipefail

# Fixed values.
ACCOUNT=stellar-agent
PREFIX=/usr/local/libexec/stellar-agent
HOME_DIR=/var/lib/stellar-agent
PROJECT_FILE=/usr/local/etc/stellar-agent/project
SUDOERS_FILE=/etc/sudoers.d/stellar-agent
SUDO=/usr/bin/sudo
TTY_PATH=/dev/tty
ROOT_UID=0
SETTLE_SECONDS=3
RESPONSE_SECONDS=5
CLIENT_SECONDS=5
MCP_RELEASE_SECONDS=60
SIGNER_SERVICE=stellar-agent-signer-mainnet
ADMIN_GROUPS="sudo wheel adm"
# The texts with which the wallet account's bus or its Secret Service
# refuses the asking account access.
DENIAL_TEXT='Permission denied|org\.freedesktop\.DBus\.Error\.AccessDenied'
# The texts of an authentication failure on the bus. A failed or
# exhausted authentication can stem from mechanism negotiation, so it
# shows no access denial.
AUTH_ERROR_TEXT='org\.freedesktop\.DBus\.Error\.AuthFailed|Exhausted all available authentication mechanisms|[Aa]uthentication'

SCRIPT_NAME=validate-linux.sh
PLATFORM=linux
DATA_ROOT="$HOME_DIR/.local/share/stellar-agent"
BUS_ARGUMENT="--address=unix:path=$HOME_DIR/run/bus"
CONTROL_ARGUMENT="--control-directory=$HOME_DIR/run/keyring"
SIGNER_PRESENT=no

# shellcheck source-path=SCRIPTDIR source=validation-common.sh
. "$(dirname "${BASH_SOURCE[0]}")/validation-common.sh"

platform_version() {
  local pretty
  pretty=$(grep '^PRETTY_NAME=' /etc/os-release 2>/dev/null) || pretty="PRETTY_NAME unavailable"
  printf '%s; %s' "$(uname -sr)" "$pretty"
}

executable_sha() {
  local sum
  sum=$(sha256sum "$PREFIX/bin/stellar-agent" 2>/dev/null) || sum=unavailable
  printf '%s' "${sum%% *}"
}

owner_mode() {
  stat -c '%u %a' "$1"
}

home_listing() {
  ls -ld "$HOME_DIR"
}

acl_listing() {
  getfacl --absolute-names --omit-header --numeric "$HOME_DIR"
}

acl_inject_command() {
  printf 'setfacl -m u:%s:r-x,m::--- %s' "$(id -u)" "$(quoted "$HOME_DIR")"
}

# setfacl -b also removes the mask entry that -x would leave.
acl_restore_command() {
  printf 'setfacl -b %s' "$(quoted "$HOME_DIR")"
}

# Records whether the two installed names hold one executable: both exist
# as regular files and cmp finds equal bytes. Sets IDENTITY to ok or
# failed.
binary_identity() {
  local canonical="$PREFIX/bin/stellar-agent" alias="$PREFIX/bin/stellar-agent-mcp" output rc=0
  IDENTITY=failed
  note "command: cmp $canonical $alias"
  if [ ! -f "$canonical" ] || [ ! -f "$alias" ]; then
    note "status: failed (an installed name is missing)"
    note "identity: failed"
    return 0
  fi
  output=$(cmp -- "$canonical" "$alias" 2>&1) || rc=$?
  note "exit: $rc"
  note "output:"
  printf '%s\n' "$output" | sed 's/^/  /' >>"$ENTRY"
  if [ "$rc" -eq 0 ]; then
    note "status: ok (equal bytes)"
    IDENTITY=ok
  else
    note "status: failed (the installed names differ or cmp failed)"
  fi
  note "identity: $IDENTITY"
}

# account: a non-admin account with the fixed home, a non-login shell, and
# a locked password, whose state root reads with passwd -S.
observe_account() {
  local record groups home shell group rc=0 result=ok reason=""
  begin account
  note "command: id $ACCOUNT"
  note "id: $(id "$ACCOUNT" 2>&1 || true)"
  groups=$(id -Gn "$ACCOUNT" 2>/dev/null) || groups=""
  note "command: getent passwd $ACCOUNT"
  record=$(getent passwd "$ACCOUNT" 2>&1) || rc=$?
  note "exit: $rc"
  note "passwd entry: $record"
  if [ "$rc" -eq 127 ] || [[ "$record" == *"command not found"* ]]; then
    note "not available: getent is missing"
  fi
  if [ "$rc" -ne 0 ] || [ -z "$groups" ]; then
    assess incomplete "the user database did not answer"
    return 0
  fi
  home=$(printf '%s' "$record" | cut -d: -f6)
  shell=$(printf '%s' "$record" | cut -d: -f7)
  for group in $groups; do
    case " $ADMIN_GROUPS " in
      *" $group "*) result=failed reason="the account belongs to the admin group $group" ;;
    esac
  done
  if [ "$home" != "$HOME_DIR" ]; then
    result=failed reason="the account's home is $home"
  fi
  case "$shell" in
    /usr/sbin/nologin | /sbin/nologin | /usr/bin/false | /bin/false) ;;
    *) result=failed reason="the account's shell is $shell" ;;
  esac
  printf 'As root, in a separate terminal, run:\n  passwd -S %s\n' "$ACCOUNT" >"$TTY_PATH"
  note "root command: passwd -S $ACCOUNT"
  ask "account: enter the second field of the passwd -S line, or type skip:"
  note "password state: $ANSWER (operator-entered)"
  if [ "$result" = failed ]; then
    assess failed "$reason"
    return 0
  fi
  case "$ANSWER" in
    L | LK) assess ok ;;
    skip | "") assess incomplete "the password state was not collected" ;;
    *) assess failed "the password is not locked" ;;
  esac
}

# platform-write: the trace's rotate-audit-key exited 0 and a
# wallet-account keyring daemon with the control-directory argument runs.
observe_platform_write() {
  local daemon
  begin platform-write
  require_provisioned || return 0
  note "step rotate-audit-key: $(step_result rotate-audit-key) (entry provisioning-$PHASE)"
  daemon=$(account_processes "$CONTROL_ARGUMENT")
  note "keyring daemon: ${daemon:-none}"
  if [ "$(step_result rotate-audit-key)" != ok ]; then
    assess failed "rotate-audit-key did not exit 0"
  elif [ -z "$daemon" ]; then
    assess incomplete "no wallet-account keyring daemon runs with the control directory"
  else
    assess ok
  fi
}

# Runs "$@", a read attempt of the operator account on the wallet
# account's keyring, and records its exit code and standard error. With $1
# set to keep, the record also holds its standard output; with discard,
# the output never reaches the record or the terminal, since a read that
# succeeds prints the secret. A nonzero exit is a denial only with the
# denial text in standard error and SIGNER_PRESENT set to yes; a missing
# item, an unreachable bus, an authentication error, or any other error
# leaves the result inconclusive. Sets READ_STATUS.
read_attempt() {
  local keep=$1 errors output rc=0
  shift
  errors=$(mktemp "$RECORD/.step.XXXXXX")
  output=$(mktemp "$RECORD/.step.XXXXXX")
  note "command: $*"
  if [ "$keep" = keep ]; then
    "$@" >"$output" 2>"$errors" || rc=$?
  else
    "$@" >/dev/null 2>"$errors" || rc=$?
  fi
  note "exit: $rc"
  if [ "$rc" -eq 0 ]; then
    READ_STATUS="failed (the read succeeded)"
  elif [ "$rc" -eq 127 ] || grep -q 'command not found' "$errors"; then
    READ_STATUS="not available"
  elif ! grep -qE "$DENIAL_TEXT" "$errors" && grep -qE "$AUTH_ERROR_TEXT" "$errors"; then
    READ_STATUS="inconclusive (authentication error without an access denial)"
  elif ! grep -qE "$DENIAL_TEXT" "$errors"; then
    READ_STATUS="inconclusive (no access-denial text in standard error)"
  elif [ "$SIGNER_PRESENT" != yes ]; then
    READ_STATUS="inconclusive (the signer item is not shown present)"
  else
    READ_STATUS=denied
  fi
  note "status: $READ_STATUS"
  note "standard error:"
  sed 's/^/  /' "$errors" >>"$ENTRY"
  if [ "$keep" = keep ]; then
    note "standard output:"
    sed 's/^/  /' "$output" >>"$ENTRY"
  fi
  rm -f "$errors" "$output"
}

# keyring-denial: the operator account asks the wallet account's session
# bus for the signer item through secret-tool; the wallet account's
# enroll-signer step of this run shows whether the item exists.
observe_keyring_denial() {
  begin keyring-denial
  if [ "$(step_result enroll-signer)" = ok ]; then
    SIGNER_PRESENT=yes
    note "signer item: present (provision profile enroll-signer exited 0 in this run)"
  else
    note "signer item: not shown present (provision profile enroll-signer: $(step_result enroll-signer))"
  fi
  note "run directory: $(ls -ld "$HOME_DIR/run" 2>&1 || true)"
  read_attempt discard env "DBUS_SESSION_BUS_ADDRESS=unix:path=$HOME_DIR/run/bus" \
    secret-tool lookup service "$SIGNER_SERVICE"
  case "$READ_STATUS" in
    denied) assess ok ;;
    failed*) assess failed "the read succeeded" ;;
    *) assess incomplete "$READ_STATUS" ;;
  esac
}

# daemon-reuse: a repeated unlock keeps the session bus and keyring
# daemons, and the service answers afterwards.
observe_daemon_reuse() {
  local bus_before keyring_before bus_after keyring_after unlocked
  begin daemon-reuse
  require_provisioned || return 0
  bus_before=$(account_processes "$BUS_ARGUMENT")
  keyring_before=$(account_processes "$CONTROL_ARGUMENT")
  run_wrapper cli-launch keychain-unlock
  unlocked=$STEP_RC
  bus_after=$(account_processes "$BUS_ARGUMENT")
  keyring_after=$(account_processes "$CONTROL_ARGUMENT")
  note "session bus: before ${bus_before:-none}, after ${bus_after:-none}"
  note "keyring daemon: before ${keyring_before:-none}, after ${keyring_after:-none}"
  run_wrapper cli-launch audit verify
  if [ "$unlocked" -ne 0 ] || [ "$STEP_RC" -ne 0 ]; then
    assess failed "the repeated unlock or audit verify did not exit 0"
  elif [ -n "$bus_before" ] && [ "$bus_before" = "$bus_after" ] && [ -n "$keyring_before" ] &&
    [ "$keyring_before" = "$keyring_after" ]; then
    assess ok
  else
    assess failed "the repeated unlock replaced or lacked a daemon"
  fi
}

parse_options "$@"
install_handlers
observe_account
observe_installed_ownership
begin binary-identity
binary_identity
if [ "$IDENTITY" = ok ]; then assess ok; else assess failed "the installed names are not one executable"; fi
observe_argument_refusal
observe_keychain_unlock
observe_provisioning
observe_keychain_lock
observe_platform_read
observe_platform_write
observe_private_directories
observe_profile_integrity
observe_acl_refusal
observe_ownership_eligibility
observe_process_refusal
observe_mcp_stdio
observe_file_denial
observe_keyring_denial
if [ "$PROVISIONED" = yes ]; then
  ask_approval_id
fi
observe_approval_uid
observe_approval_commit
observe_audit_writer_race
observe_integrated_interfaces
observe_daemon_reuse
finish
