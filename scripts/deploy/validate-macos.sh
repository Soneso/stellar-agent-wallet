#!/bin/bash
# Records the dedicated-account deployment on a macOS host, one provisioning
# phase per invocation.
# Requires Python 3 to parse JSON evidence.
#
# Usage: validate-macos.sh --record <dir> --phase local|signed-origin
#          --rpc-url <url> --providers <file> --policy <file>
#          [--bind <addr> --rp-id <host> --cert <file>]
#
# --bind, --rp-id, and --cert are required in the signed-origin phase and
# refused in the local phase. A missing or refused option exits 64 before
# the record directory exists.
#
# Runs as the operator on a freshly bootstrapped host, also over ssh
# without a desktop session. It reaches the wallet account only through
# "sudo -n -u stellar-agent <wrapper>" and reads no secret itself: the
# wrappers and security prompt on the terminal. Root actions are printed
# for a separate root terminal; the evidence of each is the wrapper's exit
# code and refusal reason afterwards. The record directory must not
# exist; each observation writes one entry file there. The two phases need
# two invocations with a host reset between them.
#
# The observations are those of validation-common.sh for macOS:
# access-lists, designated-requirement, signed-upgrade, dialog-counts, and
# no-desktop-session are the macOS-only ones. A read attempt on the wallet
# account's keyring is denied only on an interaction or authorization
# refusal of security, while the wallet account's own access-list record
# shows the signer item; any other failure is inconclusive. The dialog
# counts are inconclusive when the log shows no readable SecurityAgent
# event record.
#
# Exit codes: 1 when an observation or the binary identity failed, 2 when
# one is incomplete, 0 when every observation is ok, 64 for a usage error.
set -euo pipefail

# Fixed values.
ACCOUNT=stellar-agent
PREFIX=/usr/local/libexec/stellar-agent
HOME_DIR=/Users/stellar-agent
PROJECT_FILE=/usr/local/etc/stellar-agent/project
SUDOERS_FILE=/etc/sudoers.d/stellar-agent
SUDO=/usr/bin/sudo
SECURITY=/usr/bin/security
TTY_PATH=/dev/tty
ROOT_UID=0
SETTLE_SECONDS=3
RESPONSE_SECONDS=5
CLIENT_SECONDS=5
MCP_RELEASE_SECONDS=60
SIGNER_SERVICE=stellar-agent-signer-mainnet
SERVICE_PREFIX=stellar-agent-
# The dialog texts that keychain-measurement.md classes as an application
# request for an item and as a keychain password request.
ITEM_PROMPT='wants to use your confidential information stored in|wants to access key|wants to sign using key|wants to export key'
PASSWORD_PROMPT='wants to use the .*keychain|wants to make changes to the .*keychain'
# An event record of log show --style compact: date, time, type, and the
# SecurityAgent process column with a decimal process id and a hexadecimal
# thread id. The filter banner and the column header match no record.
EVENT_RECORD='^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]+([+-][0-9]{4})? +[A-Za-z]{1,2} +SecurityAgent\[[0-9]+(:[0-9a-f]+)?\] '
# The texts with which security refuses an existing item to the asking
# account: an interaction or an authorization refusal.
DENIAL_TEXT='User interaction is not allowed|[Aa]uthorization was denied|[Nn]ot authorized|errSecInteractionNotAllowed|errSecAuthorizationDenied'

SCRIPT_NAME=validate-macos.sh
PLATFORM=macos
DATA_ROOT="$HOME_DIR/Library/Application Support/Soneso.stellar-agent"
KEYCHAIN="$HOME_DIR/Library/Keychains/login.keychain-db"
SIGNER_PRESENT=no
STARTED=$(date '+%Y-%m-%d %H:%M:%S')

# shellcheck source-path=SCRIPTDIR source=validation-common.sh
. "$(dirname "${BASH_SOURCE[0]}")/validation-common.sh"

platform_version() {
  local version
  version=$(sw_vers -productVersion 2>/dev/null) || version=unavailable
  printf 'macOS %s' "$version"
}

executable_sha() {
  local sum
  sum=$(shasum -a 256 "$PREFIX/bin/stellar-agent" 2>/dev/null) || sum=unavailable
  printf '%s' "${sum%% *}"
}

owner_mode() {
  stat -f '%u %Lp' "$1"
}

home_listing() {
  ls -lde "$HOME_DIR"
}

acl_listing() {
  ls -lde "$HOME_DIR"
}

acl_inject_command() {
  printf 'chmod +a "everyone allow read" %s' "$(quoted "$HOME_DIR")"
}

# Removes only the injected entry, so a deny entry of the user template
# stays in place.
acl_restore_command() {
  printf 'chmod -a "everyone allow read" %s' "$(quoted "$HOME_DIR")"
}

# Prints the records of keychain dump $1 whose service attribute starts
# with the wallet's service prefix.
wallet_items() {
  printf '%s\n' "$1" | awk -v prefix="\"svce\"<blob>=\"$SERVICE_PREFIX" '
    /^keychain: / {
      if (keep) printf "%s", block
      block = ""
      keep = 0
    }
    { block = block $0 "\n" }
    index($0, prefix) { keep = 1 }
    END { if (keep) printf "%s", block }
  '
}

# Runs the wallet account's keychain-access-lists form, which runs
# security dump-keychain -a and prints attributes and access lists only,
# and sets DUMP to its standard output and DUMP_RC to its exit code.
dump_access_lists() {
  local errors
  errors=$(mktemp "$RECORD/.step.XXXXXX")
  note "command: $SUDO -n -u $ACCOUNT $PREFIX/cli-launch keychain-access-lists"
  DUMP_RC=0
  DUMP=$("$SUDO" -n -u "$ACCOUNT" "$PREFIX/cli-launch" keychain-access-lists 2>"$errors" </dev/null) || DUMP_RC=$?
  note "exit: $DUMP_RC"
  note "standard error:"
  sed 's/^/  /' "$errors" >>"$ENTRY"
  rm -f "$errors"
}

# Records whether the wallet account's own access-list record holds the
# signer item, and sets SIGNER_PRESENT to yes when it does.
signer_presence() {
  SIGNER_PRESENT=no
  dump_access_lists
  if [ "$DUMP_RC" -ne 0 ]; then
    note "status: failed (keychain-access-lists exited $DUMP_RC)"
  elif wallet_items "$DUMP" | grep -qF "\"svce\"<blob>=\"$SIGNER_SERVICE\""; then
    SIGNER_PRESENT=yes
    note "status: ok (the dump holds the $SIGNER_SERVICE item)"
  else
    note "status: failed (the dump holds no $SIGNER_SERVICE item)"
  fi
}

# Prints the CDHash that output $1 of codesign -dvvv reports, or nothing
# unless exactly one nonempty CDHash line is present.
single_cdhash() {
  local lines
  lines=$(printf '%s\n' "$1" | grep '^CDHash=' || true)
  if [ -n "$lines" ] && [ "$(printf '%s\n' "$lines" | wc -l | tr -d ' ')" -eq 1 ]; then
    printf '%s\n' "${lines#CDHash=}"
  fi
}

# Records whether the two installed names hold one executable: both exist
# as regular files, cmp finds equal bytes, and codesign -dvvv succeeds for
# each and reports one nonempty CDHash, equal for both. A missing file, a
# failed or unequal cmp, a failed codesign, or a missing or unequal CDHash
# records failed. Sets IDENTITY to ok or failed.
binary_identity() {
  local canonical="$PREFIX/bin/stellar-agent" alias="$PREFIX/bin/stellar-agent-mcp" output rc=0 file
  local hash first=""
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
  if [ "$rc" -ne 0 ]; then
    note "status: failed (the installed names differ or cmp failed)"
    note "identity: failed"
    return 0
  fi
  note "status: ok (equal bytes)"
  for file in "$canonical" "$alias"; do
    note "command: codesign -dvvv $file"
    rc=0
    output=$(codesign -dvvv "$file" 2>&1) || rc=$?
    note "exit: $rc"
    note "output:"
    printf '%s\n' "$output" | sed 's/^/  /' >>"$ENTRY"
    if [ "$rc" -ne 0 ]; then
      note "status: failed (codesign exited $rc)"
      note "identity: failed"
      return 0
    fi
    hash=$(single_cdhash "$output")
    if [ -z "$hash" ]; then
      note "status: failed (no single nonempty CDHash)"
      note "identity: failed"
      return 0
    fi
    note "status: ok (CDHash $hash)"
    if [ -z "$first" ]; then
      first=$hash
    elif [ "$hash" != "$first" ]; then
      note "status: failed (the CDHash values differ)"
      note "identity: failed"
      return 0
    fi
  done
  IDENTITY=ok
  note "identity: ok"
}

# account: a non-admin account with the fixed home, the non-login shell,
# and no AuthenticationAuthority, which bootstrap deletes to disable
# password login.
observe_account() {
  local record groups rc=0 result=ok reason=""
  begin account
  note "command: id $ACCOUNT"
  note "id: $(id "$ACCOUNT" 2>&1 || true)"
  groups=$(id -Gn "$ACCOUNT" 2>/dev/null) || groups=""
  note "command: dscl . -read /Users/$ACCOUNT UserShell NFSHomeDirectory IsHidden"
  record=$(dscl . -read "/Users/$ACCOUNT" UserShell NFSHomeDirectory IsHidden 2>&1) || rc=$?
  note "exit: $rc"
  note "record:"
  printf '%s\n' "$record" | sed 's/^/  /' >>"$ENTRY"
  if [ "$rc" -eq 127 ] || [[ "$record" == *"command not found"* ]]; then
    note "not available: dscl is missing"
  fi
  if [ "$rc" -ne 0 ] || [ -z "$groups" ]; then
    assess incomplete "the user database did not answer"
    return 0
  fi
  case " $groups " in
    *" admin "*) result=failed reason="the account belongs to the admin group" ;;
  esac
  if ! printf '%s\n' "$record" | grep -qxF "NFSHomeDirectory: $HOME_DIR"; then
    result=failed reason="the account has another home"
  fi
  if ! printf '%s\n' "$record" | grep -qxF "UserShell: /usr/bin/false"; then
    result=failed reason="the account has a login shell"
  fi
  note "command: dscl . -read /Users/$ACCOUNT AuthenticationAuthority"
  rc=0
  dscl . -read "/Users/$ACCOUNT" AuthenticationAuthority >/dev/null 2>&1 || rc=$?
  note "exit: $rc (nonzero: no AuthenticationAuthority, password login disabled)"
  if [ "$rc" -eq 0 ]; then
    result=failed reason="the account has an AuthenticationAuthority"
  fi
  if [ "$result" = ok ]; then
    assess ok
  else
    assess failed "$reason"
  fi
}

# platform-write: the trace's rotate-audit-key exited 0 and the wallet
# account's access lists hold a wallet item.
observe_platform_write() {
  local count
  begin platform-write
  require_provisioned || return 0
  note "step rotate-audit-key: $(step_result rotate-audit-key) (entry provisioning-$PHASE)"
  dump_access_lists
  count=$(wallet_items "$DUMP" | grep -c '^keychain: ' || true)
  note "wallet items: $count"
  if [ "$(step_result rotate-audit-key)" != ok ]; then
    assess failed "rotate-audit-key did not exit 0"
  elif [ "$DUMP_RC" -ne 0 ] || [ "$count" -eq 0 ]; then
    assess incomplete "the access lists show no wallet item"
  else
    assess ok
  fi
}

# Runs "$@", a read attempt of the operator account on the wallet
# account's keychain, and records its exit code and standard error. With
# $1 set to keep, the record also holds its standard output; with discard,
# the output never reaches the record or the terminal. A nonzero exit is a
# denial only with the denial text in standard error and SIGNER_PRESENT
# set to yes; a missing item or keychain, or any other error, leaves the
# result inconclusive. Sets READ_STATUS.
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

# keyring-denial: the wallet account's access-list record shows first
# whether the signer item exists. The operator account then asks the
# wallet account's keychain for it without -g or -w, so even a read that
# succeeds prints attributes only.
observe_keyring_denial() {
  begin keyring-denial
  signer_presence
  read_attempt keep "$SECURITY" find-generic-password -s "$SIGNER_SERVICE" "$KEYCHAIN"
  case "$READ_STATUS" in
    denied) assess ok ;;
    failed*) assess failed "the read succeeded" ;;
    *) assess incomplete "$READ_STATUS" ;;
  esac
}

# access-lists: the access lists of the wallet's keychain items, read
# through the wallet account's keychain-access-lists form; the record
# keeps only the wallet's items.
observe_access_lists() {
  local items count
  begin access-lists
  require_provisioned || return 0
  dump_access_lists
  items=$(wallet_items "$DUMP")
  count=$(printf '%s' "$items" | grep -c '^keychain: ' || true)
  note "wallet items:"
  printf '%s\n' "$items" | sed 's/^/  /' >>"$ENTRY"
  if [ "$DUMP_RC" -ne 0 ]; then
    note "status: failed (keychain-access-lists exited $DUMP_RC)"
    assess failed "keychain-access-lists did not exit 0"
  elif [ "$count" -eq 0 ]; then
    note "status: failed (the dump holds no wallet item)"
    assess failed "the dump holds no wallet item"
  else
    note "status: ok ($count wallet items)"
    assess ok
  fi
}

# designated-requirement: codesign -d -r- succeeds for both installed
# names and reports a designated requirement, with equal text. An ad hoc
# signature has its requirement on a line that starts with "# ".
observe_designated_requirement() {
  local file output rc first="" result=ok
  begin designated-requirement
  for file in "$PREFIX/bin/stellar-agent" "$PREFIX/bin/stellar-agent-mcp"; do
    rc=0
    output=$(codesign -d -r- "$file" 2>&1) || rc=$?
    note "command: codesign -d -r- $file"
    note "exit: $rc"
    output=$(printf '%s\n' "$output" | grep -v '^Executable=' || true)
    note "requirement: $output"
    if [ "$rc" -ne 0 ]; then
      result=failed
    elif ! grep -qE '^(# )?designated =>' <<<"$output"; then
      result=missing
    elif [ -z "$first" ]; then
      first=$output
    elif [ "$output" != "$first" ]; then
      result=failed
    fi
  done
  case "$result" in
    ok) assess ok ;;
    missing) assess failed "codesign reported no designated requirement" ;;
    failed) assess failed "codesign failed or the two requirements differ" ;;
  esac
}

# signed-upgrade: a guided bootstrap rerun with newly signed binaries
# changes the installed executable, keeps one executable under both names,
# and keeps the keychain usable. Both SHA-256 measurements must be valid.
observe_signed_upgrade() {
  local before after pair upgraded
  begin signed-upgrade
  require_provisioned || return 0
  before=$(executable_sha)
  note "executable sha256 before: $before"
  ask "signed-upgrade: rerun bootstrap.sh as root with the newly signed binaries, then press Enter, or type skip:"
  if [ "$ANSWER" = skip ]; then
    assess incomplete "not collected"
    return 0
  fi
  after=$(executable_sha)
  note "executable sha256 after: $after"
  pair=$IDENTITY
  binary_identity
  upgraded=$IDENTITY
  IDENTITY=$pair
  run_wrapper cli-launch audit verify
  if [[ ! "$before" =~ ^[0-9a-fA-F]{64}$ ]] || [[ ! "$after" =~ ^[0-9a-fA-F]{64}$ ]]; then
    assess incomplete "an executable SHA-256 measurement is unavailable or invalid"
  elif [ "$before" = "$after" ]; then
    assess failed "the installed executable did not change"
  elif [ "$upgraded" = ok ] && step_is 0; then
    assess ok
  else
    assess failed "the upgraded names are not one executable, or audit verify did not exit 0"
  fi
}

# dialog-counts: the keychain dialogs of the window from the start of the
# script to now. Each SecurityAgent event record matches an item-access
# dialog text, a password dialog text, or neither. The record keeps the
# matched records. No item-access prompt is ok only when the window shows
# readable SecurityAgent event records and none of them is redacted.
# Output without an event record, such as an empty one or the filter
# banner and column header alone, is inconclusive, and so is a redacted
# record.
observe_dialog_counts() {
  local output events ended rc=0 lines readable redacted items passwords others
  begin dialog-counts
  ended=$(date '+%Y-%m-%d %H:%M:%S')
  output=$(mktemp "$RECORD/.step.XXXXXX")
  events=$(mktemp "$RECORD/.step.XXXXXX")
  note "window: $STARTED to $ended"
  note "command: log show --style compact --start '$STARTED' --end '$ended' --predicate 'process == \"SecurityAgent\"'"
  log show --style compact --start "$STARTED" --end "$ended" --predicate 'process == "SecurityAgent"' \
    >"$output" 2>&1 || rc=$?
  note "exit: $rc"
  if [ "$rc" -ne 0 ]; then
    note "output:"
    sed 's/^/  /' "$output" >>"$ENTRY"
    rm -f "$output" "$events"
    assess incomplete "log show exited $rc"
    return 0
  fi
  lines=$(wc -l <"$output" | tr -d ' ')
  grep -E "$EVENT_RECORD" "$output" >"$events" || true
  readable=$(grep -vcF '<private>' "$events" || true)
  redacted=$(grep -cF '<private>' "$events" || true)
  items=$(grep -cE "$ITEM_PROMPT" "$events" || true)
  passwords=$(grep -vE "$ITEM_PROMPT" "$events" | grep -cE "$PASSWORD_PROMPT" || true)
  others=$(grep -vE "$ITEM_PROMPT" "$events" | grep -vcE "$PASSWORD_PROMPT" || true)
  note "output lines: $lines"
  note "readable SecurityAgent lines: $readable"
  note "redacted SecurityAgent lines: $redacted"
  note "item-access prompts: $items"
  note "password prompts: $passwords"
  note "other SecurityAgent lines: $others"
  note "prompt lines:"
  grep -E "$ITEM_PROMPT|$PASSWORD_PROMPT" "$events" | sed 's/^/  /' >>"$ENTRY" || true
  rm -f "$output" "$events"
  if [ "$items" -gt 0 ]; then
    note "status: failed (item-access prompts appeared)"
    assess failed "item-access prompts appeared"
  elif [ "$readable" -eq 0 ]; then
    note "status: inconclusive (no dialog lines observed)"
    assess incomplete "no dialog lines observed"
  elif [ "$redacted" -gt 0 ]; then
    note "status: inconclusive (redacted dialog lines observed)"
    assess incomplete "redacted dialog lines observed"
  else
    note "status: ok (no item-access prompt)"
    assess ok
  fi
}

# no-desktop-session: the wallet account has no GUI login session, so
# launchctl print gui/<uid> fails.
observe_no_desktop_session() {
  local uid rc=0
  begin no-desktop-session
  uid=$(id -u "$ACCOUNT" 2>/dev/null) || uid=""
  note "command: launchctl print gui/${uid:-unknown}"
  launchctl print "gui/$uid" >/dev/null 2>&1 || rc=$?
  note "exit: $rc"
  note "who: $(who 2>&1 | tr '\n' ';' || true)"
  if [ -z "$uid" ]; then
    assess incomplete "the wallet account's UID is unavailable"
  elif [ "$rc" -eq 0 ]; then
    assess failed "the wallet account has a GUI session"
  else
    assess ok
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
observe_access_lists
observe_designated_requirement
observe_signed_upgrade
observe_dialog_counts
observe_no_desktop_session
finish
