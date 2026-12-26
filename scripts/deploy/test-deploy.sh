#!/usr/bin/env bash
# Offline test of the deployment scripts in scripts/deploy/.
#
# Renders the wrapper and sudoers templates through a copy of bootstrap.sh
# whose fixed values point into a temporary root, once for macOS and once
# for Linux. Logging stubs stand in for every native and system command: the
# two wallet binaries, env, security, dbus-daemon, gnome-keyring-daemon,
# setsid, sudo, and the user database tools. The rendering of the host
# platform meets the real stat and pgrep, and on Linux the real getfacl;
# the other rendering gets a stat stub and the real pgrep, and the Linux
# rendering on a macOS host a getfacl stub. The macOS rendering reads ls
# through a stub on both hosts: it lists the access control entries a case
# marks and otherwise runs the real ls of a macOS host. Nothing runs as
# root, calls sudo, or reaches the network, and the real security,
# dbus-daemon, and gnome-keyring-daemon never run.
#
# Each case asserts exit codes, the refusal line, the stub calls, and the
# files. A prompt runs on a terminal fixture: a pseudo-terminal whose input
# queue holds the typed lines, or, in its scripted mode, that types each
# reply only after its prompt appears. So a prompted value never rests in a
# file, and the case reads back what the wrappers wrote to the terminal. A
# perl or mv stub can put a directory at a rename destination after the
# installs check it.
#
# Usage: test-deploy.sh [--case <name>]
# Prints "deploy test: N of N passed" and exits 0, or lists each failed case
# with its output and exits 1. Needs bash 3.2 or later, python3, and perl
# with its Digest::SHA module, and on a Linux host getfacl and setfacl.
# The env and wallet binary stubs start in perl, which hands on the
# environment exactly as it arrived; python adds variables of its own.
set -euo pipefail
# The cases compare standard error exactly, and perl writes a warning there
# when the locale of the calling shell does not exist on the host. The C
# locale always exists, and it gives sort one order on every host.
export LC_ALL=C

DEPLOY=$(cd "$(dirname "$0")" && pwd -P)
tmp_root=${TMPDIR:-/tmp}
WORK=$(mktemp -d "${tmp_root%/}/test-deploy.XXXXXX")
WORK=$(cd "$WORK" && pwd -P)

# Stops the stub daemons a case left running, then removes the test root.
cleanup() {
  local pid_file pid
  for pid_file in "$WORK"/*/home/run/*.pid; do
    if [ -f "$pid_file" ]; then
      pid=$(cat "$pid_file" 2>/dev/null || true)
      case "$pid" in
        '' | *[!0-9]*) ;;
        *) kill "$pid" 2>/dev/null || true ;;
      esac
    fi
  done
  rm -rf "$WORK"
}
trap cleanup EXIT

case "$(uname -s)" in
  Darwin) HOST_PLATFORM=macos OTHER_PLATFORM=linux ;;
  Linux) HOST_PLATFORM=linux OTHER_PLATFORM=macos ;;
  *)
    echo "test-deploy.sh runs on macOS or Linux" >&2
    exit 1
    ;;
esac
PLATFORMS="macos linux"
if ! PYTHON=$(python3 -c 'import sys; print(sys.executable)' 2>/dev/null); then
  echo "test-deploy.sh needs python3" >&2
  exit 1
fi
PERL=$(command -v perl || true)
case "$PERL" in
  /*) ;;
  *)
    echo "test-deploy.sh needs perl" >&2
    exit 1
    ;;
esac
if ! "$PERL" -MDigest::SHA -e 1 2>/dev/null; then
  echo "test-deploy.sh needs perl's Digest::SHA module" >&2
  exit 1
fi
HOST_GETFACL=""
if [ "$HOST_PLATFORM" = linux ]; then
  HOST_GETFACL=$(command -v getfacl || true)
  case "$HOST_GETFACL" in
    /*) ;;
    *)
      echo "test-deploy.sh needs getfacl on a Linux host; install the acl package" >&2
      exit 1
      ;;
  esac
  if ! command -v setfacl >/dev/null; then
    echo "test-deploy.sh needs setfacl on a Linux host; install the acl package" >&2
    exit 1
  fi
fi
case "$WORK$PYTHON$PERL$HOST_GETFACL" in
  *"'"* | *\\*)
    echo "test-deploy.sh needs a test root, python, perl, and getfacl path without quotes or backslashes" >&2
    exit 1
    ;;
esac
ACCOUNT=$(id -un)
ACCOUNT_UID=$(id -u)
ACCOUNT_GID=$(id -g)
OPERATOR=deploy-operator
PROJECT=deploy-test-project
FOREIGN_UID=4242
# The marker the secret cases prompt with; no file may hold it except the
# remote key PEM.
MARKER="S-MARKER-$$-${RANDOM}${RANDOM}"
PREFIX_LINE="stellar-agent-wrapper: refused: "
STATE_LINE="the mainnet state is unreadable; run cli-launch profile enable-mainnet --state"
ENABLED_LINE="mainnet is enabled, and this form runs only before enablement"
FORM_LINE="the form is not one of the listed forms"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Sets the paths of platform $1.
use() {
  P=$1
  BASE="$WORK/$P"
  HOME_DIR="$BASE/home"
  case "$P" in
    macos) DATA_ROOT="$HOME_DIR/Library/Application Support/Soneso.stellar-agent" ;;
    linux) DATA_ROOT="$HOME_DIR/.local/share/stellar-agent" ;;
  esac
  PREFIX="$BASE/prefix"
  STATE="$BASE/state"
  STUBS="$BASE/stubs"
  BSTUBS="$BASE/bstubs"
  TTY="$BASE/tty"
  RUN_DIR="$HOME_DIR/run"
  PROFILE_FILE="$DATA_ROOT/profiles/mainnet.toml"
  POLICY_FILE="$DATA_ROOT/policies/mainnet.toml"
  KEYCHAIN="$HOME_DIR/Library/Keychains/login.keychain-db"
}

# Replaces the one line of file $1 that equals $2 with $3.
replace_line() {
  local file=$1 old=$2 new=$3
  if [ "$(grep -cxF -- "$old" "$file")" -ne 1 ]; then
    fail "$file holds no single line '$old'"
  fi
  awk -v old="$old" -v new="$new" '$0 == old { print new; next } { print }' "$file" >"$file.new"
  mv "$file.new" "$file"
}

# Writes the header of a bash stub $1 named $2: the values it needs and the
# log function, which writes one tab-separated line per call.
stub_header() {
  {
    printf '#!/bin/bash -p\n'
    printf 'STATE=%q\nNAME=%q\nPYTHON=%q\nACCOUNT=%q\nACCOUNT_UID=%q\nHOST_PLATFORM=%q\n' \
      "$STATE" "$2" "$PYTHON" "$ACCOUNT" "$ACCOUNT_UID" "$HOST_PLATFORM"
    cat <<'STUB'
log() {
  local word
  {
    printf '%s' "$NAME"
    for word in "$@"; do
      printf '\t%s' "$word"
    done
    printf '\n'
  } >>"$STATE/system.log"
}
# Prints the configured value of key $1, or $2.
conf() {
  local line
  if [ -f "$STATE/native.conf" ]; then
    while IFS= read -r line; do
      if [ "${line%%=*}" = "$1" ]; then
        printf '%s\n' "${line#*=}"
        return 0
      fi
    done <"$STATE/native.conf"
  fi
  printf '%s\n' "$2"
}
# Logs the SHA-256 of one line read from standard input.
log_stdin_line() {
  local line=""
  IFS= read -r line || true
  printf '%s\tstdin\t%s\n' "$NAME" "$(printf '%s' "$line" | "$PYTHON" -I -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')" >>"$STATE/system.log"
}
STUB
  } >"$1"
}

# Writes the body that the wallet binary stubs run, once per test root.
write_native_body() {
  cat >"$WORK/native-stub.py" <<'STUB'
"""Logging stand-in for a wallet binary in the deployment test.

The perl front of each stub passes the binary path and the environment it
received, hex encoded, because python adds variables to its own.
"""
import hashlib
import json
import os
import pathlib
import sys

BINARY = pathlib.Path(sys.argv[1])
NAME = BINARY.name
STATE = BINARY.resolve().parents[2] / "state"
SECRET = "STELLAR_AGENT_PROVISION_" + "SECRET"


def digest(value):
    return {"sha256": hashlib.sha256(value.encode()).hexdigest(), "length": len(value)}


received = {}
for pair in filter(None, os.environ.get("DEPLOY_STUB_ENVIRONMENT", "").split(",")):
    key, _, value = pair.partition(":")
    received[bytes.fromhex(key).decode()] = bytes.fromhex(value).decode()
conf = {}
for line in (STATE / "native.conf").read_text().splitlines():
    key, _, value = line.partition("=")
    conf[key] = value
argv = sys.argv[2:]
record = {
    "bin": NAME,
    "argv": argv,
    "pid": os.getpid(),
    "env": {key: digest(value) if key == SECRET else value for key, value in received.items()},
}
rc = int(conf.get("default", "0"))
stderr = ""
# A diagnostic that names a caller token, written on both streams.
noise = conf.get("noise", "")
if noise and NAME != "stellar-agent-mcp":
    sys.stdout.write(noise + "\n")
    sys.stderr.write(noise + "\n")
    sys.stdout.flush()
    sys.stderr.flush()
if NAME == "stellar-agent-mcp":
    data = sys.stdin.read()
    record["stdin"] = data
    sys.stdout.write(data)
elif argv[:2] == ["profile", "enable-mainnet"] and "--state" in argv:
    rc = int(conf.get("state", "3"))
elif argv[:2] == ["profile", "policy-check"]:
    record["stdin"] = sys.stdin.read()
    rc = int(conf.get("origin" if "--origin" in argv else "check", "0"))
elif argv[:2] == ["profile", "apply-fragment"]:
    record["stdin"] = sys.stdin.read()
    rc = int(conf.get("fragment", "0"))
    stderr = conf.get("fragment_stderr", "credential-roles:").replace("\\n", "\n")
elif argv[:2] == ["profile", "enroll-rpc-credential"]:
    record["stdin"] = digest(sys.stdin.read().rstrip("\n"))
with open(STATE / "calls.jsonl", "a") as log:
    log.write(json.dumps(record) + "\n")
if stderr:
    sys.stderr.write(stderr + "\n")
sys.exit(rc)
STUB
}

# Writes the stub of a wallet binary to $1: a perl front that runs the
# shared python body under the same process ID. $2 is an extra literal line
# for the binary checks of bootstrap.sh.
write_native_stub() {
  {
    printf '#!%s\n' "$PERL"
    printf '# %s\n' "${2:-STELLAR_AGENT_BUILD_MAINNET_WRITE=on}"
    printf "my @run = ('%s', '-I', '%s');\n" "$PYTHON" "$WORK/native-stub.py"
    cat <<'STUB'
$ENV{DEPLOY_STUB_ENVIRONMENT} = join(",", map { unpack("H*", $_) . ":" . unpack("H*", $ENV{$_}) } sort keys %ENV);
exec { $run[0] } @run, $0, @ARGV or die "exec failed: $!";
STUB
  } >"$1"
  chmod 755 "$1"
}

# Writes the stubs of platform $P.
write_stubs() {
  local tool
  mkdir -p "$STUBS" "$BSTUBS" "$STATE" "$BASE/src"
  # env logs its arguments and runs the real env with the environment it
  # received.
  {
    printf '#!%s\n' "$PERL"
    printf "my \$log_file = '%s';\n" "$STATE/system.log"
    cat <<'STUB'
open(my $log, ">>", $log_file) or die "cannot open the log: $!";
print $log join("\t", "env", @ARGV), "\n";
close($log);
exec { "/usr/bin/env" } "/usr/bin/env", @ARGV or die "exec failed: $!";
STUB
  } >"$STUBS/env"
  stub_header "$STUBS/setsid" setsid
  echo 'log "$@"; exec "$@"' >>"$STUBS/setsid"
  stub_header "$STUBS/security" security
  cat >>"$STUBS/security" <<'STUB'
log "$@"
case "${1-}" in
  create-keychain) log_stdin_line; : >"${2-}" ;;
  unlock-keychain) log_stdin_line ;;
esac
noise=$(conf noise "")
if [ -n "$noise" ]; then
  printf '%s\n' "$noise"
  printf '%s\n' "$noise" >&2
fi
exit "$(conf "security_${1-}" 0)"
STUB
  stub_header "$STUBS/dbus-daemon" dbus-daemon
  cat >>"$STUBS/dbus-daemon" <<'STUB'
log "$@"
socket=""
for word in "$@"; do
  case "$word" in
    --address=unix:path=*) socket=${word#--address=unix:path=} ;;
  esac
done
[ "$(conf dbus_start 0)" = 0 ] || exit 1
: >"$socket"
trap 'exit 0' TERM
while :; do sleep 1; done
STUB
  stub_header "$STUBS/gnome-keyring-daemon" gnome-keyring-daemon
  cat >>"$STUBS/gnome-keyring-daemon" <<'STUB'
log "$@"
log_stdin_line
control=""
foreground=0
for word in "$@"; do
  case "$word" in
    --control-directory=*) control=${word#--control-directory=} ;;
    --foreground) foreground=1 ;;
  esac
done
[ "$foreground" = 1 ] || exit "$(conf keyring_unlock 0)"
: >"$control/control"
trap 'exit 0' TERM
while :; do sleep 1; done
STUB
  if [ "$P" = "$OTHER_PLATFORM" ]; then
    # The other rendering's stat and ls read the host's real tools and
    # apply the owner overrides and ACL marks of the case.
    stub_header "$STUBS/stat" stat
    cat >>"$STUBS/stat" <<'STUB'
log "$@"
for path in "$@"; do :; done
if [ "$HOST_PLATFORM" = macos ]; then
  facts=$(/usr/bin/stat -f '%u %Lp' "$path") || exit 1
else
  facts=$(/usr/bin/stat -c '%u %a' "$path") || exit 1
fi
owner=$(awk -F '\t' -v path="$path" '$2 == path { print $1 }' "$STATE/owners")
if [ -n "$owner" ]; then
  facts="$owner ${facts#* }"
fi
printf '%s\n' "$facts"
STUB
  fi
  : >"$STATE/acl"
  if [ "$P" = macos ]; then
    # The macOS rendering's ls lists the access control form that the
    # case marks for a path in the acl state file, one "<form><tab><path>"
    # line: deny, one deny entry; allow, an allow entry after a deny entry;
    # inherited, an inherited allow entry; unreadable, a + mark without an
    # entry line; plain, an entry line without the + mark; garbled, an
    # entry line outside the grammar; empty, no output; fail, the listing
    # and exit 1. "."
    # is the current directory. A marked form keeps only the type and the
    # nine permission characters of the real listing, the first ten, so a
    # marker that the host's ls appends for the path (@, +, or .) does not
    # change the form. An unmarked path meets the real ls
    # on a macOS host and a listing without entries on a Linux host, whose
    # ls has no -e. Bootstrap reads it from its own stub directory.
    stub_header "$STUBS/ls" ls
    cat >>"$STUBS/ls" <<'STUB'
log "$@"
for path in "$@"; do :; done
[ "$path" != . ] || path=$(pwd -P)
form=$(awk -F '\t' -v path="$path" '$2 == path { print $1; exit }' "$STATE/acl")
if [ -z "$form" ] && [ "$HOST_PLATFORM" = macos ]; then
  exec /bin/ls "$@"
fi
listing=$(/bin/ls -ld "$path") || exit 1
mode=${listing:0:10}
rest=${listing#* }
case "$form" in
  '') printf '%s\n' "$listing" ;;
  deny) printf '%s+ %s\n 0: group:everyone deny delete\n' "$mode" "$rest" ;;
  allow) printf '%s+ %s\n 0: group:everyone deny delete\n 1: group:staff allow read\n' "$mode" "$rest" ;;
  xattr) printf '%s@ %s\n' "$mode" "$rest" ;;
  deny-xattr) printf '%s@ %s\n 0: group:everyone deny delete\n' "$mode" "$rest" ;;
  allow-xattr) printf '%s@ %s\n 0: group:everyone allow read\n' "$mode" "$rest" ;;
  garbled-xattr) printf '%s@ %s\n unreadable entry\n' "$mode" "$rest" ;;
  fail-xattr) printf '%s@ %s\n 0: group:everyone deny delete\n' "$mode" "$rest"; exit 1 ;;
  inherited) printf '%s+ %s\n 0: user:other inherited allow read,file_inherit\n' "$mode" "$rest" ;;
  unreadable) printf '%s+ %s\n' "$mode" "$rest" ;;
  plain) printf '%s %s\n 0: group:everyone deny delete\n' "$mode" "$rest" ;;
  garbled) printf '%s+ %s\n 0: group:everyone permits delete\n' "$mode" "$rest" ;;
  empty) exit 0 ;;
  fail)
    printf '%s\n' "$listing"
    exit 1
    ;;
esac
STUB
    cp "$STUBS/ls" "$BSTUBS/ls"
  fi
  if [ "$P" = linux ] && [ "$HOST_PLATFORM" = macos ]; then
    # The Linux rendering's getfacl on a macOS host: the base entries of a
    # file or directory, with the form the acl state file marks: access, a
    # masked named user; group, a masked named group; mask, a mask alone;
    # default, default entries; malformed, one line outside the grammar;
    # empty, no output; fail, exit 1.
    stub_header "$STUBS/getfacl" getfacl
    cat >>"$STUBS/getfacl" <<'STUB'
log "$@"
for path in "$@"; do :; done
[ "$path" != . ] || path=$(pwd -P)
[ -e "$path" ] || exit 1
form=$(awk -F '\t' -v path="$path" '$2 == path { print $1; exit }' "$STATE/acl")
case "$form" in
  fail) exit 1 ;;
  empty) exit 0 ;;
esac
base=rw-
[ ! -d "$path" ] || base=rwx
printf 'user::%s\n' "$base"
case "$form" in
  access) printf 'user:4242:r-x\t#effective:---\n' ;;
  malformed) printf 'user:4242:read\n' ;;
esac
printf 'group::---\n'
case "$form" in
  group) printf 'group:4242:r-x\t#effective:---\nmask::---\n' ;;
  access | mask) printf 'mask::---\n' ;;
esac
printf 'other::---\n'
if [ "$form" = default ]; then
  printf 'default:user::rwx\ndefault:group::---\ndefault:other::---\n'
fi
printf '\n'
STUB
  fi
  # perl and mv of the installs run the real tool. With the rename hook of
  # the case present, they first move a file at the rename destination
  # aside and put a directory there. That is the race between the
  # directory check and the rename, whichever tool renames. A perl program
  # that does not rename, such as the bootstrap lock, leaves the hook armed.
  for tool in perl mv; do
    {
      printf '#!/bin/bash\nHOOK=%q\nTOOL=%q\nMV=%q\n' "$STATE/rename_hook" "$(command -v "$tool")" "$(command -v mv)"
      cat <<'STUB'
if [ -f "$HOOK" ] && { [ "${TOOL##*/}" != perl ] || [[ "${2-}" == *rename* ]]; }; then
  "$MV" "$HOOK" "$HOOK.used"
  for destination in "$@"; do :; done
  if [ -e "$destination" ]; then
    "$MV" "$destination" "$destination.raced"
  fi
  /bin/mkdir "$destination"
fi
exec "$TOOL" "$@"
STUB
    } >"$STUBS/$tool"
    cp "$STUBS/$tool" "$BSTUBS/$tool"
  done
  # The user database and root tools of bootstrap.sh.
  stub_header "$BSTUBS/id" id
  cat >>"$BSTUBS/id" <<'STUB'
log "$@"
exists() { [ "$(cat "$STATE/account_exists")" = yes ]; }
# The lookup named by the conf's id_fails fails after it prints id_output.
# The first -u lookup only finds the account, so the second one fails.
if [ "$*" = "$(conf id_fails "") $ACCOUNT" ] &&
  { [ "$1" != -u ] || [ "$(grep -cxF "$(printf 'id\t-u\t%s' "$ACCOUNT")" "$STATE/system.log")" -gt 1 ]; }; then
  conf id_output ""
  echo "id: the user database does not answer" >&2
  exit 1
fi
case "$*" in
  -u) cat "$STATE/root_uid" ;;
  "-u $ACCOUNT") exists && echo "$ACCOUNT_UID" ;;
  "-u deploy-operator") echo 4243 ;;
  "-Gn $ACCOUNT") exists && cat "$STATE/account_groups" ;;
  *) exit 1 ;;
esac
STUB
  stub_header "$BSTUBS/sysadminctl" sysadminctl
  # shellcheck disable=SC2016 # The stub body expands when the stub runs.
  echo 'log "$@"; echo yes >"$STATE/account_exists"' >>"$BSTUBS/sysadminctl"
  stub_header "$BSTUBS/useradd" useradd
  # shellcheck disable=SC2016 # The stub body expands when the stub runs.
  echo 'log "$@"; echo yes >"$STATE/account_exists"' >>"$BSTUBS/useradd"
  stub_header "$BSTUBS/usermod" usermod
  echo 'log "$@"' >>"$BSTUBS/usermod"
  stub_header "$BSTUBS/chown" chown
  echo 'log "$@"' >>"$BSTUBS/chown"
  stub_header "$BSTUBS/visudo" visudo
  # shellcheck disable=SC2016 # The stub body expands when the stub runs.
  echo 'log "$@"; exit "$(conf visudo 0)"' >>"$BSTUBS/visudo"
  stub_header "$BSTUBS/dscl" dscl
  cat >>"$BSTUBS/dscl" <<'STUB'
log "$@"
case "${2-} ${4-}" in
  "-read NFSHomeDirectory") printf 'NFSHomeDirectory: %s\n' "$(cat "$STATE/account_home")" ;;
  "-read AuthenticationAuthority") [ -f "$STATE/authentication_authority" ] ;;
  "-delete AuthenticationAuthority") rm -f "$STATE/authentication_authority" ;;
esac
STUB
  stub_header "$BSTUBS/getent" getent
  cat >>"$BSTUBS/getent" <<'STUB'
log "$@"
[ "$(cat "$STATE/account_exists")" = yes ] || exit 2
printf '%s:x:%s:%s::%s:/usr/sbin/nologin\n' "$ACCOUNT" "$ACCOUNT_UID" "$ACCOUNT_UID" "$(cat "$STATE/account_home")"
STUB
  chmod 755 "$STUBS"/* "$BSTUBS"/*
  write_native_stub "$BASE/src/stellar-agent"
  write_native_stub "$BASE/src/stellar-agent-mcp"
}

# Prints the getfacl path that the bootstrap copy of platform $P renders:
# the host's real tool for the Linux rendering on a Linux host, the stub on
# a macOS host, and the unused fixed value for the macOS rendering.
rendered_getfacl() {
  case "$P/$HOST_PLATFORM" in
    linux/linux) printf '%s' "$HOST_GETFACL" ;;
    linux/macos) printf '%s' "$STUBS/getfacl" ;;
    *) printf '%s' /usr/bin/getfacl ;;
  esac
}

# Copies the templates and writes the bootstrap copy of platform $P, whose
# fixed values point into its root.
write_bootstrap() {
  local file system
  mkdir -p "$BASE/deploy"
  for file in mcp-launch cli-launch provision sudoers bootstrap.sh acl-check.sh; do
    cp "$DEPLOY/$file" "$BASE/deploy/$file"
  done
  file="$BASE/deploy/bootstrap.sh"
  system=Darwin
  [ "$P" = macos ] || system=Linux
  replace_line "$file" "ACCOUNT=stellar-agent" "ACCOUNT='$ACCOUNT'"
  replace_line "$file" "PREFIX=/usr/local/libexec/stellar-agent" "PREFIX='$PREFIX'"
  replace_line "$file" "PROJECT_FILE=/usr/local/etc/stellar-agent/project" "PROJECT_FILE='$BASE/etc/project'"
  replace_line "$file" "SUDOERS_FILE=/etc/sudoers.d/stellar-agent" "SUDOERS_FILE='$BASE/sudoers.d/stellar-agent'"
  replace_line "$file" "MACOS_HOME=/Users/stellar-agent" "MACOS_HOME='$HOME_DIR'"
  replace_line "$file" "LINUX_HOME=/var/lib/stellar-agent" "LINUX_HOME='$HOME_DIR'"
  replace_line "$file" "WRAPPER_PATH=/usr/bin:/bin" "WRAPPER_PATH='$STUBS:/usr/bin:/bin'"
  replace_line "$file" "TTY_PATH=/dev/tty" "TTY_PATH='$TTY'"
  replace_line "$file" "SECURITY_TOOL=/usr/bin/security" "SECURITY_TOOL='$STUBS/security'"
  replace_line "$file" "DBUS_DAEMON_TOOL=/usr/bin/dbus-daemon" "DBUS_DAEMON_TOOL='$STUBS/dbus-daemon'"
  replace_line "$file" "GNOME_KEYRING_DAEMON_TOOL=/usr/bin/gnome-keyring-daemon" \
    "GNOME_KEYRING_DAEMON_TOOL='$STUBS/gnome-keyring-daemon'"
  replace_line "$file" "ENV_TOOL=/usr/bin/env" "ENV_TOOL='$STUBS/env'"
  replace_line "$file" "GETFACL_TOOL=/usr/bin/getfacl" "GETFACL_TOOL='$(rendered_getfacl)'"
  replace_line "$file" "PATH=/usr/sbin:/usr/bin:/sbin:/bin" "PATH='$BSTUBS:/usr/sbin:/usr/bin:/sbin:/bin'"
  # shellcheck disable=SC2016 # The old line is the literal text of bootstrap.sh.
  replace_line "$file" 'HOST_SYSTEM=$(uname -s)' "HOST_SYSTEM=$system"
  chmod 755 "$file"
}

# Resets the user database state of platform $P to an absent account.
reset_account() {
  echo 0 >"$STATE/root_uid"
  echo no >"$STATE/account_exists"
  echo "$HOME_DIR" >"$STATE/account_home"
  if [ "$P" = macos ]; then
    echo "staff everyone" >"$STATE/account_groups"
    echo ShadowHash >"$STATE/authentication_authority"
  else
    echo "$ACCOUNT" >"$STATE/account_groups"
  fi
}

# Runs the bootstrap copy of platform $P with arguments $@, logging into
# BOOT_OUT and BOOT_ERR. Sets BOOT_RC.
run_bootstrap() {
  BOOT_RC=0
  "$BASE/deploy/bootstrap.sh" "$@" </dev/null >"$WORK/boot.out" 2>"$WORK/boot.err" || BOOT_RC=$?
  BOOT_OUT=$(cat "$WORK/boot.out")
  BOOT_ERR=$(cat "$WORK/boot.err")
}

# The arguments of a regular bootstrap run of platform $P.
bootstrap_args() {
  BOOT_ARGS=(--operator "$OPERATOR" --project "$PROJECT" --cli "$BASE/src/stellar-agent")
}

# Sets up platform $1 through a first bootstrap run.
install_platform() {
  use "$1"
  mkdir -p "$BASE/etc" "$BASE/sudoers.d"
  write_stubs
  write_bootstrap
  : >"$STATE/system.log"
  : >"$STATE/native.conf"
  reset_account
  bootstrap_args
  run_bootstrap "${BOOT_ARGS[@]}"
  if [ "$BOOT_RC" -ne 0 ]; then
    echo "$BOOT_OUT" >&2
    echo "$BOOT_ERR" >&2
    fail "the $P bootstrap exited $BOOT_RC"
  fi
}

# Kills the stub daemon in PID file $1 and waits for it to end.
kill_daemon() {
  local pid tries=0
  [ -f "$1" ] || return 0
  pid=$(cat "$1")
  rm -f "$1"
  case "$pid" in
    '' | *[!0-9]*) return 0 ;;
  esac
  kill "$pid" 2>/dev/null || return 0
  while kill -0 "$pid" 2>/dev/null; do
    tries=$((tries + 1))
    [ "$tries" -le 50 ] || fail "the stub daemon $pid did not stop"
    sleep 0.1
  done
}

# Returns platform $1 to the installed state with a 0600 profile, default
# native answers, empty logs, and an empty terminal.
reset_platform() {
  use "$1"
  kill_daemon "$RUN_DIR/keyring.pid"
  kill_daemon "$RUN_DIR/dbus.pid"
  if [ "$P" = "$HOST_PLATFORM" ]; then
    clear_native_acl "$HOME_DIR"
    clear_native_acl "$DATA_ROOT"
    if [ -e "$PROFILE_FILE" ] && [ ! -L "$PROFILE_FILE" ]; then
      clear_native_acl "$PROFILE_FILE"
    fi
  fi
  rm -rf "$RUN_DIR" "$DATA_ROOT/policies" "$DATA_ROOT/remote" "$DATA_ROOT/profiles" \
    "$HOME_DIR/Library/Keychains"
  mkdir -m 700 "$RUN_DIR" "$DATA_ROOT/profiles"
  chmod 700 "$HOME_DIR" "$DATA_ROOT"
  printf 'network = "mainnet"\n' >"$PROFILE_FILE"
  chmod 600 "$PROFILE_FILE"
  printf 'state=3\norigin=0\ncheck=0\nfragment=0\nfragment_stderr=credential-roles:\ndefault=0\n' >"$STATE/native.conf"
  : >"$STATE/calls.jsonl"
  : >"$STATE/system.log"
  : >"$STATE/owners"
  : >"$STATE/acl"
  rm -f "$TTY"
  ln -s /dev/null "$TTY"
  unset STDIN_TEXT
}

# Removes every access control entry of path $1 on the host.
clear_native_acl() {
  case "$HOST_PLATFORM" in
    macos) chmod -N "$1" 2>/dev/null || true ;;
    linux) setfacl -b -k "$1" 2>/dev/null || true ;;
  esac
}

# Puts access control form $1 on path $2 of platform $P. The host
# rendering builds the forms its platform has through the real tools: on
# Linux a masked named user (access) or group (group), a mask alone
# (mask), and default entries (default), each leaving the stat mode as it
# was; on macOS one deny entry (deny) and an allow entry after a deny
# entry (allow). The -xattr forms add an extended attribute alongside
# the named entry, and xattr adds the attribute alone.
# Every other form, and every form of the other rendering,
# is a mark in the acl state file for the ls or getfacl stub.
set_acl() {
  local native=yes
  if [ "$P" = "$HOST_PLATFORM" ]; then
    case "$P/$1" in
      linux/access) setfacl -m "u:$ACCOUNT_UID:r-x,m::---" "$2" ;;
      linux/group) setfacl -m "g:$ACCOUNT_GID:r-x,m::---" "$2" ;;
      linux/mask) setfacl -m "m::---" "$2" ;;
      linux/default) setfacl -d -m "u::rwx" "$2" ;;
      macos/deny) chmod +a "everyone deny delete" "$2" ;;
      macos/allow) chmod +a "everyone deny delete" "$2" && chmod +a "everyone allow read" "$2" ;;
      macos/xattr) xattr -w com.stellar.deploy-test value "$2" ;;
      macos/deny-xattr) chmod +a "everyone deny delete" "$2" && xattr -w com.stellar.deploy-test value "$2" ;;
      macos/allow-xattr) chmod +a "everyone allow read" "$2" && xattr -w com.stellar.deploy-test value "$2" ;;
      *) native=no ;;
    esac || fail "$P the host could not put the $1 access control form on $2"
    [ "$native" = no ] || return 0
  fi
  printf '%s\t%s\n' "$1" "$2" >>"$STATE/acl"
}

# Removes what set_acl put on path $2 of platform $P.
clear_acl() {
  if [ "$P" = "$HOST_PLATFORM" ]; then
    clear_native_acl "$1"
    if [ "$P" = macos ]; then
      xattr -d com.stellar.deploy-test "$1" 2>/dev/null || true
    fi
  fi
  : >"$STATE/acl"
}

# Replaces the text $2 in file $1 with $3, keeping the file's mode. The
# first edit of a file saves it; restore_edits puts every saved file back,
# also at the exit of the case subshell when the case fails first.
edit_file() {
  local text saved
  saved="$WORK/saved-$(printf '%s' "$1" | cksum | cut -d ' ' -f 1)"
  if [ ! -e "$saved" ]; then
    cp -p "$1" "$saved"
    printf '%s\t%s\n' "$saved" "$1" >>"$WORK/saved-files"
  fi
  trap restore_edits EXIT
  text=$(cat "$1")
  case "$text" in
    *"$2"*) ;;
    *) fail "$1 holds no text '$2'" ;;
  esac
  # A stub that the validation roots share through links gets a copy of
  # its own first, so the edit stays in this root.
  if [ -n "$(find "$1" -prune -links +1)" ]; then
    cp -p "$1" "$1.own"
    mv -f "$1.own" "$1"
  fi
  printf '%s\n' "${text%%"$2"*}$3${text#*"$2"}" >"$1"
}

restore_edits() {
  local saved original
  trap - EXIT
  if [ -f "$WORK/saved-files" ]; then
    while IFS=$'\t' read -r saved original; do
      # A regular file gets its bytes, mode, and times back in place, so a
      # macOS host need not check it again as a new executable; anything
      # else at the path is replaced by the saved file.
      if [ -f "$original" ] && [ ! -L "$original" ] && cp -p "$saved" "$original" 2>/dev/null; then
        rm -f "$saved"
      else
        mv -f "$saved" "$original"
      fi
    done <"$WORK/saved-files"
    rm -f "$WORK/saved-files"
  fi
}

# Points the installed wrappers of platform $P at getfacl path $1 until
# restore_edits.
with_getfacl() {
  local wrapper
  for wrapper in mcp-launch cli-launch provision; do
    edit_file "$PREFIX/$wrapper" "GETFACL='$(rendered_getfacl)'" "GETFACL='$1'"
  done
}

# Writes the getfacl stand-ins of an inspection that fails, once per test
# root: fail prints the base entries and exits 1, empty prints nothing,
# malformed prints a line outside
# the grammar, and unexecutable lacks the execute bit. commented prints the
# base entries among comment and empty lines, which pass. A path named missing
# does not exist. With a path in the file getfacl-target, a stand-in fails
# for that path only ("." is the current directory) and hands every other
# path to the getfacl of the Linux rendering.
write_getfacl_failures() {
  local name delegate=$HOST_GETFACL
  [ -n "$delegate" ] || delegate="$WORK/linux/stubs/getfacl"
  : >"$WORK/getfacl-target"
  for name in fail empty malformed unexecutable commented; do
    # shellcheck disable=SC2016 # The stub body expands when the stub runs.
    {
      printf '#!/bin/sh\nfor path in "$@"; do :; done\n[ "$path" != . ] || path=$(pwd -P)\n'
      printf 'target=$(cat %s)\n' "$WORK/getfacl-target"
      printf 'if [ -n "$target" ] && [ "$path" != "$target" ]; then exec %s "$@"; fi\n' "$delegate"
      case "$name" in
        fail) printf 'printf "user::rwx\\ngroup::---\\nother::---\\n"\nexit 1\n' ;;
        empty) printf 'exit 0\n' ;;
        malformed) printf 'printf "user::rwx\\nuser:4242:read\\ngroup::---\\nother::---\\n"\n' ;;
        unexecutable) printf 'printf "user::rwx\\ngroup::---\\nother::---\\n"\n' ;;
        commented) printf 'printf "# file: x\\nuser::rwx\\n\\n  # note\\ngroup::---\\nother::---\\n\\n"\n' ;;
      esac
    } >"$WORK/getfacl-$name"
    chmod 755 "$WORK/getfacl-$name"
  done
  chmod 644 "$WORK/getfacl-unexecutable"
}

# Sets native answer $1 to $2 for platform $P.
answer() {
  grep -v "^$1=" "$STATE/native.conf" >"$STATE/native.conf.new" || true
  printf '%s=%s\n' "$1" "$2" >>"$STATE/native.conf.new"
  mv "$STATE/native.conf.new" "$STATE/native.conf"
}

# Writes the terminal fixture, once per test root. It opens a
# pseudo-terminal with output processing off, links argv[1] to its slave,
# and copies what is written to the terminal into argv[2] until argv[4]
# appears. Without argv[5] it switches echo off and queues standard input
# as typed lines. With argv[5], a JSON file {"echo": bool, "pairs":
# [[prompt, [line, ...]], ...], "any_order": bool}, it leaves echo as the
# file says and types the lines of a pair only after its prompt text
# appears in the output after the previous match: of the first remaining
# pair, or with any_order of whichever remaining pair appears first. A
# line "<TOUCH:path>", "<REMOVE:path>", or "<APPEND:path>" creates,
# removes, or appends a line to a file instead, the stand-in for a root
# action the validators print. A line "<EOF>" types the end-of-file
# character, and a line that starts with "<NOEOL>" types the rest without a
# line feed. Before each typed line, and once when it stops, it appends
# the echo flag of the terminal, on or off, to argv[6].
write_tty_fixture() {
  cat >"$WORK/tty-fixture.py" <<'STUB'
"""Terminal fixture of the deployment test."""
import json
import os
import select
import sys
import termios

link, output, ready, stop = sys.argv[1:5]
script = json.load(open(sys.argv[5])) if len(sys.argv) > 5 else None
master, slave = os.openpty()
attributes = termios.tcgetattr(slave)
attributes[1] &= ~termios.OPOST
if script is None or not script["echo"]:
    attributes[3] &= ~(termios.ECHO | termios.ECHONL)
else:
    attributes[3] |= termios.ECHO
termios.tcsetattr(slave, termios.TCSANOW, attributes)
os.symlink(os.ttyname(slave), link)


def echo_flag():
    return "on" if termios.tcgetattr(slave)[3] & termios.ECHO else "off"


def note(text):
    with open(sys.argv[6], "a") as log:
        log.write(text + "\n")


def act(line):
    """Runs a root-action token instead of typing it; returns whether it was one."""
    for token in ("<TOUCH:", "<REMOVE:", "<APPEND:"):
        if line.startswith(token) and line.endswith(">"):
            path = line[len(token):-1]
            if token == "<TOUCH:":
                open(path, "a").close()
            elif token == "<REMOVE:":
                if os.path.exists(path):
                    os.remove(path)
            else:
                with open(path, "a") as target:
                    target.write("# upgraded\n")
            return True
    return False


if script is None:
    os.write(master, sys.stdin.buffer.read())
pairs = [] if script is None else [(prompt.encode(), lines) for prompt, lines in script["pairs"]]
any_order = bool(script and script.get("any_order"))
seen = b""
with open(ready, "w"):
    pass
with open(output, "wb") as sink:
    while True:
        # A case that fails before it stops the fixture leaves the stop file
        # unwritten; the removal of the test root then ends the fixture.
        stopping = os.path.exists(stop) or not os.path.isdir(os.path.dirname(stop))
        readable, _, _ = select.select([master], [], [], 0.01)
        if readable:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                chunk = b""
            if chunk:
                sink.write(chunk)
                sink.flush()
                seen += chunk
                while True:
                    candidates = pairs[:1] if not any_order else pairs
                    found = [(seen.index(p[0]), p) for p in candidates if p[0] in seen]
                    if not found:
                        break
                    position, pair = min(found, key=lambda item: item[0])
                    pairs.remove(pair)
                    seen = seen[position + len(pair[0]):]
                    for line in pair[1]:
                        if act(line):
                            continue
                        note(echo_flag())
                        if line == "<EOF>":
                            os.write(master, b"\x04")
                        elif line.startswith("<NOEOL>"):
                            os.write(master, line[len("<NOEOL>"):].encode())
                        else:
                            os.write(master, line.encode() + b"\n")
                continue
        if stopping:
            break
if script is not None:
    note("final " + echo_flag())
os.close(slave)
os.close(master)
STUB
}

# Points the terminal of platform $P at a scripted terminal fixture: echo
# on when $1 is on, else off, the pairs of the JSON list $2, and with $3
# set to any, the pairs in any order. Sets TTY_PID; close_tty sets
# TTY_ECHO to the logged echo flags.
script_tty() {
  rm -f "$TTY" "$BASE/tty-output" "$BASE/tty-ready" "$BASE/tty-stop" "$BASE/tty-echo"
  "$PYTHON" -I -c 'import json, sys
json.dump({"echo": sys.argv[1] == "on", "pairs": json.loads(sys.argv[2]), "any_order": sys.argv[4] == "any"},
          open(sys.argv[3], "w"))' "$1" "$2" "$BASE/tty-script.json" "${3-}"
  : >"$BASE/tty-echo"
  "$PYTHON" -I "$WORK/tty-fixture.py" "$TTY" "$BASE/tty-output" "$BASE/tty-ready" "$BASE/tty-stop" \
    "$BASE/tty-script.json" "$BASE/tty-echo" </dev/null &
  TTY_PID=$!
  await_tty
}

# Waits for the terminal fixture of platform $P to write its ready file,
# looking every 10 ms until a five-second monotonic deadline.
await_tty() {
  # shellcheck disable=SC2016 # The perl program expands when it runs.
  "$PERL" -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC,sleep -e '
    my $deadline = clock_gettime(CLOCK_MONOTONIC) + 5;
    while (clock_gettime(CLOCK_MONOTONIC) < $deadline) {
      exit 0 if -e $ARGV[0];
      my $remaining = $deadline - clock_gettime(CLOCK_MONOTONIC);
      last if $remaining <= 0;
      sleep($remaining < 0.01 ? $remaining : 0.01);
    }
    exit 1;
  ' "$BASE/tty-ready" || fail "the terminal fixture did not start"
}

# Runs the wait's Perl clock and sleeps on exact virtual time. A 3 ms
# setup cost exercises the final partial pause. The late signal arrives
# while that pause is descheduled; readiness must still lose to expiry.
# Real interpreter startup and scheduling do not advance this clock.
check_wait_deadline() {
  "$PYTHON" -I - "$WORK" "$@" <<'PY'
from fractions import Fraction
import os
from pathlib import Path
import subprocess
import sys

work, seconds, expected, signal, delay, *command = sys.argv[1:]
clock = Path(work) / "wait-clock"
clock.mkdir(exist_ok=True)
(clock / "DeployWaitClock.pm").write_text(r'''package DeployWaitClock;
use Time::HiRes ();
use Math::BigRat;

my $start = Math::BigRat->new(42);
my $now = $start->copy;
my $deadline = $start + $ENV{DEPLOY_WAIT_SECONDS};
my $delay = Math::BigRat->new($ENV{DEPLOY_WAIT_DELAY});
my ($reads, $sent, $error) = (0, 0, "");
my @sleeps;
sub reject {
    $error = shift;
    die "$error\n";
}
INIT {
    no warnings 'redefine';
    # Command-line -M imports have finished before these replacements run.
    *main::clock_gettime = sub {
        reject("not a monotonic clock") if $_[0] != Time::HiRes::CLOCK_MONOTONIC();
        # A call budget ends a spinning mutant without a wall-clock timeout.
        reject("wait exhausted its clock reads") if ++$reads > 2000;
        $now += Math::BigRat->new("0.003") if $reads == 2;
        return $now->copy;
    };
    *main::sleep = sub {
        my $pause = Math::BigRat->new(shift);
        my $wake = $now + $pause;
        push @sleeps, "$pause $wake";
        reject("sleep must be positive and at most 10 ms") if $pause <= 0 || $pause > Math::BigRat->new("0.01");
        reject("sleep crosses deadline: $wake > $deadline") if $wake > $deadline;
        $now = $wake;
        $now = $start + $delay if $delay > $ENV{DEPLOY_WAIT_SECONDS} && $now == $deadline;
        if (!$sent && $delay >= 0 && $now >= $start + $delay) {
            open my $signal, ">", $ENV{DEPLOY_WAIT_SIGNAL} or die $!;
            print {$signal} "ready\n";
            close $signal;
            $sent = 1;
        }
        return $pause;
    };
}
END {
    open my $out, ">", $ENV{DEPLOY_WAIT_TRACE} or die $!;
    print {$out} "end $now\nerror $error\n";
    print {$out} "sleep $_\n" for @sleeps;
    close $out;
}
1;
''')
sample = Path(signal + ".trace")
env = dict(os.environ, PERL5OPT=f"-I{clock} -MDeployWaitClock",
           DEPLOY_WAIT_SECONDS=seconds, DEPLOY_WAIT_DELAY=delay,
           DEPLOY_WAIT_SIGNAL=signal, DEPLOY_WAIT_TRACE=str(sample))
result = subprocess.run(command, env=env, capture_output=True, text=True)
assert sample.exists(), f"{signal}: wait did not use the controlled clock"
lines = sample.read_text().splitlines()
elapsed = Fraction(lines[0].split()[1]) - 42
error = lines[1].removeprefix("error ")
assert not error, f"{signal}: {error}"
assert result.returncode == int(expected), (signal, result.returncode, result.stderr)
budget, delay = Fraction(seconds), Fraction(delay)
expected_elapsed = budget
if 0 <= delay < budget:
    expected_elapsed = Fraction("0.003")
    while expected_elapsed < delay:
        expected_elapsed += Fraction("0.01")
elif delay > budget:
    expected_elapsed = delay
assert elapsed == expected_elapsed, f"{signal}: virtual wait ended at {elapsed}s, expected {expected_elapsed}s"
sleeps = [tuple(map(Fraction, line.split()[1:])) for line in lines[2:]]
assert sleeps, f"{signal}: wait never slept"
if delay < 0 or delay >= budget:
    assert sleeps[-1] == (Fraction("0.007"), 42 + budget), (signal, sleeps[-1])
assert Path(signal).exists() == (delay >= 0), f"{signal}: signal delivery differs"
PY
}

case_terminal_ready_deadline() {
  local variant delay expected
  export -f await_tty fail
  export PERL
  for variant in absent late prompt; do
    BASE="$WORK/ready-$variant"
    mkdir "$BASE"
    export BASE
    delay=-1 expected=1
    [ "$variant" != late ] || delay=5.05
    [ "$variant" != prompt ] || { delay=0.1; expected=0; }
    check_wait_deadline 5 "$expected" "$BASE/tty-ready" "$delay" bash -c await_tty
  done
}

# Prints the lines $@ as a JSON list.
json_lines() {
  "$PYTHON" -I -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "$@"
}

# Points the terminal of platform $P at a new terminal fixture whose input
# queue holds the lines $@, then three empty lines that make a further
# prompt refuse instead of block. The lines reach the fixture through a
# pipe. Sets TTY_PID.
feed_tty() {
  rm -f "$TTY" "$BASE/tty-output" "$BASE/tty-ready" "$BASE/tty-stop"
  printf '%s\n' "$@" '' '' '' |
    "$PYTHON" -I "$WORK/tty-fixture.py" "$TTY" "$BASE/tty-output" "$BASE/tty-ready" "$BASE/tty-stop" &
  TTY_PID=$!
  await_tty
}

# Stops the terminal fixture, sets TTY_OUTPUT to what the wrappers wrote to
# the terminal, and points the terminal at /dev/null.
close_tty() {
  : >"$BASE/tty-stop"
  wait "$TTY_PID" || fail "the terminal fixture failed"
  unset TTY_PID
  TTY_OUTPUT=$(cat "$BASE/tty-output")
  TTY_ECHO=""
  if [ -f "$BASE/tty-echo" ]; then
    TTY_ECHO=$(tr '\n' ' ' <"$BASE/tty-echo")
  fi
  rm -f "$TTY" "$BASE/tty-output" "$BASE/tty-ready" "$BASE/tty-stop" "$BASE/tty-echo" "$BASE/tty-script.json"
  ln -s /dev/null "$TTY"
}

# Runs wrapper $1 of platform $P with arguments $2... Standard input is the
# text of STDIN_TEXT through a pipe when set, else /dev/null. Sets RC, OUT,
# ERR, and PID, the wrapper's process ID.
run() {
  local wrapper=$1
  shift
  RC=0
  if [ -n "${STDIN_TEXT+set}" ]; then
    printf '%s' "$STDIN_TEXT" | "$PREFIX/$wrapper" "$@" >"$WORK/run.out" 2>"$WORK/run.err" &
  else
    "$PREFIX/$wrapper" "$@" </dev/null >"$WORK/run.out" 2>"$WORK/run.err" &
  fi
  PID=$!
  wait "$PID" || RC=$?
  OUT=$(cat "$WORK/run.out")
  ERR=$(cat "$WORK/run.err")
}

# Prints the logged native calls of platform $P, one per line as
# "<binary> <arguments>" joined by single spaces. An empty log, the one of
# every refusal before the wallet, prints nothing without starting python.
native_calls() {
  if [ -f "$STATE/calls.jsonl" ] && [ ! -s "$STATE/calls.jsonl" ]; then
    return 0
  fi
  "$PYTHON" -I - "$STATE/calls.jsonl" <<'PY'
import json
import sys

for line in open(sys.argv[1]):
    call = json.loads(line)
    print(" ".join([call["bin"], *call["argv"]]))
PY
}

# Prints field $2 of logged native call $1 (1-based) of platform $P as JSON.
native_field() {
  "$PYTHON" -I - "$STATE/calls.jsonl" "$1" "$2" <<'PY'
import json
import sys

calls = [json.loads(line) for line in open(sys.argv[1])]
print(json.dumps(calls[int(sys.argv[2]) - 1].get(sys.argv[3]), sort_keys=True))
PY
}

# Prints the SHA-256 of $1 as the stubs log it.
sha() {
  printf '%s' "$1" | "$PYTHON" -I -c 'import hashlib, sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())'
}

# Prints the logged calls of the keychain and daemon stubs of platform $P:
# the system calls a form makes after its checks.
system_calls() {
  grep -E "^(security|setsid|dbus-daemon|gnome-keyring-daemon)	" "$STATE/system.log" || true
}

# Fails unless the run exited $1 with the refusal line of reason $2 as its
# only standard error output.
expect_refusal() {
  if [ "$RC" -ne "$1" ] || [ "$ERR" != "$PREFIX_LINE$2" ]; then
    fail "$P $3: exit $RC, stderr '$ERR', expected $1 with '$PREFIX_LINE$2'"
  fi
}

# Fails unless the native calls of platform $P are exactly the lines $@.
expect_native() {
  local expected actual
  expected=$(printf '%s\n' "$@")
  [ "$#" -gt 0 ] || expected=""
  actual=$(native_calls)
  if [ "$actual" != "$expected" ]; then
    fail "$P native calls:
$actual
expected:
$expected"
  fi
}

# The predicate call and the native calls of a form.
PREDICATE="stellar-agent profile enable-mainnet --profile mainnet --state"

# The listed forms: wrapper, eligibility (E, Y, N), the input a run needs,
# and the arguments. Inputs: none; keychain, the unlock password; secret,
# one prompted value; providers, a fragment on standard input; cert and
# policy, a file on standard input; key, a PEM private key pasted on the
# terminal; signed, a signed-origin policy.
FORMS="cli-launch E keychain keychain-unlock
cli-launch Y none keychain-lock
cli-launch Y none profile show
cli-launch Y none profile enable-mainnet --check
cli-launch E none profile enable-mainnet --state
cli-launch Y none audit verify
cli-launch Y none approve credential enroll --open-by-operator
cli-launch Y none approve credential enroll --origin-from-installed
cli-launch Y none approve serve --open-by-operator
cli-launch Y none approve serve --remote --confirm-remote-exposure
cli-launch Y none approve --id probe-1 --open-by-operator
cli-launch Y signed approve --id probe-1
provision E none profile init --network mainnet --rpc-url https://rpc.example/soroban
provision Y none profile rotate-audit-key
provision Y secret profile enroll-owner-key
provision N secret profile enroll-signer
provision N secret profile bind-signer
provision Y none profile rotate-nonce-key
provision Y none profile rotate-attestation-key
provision N providers providers
provision Y secret provider-credential --role primary
provision Y none remote-config --bind 127.0.0.1:8443 --rp-id wallet.example
provision Y cert remote-cert
provision Y key remote-key
provision Y policy policy-install
provision Y secret profile sign-policy
provision N none profile enable-mainnet
mcp-launch Y none"

CERT_PEM=$'-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n'
KEY_PEM=$'-----BEGIN PRIVATE KEY-----\nMIIEtest\n-----END PRIVATE KEY-----\n'
POLICY_TEXT=$'version = 2\n[mainnet]\napproval_origin = "https://wallet.example"\n'
FRAGMENT=$'oracle_provider_url = "https://oracle.example/v1"\n\n[providers.primary]\nurl = "https://rpc.example/soroban"\n'

# Prepares input $1 of a form on platform $P with value $2 for prompts.
prepare_input() {
  unset STDIN_TEXT
  case "$1" in
    keychain)
      if [ "$P" = macos ]; then
        STDIN_TEXT="$2"$'\n'"$2"$'\n'
      else
        feed_tty "$2"
      fi
      ;;
    secret) feed_tty "$2" ;;
    providers) STDIN_TEXT=$FRAGMENT ;;
    cert) STDIN_TEXT=$CERT_PEM ;;
    key) feed_tty "-----BEGIN PRIVATE KEY-----" "$2" "-----END PRIVATE KEY-----" ;;
    policy) STDIN_TEXT=$POLICY_TEXT ;;
    signed)
      mkdir -m 700 "$DATA_ROOT/policies"
      printf '%s' "$POLICY_TEXT" >"$POLICY_FILE"
      chmod 600 "$POLICY_FILE"
      answer origin 3
      ;;
  esac
}

# Ends the input of a form: closes a fed terminal.
finish_input() {
  if [ -n "${TTY_PID-}" ]; then
    close_tty
  fi
}

# Runs form line $2 on platform $1 with eligibility predicate exit $3.
# Sets FORM_WRAPPER, FORM_ELIGIBILITY, FORM_ARGS, and the run results.
run_form() {
  local wrapper eligibility input
  reset_platform "$1"
  answer state "$3"
  read -r wrapper eligibility input FORM_REST <<<"$2"
  FORM_WRAPPER=$wrapper
  FORM_ELIGIBILITY=$eligibility
  FORM_ARGS=${FORM_REST:-}
  prepare_input "$input" "$MARKER"
  set -f
  # shellcheck disable=SC2086 # The form words split on spaces by design.
  run "$wrapper" $FORM_ARGS
  set +f
  finish_input
}

# Fails unless the form run reached its action: the predicate ran for a Y
# or N form and never for an exempt one, and no eligibility refusal came.
expect_admitted() {
  local calls predicates
  calls=$(native_calls)
  predicates=$(printf '%s\n' "$calls" | grep -cxF "$PREDICATE" || true)
  if [ "$FORM_ELIGIBILITY" = E ] && [ "$predicates" -ne 0 ]; then
    fail "$P '$FORM_ARGS': an exempt form ran the predicate"
  fi
  if [ "$FORM_ELIGIBILITY" != E ] && [ "$predicates" -ne 1 ]; then
    fail "$P '$FORM_ARGS': the predicate ran $predicates times"
  fi
  case "$ERR" in
    *"$STATE_LINE"* | *"$ENABLED_LINE"*) fail "$P '$FORM_ARGS': admitted form refused: $ERR" ;;
  esac
  if [ "$FORM_ARGS" = "profile enable-mainnet --state" ]; then
    [ "$RC" -eq "$(grep '^state=' "$STATE/native.conf" | cut -d= -f2)" ] ||
      fail "$P the --state form exited $RC, not the native exit code"
  elif [ "$RC" -ne 0 ]; then
    fail "$P '$FORM_ARGS' ($FORM_WRAPPER): exit $RC, stderr '$ERR'"
  fi
}

# Fails unless the form run refused with reason $1 after the predicate and
# before any other native or system call.
expect_refused_after_predicate() {
  expect_refusal 65 "$1" "'$FORM_ARGS'"
  expect_native "$PREDICATE"
  if [ -n "$(system_calls)" ]; then
    fail "$P '$FORM_ARGS': system calls after the refusal: $(system_calls)"
  fi
}

case_wrapper_eligibility_follows_nonce() {
  local platform line
  for platform in $PLATFORMS; do
    while IFS= read -r line; do
      run_form "$platform" "$line" 3
      expect_admitted
      run_form "$platform" "$line" 0
      if [ "$FORM_ELIGIBILITY" = N ]; then
        expect_refused_after_predicate "$ENABLED_LINE"
      else
        expect_admitted
      fi
    done <<<"$FORMS"
  done
}

case_unreadable_nonce_refuses_every_other_form() {
  local platform line code
  for platform in $PLATFORMS; do
    while IFS= read -r line; do
      case "$line" in
        *" E "*) continue ;;
      esac
      for code in 1 2 101; do
        run_form "$platform" "$line" "$code"
        expect_refused_after_predicate "$STATE_LINE"
      done
    done <<<"$FORMS"
  done
}

case_predicate_exempt_forms_run_with_unreadable_nonce() {
  local platform line code
  for platform in $PLATFORMS; do
    while IFS= read -r line; do
      case "$line" in
        *" E "*) ;;
        *) continue ;;
      esac
      for code in 1 2 101 0 3; do
        run_form "$platform" "$line" "$code"
        expect_admitted
        case "$FORM_ARGS" in
          "profile init "*)
            # The default preset without an unlisted budget.
            expect_native "stellar-agent $FORM_ARGS --profile mainnet --unlisted-budget no"
            ;;
        esac
      done
    done <<<"$FORMS"
  done
}

TAB=$'\t'

# Fails unless a run of wrapper $1 with arguments $2... exits RC_WANT with
# reason REASON_WANT and makes no native call.
refused_without_native() {
  run "$@"
  expect_refusal "$RC_WANT" "$REASON_WANT" "'$*'"
  expect_native
}

# Prints $1 copies of the letter a.
letters() {
  local count=0 text=""
  while [ "$count" -lt "$1" ]; do
    text="${text}a"
    count=$((count + 1))
  done
  printf '%s' "$text"
}

case_wrapper_refuses_unlisted_verb() {
  local platform form wrapper suffix id
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    RC_WANT=64 REASON_WANT=$FORM_LINE
    refused_without_native cli-launch
    refused_without_native cli-launch unlock
    refused_without_native cli-launch profile
    refused_without_native cli-launch profile list
    refused_without_native cli-launch pay --to someone
    refused_without_native provision
    refused_without_native provision profile init
    refused_without_native provision profile init --network testnet --rpc-url https://rpc.example
    refused_without_native provision profile init --rpc-url https://rpc.example --network mainnet
    refused_without_native mcp-launch serve
    # The server role of the one executable is no CLI wrapper form.
    refused_without_native cli-launch mcp serve
    refused_without_native cli-launch mcp
    # Each listed form with a trailing token, a caller profile, a caller
    # audit log, or an unknown option.
    while IFS= read -r form; do
      set -f
      # shellcheck disable=SC2086 # The form words split on spaces by design.
      set -- $form
      set +f
      wrapper=$1
      shift 3
      for suffix in extra --profile "--profile mainnet" "--audit-log x" --unknown; do
        set -f
        # shellcheck disable=SC2086 # The suffix words split on spaces by design.
        refused_without_native "$wrapper" "$@" $suffix
        set +f
      done
    done <<<"$FORMS"
    REASON_WANT="the approval id does not match the id grammar"
    refused_without_native cli-launch approve --id ""
    id=$(letters 65)
    refused_without_native cli-launch approve --id "$id"
    refused_without_native cli-launch approve --id "$id" --open-by-operator
    refused_without_native cli-launch approve --id probe.1
    refused_without_native cli-launch approve --id probe/1
    refused_without_native cli-launch approve --id "probe 1"
    REASON_WANT=$FORM_LINE
    refused_without_native cli-launch approve --id probe-1 --remote
    REASON_WANT="the role is not primary, secondary, or oracle"
    refused_without_native provision provider-credential --role tertiary
    refused_without_native provision provider-credential --role Primary
    REASON_WANT="the RPC URL is not an https URL without whitespace, quotes, or backslashes"
    refused_without_native provision profile init --network mainnet --rpc-url http://rpc.example
    refused_without_native provision profile init --network mainnet --rpc-url "https://rpc example"
    refused_without_native provision profile init --network mainnet --rpc-url 'https://rpc"example'
    refused_without_native provision profile init --network mainnet --rpc-url 'https://rpc\example'
    REASON_WANT="the bind address does not match the address grammar"
    refused_without_native provision remote-config --bind localhost:8443 --rp-id wallet.example
    refused_without_native provision remote-config --bind 127.0.0.1 --rp-id wallet.example
    refused_without_native provision remote-config --bind 127.0.0.1:123456 --rp-id wallet.example
    REASON_WANT="the relying party id is not a lowercase DNS name"
    refused_without_native provision remote-config --bind 127.0.0.1:8443 --rp-id Wallet.example
    refused_without_native provision remote-config --bind 127.0.0.1:8443 --rp-id wallet..example
    refused_without_native provision remote-config --bind 127.0.0.1:8443 --rp-id -wallet.example
    # The longest approval id passes the grammar.
    install_policy
    answer origin 3
    id=$(letters 64)
    run cli-launch approve --id "$id"
    [ "$RC" -eq 0 ] || fail "$P a 64-character id exited $RC: $ERR"
    expect_native "$PREDICATE" "$ORIGIN_CHECK" "stellar-agent approve --id $id --profile mainnet"
  done
}

# Fails unless form $2... of wrapper $1 refuses with exit 65 and reason
# REASON_WANT before any native call.
refused_by_checks() {
  RC_WANT=65
  refused_without_native "$@"
}

# Moves path $1 aside and puts a symlink to it in its place.
swap_for_symlink() {
  mv "$1" "$1.real"
  ln -s "$1.real" "$1"
}

# Puts the path that swap_for_symlink moved aside back in place.
restore_from_symlink() {
  rm "$1"
  mv "$1.real" "$1"
}

case_wrapper_refuses_foreign_home_owner() {
  local platform mode target original variant
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    for mode in 750 755; do
      chmod "$mode" "$HOME_DIR"
      REASON_WANT="the home directory does not have mode 0700"
      refused_by_checks cli-launch profile show
      refused_by_checks provision profile init --network mainnet --rpc-url https://rpc.example
      chmod 700 "$HOME_DIR"
      chmod "$mode" "$DATA_ROOT"
      REASON_WANT="the data root does not have mode 0700"
      refused_by_checks cli-launch profile show
      refused_by_checks cli-launch keychain-unlock
      chmod 700 "$DATA_ROOT"
    done
    chmod 644 "$PROFILE_FILE"
    REASON_WANT="the profile does not have mode 0600"
    refused_by_checks cli-launch profile show
    refused_by_checks provision profile rotate-audit-key
    refused_by_checks mcp-launch
    # The bootstrap tier accepts an absent profile, not a present one that
    # is not private.
    refused_by_checks provision profile init --network mainnet --rpc-url https://rpc.example
    reset_platform "$platform"
    swap_for_symlink "$HOME_DIR"
    REASON_WANT="the home directory is a symlink"
    refused_by_checks cli-launch profile show
    refused_by_checks cli-launch keychain-unlock
    restore_from_symlink "$HOME_DIR"
    swap_for_symlink "$DATA_ROOT"
    REASON_WANT="the data root is a symlink"
    refused_by_checks cli-launch profile show
    refused_by_checks provision profile init --network mainnet --rpc-url https://rpc.example
    restore_from_symlink "$DATA_ROOT"
    swap_for_symlink "$PROFILE_FILE"
    REASON_WANT="the profile is a symlink"
    refused_by_checks cli-launch profile show
    refused_by_checks provision profile enroll-owner-key
    refused_by_checks provision profile init --network mainnet --rpc-url https://rpc.example
    restore_from_symlink "$PROFILE_FILE"
    # Foreign owners: the stubbed stat of the other rendering reports them,
    # and the host rendering meets the root-owned / as its home through the
    # real stat.
    if [ "$P" = "$OTHER_PLATFORM" ]; then
      printf '%s\t%s\n' "$FOREIGN_UID" "$HOME_DIR" >"$STATE/owners"
      REASON_WANT="the home directory is not owned by the wallet account"
      refused_by_checks cli-launch profile show
      printf '%s\t%s\n' "$FOREIGN_UID" "$DATA_ROOT" >"$STATE/owners"
      REASON_WANT="the data root is not owned by the wallet account"
      refused_by_checks cli-launch profile show
      printf '%s\t%s\n' "$FOREIGN_UID" "$PROFILE_FILE" >"$STATE/owners"
      REASON_WANT="the profile is not owned by the wallet account"
      refused_by_checks cli-launch profile show
      refused_by_checks provision profile init --network mainnet --rpc-url https://rpc.example
      : >"$STATE/owners"
    else
      original="$PREFIX/cli-launch"
      variant="$WORK/cli-launch.variant"
      sed "s|^ACCOUNT_HOME='.*'\$|ACCOUNT_HOME='/'|" "$original" >"$variant"
      [ "$(grep -cx "ACCOUNT_HOME='/'" "$variant")" -eq 1 ] || fail "the variant has no root-owned home"
      chmod 755 "$variant"
      mv "$original" "$original.installed"
      mv "$variant" "$original"
      REASON_WANT="the home directory is not owned by the wallet account"
      refused_by_checks cli-launch profile show
      mv "$original.installed" "$original"
    fi
    # An access control entry that grants access, on both platforms: a
    # masked named user on Linux, an allow entry on macOS.
    for target in "$HOME_DIR" "$DATA_ROOT" "$PROFILE_FILE"; do
      case "$P" in
        macos) set_acl allow "$target" ;;
        linux) set_acl access "$target" ;;
      esac
      case "$target" in
        "$HOME_DIR") REASON_WANT="the home directory carries an access control list" ;;
        "$DATA_ROOT") REASON_WANT="the data root carries an access control list" ;;
        *) REASON_WANT="the profile carries an access control list" ;;
      esac
      refused_by_checks cli-launch profile show
      clear_acl "$target"
    done
    run cli-launch profile show
    [ "$RC" -eq 0 ] || fail "$P the restored tree refused: $ERR"
  done
}

# Prints the exact environment a native verb of platform $P receives, one
# KEY=VALUE per line, sorted. $1, when given, is the prompted secret the
# secret variable carries.
expected_environment() {
  {
    printf 'HOME=%s\n' "$HOME_DIR"
    printf 'PATH=%s\n' "$STUBS:/usr/bin:/bin"
    printf 'TMPDIR=%s\n' "$HOME_DIR/tmp"
    printf 'STELLAR_AGENT_PROJECT=%s\n' "$PROJECT"
    if [ "$P" = linux ]; then
      printf 'DBUS_SESSION_BUS_ADDRESS=unix:path=%s\n' "$RUN_DIR/bus"
      printf 'GNOME_KEYRING_CONTROL=%s\n' "$RUN_DIR/keyring"
    fi
    if [ -n "${1-}" ]; then
      printf 'STELLAR_AGENT_PROVISION_SECRET={"length": %s, "sha256": "%s"}\n' "${#1}" "$(sha "$1")"
    fi
  } | sort
}

# Prints the environment of logged native call $1 (1-based) of platform $P
# as sorted KEY=VALUE lines.
call_environment() {
  "$PYTHON" -I - "$STATE/calls.jsonl" "$1" <<'PY' | sort
import json
import sys

calls = [json.loads(line) for line in open(sys.argv[1])]
for key, value in calls[int(sys.argv[2]) - 1]["env"].items():
    shown = json.dumps(value, sort_keys=True) if isinstance(value, dict) else value
    print(f"{key}={shown}")
PY
}

# Runs wrapper $1 with arguments $2... under a caller environment that sets
# every variable the wrappers must never pass on. Sets RC and ERR.
run_polluted() {
  RC=0
  env STELLAR_AGENT_HOME="$WORK/caller-home" STELLAR_AGENT_KEYRING_BACKEND=headless-env \
    STELLAR_AGENT_HEADLESS_KEYRING_KEY=caller-key STELLAR_AGENT_NETWORKS_TOML="$WORK/networks.toml" \
    STELLAR_AGENT_PROFILE=caller-profile STELLAR_AGENT_RPC_URL=https://caller.example \
    STELLAR_AGENT_PROVISION_SECRET=caller-secret XDG_DATA_HOME="$WORK/xdg" LOCALAPPDATA="$WORK/local" \
    DISPLAY=:9 WAYLAND_DISPLAY=wayland-9 BASH_ENV="$WORK/bash-env" PATH="$WORK/caller-bin:$PATH" \
    "$PREFIX/$1" "${@:2}" </dev/null >"$WORK/run.out" 2>"$WORK/run.err" || RC=$?
  ERR=$(cat "$WORK/run.err")
}

case_wrapper_environment() {
  local platform form count want got secret
  printf 'echo sourced >%q\n' "$WORK/bash-env-ran" >"$WORK/bash-env"
  for platform in $PLATFORMS; do
    for form in "cli-launch profile show" "mcp-launch" "provision profile rotate-nonce-key" \
      "provision profile enroll-owner-key" "provision profile enroll-signer" \
      "provision profile bind-signer" "provision profile sign-policy" \
      "provision provider-credential --role oracle"; do
      reset_platform "$platform"
      secret=""
      case "$form" in
        *enroll-owner-key | *enroll-signer | *bind-signer | *sign-policy) secret="$MARKER-$platform" ;;
      esac
      feed_tty "$MARKER-$platform"
      set -f
      # shellcheck disable=SC2086 # The form words split on spaces by design.
      run_polluted $form
      set +f
      close_tty
      [ "$RC" -eq 0 ] || fail "$P '$form' exited $RC: $ERR"
      count=$(wc -l <"$STATE/calls.jsonl" | tr -d ' ')
      [ "$count" -eq 2 ] || fail "$P '$form' made $count native calls"
      want=$(expected_environment)
      got=$(call_environment 1)
      [ "$got" = "$want" ] || fail "$P '$form' predicate environment:
$got
expected:
$want"
      want=$(expected_environment "$secret")
      got=$(call_environment 2)
      [ "$got" = "$want" ] || fail "$P '$form' environment:
$got
expected:
$want"
      [ ! -e "$WORK/bash-env-ran" ] || fail "$P '$form' sourced BASH_ENV"
    done
  done
}

# Fails when a regular file under the test root other than a remote key
# PEM holds the marker.
expect_marker_nowhere() {
  local hits
  hits=$(find "$WORK" -type f -exec grep -lF -- "$MARKER" {} + 2>/dev/null |
    grep -vE '/remote/key\.pem$' || true)
  [ -z "$hits" ] || fail "the marker is in: $hits"
}

# Prints the stub log line of an input of digest $2 read by stub $1.
stdin_line() {
  printf '%s%sstdin%s%s' "$1" "$TAB" "$TAB" "$2"
}

case_secret_appears_in_no_argv_env_dump_log_or_file() {
  local platform form digest
  digest=$(sha "$MARKER")
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    for form in "profile enroll-owner-key" "profile enroll-signer" "profile bind-signer" "profile sign-policy"; do
      : >"$STATE/calls.jsonl"
      feed_tty "$MARKER"
      set -f
      # shellcheck disable=SC2086 # The form words split on spaces by design.
      run provision $form
      set +f
      close_tty
      [ "$RC" -eq 0 ] || fail "$P '$form' exited $RC: $ERR"
      grep -qF "\"sha256\": \"$digest\"" "$STATE/calls.jsonl" ||
        fail "$P '$form': the native verb did not receive the prompted value"
      expect_marker_nowhere
    done
    : >"$STATE/calls.jsonl"
    feed_tty "$MARKER"
    run provision provider-credential --role secondary
    close_tty
    [ "$RC" -eq 0 ] || fail "$P provider-credential exited $RC: $ERR"
    grep -qF "\"sha256\": \"$digest\"" "$STATE/calls.jsonl" || fail "$P provider-credential lost the value"
    answer fragment_stderr "credential-roles: primary oracle"
    : >"$STATE/calls.jsonl"
    feed_tty "$MARKER" "$MARKER"
    STDIN_TEXT=$FRAGMENT run provision providers
    close_tty
    [ "$RC" -eq 0 ] || fail "$P providers exited $RC: $ERR"
    [ "$(grep -cF "\"sha256\": \"$digest\"" "$STATE/calls.jsonl")" -eq 2 ] || fail "$P providers lost a value"
    : >"$STATE/system.log"
    if [ "$P" = macos ]; then
      STDIN_TEXT="$MARKER"$'\n'"$MARKER"$'\n' run cli-launch keychain-unlock
      [ "$RC" -eq 0 ] || fail "$P keychain-unlock exited $RC: $ERR"
      grep -qxF "$(stdin_line security "$digest")" "$STATE/system.log" || fail "$P keychain-unlock lost the password"
    else
      feed_tty "$MARKER"
      run cli-launch keychain-unlock
      close_tty
      [ "$RC" -eq 0 ] || fail "$P keychain-unlock exited $RC: $ERR"
      grep -qxF "$(stdin_line gnome-keyring-daemon "$digest")" "$STATE/system.log" ||
        fail "$P keychain-unlock lost the password"
    fi
    : >"$STATE/calls.jsonl"
    feed_tty "-----BEGIN PRIVATE KEY-----" "$MARKER" "-----END PRIVATE KEY-----"
    run provision remote-key
    close_tty
    [ "$RC" -eq 0 ] || fail "$P remote-key exited $RC: $ERR"
    grep -qF -- "$MARKER" "$DATA_ROOT/remote/key.pem" || fail "$P remote-key did not land"
    case "$TTY_OUTPUT$OUT$ERR" in
      *"$MARKER"*) fail "$P remote-key showed the key" ;;
    esac
    if grep -qF -- "$MARKER" "$STATE/calls.jsonl"; then
      fail "$P remote-key handed the key to a native verb"
    fi
    expect_marker_nowhere
  done
}

# Prints the logged security calls of platform $P without their input
# lines, one per line with single spaces.
security_calls() {
  grep "^security$TAB" "$STATE/system.log" | grep -v "^security${TAB}stdin$TAB" | tr '\t' ' ' || true
}

# Prints the logged daemon calls of platform $P without their input lines.
daemon_calls() {
  grep -E "^(setsid|dbus-daemon|gnome-keyring-daemon)$TAB" "$STATE/system.log" | grep -v "${TAB}stdin$TAB" |
    tr '\t' ' ' || true
}

case_keychain_unlock_password_reaches_only_stdin() {
  local platform digest dbus_pid keyring_pid tries drift
  digest=$(sha "$MARKER")
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    if [ "$P" = macos ]; then
      STDIN_TEXT="$MARKER"$'\n'"$MARKER"$'\n' run cli-launch keychain-unlock
      [ "$RC" -eq 0 ] || fail "macos keychain-unlock exited $RC: $ERR"
      [ "$(security_calls)" = "security create-keychain $KEYCHAIN
security default-keychain -s $KEYCHAIN
security unlock-keychain $KEYCHAIN
security set-keychain-settings $KEYCHAIN" ] || fail "macos security calls:
$(security_calls)"
      [ "$(grep -cxF "$(stdin_line security "$digest")" "$STATE/system.log")" -eq 2 ] ||
        fail "macos create-keychain and unlock-keychain did not read the password on standard input"
      [ "$(host_facts "$HOME_DIR/Library/Keychains")" = "$ACCOUNT_UID 700" ] || fail "macos Keychains is not 0700"
      : >"$STATE/system.log"
      STDIN_TEXT="$MARKER"$'\n' run cli-launch keychain-unlock
      [ "$RC" -eq 0 ] || fail "macos repeated keychain-unlock exited $RC: $ERR"
      [ "$(security_calls)" = "security default-keychain -s $KEYCHAIN
security unlock-keychain $KEYCHAIN
security set-keychain-settings $KEYCHAIN" ] || fail "macos repeated security calls:
$(security_calls)"
      : >"$STATE/system.log"
      run cli-launch keychain-lock
      [ "$RC" -eq 0 ] || fail "macos keychain-lock exited $RC: $ERR"
      [ "$(security_calls)" = "security lock-keychain $KEYCHAIN" ] || fail "macos lock calls: $(security_calls)"
    else
      feed_tty "$MARKER"
      run cli-launch keychain-unlock
      close_tty
      [ "$RC" -eq 0 ] || fail "linux keychain-unlock exited $RC: $ERR"
      [ "$(daemon_calls)" = "setsid $STUBS/dbus-daemon --session --address=unix:path=$RUN_DIR/bus --nofork --nopidfile
dbus-daemon --session --address=unix:path=$RUN_DIR/bus --nofork --nopidfile
setsid $STUBS/gnome-keyring-daemon --foreground --unlock --components=secrets --control-directory=$RUN_DIR/keyring
gnome-keyring-daemon --foreground --unlock --components=secrets --control-directory=$RUN_DIR/keyring" ] ||
        fail "linux daemon calls:
$(daemon_calls)"
      [ "$(grep -cxF "$(stdin_line gnome-keyring-daemon "$digest")" "$STATE/system.log")" -eq 1 ] ||
        fail "linux gnome-keyring-daemon did not read the password on standard input"
      [ "$(host_facts "$RUN_DIR/keyring")" = "$ACCOUNT_UID 700" ] || fail "linux the control directory is not 0700"
      dbus_pid=$(cat "$RUN_DIR/dbus.pid")
      keyring_pid=$(cat "$RUN_DIR/keyring.pid")
      kill -0 "$dbus_pid" || fail "linux the session bus is not running"
      kill -0 "$keyring_pid" || fail "linux the keyring daemon is not running"
      # Drift of the existing control directory refuses before the prompt
      # and before the live daemons are reused; so does an access control
      # entry on the run directory.
      for drift in mode symlink dangling acl run-acl; do
        case "$drift" in
          mode) chmod 750 "$RUN_DIR/keyring" ;;
          symlink) swap_for_symlink "$RUN_DIR/keyring" ;;
          dangling) swap_for_dangling_symlink "$RUN_DIR/keyring" ;;
          acl) set_acl access "$RUN_DIR/keyring" ;;
          run-acl) set_acl access "$RUN_DIR" ;;
        esac
        case "$drift" in
          mode) REASON_WANT="the keyring control directory does not have mode 0700" ;;
          symlink | dangling) REASON_WANT="the keyring control directory is a symlink" ;;
          acl) REASON_WANT="the keyring control directory carries an access control list" ;;
          run-acl) REASON_WANT="the run directory carries an access control list" ;;
        esac
        : >"$STATE/system.log"
        : >"$STATE/calls.jsonl"
        feed_tty "$MARKER"
        run cli-launch keychain-unlock
        close_tty
        expect_refusal 65 "$REASON_WANT" "keychain-unlock with live daemons ($drift)"
        [ -z "$(daemon_calls)" ] || fail "linux a drifted control directory ($drift) reached a daemon: $(daemon_calls)"
        [ -z "$TTY_OUTPUT" ] || fail "linux a drifted control directory ($drift) prompted: $TTY_OUTPUT"
        expect_native
        case "$drift" in
          mode) chmod 700 "$RUN_DIR/keyring" ;;
          symlink | dangling) restore_from_symlink "$RUN_DIR/keyring" ;;
          acl) clear_acl "$RUN_DIR/keyring" ;;
          run-acl) clear_acl "$RUN_DIR" ;;
        esac
      done
      : >"$STATE/system.log"
      feed_tty "$MARKER"
      run cli-launch keychain-unlock
      close_tty
      [ "$RC" -eq 0 ] || fail "linux repeated keychain-unlock exited $RC: $ERR"
      [ "$(daemon_calls)" = "gnome-keyring-daemon --unlock --components=secrets --control-directory=$RUN_DIR/keyring" ] ||
        fail "linux repeated unlock calls:
$(daemon_calls)"
      [ "$(grep -cxF "$(stdin_line gnome-keyring-daemon "$digest")" "$STATE/system.log")" -eq 1 ] ||
        fail "linux the repeated unlock did not read the password on standard input"
      [ "$(cat "$RUN_DIR/dbus.pid")" = "$dbus_pid" ] || fail "linux the repeated unlock replaced the session bus"
      [ "$(cat "$RUN_DIR/keyring.pid")" = "$keyring_pid" ] || fail "linux the repeated unlock replaced the keyring daemon"
      run cli-launch keychain-lock
      [ "$RC" -eq 0 ] || fail "linux keychain-lock exited $RC: $ERR"
      [ ! -e "$RUN_DIR/dbus.pid" ] || fail "linux lock kept the bus PID file"
      [ ! -e "$RUN_DIR/keyring.pid" ] || fail "linux lock kept the keyring PID file"
      tries=0
      while kill -0 "$dbus_pid" 2>/dev/null || kill -0 "$keyring_pid" 2>/dev/null; do
        tries=$((tries + 1))
        [ "$tries" -le 50 ] || fail "linux lock left a daemon running"
        sleep 0.1
      done
    fi
    if grep -E "^(security|gnome-keyring-daemon|dbus-daemon|setsid)$TAB" "$STATE/system.log" |
      grep -qE "$TAB-p($TAB|\$)"; then
      fail "$P a keychain call passed -p"
    fi
  done
}

case_keychain_access_lists_form() {
  local platform suffix
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    RC_WANT=64 REASON_WANT=$FORM_LINE
    if [ "$P" = macos ]; then
      run cli-launch keychain-access-lists
      [ "$RC" -eq 0 ] || fail "macos keychain-access-lists exited $RC: $ERR"
      [ "$(security_calls)" = "security dump-keychain -a $KEYCHAIN" ] ||
        fail "macos keychain-access-lists security calls: $(security_calls)"
      expect_native
      for suffix in -d -g -w extra "--profile mainnet"; do
        : >"$STATE/system.log"
        set -f
        # shellcheck disable=SC2086 # The suffix words split on spaces by design.
        refused_without_native cli-launch keychain-access-lists $suffix
        set +f
        [ -z "$(security_calls)" ] || fail "macos keychain-access-lists $suffix called security"
      done
    else
      refused_without_native cli-launch keychain-access-lists
      [ -z "$(system_calls)" ] || fail "linux keychain-access-lists made system calls: $(system_calls)"
    fi
  done
}

# Starts a copy of /bin/sleep at path $1 and sets SLEEPER to its process
# ID. The copy is ad hoc signed on macOS, which kills an unsigned copy of a
# platform binary. A file at $1 is put back once the copy runs.
start_sleeper() {
  local staged="$1.staged"
  mkdir -p "$(dirname "$1")"
  cp /bin/sleep "$staged"
  if [ "$HOST_PLATFORM" = macos ]; then
    codesign --force -s - "$staged" 2>/dev/null
  fi
  if [ -e "$1" ]; then
    mv "$1" "$1.saved"
  fi
  mv "$staged" "$1"
  "$1" 60 &
  SLEEPER=$!
  sleep 0.3
  kill -0 "$SLEEPER" || fail "the copy of sleep at $1 did not start"
  if [ -e "$1.saved" ]; then
    mv -f "$1.saved" "$1"
  fi
}

# Stops the copy of sleep that start_sleeper started.
stop_sleeper() {
  kill "$SLEEPER" 2>/dev/null || true
  wait "$SLEEPER" 2>/dev/null || true
}

case_serve_refuses_running_mcp() {
  local platform form
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    answer default 1
    start_sleeper "$PREFIX/bin/stellar-agent-mcp"
    for form in "approve serve --open-by-operator" "approve serve --remote --confirm-remote-exposure"; do
      : >"$STATE/calls.jsonl"
      set -f
      # shellcheck disable=SC2086 # The form words split on spaces by design.
      run cli-launch $form
      set +f
      expect_refusal 66 "the wallet MCP server is running" "'$form'"
      expect_native
    done
    stop_sleeper
    start_sleeper "$PREFIX/bin/stellar-agent"
    : >"$STATE/calls.jsonl"
    run mcp-launch
    expect_refusal 66 "a wallet CLI process is running" mcp-launch
    expect_native
    stop_sleeper
    # A copy at another path is no match; the native exit 1 passes through
    # from a native verb that runs under the wrapper's process ID.
    start_sleeper "$BASE/elsewhere/bin/stellar-agent-mcp"
    for form in "approve serve --open-by-operator" "approve serve --remote --confirm-remote-exposure"; do
      : >"$STATE/calls.jsonl"
      set -f
      # shellcheck disable=SC2086 # The form words split on spaces by design.
      run cli-launch $form
      set +f
      [ "$RC" -eq 1 ] || fail "$P '$form' with an unrelated process exited $RC: $ERR"
      [ "$(native_field 2 pid)" = "$PID" ] || fail "$P '$form' did not run under the wrapper's process ID"
    done
    stop_sleeper
    start_sleeper "$BASE/elsewhere/bin/stellar-agent"
    : >"$STATE/calls.jsonl"
    run mcp-launch
    [ "$RC" -eq 1 ] || fail "$P mcp-launch with an unrelated process exited $RC: $ERR"
    [ "$(native_field 2 pid)" = "$PID" ] || fail "$P mcp-launch did not run under the wrapper's process ID"
    stop_sleeper
  done
}

# The classified forms, each with its native call.
CLASSIFIED="approve credential enroll --open-by-operator|stellar-agent approve credential enroll --open-by-operator --profile mainnet
approve serve --open-by-operator|stellar-agent approve serve --open-by-operator --profile mainnet
approve --id probe-2 --open-by-operator|stellar-agent approve --id probe-2 --open-by-operator --profile mainnet
approve --id probe-2|stellar-agent approve --id probe-2 --profile mainnet"
ORIGIN_CHECK="stellar-agent profile policy-check --profile mainnet --origin"
SIGNED_LINE="the profile has a signed origin, and operator-open forms are unavailable"
LOCAL_LINE="the profile is local-only; use approve --id <approval-id> --open-by-operator"

# Prints $1 as a JSON string, the form the native stub logs.
json_string() {
  "$PYTHON" -I -c 'import json, sys; print(json.dumps(sys.argv[1]))' "$1"
}

# Prints the arguments $@ as a JSON list, the form the native stub logs.
json_list() {
  "$PYTHON" -I -c 'import json, sys; print(json.dumps(sys.argv[1:]))' "$@"
}

# Prints the SHA-256 of the content of file $1.
file_sha() {
  "$PYTHON" -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$1"
}

# Installs the policy body on platform $P.
install_policy() {
  mkdir -m 700 "$DATA_ROOT/policies"
  printf '%s' "$POLICY_TEXT" >"$POLICY_FILE"
  chmod 600 "$POLICY_FILE"
}

# Runs classified form $2 on a reset platform $P with policy state $1:
# missing, or the exit code of policy-check --origin.
run_classified() {
  reset_platform "$P"
  if [ "$1" != missing ]; then
    install_policy
    answer origin "$1"
  fi
  set -f
  # shellcheck disable=SC2086 # The form words split on spaces by design.
  run cli-launch $2
  set +f
}

case_signed_origin_classification() {
  local platform form call origin
  for platform in $PLATFORMS; do
    use "$platform"
    while IFS='|' read -r form call; do
      for origin in missing 0 3 65 1; do
        run_classified "$origin" "$form"
        case "$origin/$form" in
          "missing/approve --id probe-2")
            expect_refusal 65 "$LOCAL_LINE" "'$form' $origin"
            expect_native "$PREDICATE"
            ;;
          missing/*)
            [ "$RC" -eq 0 ] || fail "$P '$form' $origin exited $RC: $ERR"
            expect_native "$PREDICATE" "$call"
            ;;
          "0/approve --id probe-2")
            expect_refusal 65 "$LOCAL_LINE" "'$form' $origin"
            expect_native "$PREDICATE" "$ORIGIN_CHECK"
            ;;
          0/*)
            [ "$RC" -eq 0 ] || fail "$P '$form' $origin exited $RC: $ERR"
            expect_native "$PREDICATE" "$ORIGIN_CHECK" "$call"
            ;;
          "3/approve --id probe-2")
            [ "$RC" -eq 0 ] || fail "$P '$form' $origin exited $RC: $ERR"
            expect_native "$PREDICATE" "$ORIGIN_CHECK" "$call"
            ;;
          3/*)
            expect_refusal 65 "$SIGNED_LINE" "'$form' $origin"
            expect_native "$PREDICATE" "$ORIGIN_CHECK"
            ;;
          *)
            expect_refusal 65 "the policy origin is unreadable" "'$form' $origin"
            expect_native "$PREDICATE" "$ORIGIN_CHECK"
            ;;
        esac
        if [ "$origin" != missing ]; then
          [ "$(native_field 2 stdin)" = "$(json_string "$POLICY_TEXT")" ] ||
            fail "$P policy-check --origin did not read the installed policy on standard input"
        fi
      done
    done <<<"$CLASSIFIED"
    # A symlinked policy refuses before the classification.
    reset_platform "$platform"
    install_policy
    swap_for_symlink "$POLICY_FILE"
    run cli-launch approve --id probe-2
    expect_refusal 65 "the installed policy is a symlink" "a symlinked policy"
    expect_native "$PREDICATE"
    restore_from_symlink "$POLICY_FILE"
  done
}

case_signed_origin_operator_open_refused_at_launch() {
  local platform form call
  for platform in $PLATFORMS; do
    use "$platform"
    while IFS='|' read -r form call; do
      case "$form" in
        *--open-by-operator) ;;
        *) continue ;;
      esac
      run_classified 3 "$form"
      expect_refusal 65 "$SIGNED_LINE" "'$form'"
      expect_native "$PREDICATE" "$ORIGIN_CHECK"
      if native_calls | grep -qxF "$call"; then
        fail "$P '$form' reached its native verb"
      fi
    done <<<"$CLASSIFIED"
  done
}

case_approve_id_local_only_bare_refused() {
  local platform origin
  for platform in $PLATFORMS; do
    use "$platform"
    for origin in missing 0; do
      run_classified "$origin" "approve --id probe-3"
      expect_refusal 65 "$LOCAL_LINE" "bare approve --id ($origin)"
      if native_calls | grep -q "^stellar-agent approve "; then
        fail "$P bare approve --id reached the native approve verb"
      fi
    done
  done
}

case_approve_id_signed_origin_form() {
  local platform
  for platform in $PLATFORMS; do
    use "$platform"
    run_classified 3 "approve --id abc_DEF-1"
    [ "$RC" -eq 0 ] || fail "$P signed-origin approve --id exited $RC: $ERR"
    expect_native "$PREDICATE" "$ORIGIN_CHECK" "stellar-agent approve --id abc_DEF-1 --profile mainnet"
    [ "$(native_field 3 pid)" = "$PID" ] || fail "$P approve --id did not run under the wrapper's process ID"
  done
}

# Prints the names in directory $1, one per line, dot files included.
names_in() {
  ls -A "$1"
}

# Prints "<uid> <mode>" of path $1 through the host's stat.
host_facts() {
  if [ "$HOST_PLATFORM" = macos ]; then
    /usr/bin/stat -f '%u %Lp' "$1"
  else
    /usr/bin/stat -c '%u %a' "$1"
  fi
}

case_policy_install_stdin() {
  local platform code
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    STDIN_TEXT=$POLICY_TEXT run provision policy-install
    [ "$RC" -eq 0 ] || fail "$P policy-install exited $RC: $ERR"
    [ "$(cat "$POLICY_FILE"; printf x)" = "${POLICY_TEXT}x" ] || fail "$P the installed policy differs from the input"
    [ "$(host_facts "$POLICY_FILE")" = "$ACCOUNT_UID 600" ] || fail "$P the policy is $(host_facts "$POLICY_FILE")"
    [ "$(host_facts "$DATA_ROOT/policies")" = "$ACCOUNT_UID 700" ] || fail "$P the policy directory is not 0700"
    [ "$(names_in "$DATA_ROOT/policies")" = mainnet.toml ] || fail "$P a temporary file remains"
    expect_native "$PREDICATE" "stellar-agent profile policy-check --profile mainnet"
    [ "$(native_field 2 stdin)" = "$(json_string "$POLICY_TEXT")" ] ||
      fail "$P policy-check did not read the staged policy"
    for code in 65 1; do
      printf 'installed = true\n' >"$POLICY_FILE"
      answer check "$code"
      : >"$STATE/calls.jsonl"
      STDIN_TEXT=$POLICY_TEXT run provision policy-install
      expect_refusal 65 "the policy did not pass profile policy-check, and the installed policy is unchanged" \
        "policy-install ($code)"
      [ "$(cat "$POLICY_FILE")" = "installed = true" ] || fail "$P a refused policy changed the installed one"
      [ "$(names_in "$DATA_ROOT/policies")" = mainnet.toml ] || fail "$P a refused policy left a temporary file"
    done
    answer check 0
    : >"$STATE/calls.jsonl"
    STDIN_TEXT="" run provision policy-install
    expect_refusal 65 "standard input is empty" "an empty policy"
    expect_native "$PREDICATE"
    [ "$(names_in "$DATA_ROOT/policies")" = mainnet.toml ] || fail "$P an empty policy left a temporary file"
  done
}

case_remote_pem_writes_land_0600() {
  local platform
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    STDIN_TEXT=$CERT_PEM run provision remote-cert
    [ "$RC" -eq 0 ] || fail "$P remote-cert exited $RC: $ERR"
    feed_tty "-----BEGIN PRIVATE KEY-----" MIIEtest "-----END PRIVATE KEY-----"
    run provision remote-key
    close_tty
    [ "$RC" -eq 0 ] || fail "$P remote-key exited $RC: $ERR"
    [ "$(cat "$DATA_ROOT/remote/cert.pem"; printf x)" = "${CERT_PEM}x" ] || fail "$P cert.pem differs"
    [ "$(cat "$DATA_ROOT/remote/key.pem"; printf x)" = "${KEY_PEM}x" ] || fail "$P key.pem differs"
    [ "$(host_facts "$DATA_ROOT/remote")" = "$ACCOUNT_UID 700" ] || fail "$P remote/ is not 0700"
    [ "$(host_facts "$DATA_ROOT/remote/cert.pem")" = "$ACCOUNT_UID 600" ] || fail "$P cert.pem is not 0600"
    [ "$(host_facts "$DATA_ROOT/remote/key.pem")" = "$ACCOUNT_UID 600" ] || fail "$P key.pem is not 0600"
    STDIN_TEXT=$KEY_PEM run provision remote-cert
    expect_refusal 65 "standard input is not a PEM certificate" "a key as the certificate"
    feed_tty "-----BEGIN CERTIFICATE-----" MIIBtest "-----END CERTIFICATE-----"
    run provision remote-key
    close_tty
    expect_refusal 65 "the terminal input is not a PEM private key" "a certificate as the key"
    feed_tty ""
    run provision remote-key
    close_tty
    expect_refusal 65 "the prompt received no value" "an empty key"
    [ "$(cat "$DATA_ROOT/remote/cert.pem"; printf x)" = "${CERT_PEM}x" ] || fail "$P a refusal changed cert.pem"
    [ "$(cat "$DATA_ROOT/remote/key.pem"; printf x)" = "${KEY_PEM}x" ] || fail "$P a refusal changed key.pem"
    [ "$(names_in "$DATA_ROOT/remote" | tr '\n' ' ')" = "cert.pem key.pem " ] || fail "$P a temporary file remains"
  done
}

# Fails unless destination $1, a directory or a symlink to directory $2
# as variant $3 says, is unchanged and $2 is empty.
expect_destination_kept() {
  if [ "$3" = directory ]; then
    [ -d "$1" ] && [ ! -L "$1" ] || fail "$P the directory at $1 is gone"
    [ -z "$(names_in "$1")" ] || fail "$P the install wrote into the directory $1"
  else
    [ -L "$1" ] && [ "$(readlink "$1")" = "$2" ] || fail "$P the symlink at $1 changed"
  fi
  [ -z "$(names_in "$2")" ] || fail "$P the install wrote into $2"
}

# Runs provision form $1 of platform $P with its input $2: the text on
# standard input, or for remote-key its lines pasted on the terminal.
run_destination_form() {
  if [ "$1" = remote-key ]; then
    feed_tty "-----BEGIN PRIVATE KEY-----" MIIEtest "-----END PRIVATE KEY-----"
    run provision remote-key
    close_tty
  else
    STDIN_TEXT=$2 run provision "$1"
  fi
}

case_stdin_destinations_refuse_directories() {
  local platform form variant destination reason input parent target
  for platform in $PLATFORMS; do
    for form in remote-cert remote-key policy-install; do
      for variant in directory symlink; do
        reset_platform "$platform"
        case "$form" in
          remote-cert)
            destination="$DATA_ROOT/remote/cert.pem" reason="the remote certificate path is a directory" input=$CERT_PEM
            ;;
          remote-key) destination="$DATA_ROOT/remote/key.pem" reason="the remote key path is a directory" input=$KEY_PEM ;;
          policy-install) destination=$POLICY_FILE reason="the installed policy path is a directory" input=$POLICY_TEXT ;;
        esac
        parent=$(dirname "$destination")
        mkdir -m 700 "$parent"
        target="$BASE/elsewhere-$form-$variant"
        mkdir "$target"
        if [ "$variant" = directory ]; then
          mkdir "$destination"
        else
          ln -s "$target" "$destination"
        fi
        run_destination_form "$form" "$input"
        expect_refusal 65 "$reason" "$form onto a $variant"
        expect_destination_kept "$destination" "$target" "$variant"
        [ "$(names_in "$parent")" = "$(basename "$destination")" ] ||
          fail "$P $form onto a $variant left $(names_in "$parent" | tr '\n' ' ')"
        if [ "$form" = policy-install ]; then
          expect_native "$PREDICATE" "stellar-agent profile policy-check --profile mainnet"
        else
          expect_native "$PREDICATE"
        fi
      done
    done
  done
}

case_rename_refuses_a_directory_after_the_check() {
  local platform form destination name input parent
  for platform in $PLATFORMS; do
    for form in remote-cert remote-key policy-install; do
      reset_platform "$platform"
      case "$form" in
        remote-cert) destination="$DATA_ROOT/remote/cert.pem" name="the remote certificate path" input=$CERT_PEM ;;
        remote-key) destination="$DATA_ROOT/remote/key.pem" name="the remote key path" input=$KEY_PEM ;;
        policy-install) destination=$POLICY_FILE name="the installed policy path" input=$POLICY_TEXT ;;
      esac
      parent=$(dirname "$destination")
      : >"$STATE/rename_hook"
      run_destination_form "$form" "$input"
      [ -e "$STATE/rename_hook.used" ] || fail "$P $form never reached the rename"
      mv "$STATE/rename_hook.used" "$STATE/rename_hook.done"
      expect_refusal 65 "$name was not replaced, and the installed file is unchanged" "$form onto a late directory"
      [ -d "$destination" ] && [ ! -L "$destination" ] || fail "$P $form replaced the late directory"
      [ -z "$(names_in "$destination")" ] || fail "$P $form wrote into the late directory"
      [ "$(names_in "$parent")" = "$(basename "$destination")" ] ||
        fail "$P $form onto a late directory left $(names_in "$parent" | tr '\n' ' ')"
    done
    # A remote key stage that cannot be written refuses and keeps the
    # installed key: a mktemp that names a path in a missing directory.
    reset_platform "$platform"
    install_old_key
    printf '#!/bin/sh\necho %s/missing/.incoming.stage\n' "$DATA_ROOT/remote" >"$STUBS/mktemp"
    chmod 755 "$STUBS/mktemp"
    run_destination_form remote-key ""
    rm "$STUBS/mktemp"
    expect_refusal 65 "the remote key was not staged, and the installed file is unchanged" "an unwritable stage"
    [ "$(cat "$DATA_ROOT/remote/key.pem")" = "old key" ] || fail "$P an unwritable stage changed key.pem"
    [ "$(names_in "$DATA_ROOT/remote")" = key.pem ] || fail "$P an unwritable stage left a file"
    printf '#!/bin/sh\nexit 1\n' >"$STUBS/mktemp"
    chmod 755 "$STUBS/mktemp"
    run_destination_form remote-key ""
    rm "$STUBS/mktemp"
    expect_refusal 65 "a temporary file cannot be created" "a failed mktemp"
    [ "$(cat "$DATA_ROOT/remote/key.pem")" = "old key" ] || fail "$P a failed mktemp changed key.pem"
    use "$platform"
    destination="$PREFIX/bin/stellar-agent-mcp"
    reset_account
    echo yes >"$STATE/account_exists"
    : >"$STATE/rename_hook"
    bootstrap_args
    run_bootstrap "${BOOT_ARGS[@]}"
    [ -e "$STATE/rename_hook.used" ] || fail "$P bootstrap never reached the rename"
    mv "$STATE/rename_hook.used" "$STATE/rename_hook.done"
    [ "$BOOT_RC" -eq 65 ] || fail "$P bootstrap onto a late directory exited $BOOT_RC: $BOOT_ERR"
    [ "$BOOT_ERR" = "bootstrap: refused: $PREFIX/bin/stellar-agent was not replaced, and the installed file is unchanged" ] ||
      fail "$P bootstrap onto a late directory printed: $BOOT_ERR"
    destination="$PREFIX/bin/stellar-agent"
    [ -d "$destination" ] && [ -z "$(names_in "$destination")" ] || fail "$P bootstrap wrote into the late directory"
    if names_in "$PREFIX/bin" | grep -q '^\.stellar-agent\.'; then
      fail "$P bootstrap onto a late directory left a staged file"
    fi
    rmdir "$destination"
    mv "$destination.raced" "$destination"
  done
}

case_providers_fragment_accepted() {
  local platform fragment
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    answer fragment_stderr 'applying\ncredential-roles: primary oracle'
    feed_tty "first-value" "second-value"
    STDIN_TEXT=$FRAGMENT run provision providers
    close_tty
    [ "$RC" -eq 0 ] || fail "$P providers exited $RC: $ERR"
    expect_native "$PREDICATE" "stellar-agent profile apply-fragment --profile mainnet" \
      "stellar-agent profile enroll-rpc-credential --role primary --stdin --force --profile mainnet" \
      "stellar-agent profile enroll-rpc-credential --role oracle --stdin --force --profile mainnet"
    [ "$(native_field 2 stdin)" = "$(json_string "$FRAGMENT")" ] ||
      fail "$P apply-fragment did not read the fragment byte for byte"
    [ "$(native_field 3 stdin)" = "{\"length\": 11, \"sha256\": \"$(sha first-value)\"}" ] ||
      fail "$P the primary credential is not the first prompted value"
    [ "$(native_field 4 stdin)" = "{\"length\": 12, \"sha256\": \"$(sha second-value)\"}" ] ||
      fail "$P the oracle credential is not the second prompted value"
    [ "$(native_field 4 pid)" = "$PID" ] || fail "$P the last credential call did not run under the wrapper's process ID"
    case "$ERR" in
      *applying* | *credential-roles*) fail "$P apply-fragment output reached the operator: $ERR" ;;
    esac
    reset_platform "$platform"
    STDIN_TEXT=$FRAGMENT run provision providers
    [ "$RC" -eq 0 ] || fail "$P providers without credentials exited $RC: $ERR"
    expect_native "$PREDICATE" "stellar-agent profile apply-fragment --profile mainnet"
    # Other TOML spellings of the same top-level key and https value.
    while IFS= read -r fragment; do
      fragment=$(printf '%b' "$fragment")$'\n'
      reset_platform "$platform"
      STDIN_TEXT=$fragment run provision providers
      [ "$RC" -eq 0 ] || fail "$P fragment '$fragment' exited $RC: $ERR"
      expect_native "$PREDICATE" "stellar-agent profile apply-fragment --profile mainnet"
      [ "$(native_field 2 stdin)" = "$(json_string "$fragment")" ] ||
        fail "$P apply-fragment did not read fragment '$fragment' byte for byte"
    done <<'FRAGMENTS'
oracle_provider_url = "https://oracle.example/v1" # production oracle
oracle_provider_url = 'https://oracle.example/v1'
oracle_provider_url = 'https://oracle.example/v1' # literal string
"oracle_provider_url" = "https://oracle.example/v1"
'oracle_provider_url'\t=\t"https://oracle.example/v1"\t# tabs
# oracle_provider_url = "http://oracle.example"\noracle_provider_url = "https://oracle.example/v1"
note = """\noracle_provider_url = "http://inside.example"\n"""\noracle_provider_url = "https://oracle.example/v1"
rpc = [\n  [1, 2],\n]\noracle_provider_url = "https://oracle.example/v1"\n\n[providers.primary]\nurl = "https://rpc.example"
oracle_provider_url = "https://oracle.example/v1"\r
FRAGMENTS
  done
}

# Fails unless fragment $2 on platform $P refuses with reason $1 before
# apply-fragment.
expect_oracle_refusal() {
  reset_platform "$P"
  STDIN_TEXT=$2 run provision providers
  expect_refusal 65 "$1" "fragment '$2'"
  expect_native "$PREDICATE"
}

case_providers_fragment_refused() {
  local platform refusal code
  local missing="the fragment has no top-level https oracle_provider_url"
  local insecure="the fragment's oracle_provider_url is not an https URL"
  for platform in $PLATFORMS; do
    use "$platform"
    expect_oracle_refusal "$missing" $'[providers.primary]\nurl = "https://rpc.example"\n'
    expect_oracle_refusal "$missing" $'[oracle]\noracle_provider_url = "https://oracle.example"\n'
    expect_oracle_refusal "$missing" $'oracle_provider = "https://oracle.example"\n'
    expect_oracle_refusal "$insecure" $'oracle_provider_url = "http://oracle.example"\n'
    expect_oracle_refusal "$insecure" $'oracle_provider_url = "ftp://oracle.example"\n'
    expect_oracle_refusal "$insecure" $'oracle_provider_url = "https://oracle example"\n'
    expect_oracle_refusal "$insecure" $'oracle_provider_url = https://oracle.example\n'
    expect_oracle_refusal "$insecure" $'oracle_provider_url = \'http://oracle.example\'\n'
    expect_oracle_refusal "$insecure" $'oracle_provider_url = "https://oracle.example" extra\n'
    expect_oracle_refusal "$insecure" $'oracle_provider_url = "https://oracle.example\'\n'
    expect_oracle_refusal "$insecure" $'oracle_provider_url = "HTTPS://oracle.example"\n'
    expect_oracle_refusal "$missing" $'note = """\noracle_provider_url = "https://inside.example"\n"""\n'
    expect_oracle_refusal "$missing" $'oracle_provider_url.host = "https://oracle.example"\n'
    expect_oracle_refusal "the fragment's oracle_provider_url holds an escape sequence; write the URL without backslashes" \
      $'oracle_provider_url = "\\u0068ttps://oracle.example"\n'
    expect_oracle_refusal "the fragment's oracle_provider_url is a multi-line string; write it on one line in double or single quotes" \
      $'oracle_provider_url = """https://oracle.example"""\n'
    expect_oracle_refusal "the fragment's oracle_provider_url is a multi-line string; write it on one line in double or single quotes" \
      $'oracle_provider_url = \'\'\'https://oracle.example\'\'\'\n'
    reset_platform "$platform"
    STDIN_TEXT="" run provision providers
    expect_refusal 65 "standard input is empty" "an empty fragment"
    expect_native "$PREDICATE"
    for refusal in "65|refused: profile.fragment_unknown_key" "1|internal error" "0|applied without roles"; do
      reset_platform "$platform"
      code=${refusal%%|*}
      answer fragment "$code"
      answer fragment_stderr "${refusal#*|}"
      feed_tty "unused-value"
      STDIN_TEXT=$FRAGMENT run provision providers
      close_tty
      case "$code" in
        65) expect_refusal 65 "the fragment was refused, and the profile is unchanged" "fragment refusal" ;;
        1) expect_refusal 65 "profile apply-fragment failed" "fragment failure" ;;
        0) expect_refusal 65 "profile apply-fragment reported no credential roles" "fragment without roles" ;;
      esac
      expect_native "$PREDICATE" "stellar-agent profile apply-fragment --profile mainnet"
    done
  done
}

case_providers_force_replaces_credential() {
  local platform round
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    answer fragment_stderr "credential-roles: primary"
    for round in 1 2; do
      feed_tty "value-$round"
      STDIN_TEXT=$FRAGMENT run provision providers
      close_tty
      [ "$RC" -eq 0 ] || fail "$P providers round $round exited $RC: $ERR"
    done
    expect_native "$PREDICATE" "stellar-agent profile apply-fragment --profile mainnet" \
      "stellar-agent profile enroll-rpc-credential --role primary --stdin --force --profile mainnet" \
      "$PREDICATE" "stellar-agent profile apply-fragment --profile mainnet" \
      "stellar-agent profile enroll-rpc-credential --role primary --stdin --force --profile mainnet"
    [ "$(native_field 6 stdin)" = "{\"length\": 7, \"sha256\": \"$(sha value-2)\"}" ] ||
      fail "$P the second round did not enroll its own value"
  done
}

case_provider_credential_form() {
  local platform role
  for platform in $PLATFORMS; do
    for role in primary secondary oracle; do
      reset_platform "$platform"
      feed_tty "credential-$role"
      run provision provider-credential --role "$role"
      close_tty
      [ "$RC" -eq 0 ] || fail "$P provider-credential $role exited $RC: $ERR"
      [ -z "$ERR" ] || fail "$P provider-credential $role wrote to standard error: $ERR"
      [ "$TTY_OUTPUT" = "RPC credential for the $role provider: " ] ||
        fail "$P provider-credential $role wrote '$TTY_OUTPUT' to the terminal"
      expect_native "$PREDICATE" "stellar-agent profile enroll-rpc-credential --role $role --stdin --force --profile mainnet"
      [ "$(native_field 2 stdin)" = "{\"length\": $((${#role} + 11)), \"sha256\": \"$(sha "credential-$role")\"}" ] ||
        fail "$P the credential did not reach the native verb on standard input"
      [ "$(native_field 2 pid)" = "$PID" ] || fail "$P provider-credential did not run under the wrapper's process ID"
      if call_environment 2 | grep -q '^STELLAR_AGENT_PROVISION_SECRET='; then
        fail "$P provider-credential passed the secret variable"
      fi
    done
    # An empty answer: the prompt lands on the terminal, and the refusal is
    # the only standard error line.
    reset_platform "$platform"
    feed_tty ""
    run provision provider-credential --role primary
    close_tty
    expect_refusal 65 "the prompt received no value" "an empty credential"
    [ "$TTY_OUTPUT" = "RPC credential for the primary provider: " ] ||
      fail "$P the empty credential prompt wrote '$TTY_OUTPUT' to the terminal"
    expect_native "$PREDICATE"
    # A terminal that reads as empty refuses the same way.
    reset_platform "$platform"
    run provision provider-credential --role primary
    expect_refusal 65 "the prompt received no value" "a terminal without input"
    expect_native "$PREDICATE"
    reset_platform "$platform"
    rm "$TTY"
    run provision provider-credential --role primary
    expect_refusal 65 "no terminal is available for the prompt" "a missing terminal"
    expect_native "$PREDICATE"
  done
}

case_remote_config_fragment_is_exact() {
  local platform bind expected
  for platform in $PLATFORMS; do
    for bind in 127.0.0.1:8443 "[::1]:8443" 0.0.0.0:443; do
      reset_platform "$platform"
      run provision remote-config --bind "$bind" --rp-id wallet.example
      [ "$RC" -eq 0 ] || fail "$P remote-config $bind exited $RC: $ERR"
      expect_native "$PREDICATE" "stellar-agent profile apply-fragment --profile mainnet"
      expected="[remote_approval]
enabled = true
bind = \"$bind\"
rp_id = \"wallet.example\"
cert_path = \"$DATA_ROOT/remote/cert.pem\"
key_path = \"$DATA_ROOT/remote/key.pem\"
"
      [ "$(native_field 2 stdin)" = "$(json_string "$expected")" ] ||
        fail "$P the remote-config fragment is $(native_field 2 stdin)"
    done
    reset_platform "$platform"
    answer fragment 65
    answer fragment_stderr "refused: profile.remote_invalid"
    run provision remote-config --bind 127.0.0.1:8443 --rp-id wallet.example
    expect_refusal 65 "the fragment was refused, and the profile is unchanged" "remote-config refusal"
  done
}

case_refusal_lines_echo_no_caller_token() {
  local platform args token=CallerToken
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    for args in "cli-launch $token" "cli-launch profile show $token" "cli-launch profile show --profile $token" \
      "cli-launch approve --id $token.x" "cli-launch approve --id x $token" \
      "provision provider-credential --role $token" "provision profile init --network mainnet --rpc-url http://$token" \
      "provision remote-config --bind $token:1 --rp-id wallet.example" \
      "provision remote-config --bind 127.0.0.1:1 --rp-id $token" "mcp-launch $token" \
      "provision profile $token" "cli-launch audit verify --audit-log $token"; do
      set -f
      # shellcheck disable=SC2086 # The argument words split on spaces by design.
      run $args
      set +f
      [ "$RC" -eq 64 ] || fail "$P '$args' exited $RC"
      [ "$(printf '%s\n' "$ERR" | wc -l | tr -d ' ')" -eq 1 ] || fail "$P '$args' wrote more than one line: $ERR"
      case "$ERR" in
        "$PREFIX_LINE"*) ;;
        *) fail "$P '$args' refusal has another form: $ERR" ;;
      esac
      case "$ERR" in
        *"$token"*) fail "$P '$args' echoed the caller token: $ERR" ;;
      esac
    done
  done
}

# Fails unless the run exited $1 with the refusal line of reason $2 alone,
# wrote nothing to standard output, and showed no subordinate diagnostic.
expect_quiet_refusal() {
  expect_refusal "$1" "$2" "$3"
  [ -z "$OUT" ] || fail "$P $3 wrote to standard output: $OUT"
}

case_native_diagnostics_stay_behind_refusals() {
  local platform code verb noise="error: CallerToken at line 1"
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    answer noise "$noise"
    answer check 65
    STDIN_TEXT=$POLICY_TEXT run provision policy-install
    expect_quiet_refusal 65 "the policy did not pass profile policy-check, and the installed policy is unchanged" \
      "a refused policy-check"
    for code in 65 1; do
      reset_platform "$platform"
      answer noise "$noise"
      answer fragment "$code"
      answer fragment_stderr "refused: profile.fragment_unknown_key"
      STDIN_TEXT=$FRAGMENT run provision providers
      if [ "$code" = 65 ]; then
        expect_quiet_refusal 65 "the fragment was refused, and the profile is unchanged" "a refused fragment"
      else
        expect_quiet_refusal 65 "profile apply-fragment failed" "a failed fragment"
      fi
      reset_platform "$platform"
      answer noise "$noise"
      answer fragment "$code"
      answer fragment_stderr "refused: profile.remote_invalid"
      run provision remote-config --bind 127.0.0.1:8443 --rp-id wallet.example
      if [ "$code" = 65 ]; then
        expect_quiet_refusal 65 "the fragment was refused, and the profile is unchanged" "a refused remote-config"
      else
        expect_quiet_refusal 65 "profile apply-fragment failed" "a failed remote-config"
      fi
    done
    reset_platform "$platform"
    answer noise "$noise"
    answer fragment_stderr "credential-roles: primary oracle"
    answer default 1
    feed_tty "first-value" "second-value"
    STDIN_TEXT=$FRAGMENT run provision providers
    close_tty
    expect_quiet_refusal 65 "the provider credential was not enrolled" "a failed credential call"
    [ "$TTY_OUTPUT" = "RPC credential for the primary provider: " ] ||
      fail "$P the failed credential call wrote '$TTY_OUTPUT' to the terminal"
    if [ "$P" = macos ]; then
      for verb in create-keychain default-keychain unlock-keychain; do
        reset_platform "$platform"
        answer noise "$noise"
        answer "security_$verb" 1
        STDIN_TEXT=$'value\nvalue\n' run cli-launch keychain-unlock
        case "$verb" in
          create-keychain) expect_quiet_refusal 65 "the login keychain was not created" "a failed $verb" ;;
          default-keychain) expect_quiet_refusal 65 "the login keychain was not selected" "a failed $verb" ;;
          unlock-keychain) expect_quiet_refusal 65 "the login keychain did not unlock" "a failed $verb" ;;
        esac
      done
    fi
  done
}

case_wrappers_write_no_stdout() {
  local platform line code
  for platform in $PLATFORMS; do
    while IFS= read -r line; do
      for code in 3 0 1; do
        run_form "$platform" "$line" "$code"
        [ -z "$OUT" ] || fail "$P '$FORM_ARGS' wrote to standard output: $OUT"
      done
    done <<<"$FORMS"
    reset_platform "$platform"
    STDIN_TEXT=$'{"jsonrpc":"2.0","id":1,"method":"ping"}\n' run mcp-launch
    [ "$RC" -eq 0 ] || fail "$P mcp-launch exited $RC: $ERR"
    [ "$OUT" = '{"jsonrpc":"2.0","id":1,"method":"ping"}' ] || fail "$P mcp-launch standard output is not the server's: $OUT"
    expect_native "$PREDICATE" "stellar-agent-mcp --profile mainnet"
    [ "$(native_field 2 pid)" = "$PID" ] || fail "$P the MCP server did not run under the wrapper's process ID"
  done
}

case_wrappers_handle_the_space_in_the_macos_data_root() {
  reset_platform macos
  case "$DATA_ROOT" in
    *" "*) ;;
    *) fail "the macOS data root has no space: $DATA_ROOT" ;;
  esac
  run cli-launch audit verify
  [ "$RC" -eq 0 ] || fail "audit verify exited $RC: $ERR"
  [ "$(native_field 2 argv)" = "$(json_list audit verify "$DATA_ROOT/audit/mainnet.jsonl" --profile mainnet)" ] ||
    fail "audit verify split the data root: $(native_field 2 argv)"
  run cli-launch approve credential enroll --origin-from-installed
  [ "$RC" -eq 0 ] || fail "enroll --origin-from-installed exited $RC: $ERR"
  [ "$(native_field 4 argv)" = "$(json_list approve credential enroll --origin-from "$DATA_ROOT/policies/mainnet.toml" --profile mainnet)" ] ||
    fail "enroll --origin-from-installed split the data root: $(native_field 4 argv)"
  STDIN_TEXT=$POLICY_TEXT run provision policy-install
  [ "$RC" -eq 0 ] || fail "policy-install in the spaced data root exited $RC: $ERR"
  [ -f "$POLICY_FILE" ] || fail "policy-install wrote no policy in the spaced data root"
  STDIN_TEXT=$CERT_PEM run provision remote-cert
  [ "$RC" -eq 0 ] || fail "remote-cert in the spaced data root exited $RC: $ERR"
  [ -f "$DATA_ROOT/remote/cert.pem" ] || fail "remote-cert wrote no file in the spaced data root"
  run provision remote-config --bind 127.0.0.1:8443 --rp-id wallet.example
  [ "$RC" -eq 0 ] || fail "remote-config with the spaced data root exited $RC: $ERR"
  case "$(native_field 9 stdin)" in
    *"cert_path = \\\"$DATA_ROOT/remote/cert.pem\\\""*) ;;
    *) fail "remote-config split the data root: $(native_field 9 stdin)" ;;
  esac
  run cli-launch profile show
  [ "$RC" -eq 0 ] || fail "profile show with the spaced data root exited $RC: $ERR"
}

case_wrappers_share_identical_checks() {
  local name block reference=""
  for name in mcp-launch cli-launch provision; do
    block=$(awk '/^# --- shared wrapper checks: begin ---$/,/^# --- shared wrapper checks: end ---$/' "$DEPLOY/$name")
    [ -n "$block" ] || fail "$name has no shared block"
    if [ -z "$reference" ]; then
      reference=$block
    elif [ "$block" != "$reference" ]; then
      fail "the shared block of $name differs from the one of mcp-launch"
    fi
  done
}

# Prints the sudoers lines of the deployment for operator $1, account $2,
# and wrapper prefix $3.
sudoers_literal() {
  printf '%s ALL=(%s) NOPASSWD: %s/mcp-launch, %s/cli-launch, %s/provision\n' "$1" "$2" "$3" "$3" "$3"
  printf 'Defaults!%s/mcp-launch !requiretty\n' "$3"
  printf 'Defaults!%s/cli-launch !requiretty\n' "$3"
  printf 'Defaults!%s/provision !requiretty\n' "$3"
}

# Prints the system log of platform $P with each tab as a space.
system_log() {
  tr '\t' ' ' <"$STATE/system.log"
}

case_bootstrap_renders_exact_sudoers() {
  local platform rendered expected
  rendered=$(sed -e 's|@OPERATOR@|operator|g' -e 's|@ACCOUNT@|stellar-agent|g' \
    -e 's|@PREFIX@|/usr/local/libexec/stellar-agent|g' "$DEPLOY/sudoers"; printf x)
  expected=$(sudoers_literal operator stellar-agent /usr/local/libexec/stellar-agent; printf x)
  [ "$rendered" = "$expected" ] || fail "the sudoers template with the fixed values differs:
$rendered"
  for platform in $PLATFORMS; do
    use "$platform"
    echo yes >"$STATE/account_exists"
    bootstrap_args
    : >"$STATE/system.log"
    run_bootstrap "${BOOT_ARGS[@]}"
    [ "$BOOT_RC" -eq 0 ] || fail "$P bootstrap exited $BOOT_RC: $BOOT_ERR"
    expected=$(sudoers_literal "$OPERATOR" "$ACCOUNT" "$PREFIX"; printf x)
    [ "$(cat "$BASE/sudoers.d/stellar-agent"; printf x)" = "$expected" ] || fail "$P the rendered sudoers differs:
$(cat "$BASE/sudoers.d/stellar-agent")"
    [ "$(host_facts "$BASE/sudoers.d/stellar-agent")" = "$ACCOUNT_UID 440" ] || fail "$P sudoers is not 0440"
    system_log | grep -qE "^visudo -cf $BASE/sudoers\.d/\.stellar-agent\.[A-Za-z0-9]+\$" ||
      fail "$P visudo did not check the staged sudoers file"
    system_log | grep -qE "^chown 0:0 $BASE/sudoers\.d/\.stellar-agent\.[A-Za-z0-9]+\$" ||
      fail "$P the staged sudoers file was not made root-owned"
    [ "$(names_in "$BASE/sudoers.d")" = stellar-agent ] || fail "$P a staged sudoers file remains"
    # A visudo refusal keeps the installed file.
    answer visudo 1
    printf 'installed\n' >"$WORK/installed-sudoers"
    mv -f "$WORK/installed-sudoers" "$BASE/sudoers.d/stellar-agent"
    run_bootstrap "${BOOT_ARGS[@]}"
    answer visudo 0
    [ "$BOOT_RC" -eq 65 ] || fail "$P a visudo refusal exited $BOOT_RC"
    [ "$BOOT_ERR" = "bootstrap: refused: visudo refuses the rendered sudoers file" ] ||
      fail "$P a visudo refusal printed: $BOOT_ERR"
    [ "$(cat "$BASE/sudoers.d/stellar-agent")" = installed ] || fail "$P a refused sudoers file replaced the installed one"
    [ "$(names_in "$BASE/sudoers.d")" = stellar-agent ] || fail "$P a refused sudoers file remains staged"
    run_bootstrap "${BOOT_ARGS[@]}"
    [ "$BOOT_RC" -eq 0 ] || fail "$P bootstrap exited $BOOT_RC: $BOOT_ERR"
  done
}

case_bootstrap_refuses_without_root() {
  local platform
  for platform in $PLATFORMS; do
    use "$platform"
    echo "$ACCOUNT_UID" >"$STATE/root_uid"
    : >"$STATE/system.log"
    cp "$PREFIX/cli-launch" "$WORK/cli-launch.before"
    bootstrap_args
    run_bootstrap "${BOOT_ARGS[@]}"
    echo 0 >"$STATE/root_uid"
    [ "$BOOT_RC" -eq 65 ] || fail "$P a bootstrap without root exited $BOOT_RC"
    [ "$BOOT_ERR" = "bootstrap: refused: bootstrap runs as root" ] || fail "$P a bootstrap without root printed: $BOOT_ERR"
    [ "$(system_log)" = "id -u" ] || fail "$P a bootstrap without root ran: $(system_log)"
    cmp -s "$PREFIX/cli-launch" "$WORK/cli-launch.before" || fail "$P a bootstrap without root changed a wrapper"
  done
}

case_bootstrap_refuses_test_helpers_binary() {
  local platform literal reason
  for platform in $PLATFORMS; do
    use "$platform"
    echo yes >"$STATE/account_exists"
    for literal in "STELLAR_AGENT_TEST_HOOKS" "STELLAR_AGENT_HOME" "STELLAR_AGENT_BUILD_MAINNET_WRITE=off" ""; do
      if [ -n "$literal" ]; then
        write_native_stub "$WORK/candidate" "STELLAR_AGENT_BUILD_MAINNET_WRITE=on $literal"
      else
        write_native_stub "$WORK/candidate" "a binary without the marker"
      fi
      case "$literal" in
        STELLAR_AGENT_TEST_HOOKS) reason="the --cli binary embeds the test override literal STELLAR_AGENT_TEST_" ;;
        STELLAR_AGENT_HOME) reason="the --cli binary embeds the test override literal STELLAR_AGENT_HOME" ;;
        *=off) reason="the --cli binary carries the STELLAR_AGENT_BUILD_MAINNET_WRITE=off marker" ;;
        *) reason="the --cli binary lacks the STELLAR_AGENT_BUILD_MAINNET_WRITE=on marker" ;;
      esac
      : >"$STATE/system.log"
      cp "$PREFIX/bin/stellar-agent" "$WORK/installed.before"
      run_bootstrap --operator "$OPERATOR" --project "$PROJECT" --cli "$WORK/candidate"
      [ "$BOOT_RC" -eq 65 ] || fail "$P a binary with '$literal' exited $BOOT_RC"
      [ "$BOOT_ERR" = "bootstrap: refused: $reason" ] || fail "$P a binary with '$literal' printed: $BOOT_ERR"
      cmp -s "$PREFIX/bin/stellar-agent" "$WORK/installed.before" || fail "$P a refused binary replaced the installed one"
      if system_log | grep -qE "^(sysadminctl|useradd|usermod|dscl|chown|visudo) "; then
        fail "$P a refused binary reached a root step: $(system_log)"
      fi
    done
    write_native_stub "$WORK/candidate" "STELLAR_AGENT_BUILD_MAINNET_WRITE=on STELLAR_AGENT_TEST_HOOKS"
    run_bootstrap --operator "$OPERATOR" --project "$PROJECT" --cli "$BASE/src/stellar-agent" --mcp "$WORK/candidate"
    [ "$BOOT_RC" -eq 65 ] || fail "$P a test-helpers MCP binary exited $BOOT_RC"
    [ "$BOOT_ERR" = "bootstrap: refused: the --mcp binary embeds the test override literal STELLAR_AGENT_TEST_" ] ||
      fail "$P a test-helpers MCP binary printed: $BOOT_ERR"
  done
}

# One --cli source installs both names as equal files. A supplied --mcp
# source with equal bytes is accepted; one with other bytes refuses 65
# before any account or installation change.
case_bootstrap_single_source_installs_one_executable() {
  local platform
  for platform in $PLATFORMS; do
    use "$platform"
    echo yes >"$STATE/account_exists"
    write_native_stub "$WORK/single-cli" "STELLAR_AGENT_BUILD_MAINNET_WRITE=on single source"
    run_bootstrap --operator "$OPERATOR" --project "$PROJECT" --cli "$WORK/single-cli"
    [ "$BOOT_RC" -eq 0 ] || fail "$P a single-source bootstrap exited $BOOT_RC: $BOOT_ERR"
    cmp -s "$WORK/single-cli" "$PREFIX/bin/stellar-agent" || fail "$P the --cli source is not the installed stellar-agent"
    cmp -s "$WORK/single-cli" "$PREFIX/bin/stellar-agent-mcp" || fail "$P the alias differs from the --cli source"
    [ ! -L "$PREFIX/bin/stellar-agent-mcp" ] || fail "$P the alias is a symlink"
    [ "$(find "$PREFIX/bin/stellar-agent-mcp" -links 1 | wc -l | tr -d ' ')" -eq 1 ] || fail "$P the alias shares a link"
    [ "$(host_facts "$PREFIX/bin/stellar-agent-mcp")" = "$ACCOUNT_UID 755" ] || fail "$P the alias is not 0755"

    cp "$WORK/single-cli" "$WORK/single-mcp"
    run_bootstrap --operator "$OPERATOR" --project "$PROJECT" --cli "$WORK/single-cli" --mcp "$WORK/single-mcp"
    [ "$BOOT_RC" -eq 0 ] || fail "$P an equal --mcp source exited $BOOT_RC: $BOOT_ERR"

    write_native_stub "$WORK/other-mcp" "STELLAR_AGENT_BUILD_MAINNET_WRITE=on other bytes"
    : >"$STATE/system.log"
    cp "$PREFIX/bin/stellar-agent" "$WORK/installed.before"
    cp "$PREFIX/bin/stellar-agent-mcp" "$WORK/installed-alias.before"
    run_bootstrap --operator "$OPERATOR" --project "$PROJECT" --cli "$BASE/src/stellar-agent" --mcp "$WORK/other-mcp"
    [ "$BOOT_RC" -eq 65 ] || fail "$P a different --mcp source exited $BOOT_RC"
    [ "$BOOT_ERR" = "bootstrap: refused: the --mcp binary differs from the --cli binary; both names install one executable" ] ||
      fail "$P a different --mcp source printed: $BOOT_ERR"
    cmp -s "$PREFIX/bin/stellar-agent" "$WORK/installed.before" || fail "$P a refused source replaced stellar-agent"
    cmp -s "$PREFIX/bin/stellar-agent-mcp" "$WORK/installed-alias.before" || fail "$P a refused source replaced the alias"
    if system_log | grep -qE "^(sysadminctl|useradd|usermod|dscl|chown|chmod|visudo|mkdir) "; then
      fail "$P a different --mcp source reached a root step: $(system_log)"
    fi

    run_bootstrap --operator "$OPERATOR" --project "$PROJECT" --cli "$BASE/src/stellar-agent" --mcp "$WORK/missing-mcp"
    [ "$BOOT_RC" -eq 64 ] || fail "$P a missing --mcp source exited $BOOT_RC"
    [ "$BOOT_ERR" = "bootstrap: refused: $WORK/missing-mcp is not a file" ] || fail "$P a missing --mcp source printed: $BOOT_ERR"
    bootstrap_args
    run_bootstrap "${BOOT_ARGS[@]}"
    [ "$BOOT_RC" -eq 0 ] || fail "$P the restoring bootstrap exited $BOOT_RC: $BOOT_ERR"
  done
}

# One run holds the bootstrap lock, so a second run refuses before any
# change. A staged copy or an installed name with other bytes refuses and
# names the repair, and a rerun with the same source repairs the pair.
case_bootstrap_lock_and_pair_checks() {
  local platform lock
  for platform in $PLATFORMS; do
    use "$platform"
    echo yes >"$STATE/account_exists"
    bootstrap_args
    lock="$(dirname "$PREFIX")/.stellar-agent-bootstrap.lock"
    cp "$PREFIX/bin/stellar-agent" "$WORK/installed.before"
    : >"$STATE/system.log"
    exec 7>>"$lock"
    # shellcheck disable=SC2016 # The Perl program reads its own variables.
    "$PERL" -e 'use Fcntl qw(:flock); open(my $lock, ">&=", 7) or die; flock($lock, LOCK_EX) or die'
    run_bootstrap "${BOOT_ARGS[@]}"
    exec 7>&-
    [ "$BOOT_RC" -eq 65 ] || fail "$P a run under a held lock exited $BOOT_RC"
    [ "$BOOT_ERR" = "bootstrap: refused: another bootstrap run holds $lock; run bootstrap again after it ends" ] ||
      fail "$P a run under a held lock printed: $BOOT_ERR"
    if system_log | grep -qE "^(sysadminctl|useradd|usermod|dscl|chown|visudo) "; then
      fail "$P a run under a held lock reached a root step: $(system_log)"
    fi
    cmp -s "$PREFIX/bin/stellar-agent" "$WORK/installed.before" || fail "$P a run under a held lock installed"

    export CORRUPT_DIR="$PREFIX/bin" REAL_PERL="$PERL"
    cat >"$BSTUBS/cp" <<'STUB'
#!/bin/bash
/bin/cp "$@" || exit
case "${*: -2:1}" in
  "$CORRUPT_DIR"/.stellar-agent.*) printf 'x' >>"${*: -1}" ;;
esac
STUB
    chmod 755 "$BSTUBS/cp"
    run_bootstrap "${BOOT_ARGS[@]}"
    rm "$BSTUBS/cp"
    [ "$BOOT_RC" -eq 65 ] || fail "$P a changed staged copy exited $BOOT_RC"
    [ "$BOOT_ERR" = "bootstrap: refused: the staged copies of the --cli binary differ" ] ||
      fail "$P a changed staged copy printed: $BOOT_ERR"
    cmp -s "$PREFIX/bin/stellar-agent" "$WORK/installed.before" || fail "$P a changed staged copy installed"

    # The harness perl runs the rename hook; it returns after this run.
    mv "$BSTUBS/perl" "$WORK/perl.hook"
    cat >"$BSTUBS/perl" <<'STUB'
#!/bin/bash
"$REAL_PERL" "$@" || exit
[ "${*: -1}" != "$CORRUPT_DIR/stellar-agent-mcp" ] || printf 'x' >>"${*: -1}"
STUB
    chmod 755 "$BSTUBS/perl"
    run_bootstrap "${BOOT_ARGS[@]}"
    mv "$WORK/perl.hook" "$BSTUBS/perl"
    [ "$BOOT_RC" -eq 65 ] || fail "$P an unequal installed pair exited $BOOT_RC"
    [ "$BOOT_ERR" = "bootstrap: refused: $PREFIX/bin/stellar-agent and $PREFIX/bin/stellar-agent-mcp differ; run bootstrap again with the same --cli source" ] ||
      fail "$P an unequal installed pair printed: $BOOT_ERR"
    run_bootstrap "${BOOT_ARGS[@]}"
    [ "$BOOT_RC" -eq 0 ] || fail "$P the repairing rerun exited $BOOT_RC: $BOOT_ERR"
    cmp -s "$PREFIX/bin/stellar-agent" "$PREFIX/bin/stellar-agent-mcp" || fail "$P the rerun left an unequal pair"
  done
}

# A lock call that fails for a reason other than contention refuses 65 with
# that reason, before any root step. A module loaded through PERL5OPT makes
# every flock fail with EOPNOTSUPP, as a file system without locking does.
case_bootstrap_reports_lock_failures() {
  local platform lock
  mkdir -p "$WORK/perl-lib"
  printf '%s\n' 'use POSIX ();' \
    'BEGIN { *CORE::GLOBAL::flock = sub { $! = POSIX::EOPNOTSUPP(); return 0; }; }' '1;' \
    >"$WORK/perl-lib/FlockUnsupported.pm"
  for platform in $PLATFORMS; do
    use "$platform"
    echo yes >"$STATE/account_exists"
    bootstrap_args
    lock="$(dirname "$PREFIX")/.stellar-agent-bootstrap.lock"
    cp "$PREFIX/bin/stellar-agent" "$WORK/installed.before"
    : >"$STATE/system.log"
    export PERL5LIB="$WORK/perl-lib" PERL5OPT=-MFlockUnsupported
    run_bootstrap "${BOOT_ARGS[@]}"
    unset PERL5LIB PERL5OPT
    [ "$BOOT_RC" -eq 65 ] || fail "$P an unsupported lock exited $BOOT_RC"
    [ "$BOOT_ERR" = "bootstrap: refused: the bootstrap lock $lock could not be taken: $("$PERL" -MPOSIX -e '$! = POSIX::EOPNOTSUPP(); print "$!"')" ] ||
      fail "$P an unsupported lock printed: $BOOT_ERR"
    if system_log | grep -qE "^(sysadminctl|useradd|usermod|dscl|chown|visudo) "; then
      fail "$P an unsupported lock reached a root step: $(system_log)"
    fi
    cmp -s "$PREFIX/bin/stellar-agent" "$WORK/installed.before" || fail "$P an unsupported lock installed"
  done
}

# mcp-launch starts the server only from two equal installed names, read
# under the bootstrap lock: an unequal pair refuses 65 with the repair, a
# bootstrap lock held past five seconds refuses 66 as busy, and a lock
# released within the bound lets the server start.
case_mcp_launch_requires_one_executable() {
  local platform lock holder
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    lock="$(dirname "$PREFIX")/.stellar-agent-bootstrap.lock"
    STDIN_TEXT=$'{"jsonrpc":"2.0","id":1,"method":"ping"}\n' run mcp-launch
    [ "$RC" -eq 0 ] || fail "$P mcp-launch with an equal pair exited $RC: $ERR"
    expect_native "$PREDICATE" "stellar-agent-mcp --profile mainnet"

    cp "$PREFIX/bin/stellar-agent-mcp" "$WORK/alias.saved"
    printf '# other bytes\n' >>"$PREFIX/bin/stellar-agent-mcp"
    : >"$STATE/calls.jsonl"
    STDIN_TEXT=$'{"jsonrpc":"2.0","id":1,"method":"ping"}\n' run mcp-launch
    expect_refusal 65 "$PREFIX/bin/stellar-agent and $PREFIX/bin/stellar-agent-mcp: the two files differ; run bootstrap again with the same --cli source" \
      "mcp-launch with an unequal pair"
    expect_native
    mv -f "$WORK/alias.saved" "$PREFIX/bin/stellar-agent-mcp"

    # An alias that is a link to the canonical file refuses before the
    # comparison, though the bytes it reaches are equal.
    mv "$PREFIX/bin/stellar-agent-mcp" "$WORK/alias.saved"
    ln -s "$PREFIX/bin/stellar-agent" "$PREFIX/bin/stellar-agent-mcp"
    : >"$STATE/calls.jsonl"
    STDIN_TEXT=$'{"jsonrpc":"2.0","id":1,"method":"ping"}\n' run mcp-launch
    rm "$PREFIX/bin/stellar-agent-mcp"
    mv "$WORK/alias.saved" "$PREFIX/bin/stellar-agent-mcp"
    expect_refusal 65 "$PREFIX/bin/stellar-agent and $PREFIX/bin/stellar-agent-mcp: $PREFIX/bin/stellar-agent-mcp is a link; run bootstrap again with the same --cli source" \
      "mcp-launch with a linked alias"
    expect_native

    : >"$STATE/calls.jsonl"
    exec 7>>"$lock"
    # shellcheck disable=SC2016 # The Perl program reads its own variables.
    "$PERL" -e 'use Fcntl qw(:flock); open(my $lock, ">&=", 7) or die; flock($lock, LOCK_EX) or die'
    run mcp-launch
    exec 7>&-
    expect_refusal 66 "a bootstrap run holds the installation of $PREFIX/bin/stellar-agent and $PREFIX/bin/stellar-agent-mcp; run mcp-launch again after it ends" \
      "mcp-launch under a held bootstrap lock"
    expect_native

    : >"$STATE/calls.jsonl"
    rm -f "$WORK/held"
    # shellcheck disable=SC2016 # The Perl program reads its own variables.
    "$PERL" -e 'use Fcntl qw(:flock); open(my $lock, ">>", $ARGV[0]) or die; flock($lock, LOCK_EX) or die;
      open(my $held, ">", $ARGV[1]) or die; close($held); select(undef, undef, undef, 1.5)' "$lock" "$WORK/held" &
    holder=$!
    while [ ! -e "$WORK/held" ]; do
      kill -0 "$holder" 2>/dev/null || fail "$P the lock holder ended before it held the lock"
      sleep 0.05
    done
    STDIN_TEXT=$'{"jsonrpc":"2.0","id":1,"method":"ping"}\n' run mcp-launch
    wait "$holder"
    [ "$RC" -eq 0 ] || fail "$P mcp-launch after a released lock exited $RC: $ERR"
    expect_native "$PREDICATE" "stellar-agent-mcp --profile mainnet"
  done
}

# Writes the installed mcp-launch of platform $P with the search path $1 in
# place of the rendered one. The saved original returns with
# restore_launcher, or at the exit of the case subshell when the case fails
# first, so a later case starts from the rendered launcher. The text is split
# around the rendered line rather than passed through ${text/old/new}: bash
# 3.2 keeps the quotes of a quoted replacement in its result.
launcher_with_path() {
  local text old
  cp "$PREFIX/mcp-launch" "$WORK/mcp-launch.saved"
  trap restore_launcher EXIT
  text=$(cat "$PREFIX/mcp-launch")
  old="PATH='$STUBS:/usr/bin:/bin'"
  case "$text" in
    *"$old"*) ;;
    *) fail "$P the launcher has no rendered search path" ;;
  esac
  printf '%s\n' "${text%%"$old"*}PATH='$1'${text#*"$old"}" >"$PREFIX/mcp-launch"
  grep -qxF "PATH='$1'" "$PREFIX/mcp-launch" || fail "$P the launcher search path was not replaced"
}

restore_launcher() {
  trap - EXIT
  mv -f "$WORK/mcp-launch.saved" "$PREFIX/mcp-launch"
}

# Every refusal of the pair gate is one stderr line that names both installed
# paths, its reason, and the repair: an absent perl, a lock call that fails
# for a reason other than contention, and a directory at the alias.
case_mcp_launch_reports_pair_refusals() {
  local platform limited tool pair repair
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    pair="$PREFIX/bin/stellar-agent and $PREFIX/bin/stellar-agent-mcp"
    repair="run bootstrap again with the same --cli source"
    limited="$WORK/limited-$platform"
    rm -rf "$limited"
    mkdir "$limited"
    for tool in "$STUBS"/*; do
      [ "${tool##*/}" = perl ] || ln -s "$tool" "$limited/${tool##*/}"
    done
    for tool in id cat pgrep cmp stat ls awk grep sed; do
      [ -e "$limited/$tool" ] || ln -s "$(command -v "$tool")" "$limited/$tool"
    done

    launcher_with_path "$limited"
    : >"$STATE/calls.jsonl"
    STDIN_TEXT=$'{"jsonrpc":"2.0","id":1,"method":"ping"}\n' run mcp-launch
    expect_refusal 65 "$pair: perl is not available; $repair" "mcp-launch without perl"
    expect_native

    {
      printf '#!/bin/bash\nREAL=%q\n' "$PERL"
      # shellcheck disable=SC2016 # The stub body expands when the stub runs.
      printf '%s\n' 'program=$2' 'shift 2' \
        'exec "$REAL" -e "use POSIX (); BEGIN { *CORE::GLOBAL::flock = sub { \$! = POSIX::EOPNOTSUPP(); return 0; }; } $program" "$@"'
    } >"$limited/perl"
    chmod 755 "$limited/perl"
    : >"$STATE/calls.jsonl"
    STDIN_TEXT=$'{"jsonrpc":"2.0","id":1,"method":"ping"}\n' run mcp-launch
    expect_refusal 65 "$pair: the bootstrap lock cannot be taken; $repair" "mcp-launch with an unsupported lock"
    expect_native
    restore_launcher

    mv "$PREFIX/bin/stellar-agent-mcp" "$WORK/alias.saved"
    mkdir "$PREFIX/bin/stellar-agent-mcp"
    : >"$STATE/calls.jsonl"
    STDIN_TEXT=$'{"jsonrpc":"2.0","id":1,"method":"ping"}\n' run mcp-launch
    rmdir "$PREFIX/bin/stellar-agent-mcp"
    mv "$WORK/alias.saved" "$PREFIX/bin/stellar-agent-mcp"
    expect_refusal 65 "$pair: $PREFIX/bin/stellar-agent-mcp is a directory; $repair" "mcp-launch with a directory alias"
    expect_native
  done
}

# A server that passed the pair check holds no lock: a bootstrap run that
# starts right after the check completes while that server runs, leaves an
# equal pair, and the next launch starts from it.
case_mcp_launch_then_bootstrap() {
  local platform server tries
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    echo yes >"$STATE/account_exists"
    rm -f "$WORK/server.in"
    mkfifo "$WORK/server.in"
    "$PREFIX/mcp-launch" <"$WORK/server.in" >"$WORK/server.out" 2>"$WORK/server.err" &
    server=$!
    exec 6>"$WORK/server.in"
    printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"ping"}' >&6
    tries=0
    until ps -o args= -p "$server" 2>/dev/null | grep -qF native-stub.py; do
      tries=$((tries + 1))
      [ "$tries" -le 200 ] || fail "$P the server did not start: $(cat "$WORK/server.err")"
      kill -0 "$server" 2>/dev/null || fail "$P mcp-launch ended before the server started: $(cat "$WORK/server.err")"
      sleep 0.05
    done
    write_native_stub "$WORK/after-check-cli" "STELLAR_AGENT_BUILD_MAINNET_WRITE=on after the check"
    run_bootstrap --operator "$OPERATOR" --project "$PROJECT" --cli "$WORK/after-check-cli"
    [ "$BOOT_RC" -eq 0 ] || fail "$P bootstrap beside a running server exited $BOOT_RC: $BOOT_ERR"
    cmp -s "$WORK/after-check-cli" "$PREFIX/bin/stellar-agent" || fail "$P bootstrap did not install the new canonical file"
    cmp -s "$WORK/after-check-cli" "$PREFIX/bin/stellar-agent-mcp" || fail "$P bootstrap left an unequal pair"
    exec 6>&-
    RC=0
    wait "$server" || RC=$?
    rm -f "$WORK/server.in"
    [ "$RC" -eq 0 ] || fail "$P the running server exited $RC: $(cat "$WORK/server.err")"
    : >"$STATE/calls.jsonl"
    STDIN_TEXT=$'{"jsonrpc":"2.0","id":1,"method":"ping"}\n' run mcp-launch
    [ "$RC" -eq 0 ] || fail "$P the launch after bootstrap exited $RC: $ERR"
    expect_native "$PREDICATE" "stellar-agent-mcp --profile mainnet"
    bootstrap_args
    run_bootstrap "${BOOT_ARGS[@]}"
    [ "$BOOT_RC" -eq 0 ] || fail "$P the restoring bootstrap exited $BOOT_RC: $BOOT_ERR"
  done
}

# A bootstrap killed between its two renames leaves an unequal pair, which
# mcp-launch refuses before any native call; a rerun repairs it.
case_mcp_launch_refuses_an_interrupted_upgrade() {
  local platform text needle
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    # shellcheck disable=SC2016 # The needle is the literal text of bootstrap.sh.
    needle='  install_staged "$canonical" 755 "$PREFIX/bin/stellar-agent"'
    text=$(cat "$BASE/deploy/bootstrap.sh")
    case "$text" in
      *"$needle"*) ;;
      *) fail "$P bootstrap.sh has no rename of stellar-agent" ;;
    esac
    # The kill line follows the first rename; the text is split around the
    # needle because bash 3.2 keeps the quotes of a quoted ${text/old/new}
    # replacement.
    # shellcheck disable=SC2016 # The kill line is the literal text of the copy.
    printf '%s\n%s%s\n' "${text%%"$needle"*}$needle" '  kill -KILL $$' "${text#*"$needle"}" \
      >"$BASE/deploy/bootstrap-interrupted.sh"
    chmod 755 "$BASE/deploy/bootstrap-interrupted.sh"
    grep -qxF '  kill -KILL $$' "$BASE/deploy/bootstrap-interrupted.sh" || fail "$P the interrupted bootstrap has no kill"
    echo yes >"$STATE/account_exists"
    write_native_stub "$WORK/interrupted-cli" "STELLAR_AGENT_BUILD_MAINNET_WRITE=on interrupted upgrade"
    BOOT_RC=0
    "$BASE/deploy/bootstrap-interrupted.sh" --operator "$OPERATOR" --project "$PROJECT" --cli "$WORK/interrupted-cli" \
      </dev/null >/dev/null 2>&1 || BOOT_RC=$?
    rm "$BASE/deploy/bootstrap-interrupted.sh"
    # The killed run never reached its exit trap; its staged files stay.
    rm -f "$PREFIX/bin"/.stellar-agent.* "$PREFIX"/.stellar-agent.*
    [ "$BOOT_RC" -eq 137 ] || fail "$P the interrupted bootstrap exited $BOOT_RC"
    cmp -s "$WORK/interrupted-cli" "$PREFIX/bin/stellar-agent" || fail "$P the interrupted bootstrap did not rename stellar-agent"
    : >"$STATE/calls.jsonl"
    STDIN_TEXT=$'{"jsonrpc":"2.0","id":1,"method":"ping"}\n' run mcp-launch
    expect_refusal 65 "$PREFIX/bin/stellar-agent and $PREFIX/bin/stellar-agent-mcp: the two files differ; run bootstrap again with the same --cli source" \
      "mcp-launch after an interrupted bootstrap"
    expect_native
    bootstrap_args
    run_bootstrap "${BOOT_ARGS[@]}"
    [ "$BOOT_RC" -eq 0 ] || fail "$P the repairing bootstrap exited $BOOT_RC: $BOOT_ERR"
  done
}

case_bootstrap_refuses_directory_destinations() {
  local platform destination variant target parent index=0
  for platform in $PLATFORMS; do
    use "$platform"
    for destination in "$PREFIX/bin/stellar-agent" "$PREFIX/cli-launch" "$BASE/etc/project" \
      "$BASE/sudoers.d/stellar-agent"; do
      for variant in directory symlink; do
        parent=$(dirname "$destination")
        index=$((index + 1))
        target="$BASE/bootstrap-elsewhere-$index"
        mkdir "$target"
        mv "$destination" "$destination.saved"
        if [ "$variant" = directory ]; then
          mkdir "$destination"
        else
          ln -s "$target" "$destination"
        fi
        reset_account
        echo yes >"$STATE/account_exists"
        bootstrap_args
        run_bootstrap "${BOOT_ARGS[@]}"
        [ "$BOOT_RC" -eq 65 ] || fail "$P a $variant at $destination exited $BOOT_RC: $BOOT_ERR"
        [ "$BOOT_ERR" = "bootstrap: refused: $destination is a directory" ] ||
          fail "$P a $variant at $destination printed: $BOOT_ERR"
        expect_destination_kept "$destination" "$target" "$variant"
        if names_in "$parent" | grep -q '^\.stellar-agent\.'; then
          fail "$P a $variant at $destination left a staged file"
        fi
        if [ "$variant" = directory ]; then
          rmdir "$destination"
        else
          rm "$destination"
        fi
        mv "$destination.saved" "$destination"
      done
    done
  done
}

case_bootstrap_takes_no_secret() {
  local platform option line
  for platform in $PLATFORMS; do
    use "$platform"
    echo yes >"$STATE/account_exists"
    bootstrap_args
    for option in --password --secret --passphrase; do
      run_bootstrap "${BOOT_ARGS[@]}" "$option" "$MARKER"
      [ "$BOOT_RC" -eq 64 ] || fail "$P the option $option exited $BOOT_RC"
    done
    # Bootstrap leaves a held standard input unread.
    rm -f "$WORK/stdin"
    mkfifo "$WORK/stdin"
    exec 9<>"$WORK/stdin"
    printf '%s\n' "$MARKER" >&9
    BOOT_RC=0
    "$BASE/deploy/bootstrap.sh" "${BOOT_ARGS[@]}" <&9 >"$WORK/boot.out" 2>"$WORK/boot.err" 9>&- || BOOT_RC=$?
    [ "$BOOT_RC" -eq 0 ] || fail "$P bootstrap exited $BOOT_RC: $(cat "$WORK/boot.err")"
    line=""
    IFS= read -r -t 2 line <&9 || true
    exec 9>&-
    rm -f "$WORK/stdin"
    [ "$line" = "$MARKER" ] || fail "$P bootstrap read its standard input"
    # A first run creates the account without a password argument.
    reset_account
    : >"$STATE/system.log"
    run_bootstrap "${BOOT_ARGS[@]}"
    [ "$BOOT_RC" -eq 0 ] || fail "$P a creating bootstrap exited $BOOT_RC: $BOOT_ERR"
    case "$P" in
      macos)
        system_log | grep -qxF "sysadminctl -addUser $ACCOUNT -fullName Stellar agent wallet -home $HOME_DIR -shell /usr/bin/false" &&
          system_log | grep -qxF "dscl . -create /Users/$ACCOUNT UserShell /usr/bin/false" &&
          system_log | grep -qxF "dscl . -create /Users/$ACCOUNT Passwd *" &&
          system_log | grep -qxF "dscl . -delete /Users/$ACCOUNT AuthenticationAuthority" &&
          system_log | grep -qxF "dscl . -create /Users/$ACCOUNT IsHidden 1"
        ;;
      linux)
        system_log | grep -qxF "useradd --system --user-group --home-dir $HOME_DIR --no-create-home --shell /usr/sbin/nologin $ACCOUNT" &&
          system_log | grep -qxF "usermod --shell /usr/sbin/nologin $ACCOUNT" &&
          system_log | grep -qxF "usermod --lock $ACCOUNT"
        ;;
    esac || fail "$P R1 and R2 calls differ: $(system_log)"
    if system_log | grep -E "^(sysadminctl|useradd|usermod|dscl) " | grep -qiE " (-p|--?pass(word)?|-password)( |\$)"; then
      fail "$P a user database call carried a password argument"
    fi
    expect_marker_nowhere
  done
}

# Prints the checksum, mode, and modification time of every file and
# directory below the data root of platform $P.
data_snapshot() {
  "$PYTHON" -I - "$DATA_ROOT" <<'PY'
import hashlib
import os
import sys

root = sys.argv[1]
for directory, dirs, files in os.walk(root):
    dirs.sort()
    for name in sorted(dirs + files):
        path = os.path.join(directory, name)
        info = os.lstat(path)
        digest = "-"
        if os.path.isfile(path):
            with open(path, "rb") as handle:
                digest = hashlib.sha256(handle.read()).hexdigest()
        print(os.path.relpath(path, root), oct(info.st_mode), info.st_mtime_ns, digest)
PY
}

case_bootstrap_rerun_converges() {
  local platform before after directory
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    echo yes >"$STATE/account_exists"
    bootstrap_args
    mkdir -m 700 "$DATA_ROOT/audit" "$DATA_ROOT/policies" "$DATA_ROOT/keys"
    printf 'audit line\n' >"$DATA_ROOT/audit/mainnet.jsonl"
    printf 'policy\n' >"$POLICY_FILE"
    printf 'key material\n' >"$DATA_ROOT/keys/entry"
    chmod 640 "$PROFILE_FILE"
    chmod 644 "$POLICY_FILE"
    chmod 600 "$DATA_ROOT/audit/mainnet.jsonl" "$DATA_ROOT/keys/entry"
    chmod 750 "$DATA_ROOT/profiles"
    touch -t 202001010000 "$PROFILE_FILE" "$POLICY_FILE" "$DATA_ROOT/audit/mainnet.jsonl"
    before=$(data_snapshot)
    chmod 755 "$HOME_DIR" "$RUN_DIR" "$DATA_ROOT"
    rmdir "$HOME_DIR/tmp"
    write_native_stub "$WORK/upgrade-cli" "STELLAR_AGENT_BUILD_MAINNET_WRITE=on upgrade"
    : >"$STATE/system.log"
    run_bootstrap --operator "$OPERATOR" --project "$PROJECT" --cli "$WORK/upgrade-cli"
    [ "$BOOT_RC" -eq 0 ] || fail "$P the rerun exited $BOOT_RC: $BOOT_ERR"
    cmp -s "$WORK/upgrade-cli" "$PREFIX/bin/stellar-agent-mcp" || fail "$P the rerun did not install the new binary under the alias"
    case "$BOOT_OUT" in
      *"R7 verifies the existing account $ACCOUNT"*) ;;
      *) fail "$P the rerun did not verify the existing account: $BOOT_OUT" ;;
    esac
    if system_log | grep -qE "^(sysadminctl|useradd) "; then
      fail "$P the rerun created the account again"
    fi
    cmp -s "$WORK/upgrade-cli" "$PREFIX/bin/stellar-agent" || fail "$P the rerun did not install the new binary"
    [ "$(host_facts "$PREFIX/bin/stellar-agent")" = "$ACCOUNT_UID 755" ] || fail "$P the new binary is not 0755"
    system_log | grep -qxF "chown 0:0 $PREFIX" || fail "$P the prefix was not made root-owned"
    after=$(data_snapshot)
    [ "$after" = "$before" ] || fail "$P the rerun changed the tree below the data root:
before:
$before
after:
$after"
    for directory in "$HOME_DIR" "$RUN_DIR" "$HOME_DIR/tmp" "$DATA_ROOT"; do
      [ "$(host_facts "$directory")" = "$ACCOUNT_UID 700" ] ||
        fail "$P the rerun left $directory at $(host_facts "$directory")"
    done
    [ "$(system_log | grep -cxF "chown $ACCOUNT .")" -ge 4 ] || fail "$P the rerun did not give the directories to the account"
    [ "$(cat "$BASE/etc/project")" = "$PROJECT" ] || fail "$P the project file differs"
    [ "$(host_facts "$BASE/etc/project")" = "$ACCOUNT_UID 644" ] || fail "$P the project file is not 0644"
    cp "$BASE/src/stellar-agent" "$PREFIX/bin/stellar-agent"
    # A symlink in place of a named directory refuses before a root step
    # follows it.
    rmdir "$HOME_DIR/tmp"
    ln -s "$WORK" "$HOME_DIR/tmp"
    run_bootstrap "${BOOT_ARGS[@]}"
    rm "$HOME_DIR/tmp"
    mkdir -m 700 "$HOME_DIR/tmp"
    [ "$BOOT_RC" -eq 65 ] || fail "$P a symlinked tmp directory exited $BOOT_RC"
    [ "$BOOT_ERR" = "bootstrap: refused: $(cd -P "$HOME_DIR" && pwd -P)/tmp is a symlink" ] ||
      fail "$P a symlinked tmp directory printed: $BOOT_ERR"
  done
}

# Fails when the refused bootstrap run of platform $P changed the account.
expect_account_unchanged() {
  if system_log | grep -qE "^(usermod|chown|visudo) |^dscl \. -(create|delete) "; then
    fail "$P a refused rerun changed the account: $(system_log)"
  fi
}

case_bootstrap_rerun_refuses_admin_account() {
  local platform group groups lookup lookups option output what
  for platform in $PLATFORMS; do
    use "$platform"
    echo yes >"$STATE/account_exists"
    bootstrap_args
    case "$P" in
      macos)
        groups="admin"
        lookups="-u||UID -Gn|staff|groups"
        ;;
      linux)
        groups="sudo wheel adm"
        lookups="-u|4321|UID -Gn||groups"
        ;;
    esac
    for group in $groups; do
      echo "staff $group" >"$STATE/account_groups"
      : >"$STATE/system.log"
      run_bootstrap "${BOOT_ARGS[@]}"
      [ "$BOOT_RC" -eq 65 ] || fail "$P an account in $group exited $BOOT_RC"
      [ "$BOOT_ERR" = "bootstrap: refused: the existing account $ACCOUNT belongs to the admin group $group" ] ||
        fail "$P an account in $group printed: $BOOT_ERR"
      expect_account_unchanged
    done
    reset_account
    echo yes >"$STATE/account_exists"
    echo "$WORK/elsewhere" >"$STATE/account_home"
    : >"$STATE/system.log"
    run_bootstrap "${BOOT_ARGS[@]}"
    [ "$BOOT_RC" -eq 65 ] || fail "$P an account with another home exited $BOOT_RC"
    [ "$BOOT_ERR" = "bootstrap: refused: the existing account $ACCOUNT has another home" ] ||
      fail "$P an account with another home printed: $BOOT_ERR"
    expect_account_unchanged
    reset_account
    echo yes >"$STATE/account_exists"
    # A failed lookup is no answer, also when it printed a plausible one.
    save_installation
    for lookup in $lookups; do
      IFS='|' read -r option output what <<<"$lookup"
      answer id_fails "$option"
      answer id_output "$output"
      : >"$STATE/system.log"
      run_bootstrap "${BOOT_ARGS[@]}"
      [ "${BOOT_ERR%%$'\n'*}" = "id: the user database does not answer" ] ||
        fail "$P a failed $what lookup hides the error of id: $BOOT_ERR"
      BOOT_ERR=${BOOT_ERR#*$'\n'}
      expect_bootstrap_refused_before_install "cannot read the $what of $ACCOUNT"
      expect_account_unchanged
    done
    answer id_fails ""
  done
}

# The forms the private-path cases run: each tier of each wrapper.
DRIFT_FORMS="cli-launch profile show
cli-launch keychain-unlock
cli-launch profile enable-mainnet --state
provision profile rotate-audit-key
provision profile init --network mainnet --rpc-url https://rpc.example
mcp-launch"

# Fails unless form $@ of platform $P refuses 65 with REASON_WANT before
# any native call and any keychain or daemon call.
refused_before_wallet() {
  : >"$STATE/calls.jsonl"
  : >"$STATE/system.log"
  refused_by_checks "$@"
  [ -z "$(system_calls)" ] || fail "$P '$*' made system calls after the refusal: $(system_calls)"
}

# Runs every form of DRIFT_FORMS on platform $P and expects the refusal
# REASON_WANT from each.
drift_refuses_every_form() {
  local form
  while IFS= read -r form; do
    set -f
    # shellcheck disable=SC2086 # The form words split on spaces by design.
    refused_before_wallet $form
    set +f
  done <<<"$DRIFT_FORMS"
}

# Prints the access control forms of platform $P that refuse on a
# directory ($1 directory) or a file ($1 file).
refusing_acl_forms() {
  case "$P/$1" in
    linux/directory) echo "access group mask default" ;;
    linux/file) echo "access group mask" ;;
    macos/*) echo "allow inherited allow-xattr" ;;
  esac
}

# Moves path $1 aside and puts a dangling symlink in its place;
# restore_from_symlink puts it back.
swap_for_dangling_symlink() {
  mv "$1" "$1.real"
  ln -s "$1.gone" "$1"
}

case_private_path_drift_all_wrappers() {
  local platform entry path name mode kind form drifted
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    for entry in "$HOME_DIR|the home directory|700|directory" "$DATA_ROOT|the data root|700|directory" \
      "$PROFILE_FILE|the profile|600|file"; do
      IFS='|' read -r path name mode kind <<<"$entry"
      drifted=750
      [ "$kind" = directory ] || drifted=640
      chmod "$drifted" "$path"
      REASON_WANT="$name does not have mode 0$mode"
      drift_refuses_every_form
      chmod "$mode" "$path"
      REASON_WANT="$name is a symlink"
      swap_for_symlink "$path"
      drift_refuses_every_form
      restore_from_symlink "$path"
      # prepare_account enters the home before the tier checks, so a
      # dangling home refuses there.
      [ "$path" != "$HOME_DIR" ] || REASON_WANT="the home directory is not accessible"
      swap_for_dangling_symlink "$path"
      drift_refuses_every_form
      restore_from_symlink "$path"
      if [ "$P" = "$OTHER_PLATFORM" ]; then
        printf '%s\t%s\n' "$FOREIGN_UID" "$path" >"$STATE/owners"
        REASON_WANT="$name is not owned by the wallet account"
        drift_refuses_every_form
        : >"$STATE/owners"
      fi
      REASON_WANT="$name carries an access control list"
      for form in $(refusing_acl_forms "$kind"); do
        set_acl "$form" "$path"
        drift_refuses_every_form
        clear_acl "$path"
      done
      if [ "$P" = macos ]; then
        # Extended attributes can hide the ACL marker in ls's mode field.
        for form in deny deny-xattr xattr; do
          set_acl "$form" "$path"
          run cli-launch profile show
          [ "$RC" -eq 0 ] || fail "$P $form on $name refused: $ERR"
          clear_acl "$path"
        done
      fi
    done
    run cli-launch profile show
    [ "$RC" -eq 0 ] || fail "$P the restored tree refused: $ERR"
  done
}

case_acl_inspection_error_refuses() {
  local platform tool form entry path name
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    if [ "$P" = linux ]; then
      REASON_WANT="the home directory cannot be inspected"
      for tool in missing unexecutable; do
        with_getfacl "$WORK/getfacl-$tool"
        drift_refuses_every_form
        restore_edits
      done
    fi
    for entry in "$HOME_DIR|the home directory" "$DATA_ROOT|the data root" "$PROFILE_FILE|the profile"; do
      IFS='|' read -r path name <<<"$entry"
      REASON_WANT="$name cannot be inspected"
      if [ "$P" = linux ]; then
        printf '%s\n' "$path" >"$WORK/getfacl-target"
        for tool in fail empty malformed; do
          with_getfacl "$WORK/getfacl-$tool"
          drift_refuses_every_form
          restore_edits
        done
        : >"$WORK/getfacl-target"
      else
        for form in fail empty unreadable plain garbled fail-xattr garbled-xattr; do
          # On a macOS host the path also carries an extended attribute, as
          # a file does on a host that tags new files, so its real ls
          # prints @.
          [ "$P" != "$HOST_PLATFORM" ] || set_acl xattr "$path"
          set_acl "$form" "$path"
          drift_refuses_every_form
          clear_acl "$path"
        done
      fi
    done
    # The base entries alone, also among comment and empty lines, or on
    # macOS deny entries alone, pass; an access entry and a default entry
    # refuse.
    run cli-launch profile show
    [ "$RC" -eq 0 ] || fail "$P the base entries refused: $ERR"
    if [ "$P" = linux ]; then
      with_getfacl "$WORK/getfacl-commented"
      run cli-launch profile show
      restore_edits
      [ "$RC" -eq 0 ] || fail "$P the base entries among comments refused: $ERR"
    fi
    if [ "$P" = macos ]; then
      set_acl deny "$PROFILE_FILE"
      run cli-launch profile show
      [ "$RC" -eq 0 ] || fail "$P deny entries refused: $ERR"
      clear_acl "$PROFILE_FILE"
      set_acl allow "$PROFILE_FILE"
    else
      set_acl access "$PROFILE_FILE"
    fi
    REASON_WANT="the profile carries an access control list"
    drift_refuses_every_form
    clear_acl "$PROFILE_FILE"
    if [ "$P" = linux ]; then
      set_acl default "$DATA_ROOT"
      REASON_WANT="the data root carries an access control list"
      drift_refuses_every_form
      clear_acl "$DATA_ROOT"
    fi
  done
}

# The provision forms that write into a remote or policy directory: the
# form, the directory below the data root, and its name in a refusal.
HELPER_FORMS="remote-cert|remote|the remote directory
remote-key|remote|the remote directory
policy-install|policies|the policy directory"

# Prints the standard input of helper form $1.
helper_input() {
  case "$1" in
    remote-cert) printf '%s' "$CERT_PEM" ;;
    policy-install) printf '%s' "$POLICY_TEXT" ;;
  esac
}

# Fails unless helper form $1 of platform $P refuses 65 with REASON_WANT
# before the eligibility query, with no prompt and no file in directory
# $2.
helper_refused_before_wallet() {
  : >"$STATE/calls.jsonl"
  run_destination_form "$1" "$(helper_input "$1")"
  expect_refusal 65 "$REASON_WANT" "$1"
  expect_native
  if [ "$1" = remote-key ] && [ -n "$TTY_OUTPUT" ]; then
    fail "$P remote-key prompted before the refusal: $TTY_OUTPUT"
  fi
  if [ -d "$2" ] && [ -n "$(names_in "$2")" ]; then
    fail "$P $1 wrote into $2: $(names_in "$2" | tr '\n' ' ')"
  fi
}

case_helper_directory_drift_before_wallet() {
  local platform form dir name path acl
  for platform in $PLATFORMS; do
    while IFS='|' read -r form dir name; do
      reset_platform "$platform"
      path="$DATA_ROOT/$dir"
      mkdir -m 750 "$path"
      REASON_WANT="$name does not have mode 0700"
      helper_refused_before_wallet "$form" "$path"
      chmod 700 "$path"
      REASON_WANT="$name is a symlink"
      swap_for_symlink "$path"
      helper_refused_before_wallet "$form" "$path.real"
      restore_from_symlink "$path"
      swap_for_dangling_symlink "$path"
      helper_refused_before_wallet "$form" "$path.real"
      restore_from_symlink "$path"
      if [ "$P" = "$OTHER_PLATFORM" ]; then
        printf '%s\t%s\n' "$FOREIGN_UID" "$path" >"$STATE/owners"
        REASON_WANT="$name is not owned by the wallet account"
        helper_refused_before_wallet "$form" "$path"
        : >"$STATE/owners"
      fi
      REASON_WANT="$name carries an access control list"
      for acl in $(refusing_acl_forms directory); do
        set_acl "$acl" "$path"
        helper_refused_before_wallet "$form" "$path"
        clear_acl "$path"
      done
      : >"$STATE/calls.jsonl"
      run_destination_form "$form" "$(helper_input "$form")"
      [ "$RC" -eq 0 ] || fail "$P $form into the restored directory exited $RC: $ERR"
    done <<<"$HELPER_FORMS"
  done
}

case_private_directory_recheck_after_creation() {
  local platform form dir name
  for platform in $PLATFORMS; do
    while IFS='|' read -r form dir name; do
      reset_platform "$platform"
      # A mkdir that leaves the new directory at mode 0750.
      # shellcheck disable=SC2016 # The stub body expands when the stub runs.
      printf '#!/bin/sh\n/bin/mkdir "$@" && /bin/chmod 750 "$3"\n' >"$STUBS/mkdir"
      chmod 755 "$STUBS/mkdir"
      : >"$STATE/calls.jsonl"
      run_destination_form "$form" "$(helper_input "$form")"
      rm "$STUBS/mkdir"
      expect_refusal 65 "$name does not have mode 0700" "$form into a new directory"
      expect_native "$PREDICATE"
      [ -d "$DATA_ROOT/$dir" ] || fail "$P $form created no directory"
      [ -z "$(names_in "$DATA_ROOT/$dir")" ] || fail "$P $form wrote into the new directory"
      if [ "$form" = remote-key ] && [ -n "$TTY_OUTPUT" ]; then
        fail "$P remote-key prompted before the refusal: $TTY_OUTPUT"
      fi
    done <<<"$HELPER_FORMS"
  done
}

# Prints the tier B forms of platform $P.
b_forms() {
  echo "cli-launch keychain-unlock"
  echo "cli-launch profile enable-mainnet --state"
  if [ "$P" = macos ]; then
    echo "cli-launch keychain-access-lists"
  fi
  echo "provision profile init --network mainnet --rpc-url https://rpc.example"
}

# Runs tier B form $@ of platform $P with the input it needs and fails
# unless it reaches its action: the --state form exits with the native
# state, the others with 0.
b_form_admitted() {
  : >"$STATE/calls.jsonl"
  if [ "$*" = "cli-launch keychain-unlock" ] && [ "$P" = linux ]; then
    feed_tty "keyring-value"
    run "$@"
    close_tty
  elif [ "$*" = "cli-launch keychain-unlock" ]; then
    STDIN_TEXT=$'keychain-value\nkeychain-value\n' run "$@"
  else
    run "$@"
  fi
  case "$*" in
    *--state) [ "$RC" -eq 3 ] ;;
    *) [ "$RC" -eq 0 ] ;;
  esac || fail "$P '$*' exited $RC: $ERR"
}

case_tier_b_existing_profile_private() {
  local platform form acl
  for platform in $PLATFORMS; do
    use "$platform"
    while IFS= read -r form; do
      set -f
      # shellcheck disable=SC2086 # The form words split on spaces by design.
      set -- $form
      set +f
      reset_platform "$platform"
      rm "$PROFILE_FILE"
      b_form_admitted "$@"
      reset_platform "$platform"
      b_form_admitted "$@"
      chmod 644 "$PROFILE_FILE"
      REASON_WANT="the profile does not have mode 0600"
      refused_before_wallet "$@"
      chmod 600 "$PROFILE_FILE"
      if [ "$P" = "$OTHER_PLATFORM" ]; then
        printf '%s\t%s\n' "$FOREIGN_UID" "$PROFILE_FILE" >"$STATE/owners"
        REASON_WANT="the profile is not owned by the wallet account"
        refused_before_wallet "$@"
        : >"$STATE/owners"
      fi
      REASON_WANT="the profile is a symlink"
      swap_for_symlink "$PROFILE_FILE"
      refused_before_wallet "$@"
      restore_from_symlink "$PROFILE_FILE"
      swap_for_dangling_symlink "$PROFILE_FILE"
      refused_before_wallet "$@"
      restore_from_symlink "$PROFILE_FILE"
      REASON_WANT="the profile carries an access control list"
      for acl in $(refusing_acl_forms file); do
        set_acl "$acl" "$PROFILE_FILE"
        refused_before_wallet "$@"
        clear_acl "$PROFILE_FILE"
      done
      if [ "$P" = macos ]; then
        set_acl deny "$PROFILE_FILE"
        b_form_admitted "$@"
        clear_acl "$PROFILE_FILE"
      fi
    done < <(b_forms)
    # P and R still require a present profile, and keychain-lock stays R.
    reset_platform "$platform"
    rm "$PROFILE_FILE"
    REASON_WANT="the profile is missing"
    refused_before_wallet cli-launch profile show
    refused_before_wallet cli-launch keychain-lock
    refused_before_wallet provision profile rotate-audit-key
    refused_before_wallet mcp-launch
  done
}

# Prints the command that removes the access control entries of directory
# $1 on platform $P, as bootstrap names it.
repair_of() {
  case "$P" in
    macos) printf "chmod -N '%s'" "$1" ;;
    linux) printf "setfacl -b -k '%s'" "$1" ;;
  esac
}

# Saves the installed wrapper and the tree below the data root of platform
# $P for expect_bootstrap_refused_before_install.
save_installation() {
  cp "$PREFIX/cli-launch" "$WORK/cli-launch.before"
  DATA_BEFORE=$(data_snapshot)
}

# Fails unless the bootstrap run of platform $P refused 65 with reason $1
# before any install step: no root-owned install and no visudo call, the
# installed wrapper as saved, and with $2 not set to new, the tree below
# the data root as saved.
expect_bootstrap_refused_before_install() {
  [ "$BOOT_RC" -eq 65 ] || fail "$P bootstrap exited $BOOT_RC, expected 65 with '$1': $BOOT_ERR"
  [ "$BOOT_ERR" = "bootstrap: refused: $1" ] || fail "$P bootstrap printed '$BOOT_ERR', expected '$1'"
  if system_log | grep -qE "^(chown 0:0|visudo) "; then
    fail "$P a refused bootstrap reached an install step: $(system_log)"
  fi
  cmp -s "$PREFIX/cli-launch" "$WORK/cli-launch.before" || fail "$P a refused bootstrap replaced a wrapper"
  if [ "${2-}" != new ] && [ "$(data_snapshot)" != "$DATA_BEFORE" ]; then
    fail "$P a refused bootstrap changed the tree below the data root"
  fi
}

# Fails when the bootstrap run of platform $P reached an account step.
expect_no_account_step() {
  if system_log | grep -qE "^(sysadminctl|useradd|usermod|dscl|getent|chown|visudo) |^id -u $ACCOUNT\$|^id -Gn "; then
    fail "$P bootstrap reached an account step: $(system_log)"
  fi
}

# Makes the access control inspection of path $1 fail for the bootstrap
# copy of platform $P: a failing getfacl for that path on Linux, an ls
# that fails for it on macOS. restore_edits and clear_acl undo it.
bootstrap_inspection_fails() {
  if [ "$P" = linux ]; then
    printf '%s\n' "$1" >"$WORK/getfacl-target"
    edit_file "$BASE/deploy/bootstrap.sh" "GETFACL_TOOL='$(rendered_getfacl)'" "GETFACL_TOOL='$WORK/getfacl-fail'"
  else
    set_acl fail "$1"
  fi
}

case_bootstrap_acl_postcondition() {
  local platform dir form forms parent
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    echo yes >"$STATE/account_exists"
    bootstrap_args
    save_installation
    case "$P" in
      macos) forms="allow inherited allow-xattr" ;;
      linux) forms="access default" ;;
    esac
    for dir in "$HOME_DIR" "$RUN_DIR" "$HOME_DIR/tmp" "$DATA_ROOT"; do
      for form in $forms; do
        set_acl "$form" "$dir"
        : >"$STATE/system.log"
        run_bootstrap "${BOOT_ARGS[@]}"
        clear_acl "$dir"
        expect_bootstrap_refused_before_install "$dir carries an access control list; remove it with: $(repair_of "$dir")"
      done
      bootstrap_inspection_fails "$dir"
      : >"$STATE/system.log"
      run_bootstrap "${BOOT_ARGS[@]}"
      restore_edits
      : >"$WORK/getfacl-target"
      clear_acl "$dir"
      expect_bootstrap_refused_before_install "$dir cannot be inspected for an access control list"
    done
    # A data root that bootstrap creates under a parent whose entries it
    # inherits refuses the same way.
    parent=$(dirname "$DATA_ROOT")
    mv "$DATA_ROOT" "$WORK/data-root.aside"
    case "$P/$HOST_PLATFORM" in
      linux/linux) setfacl -d -m "u:$ACCOUNT_UID:r-x" "$parent" || fail "setfacl failed on $parent" ;;
      macos/macos) chmod +a "everyone allow read,file_inherit,directory_inherit" "$parent" ;;
      linux/*) set_acl access "$DATA_ROOT" ;;
      *) set_acl inherited "$DATA_ROOT" ;;
    esac
    : >"$STATE/system.log"
    run_bootstrap "${BOOT_ARGS[@]}"
    clear_acl "$parent"
    expect_bootstrap_refused_before_install \
      "$DATA_ROOT carries an access control list; remove it with: $(repair_of "$DATA_ROOT")" new
    rm -rf "$DATA_ROOT"
    mv "$WORK/data-root.aside" "$DATA_ROOT"
    # An entry on a parent of the data root, and on macOS a deny entry on
    # the home, do not refuse.
    case "$P" in
      macos) set_acl allow "$parent" ;;
      linux) set_acl access "$parent" ;;
    esac
    run_bootstrap "${BOOT_ARGS[@]}"
    clear_acl "$parent"
    [ "$BOOT_RC" -eq 0 ] || fail "$P an entry on a parent of the data root refused: $BOOT_ERR"
    if [ "$P" = macos ]; then
      for form in deny deny-xattr xattr; do
        set_acl "$form" "$HOME_DIR"
        run_bootstrap "${BOOT_ARGS[@]}"
        clear_acl "$HOME_DIR"
        [ "$BOOT_RC" -eq 0 ] || fail "$P $form on the home refused: $BOOT_ERR"
      done
    fi
    # getfacl is a Linux prerequisite, checked before any account step.
    edit_file "$BASE/deploy/bootstrap.sh" "GETFACL_TOOL='$(rendered_getfacl)'" "GETFACL_TOOL='$WORK/getfacl-missing'"
    : >"$STATE/system.log"
    save_installation
    run_bootstrap "${BOOT_ARGS[@]}"
    restore_edits
    if [ "$P" = linux ]; then
      expect_bootstrap_refused_before_install "getfacl is missing at $WORK/getfacl-missing; install the acl package"
      expect_no_account_step
    else
      [ "$BOOT_RC" -eq 0 ] || fail "$P a macOS bootstrap needed getfacl: $BOOT_ERR"
    fi
    run_bootstrap "${BOOT_ARGS[@]}"
    [ "$BOOT_RC" -eq 0 ] || fail "$P the restoring bootstrap exited $BOOT_RC: $BOOT_ERR"
    # The getfacl path is a fixed value that must fit a quoted word.
    save_installation
    edit_file "$BASE/deploy/bootstrap.sh" "GETFACL_TOOL='$(rendered_getfacl)'" "GETFACL_TOOL=\"$WORK/get'facl\""
    : >"$STATE/system.log"
    run_bootstrap "${BOOT_ARGS[@]}"
    restore_edits
    expect_bootstrap_refused_before_install "a fixed value holds a quote or a line break"
    # After the repair, a rerun converges.
    run_bootstrap "${BOOT_ARGS[@]}"
    [ "$BOOT_RC" -eq 0 ] || fail "$P the rerun after the repair exited $BOOT_RC: $BOOT_ERR"
  done
}

case_bootstrap_renders_acl_helper() {
  local platform wrapper count
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    echo yes >"$STATE/account_exists"
    bootstrap_args
    for wrapper in mcp-launch cli-launch provision; do
      if grep -qE '^[[:space:]]*(\.|source)[[:space:]].*acl-check' "$PREFIX/$wrapper"; then
        fail "$P the installed $wrapper sources the helper"
      fi
      if grep -qE '^# acl-check: (begin|end)$' "$PREFIX/$wrapper"; then
        fail "$P the installed $wrapper keeps a marker line"
      fi
      count=$("$PYTHON" -I -c 'import sys; print(open(sys.argv[1]).read().count(open(sys.argv[2]).read()))' \
        "$PREFIX/$wrapper" "$DEPLOY/acl-check.sh")
      [ "$count" -eq 1 ] || fail "$P the installed $wrapper holds the helper text $count times"
    done
    # The installed wrappers check access control entries with the
    # checkout's helper gone.
    mv "$BASE/deploy/acl-check.sh" "$WORK/acl-check.aside"
    case "$P" in
      macos) set_acl allow "$DATA_ROOT" ;;
      linux) set_acl access "$DATA_ROOT" ;;
    esac
    REASON_WANT="the data root carries an access control list"
    drift_refuses_every_form
    clear_acl "$DATA_ROOT"
    run cli-launch profile show
    [ "$RC" -eq 0 ] || fail "$P the installed wrapper without the checkout refused: $ERR"
    # A missing helper refuses before any account or install step.
    save_installation
    : >"$STATE/system.log"
    run_bootstrap "${BOOT_ARGS[@]}"
    mv "$WORK/acl-check.aside" "$BASE/deploy/acl-check.sh"
    expect_bootstrap_refused_before_install "$BASE/deploy/acl-check.sh is missing"
    expect_no_account_step
    # So does a symlink in place of the helper file.
    mv "$BASE/deploy/acl-check.sh" "$WORK/acl-check.aside"
    ln -s "$WORK/acl-check.aside" "$BASE/deploy/acl-check.sh"
    : >"$STATE/system.log"
    run_bootstrap "${BOOT_ARGS[@]}"
    rm "$BASE/deploy/acl-check.sh"
    mv "$WORK/acl-check.aside" "$BASE/deploy/acl-check.sh"
    expect_bootstrap_refused_before_install "$BASE/deploy/acl-check.sh is missing"
    expect_no_account_step
    # A wrapper template without both marker lines, with two begin lines,
    # with two end lines, or with the end before the begin refuses the
    # same way.
    for wrapper in mcp-launch cli-launch provision; do
      for count in none begins ends reversed; do
        case "$count" in
          none)
            edit_file "$BASE/deploy/$wrapper" "# acl-check: begin" "# acl-check: none"
            edit_file "$BASE/deploy/$wrapper" "# acl-check: end" "# acl-check: none either"
            ;;
          begins) edit_file "$BASE/deploy/$wrapper" "# acl-check: begin" $'# acl-check: begin\n# acl-check: begin' ;;
          ends) edit_file "$BASE/deploy/$wrapper" "# acl-check: end" $'# acl-check: end\n# acl-check: end' ;;
          reversed)
            edit_file "$BASE/deploy/$wrapper" "# acl-check: begin" "# acl-check: swapped"
            edit_file "$BASE/deploy/$wrapper" "# acl-check: end" "# acl-check: begin"
            edit_file "$BASE/deploy/$wrapper" "# acl-check: swapped" "# acl-check: end"
            ;;
        esac
        : >"$STATE/system.log"
        run_bootstrap "${BOOT_ARGS[@]}"
        restore_edits
        expect_bootstrap_refused_before_install "$BASE/deploy/$wrapper does not hold one acl-check block"
        expect_no_account_step
      done
    done
    run_bootstrap "${BOOT_ARGS[@]}"
    [ "$BOOT_RC" -eq 0 ] || fail "$P the restoring bootstrap exited $BOOT_RC: $BOOT_ERR"
  done
}

# The remote-key prompt on the terminal.
KEY_PROMPT="Remote approval private key (PEM): "

# Prints the scripted terminal pairs that type the lines $@ after the
# remote-key prompt.
key_pairs() {
  "$PYTHON" -I -c 'import json, sys; print(json.dumps([[sys.argv[1], sys.argv[2:]]]))' "$KEY_PROMPT" "$@"
}

# Prints the scripted terminal pairs that paste a PEM private key after
# the remote-key prompt: the BEGIN line, $1 body lines of $2 letters, a
# body line of $3 letters unless $3 is 0, and the END line.
sized_key_pairs() {
  "$PYTHON" -I -c 'import json, sys
count, length, last = map(int, sys.argv[2:5])
body = ["a" * length] * count + (["b" * last] if last else [])
print(json.dumps([[sys.argv[1], ["-----BEGIN PRIVATE KEY-----", *body, "-----END PRIVATE KEY-----"]]]))' \
    "$KEY_PROMPT" "$1" "$2" "$3"
}

# Runs provision remote-key of platform $P on a scripted terminal with
# echo on that types pairs $1. Sets the run results, TTY_OUTPUT, and
# TTY_ECHO.
paste_remote_key() {
  : >"$STATE/calls.jsonl"
  script_tty on "$1"
  run_bounded provision remote-key
  close_tty
}

# Runs wrapper $1 of platform $P with arguments $2... as run does, and
# fails when it has not ended after five seconds; it then ends it with
# TERM.
run_bounded() {
  local wrapper=$1 tries=0
  shift
  RC=0
  if [ -n "${STDIN_TEXT+set}" ]; then
    printf '%s' "$STDIN_TEXT" | "$PREFIX/$wrapper" "$@" >"$WORK/run.out" 2>"$WORK/run.err" &
  else
    "$PREFIX/$wrapper" "$@" </dev/null >"$WORK/run.out" 2>"$WORK/run.err" &
  fi
  PID=$!
  while kill -0 "$PID" 2>/dev/null; do
    tries=$((tries + 1))
    if [ "$tries" -gt 100 ]; then
      kill -TERM "$PID" 2>/dev/null || true
      wait "$PID" 2>/dev/null || true
      fail "$P $wrapper $* did not end within five seconds"
    fi
    sleep 0.05
  done
  wait "$PID" || RC=$?
  OUT=$(cat "$WORK/run.out")
  ERR=$(cat "$WORK/run.err")
}

# Installs a remote key of platform $P whose bytes a refusal must keep.
install_old_key() {
  mkdir -m 700 "$DATA_ROOT/remote"
  printf 'old key\n' >"$DATA_ROOT/remote/key.pem"
  chmod 600 "$DATA_ROOT/remote/key.pem"
}

# Fails unless the remote-key run refused with reason $1 after the
# predicate, kept the installed key, left no staged file, and, unless $2
# is untouched, left echo on.
expect_key_refused() {
  expect_refusal 65 "$1" "remote-key"
  expect_native "$PREDICATE"
  [ "$(cat "$DATA_ROOT/remote/key.pem")" = "old key" ] || fail "$P a refused paste changed key.pem"
  [ "$(names_in "$DATA_ROOT/remote")" = key.pem ] || fail "$P a refused paste left $(names_in "$DATA_ROOT/remote" | tr '\n' ' ')"
  if [ "${2-}" != untouched ]; then
    case "$TTY_ECHO" in
      *"final on "*) ;;
      *) fail "$P a refused paste left echo off: $TTY_ECHO" ;;
    esac
  fi
}

case_remote_key_terminal_only() {
  local platform label want
  for platform in $PLATFORMS; do
    for label in "" "EC " "RSA "; do
      reset_platform "$platform"
      want="-----BEGIN ${label}PRIVATE KEY-----"$'\n'"$MARKER"$'\n'"MIIE+/="$'\n'"-----END ${label}PRIVATE KEY-----"$'\n'
      # A key on standard input never reaches the file.
      STDIN_TEXT=$'-----BEGIN PRIVATE KEY-----\nSTDIN-KEY-LINE\n-----END PRIVATE KEY-----\n' paste_remote_key \
        "$(key_pairs "-----BEGIN ${label}PRIVATE KEY-----" "$MARKER" "MIIE+/=" "-----END ${label}PRIVATE KEY-----")"
      [ "$RC" -eq 0 ] || fail "$P remote-key '$label' exited $RC: $ERR"
      [ "$(cat "$DATA_ROOT/remote/key.pem"; printf x)" = "${want}x" ] ||
        fail "$P key.pem '$label' holds: $(cat "$DATA_ROOT/remote/key.pem")"
      [ "$(host_facts "$DATA_ROOT/remote/key.pem")" = "$ACCOUNT_UID 600" ] || fail "$P key.pem is not 0600"
      [ "$TTY_OUTPUT" = "$KEY_PROMPT" ] || fail "$P remote-key wrote '$TTY_OUTPUT' to the terminal"
      [ "$TTY_ECHO" = "off off off off final on " ] || fail "$P the echo flag around the paste: $TTY_ECHO"
      [ -z "$OUT$ERR" ] || fail "$P remote-key wrote output: $OUT$ERR"
      [ "$(names_in "$DATA_ROOT/remote")" = key.pem ] || fail "$P remote-key left a staged file"
      expect_native "$PREDICATE"
    done
  done
}

case_remote_key_terminal_errors() {
  local platform variant mock reason
  for platform in $PLATFORMS; do
    for variant in empty-state disable-echo prompt-write; do
      reset_platform "$platform"
      install_old_key
      reason="no terminal is available for the prompt"
      # shellcheck disable=SC2016 # The mocks expand in the rendered wrapper.
      case "$variant" in
        empty-state) mock='stty() { [ "$1" != -g ] || return 0; command stty "$@"; }' ;;
        disable-echo) mock='stty() { [ "$1" != -echo ] || return 1; command stty "$@"; }' ;;
        prompt-write)
          mock='printf() { [ "${2-}" != "Remote approval private key (PEM)" ] || return 1; builtin printf "$@"; }'
          reason="the terminal does not take the prompt"
          ;;
      esac
      edit_file "$PREFIX/provision" 'prompt_pem() {' "$mock
prompt_pem() {"
      : >"$STATE/calls.jsonl"
      feed_tty ''
      run_bounded provision remote-key
      close_tty
      expect_key_refused "$reason" untouched
      restore_edits
    done
  done
}

case_remote_key_prompt_refusals() {
  local platform
  for platform in $PLATFORMS; do
    reset_platform "$platform"
    install_old_key
    rm "$TTY"
    : >"$STATE/calls.jsonl"
    run provision remote-key
    expect_key_refused "no terminal is available for the prompt" untouched
    # A terminal path that is no terminal: stty cannot save its state.
    reset_platform "$platform"
    install_old_key
    run provision remote-key
    expect_key_refused "no terminal is available for the prompt" untouched
    reset_platform "$platform"
    install_old_key
    paste_remote_key "$(key_pairs "")"
    expect_key_refused "the prompt received no value"
    paste_remote_key "$(key_pairs "<EOF>")"
    expect_key_refused "the prompt received no value"
    paste_remote_key "$(key_pairs "MIIEtest" "-----END PRIVATE KEY-----")"
    expect_key_refused "the terminal input is not a PEM private key"
    paste_remote_key "$(key_pairs "-----BEGIN PRIVATE KEY-----" x "-----BEGIN PRIVATE KEY-----" "-----END PRIVATE KEY-----")"
    expect_key_refused "the terminal input is not a PEM private key"
    paste_remote_key "$(key_pairs "-----BEGIN EC PRIVATE KEY-----" x "-----END PRIVATE KEY-----")"
    expect_key_refused "the terminal input is not a PEM private key"
    paste_remote_key "$(key_pairs "-----BEGIN PRIVATE KEY-----" x "<EOF>")"
    expect_key_refused "the terminal input ended before the PEM end line"
    # A last line without a line feed ends the reading: the terminal gives
    # no second end of input, so a further read would wait.
    : >"$STATE/calls.jsonl"
    script_tty on "$(key_pairs "-----BEGIN PRIVATE KEY-----" "<NOEOL>x" "<EOF>" "<EOF>")"
    run_bounded provision remote-key
    close_tty
    expect_key_refused "the terminal input ended before the PEM end line"
    # 201 lines and 65,537 bytes refuse; 200 lines and 65,536 bytes pass.
    paste_remote_key "$(sized_key_pairs 199 1 0)"
    expect_key_refused "the terminal input exceeds the PEM size limit"
    paste_remote_key "$(sized_key_pairs 65 999 482)"
    expect_key_refused "the terminal input exceeds the PEM size limit"
    paste_remote_key "$(sized_key_pairs 198 1 0)"
    [ "$RC" -eq 0 ] || fail "$P a key of 200 lines exited $RC: $ERR"
    [ "$(wc -l <"$DATA_ROOT/remote/key.pem" | tr -d ' ')" -eq 200 ] || fail "$P the key of 200 lines differs"
    paste_remote_key "$(sized_key_pairs 65 999 481)"
    [ "$RC" -eq 0 ] || fail "$P a key of 65,536 bytes exited $RC: $ERR"
    [ "$(wc -c <"$DATA_ROOT/remote/key.pem" | tr -d ' ')" -eq 65536 ] || fail "$P the key of 65,536 bytes differs"
  done
}

# A wrapper that the harness starts as a background job ignores INT, so
# the case sends TERM and HUP.
case_remote_key_signal_restores_terminal() {
  local platform pid tries signal want
  for platform in $PLATFORMS; do
    for signal in TERM HUP; do
      reset_platform "$platform"
      install_old_key
      : >"$STATE/calls.jsonl"
      script_tty on "[]"
      "$PREFIX/provision" remote-key </dev/null >"$WORK/run.out" 2>"$WORK/run.err" &
      pid=$!
      tries=0
      until grep -qF "$KEY_PROMPT" "$BASE/tty-output" 2>/dev/null; do
        tries=$((tries + 1))
        [ "$tries" -le 100 ] || fail "$P remote-key wrote no prompt: $(cat "$WORK/run.err")"
        sleep 0.05
      done
      kill -s "$signal" "$pid"
      tries=0
      while kill -0 "$pid" 2>/dev/null; do
        tries=$((tries + 1))
        [ "$tries" -le 100 ] || fail "$P remote-key did not end within five seconds of $signal"
        sleep 0.05
      done
      RC=0
      wait "$pid" || RC=$?
      close_tty
      want=$((128 + $(kill -l "$signal")))
      [ "$RC" -eq "$want" ] || fail "$P remote-key under $signal exited $RC: $(cat "$WORK/run.err")"
      [ "$TTY_ECHO" = "final on " ] || fail "$P $signal left the echo flag: $TTY_ECHO"
      [ "$(cat "$DATA_ROOT/remote/key.pem")" = "old key" ] || fail "$P $signal changed key.pem"
      [ "$(names_in "$DATA_ROOT/remote")" = key.pem ] || fail "$P $signal left a staged file"
      expect_native "$PREDICATE"
    done
  done
}

# The real error envelope of a held audit writer, as the CLI prints it.
WRITER_LOCKED_ENVELOPE='{
  "ok": false,
  "error": {
    "code": "audit.chain_key_unavailable",
    "message": "profile '"'"'mainnet'"'"' cannot be audited: audit.writer_locked: an active audit writer holds this profile'"'"'s lock (for example, a running stellar-agent-mcp server); stop the process using this profile, retry the command, then restart the server if needed; the command refuses to proceed unaudited. See docs/maintainers/audit-log-recovery.md"
  },
  "request_id": "req-writer"
}'

# Writes to file $1 the stand-in of the three wrappers, which each
# validation root links as prefix/<wrapper>; it reads the root and the
# wrapper from its own path. It logs its arguments and the digest of a
# file on its standard input, and it keeps
# the wallet state that the recipe order depends on in the state directory
# of the root: the profile, the enrollment, the installed policies, the
# signatures, enablement, and the final check. A form out of order fails
# as the wallet refuses it: a lock or a profile form without a profile
# refuses with 65; an enrollment after a signature, or without a terminal
# on standard input and standard error, exits 1; an installed-origin
# enrollment before the origin policy, enablement before the policy that
# holds the credential, the check without a signature after enablement,
# and a runtime form before the check exit 1. The root actions that the
# validators print are files of the state directory: symlink, owner, and
# acl make profile show refuse with the reason of that drift, and holder
# stands for the maintainer's MCP server. The conf file holds key=value
# choices of a case: each fail line names the form words of a step that
# exits 1; each unknown line those of a step the binary does not know (exit
# 2); serve=allow lets a serve form start beside a server;
# eligibility=open lets enroll-signer run after enablement; argument is
# the exit of a caller --profile (64); race is the answer of
# rotate-audit-key while the holder runs (locked, refused, rotated,
# other); mcp makes the server answer with an error, for id 2, without a
# result, or with both a result and an error, or stay after the end of
# its input (error, id2, noresult, both, deaf); daemons=replaced makes keychain-unlock start
# new daemons. The mode file keeps the read-attempt modes: in modes b and
# d the keychain dump holds no wallet item, in mode d the signer
# enrollment fails, and in mode h the server writes a status line to
# standard error. The ceremonies print a single-use URL with the marker on
# standard error.
write_validation_wrapper() {
  {
    printf '#!/bin/bash -p\nPERL=%q\nMARKER=%q\nWRITER_LOCKED_ENVELOPE=%q\n' \
      "$PERL" "$MARKER" "$WRITER_LOCKED_ENVELOPE"
    cat <<'STUB'
ROOT=${0%/prefix/*}
NAME=${0##*/}
LOG="$ROOT/calls.log"
STATE="$ROOT/state"
{
  printf '%s' "$NAME"
  for word in "$@"; do
    printf '\t%s' "$word"
  done
  printf '\n'
} >>"$LOG"
MODE=$(<"$ROOT/mode")
FORM="$NAME $*"
# Read the live configuration with shell builtins: every wrapper call and
# each deaf-server poll consults it.
conf() {
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    if [ "${line%%=*}" = "$1" ]; then
      printf '%s\n' "${line#*=}"
      return 0
    fi
  done <"$ROOT/conf"
}
configured() {
  local line
  while IFS= read -r line || [ -n "$line" ]; do
    [ "$line" != "$1" ] || return 0
  done <"$ROOT/conf"
  return 1
}
has() { [ -e "$STATE/$1" ]; }
refuse() {
  echo "stellar-agent-wrapper: refused: $2" >&2
  exit "$1"
}
fail() {
  printf '{"ok":false,"error":{"code":"stub.%s","message":"refused by the recipe model"}}\n' "$1" >&2
  exit 1
}
digest() {
  printf 'stdin\t%s\n' "$("$PERL" -MDigest::SHA -e 'binmode STDIN; print Digest::SHA->new(256)->addfile(*STDIN)->hexdigest, "\n"')" >>"$LOG"
}
# The checks of tiers P and R on the home and the profile.
private() {
  ! has acl || refuse 65 "the home directory carries an access control list"
  ! has symlink || refuse 65 "the profile is a symlink"
  ! has owner || refuse 65 "the profile is not owned by the wallet account"
  has profile || refuse 65 "the profile is missing"
}
terminal() { [ -t 0 ] && [ -t 2 ] || fail no_terminal; }
runtime() { has checked || fail runtime_before_check; }
! configured "fail=$FORM" || fail step
if configured "unknown=$FORM"; then
  echo "error: unexpected argument found" >&2
  exit 2
fi
case "$*" in
  *--profile*) refuse "$(conf argument | grep . || echo 64)" "the form is not one of the listed forms" ;;
esac
case "$FORM" in
  "mcp-launch ")
    private
    runtime
    if [ "$MODE" = h ]; then
      echo "mcp-startup-status-marker (OS status -25293)" >&2
    fi
    printf '%s\t%s\n' "$$" "$ROOT/prefix/bin/stellar-agent-mcp --profile mainnet" >>"$STATE/procs"
    leave() {
      grep -v "^$$	" "$STATE/procs" >"$STATE/procs.$$" || true
      mv "$STATE/procs.$$" "$STATE/procs"
    }
    trap 'leave; exit 0' TERM
    while IFS= read -r line; do
      case "$line" in
        *'"initialize"'*)
          case "$(conf mcp)" in
            error) printf '{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"stub"}}\n' ;;
            id2) printf '{"jsonrpc":"2.0","id":2,"result":{"protocolVersion":"2025-06-18"}}\n' ;;
            noresult) printf '{"jsonrpc":"2.0","id":1}\n' ;;
            both) printf '{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32603,"message":"stub"}}\n' ;;
            whitespace) printf '{ "id" : 1 , "result" : {"error": "nested"} }\n' ;;
            truncated) printf '{"id":1,"result":{}\n' ;;
            nested-id) printf '{"nested":{"id":1},"result":{}}\n' ;;
            nested-result) printf '{"id":1,"nested":{"result":{}}}\n' ;;
            boolean-id) printf '{"id":true,"result":{}}\n' ;;
            array) printf '[{"id":1,"result":{}}]\n' ;;
            *) printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-06-18"}}\n' ;;
          esac
          ;;
      esac
    done
    while [ "$(conf mcp)" = deaf ]; do
      sleep 0.1
    done
    leave
    ;;
  "cli-launch keychain-unlock")
    if [ "$(conf daemons)" = replaced ] && has profile; then
      printf '%s\t%s\n' "$$" "dbus-daemon --address=unix:path=$ROOT/home/run/bus" \
        "$((100000 + $$))" "gnome-keyring-daemon --control-directory=$ROOT/home/run/keyring" >"$STATE/daemons"
    fi
    ;;
  "cli-launch profile show")
    private
    if [ "$(conf show)" = fail-once ] && has checked && ! has show_failed; then
      : >"$STATE/show_failed"
      fail show
    fi
    ;;
  "cli-launch keychain-lock" | "cli-launch audit verify") private ;;
  "cli-launch keychain-access-lists")
    printf 'keychain: "/home/login.keychain-db"\nversion: 512\nclass: "genp"\nattributes:\n'
    if [ "$MODE" != b ] && [ "$MODE" != d ]; then
      printf '    "svce"<blob>="stellar-agent-signer-mainnet"\naccess: 1 entries\n    entry 0:\n        authorizations (1): decrypt\n'
      printf 'keychain: "/home/login.keychain-db"\nversion: 512\nclass: "genp"\nattributes:\n'
    fi
    printf '    "svce"<blob>="com.example.other"\naccess: 1 entries\n    entry 0:\n        authorizations (1): any\n'
    ;;
  "cli-launch profile enable-mainnet --state") has enabled || exit 3 ;;
  "cli-launch profile enable-mainnet --check")
    private
    has signed_after_enable || fail unsigned_after_enable
    : >"$STATE/checked"
    ;;
  "cli-launch approve credential enroll "*)
    private
    terminal
    ! has signed || fail enroll_after_sign
    [ "$4" != --origin-from-installed ] || has origin_policy || fail no_installed_origin
    echo "Open this URL in your browser: https://wallet.example/enroll/$MARKER" >&2
    printf '[[credentials]]\nid = "operator-credential"\n'
    : >"$STATE/enrolled"
    ;;
  "cli-launch approve serve "*)
    private
    if grep -q stellar-agent-mcp "$STATE/procs" && [ "$(conf serve)" != allow ]; then
      refuse 66 "the wallet MCP server is running"
    fi
    runtime
    ;;
  "cli-launch approve --id "*)
    private
    terminal
    runtime
    echo "Open this URL in your browser: https://wallet.example/approve/$MARKER" >&2
    ;;
  "provision profile init "*)
    ! has profile || fail profile_exists
    : >"$STATE/profile"
    ;;
  "provision profile rotate-audit-key")
    private
    if [ "$(conf rotation)" = fail-control ] && has race_seen && ! has holder; then
      fail rotation
    fi
    if has holder; then
      : >"$STATE/race_seen"
      case "$(conf race)" in
        refused) refuse 66 "the wallet MCP server is running" ;;
        rotated) ;;
        other) fail chain_broken ;;
        *)
          printf '%s\n' "$WRITER_LOCKED_ENVELOPE" >&2
          exit 1
          ;;
      esac
    fi
    ;;
  "provision profile enroll-signer")
    private
    ! has enabled || [ "$(conf eligibility)" = open ] ||
      refuse 65 "mainnet is enabled, and this form runs only before enablement"
    if [ "$MODE" = d ]; then
      echo "error: the keyring refused the signer item" >&2
      exit 1
    fi
    ;;
  "provision providers" | "provision remote-cert")
    private
    digest
    ;;
  "provision policy-install")
    private
    digest
    if has enrolled; then
      : >"$STATE/credential_policy"
    else
      : >"$STATE/origin_policy"
    fi
    ;;
  "provision profile sign-policy")
    private
    : >"$STATE/signed"
    ! has enabled || : >"$STATE/signed_after_enable"
    ;;
  "provision profile enable-mainnet")
    private
    ! has enabled || refuse 65 "mainnet is enabled, and this form runs only before enablement"
    has credential_policy && has signed || fail enable_before_credential
    : >"$STATE/enabled"
    ;;
  "provision "*) private ;;
esac
exit 0
STUB
  } >"$1"
}

# Writes into directory $1 the tool stubs, which each validation root links
# into its stubs directory; each reads the root from its own path and logs
# its call in the root's tools.log. In
# mode a the keychain read attempt is refused with the platform's
# access-denial text, and the user database tools answer. Its SecurityAgent
# log holds one item-access, one password, and one other line. In
# mode b the read attempt succeeds, the log holds no item-access line, and
# dscl and getent are missing. In mode c the read attempt fails on a
# missing keychain or a D-Bus autolaunch failure and the log is empty. In
# mode d the read attempt is refused with the access-denial text and the
# log holds one password line and one redacted line. In modes e and f the
# Linux read attempt fails with an authentication error: AuthFailed in
# mode e and exhausted mechanisms in mode f. The macOS read attempt is
# refused with the access-denial text. The log of mode e holds the filter
# banner and the column header only, and the log of mode f one password
# line after them. In mode g the macOS log holds one item-access event with
# a hexadecimal thread id and one password event with a decimal one.
# Every log but the empty one of mode c starts with the filter banner and
# the column header. secret-tool always prints a stand-in secret, which
# the record must never hold.
#
# codesign -dvvv answers by the hash mode in the file hash-mode: equal
# prints one CDHash, the same for every file; failed exits 1; absent prints
# no CDHash line; empty prints an empty one; duplicate prints two; unequal
# prints a CDHash derived from the file name. codesign -d -r- prints one
# designated requirement for both names, or with requirement-differs one
# per file name; requirement-adhoc prints the form of an ad hoc signature, and
# requirement-missing-<name> prints none for that file name, or for both with
# requirement-missing-both. In mode l, log fails. getent and dscl answer with the
# home and shell of the conf's home and shell keys, and dscl shows an
# AuthenticationAuthority with auth=present. launchctl finds a GUI session
# with gui=present.
write_validation_tools() {
  local name
  cat >"$1/who" <<'STUB'
#!/bin/bash
printf '%s\n' "who $*" >>"${0%/stubs/*}/tools.log"
STUB
  cat >"$1/launchctl" <<'STUB'
#!/bin/bash
ROOT=${0%/stubs/*}
printf '%s\n' "launchctl $*" >>"$ROOT/tools.log"
grep -qx gui=present "$ROOT/conf" && exit 0
exit 113
STUB
  cat >"$1/codesign" <<'STUB'
#!/bin/bash
ROOT=${0%/stubs/*}
printf '%s\n' "codesign $*" >>"$ROOT/tools.log"
HASH_MODE=$(cat "$ROOT/hash-mode")
if [ "${1-}" = -dvvv ]; then
  printf 'Executable=%s\nIdentifier=stellar-agent\n' "${2-}" >&2
  case "$HASH_MODE" in
    failed)
      printf '%s: code object is not signed at all\n' "${2-}" >&2
      exit 1
      ;;
    absent) ;;
    empty) echo 'CDHash=' >&2 ;;
    duplicate) printf 'CDHash=%s\nCDHash=%s\n' 0123456789abcdef 0123456789abcdef >&2 ;;
    unequal) printf 'CDHash=%s\n' "$(basename "${2-}" | cksum | cut -d ' ' -f 1)" >&2 ;;
    *) echo 'CDHash=0123456789abcdef0123456789abcdef01234567' >&2 ;;
  esac
fi
if [ "${1-} ${2-}" = "-d -r-" ]; then
  printf 'Executable=%s\n' "${3-}" >&2
  case "$HASH_MODE" in
    requirement-differs) printf 'designated => identifier "%s"\n' "$(basename "${3-}")" ;;
    requirement-adhoc) echo '# designated => cdhash H"0123456789abcdef0123456789abcdef01234567"' ;;
    requirement-missing-both | "requirement-missing-$(basename "${3-}")") ;;
    *) echo 'designated => identifier "stellar-agent" and anchor apple generic' ;;
  esac
  [ "$HASH_MODE" != requirement-failed ] || exit 1
fi
STUB
  for name in dscl getent; do
    {
      # shellcheck disable=SC2016 # The stub body expands when the stub runs.
      printf '#!/bin/bash\nROOT=${0%%/stubs/*}\nprintf "%%s\\n" "%s $*" >>"$ROOT/tools.log"\n' "$name"
      # shellcheck disable=SC2016 # The stub body expands when the stub runs.
      printf 'if [ "$(cat "$ROOT/mode")" = b ]; then\n  echo "%s: command not found" >&2\n  exit 127\nfi\n' "$name"
      cat <<'STUB'
shell=$(sed -n 's/^shell=//p' "$ROOT/conf")
home=$(sed -n 's/^home=//p' "$ROOT/conf")
home=${home:-$ROOT/home}
case "${0##*/} $*" in
  "getent passwd stellar-agent") printf 'stellar-agent:x:4321:4321::%s:%s\n' "$home" "${shell:-/usr/sbin/nologin}" ;;
  *" AuthenticationAuthority")
    grep -qx auth=present "$ROOT/conf" || {
      echo "No such key: AuthenticationAuthority" >&2
      exit 181
    }
    echo "AuthenticationAuthority: ;ShadowHash;"
    ;;
  "dscl . -read /Users/stellar-agent "*)
    printf 'IsHidden: 1\nNFSHomeDirectory: %s\nUserShell: %s\n' "$home" "${shell:-/usr/bin/false}"
    ;;
  *) exit 2 ;;
esac
STUB
    } >"$1/$name"
  done
  write_validation_probes "$1"
  cat >"$1/security" <<'STUB'
#!/bin/bash
ROOT=${0%/stubs/*}
printf '%s\n' "security $*" >>"$ROOT/tools.log"
MODE=$(cat "$ROOT/mode")
if [ "${1-}" = find-generic-password ]; then
  case "$MODE" in
    a | d | e | f | h | o)
      echo "security: SecKeychainSearchCopyNext: User interaction is not allowed." >&2
      exit 36
      ;;
    c)
      echo "security: SecKeychainSearchCopyNext: The specified keychain could not be found." >&2
      exit 50
      ;;
  esac
  printf 'keychain: "%s"\nclass: "genp"\n' "${4-}"
fi
STUB
  {
    printf '#!/bin/bash\nSECRET=%q\n' "SECRET-$MARKER"
    cat <<'STUB'
ROOT=${0%/stubs/*}
printf '%s\n' "secret-tool $* bus=${DBUS_SESSION_BUS_ADDRESS-}" >>"$ROOT/tools.log"
echo "$SECRET"
MODE=$(cat "$ROOT/mode")
case "$MODE" in
  a | d | h | o)
    echo "Could not connect: Permission denied" >&2
    exit 1
    ;;
  c)
    echo "Cannot autolaunch D-Bus without X11 \$DISPLAY" >&2
    exit 1
    ;;
  e)
    echo "Could not connect: GDBus.Error:org.freedesktop.DBus.Error.AuthFailed: Authentication failed" >&2
    exit 1
    ;;
  f)
    echo "Could not connect: Exhausted all available authentication mechanisms (tried: EXTERNAL, DBUS_COOKIE_SHA1, ANONYMOUS) (available: EXTERNAL)" >&2
    exit 1
    ;;
esac
STUB
  } >"$1/secret-tool"
  cat >"$1/log" <<'STUB'
#!/bin/bash
ROOT=${0%/stubs/*}
printf '%s\n' "log $*" >>"$ROOT/tools.log"
MODE=$(cat "$ROOT/mode")
[ "$MODE" != c ] || exit 0
if [ "$MODE" = l ]; then
  echo "log: Cannot open the system log store" >&2
  exit 1
fi
echo 'Filtering the log data using "process == "SecurityAgent""'
echo 'Timestamp               Ty Process[PID:TID]'
[ "$MODE" != e ] || exit 0
case "$MODE" in
  a) echo '2026-01-01 10:00:01.000 Df SecurityAgent[90:91] stellar-agent wants to use your confidential information stored in "stellar-agent-signer-mainnet" in your keychain.' ;;
  g) echo '2026-01-01 10:00:01.000 Df SecurityAgent[90:9a] stellar-agent wants to use your confidential information stored in "stellar-agent-signer-mainnet" in your keychain.' ;;
esac
echo '2026-01-01 10:00:02.000 Df SecurityAgent[90:91] stellar-agent wants to use the "login" keychain.'
case "$MODE" in
  d) echo '2026-01-01 10:00:03.000 Df SecurityAgent[90:91] <private>' ;;
  a | b | o) echo '2026-01-01 10:00:03.000 Df SecurityAgent[90:91] session started' ;;
esac
STUB
}

# Writes into directory $1 the operator-side probes, which each validation
# root links like the tools and which read the root from their own path:
# id answers for the wallet account with UID 4321, or the operator's UID
# with walletuid=same in the conf, and the groups in the root's groups file;
# stat prints "<uid> <mode>" in the GNU and the BSD form; ls -lde lists the
# home with a deny entry when the conf holds home_acl=deny and an allow
# entry while the state holds acl, and runs the real ls otherwise; getfacl
# lists the home with a masked named user while the state holds acl;
# pgrep matches the command lines of the state's procs and daemons files,
# unless the conf holds pgrep=no-server or daemons=none, and the holder
# file as the maintainer's MCP server; sha256sum and shasum
# print the SHA-256 of a file; sw_vers prints a version. sleep for the
# settle wait of process-refusal returns once the held server is in the
# procs file, where pgrep finds it. One polling process enforces a
# one-second monotonic deadline, with each pause capped by the remaining
# budget. Any other sleep is the real one.
write_validation_probes() {
  local stubs=$1
  cat >"$stubs/id" <<'STUB'
#!/bin/bash
ROOT=${0%/stubs/*}
case "$*" in
  stellar-agent) echo "uid=4321(stellar-agent) gid=4321(stellar-agent) groups=4321(stellar-agent)" ;;
  "-Gn stellar-agent") cat "$ROOT/groups" ;;
  "-u stellar-agent")
    ! grep -qx walletuid=unavailable "$ROOT/conf" || exit 1
    grep -qx walletuid=same "$ROOT/conf" && exec /usr/bin/id -u || echo 4321
    ;;
  *) exec /usr/bin/id "$@" ;;
esac
STUB
  # The validators call stat and the SHA-256 tools for every entry; perl
  # starts several times faster than python.
  # shellcheck disable=SC2016 # The perl program expands when the stub runs.
  printf '#!/bin/sh\nexec %q -e %q -- "$@"\n' "$PERL" \
    '@s = stat($ARGV[-1]) or exit 1; printf "%d %o\n", $s[4], $s[2] & 07777' >"$stubs/stat"
  # shellcheck disable=SC2016 # The perl program expands when the stub runs.
  printf '#!/bin/sh\nexec %q -MDigest::SHA -e %q -- "$@"\n' "$PERL" \
    '-f $ARGV[-1] && open(my $f, "<", $ARGV[-1]) or exit 1; binmode $f; print Digest::SHA->new(256)->addfile($f)->hexdigest, " $ARGV[-1]\n"' \
    >"$stubs/sha256sum"
  cp "$stubs/sha256sum" "$stubs/shasum"
  printf '#!/bin/sh\necho 26.0\n' >"$stubs/sw_vers"
  cat >"$stubs/ls" <<'STUB'
#!/bin/bash
ROOT=${0%/stubs/*}
[ "${1-}" = -lde ] || exec /bin/ls "$@"
printf 'drwx------+ 5 stellar-agent staff 160 Jan 1 00:00 %s\n' "$2"
index=0
if grep -qx home_acl=deny "$ROOT/conf"; then
  echo " 0: group:everyone deny delete"
  index=1
fi
if [ -e "$ROOT/state/acl" ]; then
  echo " $index: group:everyone allow read"
fi
STUB
  cat >"$stubs/getfacl" <<'STUB'
#!/bin/bash
ROOT=${0%/stubs/*}
printf 'user::rwx\n'
[ ! -e "$ROOT/state/acl" ] || printf 'user:1000:r-x\t#effective:---\n'
printf 'group::---\n'
[ ! -e "$ROOT/state/acl" ] || printf 'mask::---\n'
printf 'other::---\n\n'
STUB
  cat >"$stubs/pgrep" <<'STUB'
#!/bin/bash
ROOT=${0%/stubs/*}
for pattern in "$@"; do :; done
holder=no
[ ! -e "$ROOT/state/holder" ] || holder=yes
PATTERN=$pattern ROOT=$ROOT HOLDER=$holder exec awk -F '\t' '
  FILENAME == ARGV[1] {
    if ($0 == "pgrep=no-server") no_server = 1
    if ($0 == "daemons=none") no_daemons = 1
    next
  }
  FILENAME == ARGV[2] && no_server { next }
  FILENAME == ARGV[3] && no_daemons { next }
  $2 ~ ENVIRON["PATTERN"] { print $1; found = 1 }
  END {
    if (ENVIRON["HOLDER"] == "yes" &&
        ENVIRON["ROOT"] "/prefix/bin/stellar-agent-mcp --profile mainnet" ~ ENVIRON["PATTERN"]) {
      print 999
      found = 1
    }
    exit !found
  }
' "$ROOT/conf" "$ROOT/state/procs" "$ROOT/state/daemons"
STUB
  {
    printf '#!/bin/bash\nSETTLE=%q\nPERL=%q\n' "$VALIDATION_SETTLE_SECONDS" "$PERL"
    cat <<'STUB'
PROCS="${0%/stubs/*}/state/procs"
if [ "$*" = "$SETTLE" ]; then
  exec "$PERL" -MTime::HiRes=clock_gettime,CLOCK_MONOTONIC,sleep -e '
    my $deadline = clock_gettime(CLOCK_MONOTONIC) + $ARGV[1];
    while (clock_gettime(CLOCK_MONOTONIC) < $deadline) {
      exit 0 if -s $ARGV[0];
      my $remaining = $deadline - clock_gettime(CLOCK_MONOTONIC);
      last if $remaining <= 0;
      sleep($remaining < 0.01 ? $remaining : 0.01);
    }
  ' "$PROCS" "$SETTLE"
fi
exec /bin/sleep "$@"
STUB
  } >"$stubs/sleep"
}

# Prints the scripted terminal pairs of a validation run on root $1: the
# answer of each prompt and the root actions behind it. Each argument
# "<prompt>=<line>|<line>..." replaces the lines of that prompt,
# "<prompt>=<ENTER>" answers it with an empty line alone, and "<prompt>="
# leaves it unanswered.
validation_replies() {
  "$PYTHON" -I - "$1" "$COMMIT_LINE" "${@:2}" <<'PY'
import json
import sys

root, commit = sys.argv[1], sys.argv[2]
pairs = {
    "account: enter the second field": ["L"],
    "then press Enter:": [""],
    "profile-integrity: press Enter": [f"<TOUCH:{root}/state/symlink>", ""],
    "profile-integrity restore: press Enter": [f"<REMOVE:{root}/state/symlink>", ""],
    "acl-refusal: press Enter": [f"<TOUCH:{root}/state/acl>", ""],
    "acl-refusal restore: press Enter": [f"<REMOVE:{root}/state/acl>", ""],
    "ownership: press Enter": [f"<TOUCH:{root}/state/owner>", ""],
    "ownership restore: press Enter": [f"<REMOVE:{root}/state/owner>", ""],
    "enter its approval id:": [f"<TOUCH:{root}/state/holder>", "probe-approval"],
    "approval-uid: press Enter": [""],
    "ending with its closing brace:": commit.split("\n"),
    "Stop the MCP client now": [f"<REMOVE:{root}/state/holder>"],
    "signed-upgrade: rerun": [f"<APPEND:{root}/prefix/bin/stellar-agent>",
                              f"<APPEND:{root}/prefix/bin/stellar-agent-mcp>", ""],
}
for override in sys.argv[3:]:
    prompt, _, lines = override.partition("=")
    if prompt not in pairs:
        raise SystemExit(f"no prompt {prompt}")
    if lines == "<ENTER>":
        pairs[prompt] = [""]
    elif lines:
        pairs[prompt] = lines.split("|")
    else:
        del pairs[prompt]
print(json.dumps([[prompt, lines] for prompt, lines in pairs.items()]))
PY
}

# The settle wait of process-refusal in the validator copies, in whole
# seconds. The sleep stub of a validation root ends it once the server is
# up.
VALIDATION_SETTLE_SECONDS=1

case_validation_settle_deadline() {
  local root="$WORK/settle-deadline"
  mkdir -p "$root/stubs" "$root/state"
  write_validation_probes "$root/stubs"
  chmod 755 "$root/stubs/sleep"
  check_wait_deadline "$VALIDATION_SETTLE_SECONDS" 0 "$root/state/procs" -1 "$root/stubs/sleep" "$VALIDATION_SETTLE_SECONDS"
}

# A stellar_pay_commit success result as the MCP client shows it.
COMMIT_OK='{
  "ok": true,
  "data": {
    "tx_hash": "'"$(printf 'ab%.0s' $(seq 32))"'",
    "cross_check": {
      "status": "matched"
    },
    "ledger": 4242,
    "business_id": "probe-business"
  },
  "request_id": "req-commit"
}'
# The same result on one line, the paste of a validation run unless a case
# pastes another. The validator parses the paste after each line, with one
# python start per line.
COMMIT_LINE='{"ok":true,"data":{"tx_hash":"'"$(printf 'ab%.0s' $(seq 32))"'","cross_check":{"status":"matched"},"ledger":4242,"business_id":"probe-business"},"request_id":"req-commit"}'

# Starts validation script $1 of root $2 for phase $3 into the record
# directory record-<label $4>, on a scripted terminal that answers with the
# validation_replies of the elements of the array REPLIES, with the root's
# tmp directory as TMPDIR. The root's state starts fresh, with the files
# named in PRESTATE. Sets VALIDATION_PID.
start_validation() {
  local script=$1 root=$2 phase=$3 label=$4 name
  local BASE=$root TTY="$root/tty"
  local -a options=(--rpc-url https://rpc.example --providers "$root/providers.toml" --policy "$root/policy.toml")
  if [ "$phase" = signed-origin ]; then
    options+=(--bind 127.0.0.1:8443 --rp-id wallet.example --cert "$root/cert.pem")
  fi
  : >"$root/calls.log"
  : >"$root/sudo.log"
  : >"$root/tools.log"
  reset_validation_state "$root"
  for name in ${PRESTATE-}; do
    : >"$root/state/$name"
  done
  script_tty on "$(validation_replies "$root" ${REPLIES[@]+"${REPLIES[@]}"})" any
  mkdir -p "$root/tmp"
  TMPDIR="$root/tmp" PATH="$root/stubs:$PATH" bash "$script" --record "$root/record-$label" --phase "$phase" \
    "${options[@]}" </dev/null >"$root/out-$label" 2>"$root/err-$label" &
  VALIDATION_PID=$!
}

# Waits for the validation of root $1 that start_validation started, and
# fails when it has not ended after 120 seconds. Sets RC and TTY_OUTPUT.
finish_validation() {
  local BASE=$1 TTY="$1/tty" watchdog expired=0
  RC=0
  # The watchdog sends TERM after 120 seconds and exits 1, unless it is
  # stopped first; it ends early when this shell is gone.
  # shellcheck disable=SC2016 # The perl program expands when it runs.
  "$PERL" -e 'my $parent = getppid; for (1 .. 1200) { select undef, undef, undef, 0.1; exit 0 if getppid != $parent } kill "TERM", $ARGV[0]; exit 1' \
    "$VALIDATION_PID" &
  watchdog=$!
  wait "$VALIDATION_PID" || RC=$?
  kill "$watchdog" 2>/dev/null || true
  wait "$watchdog" 2>/dev/null || expired=$?
  close_tty
  [ "$expired" -ne 1 ] || fail "a validation of $1 did not end within 120 seconds"
}

# Runs a validation as start_validation does and waits for it.
run_validation() {
  start_validation "$@"
  finish_validation "$2"
}

# Returns the state of validation root $1 to a freshly bootstrapped host:
# no wallet state, the two Linux daemons running, and no server.
reset_validation_state() {
  rm -rf "$1/state"
  mkdir "$1/state"
  : >"$1/state/procs"
  printf '%s\t%s\n' 111 "dbus-daemon --address=unix:path=$1/home/run/bus" \
    222 "gnome-keyring-daemon --control-directory=$1/home/run/keyring" >"$1/state/daemons"
}

# Prints the status line that follows command line $2 in record entry $1.
status_after() {
  awk -v command="command: $2" '
    $0 == command { found = 1; next }
    found && /^status: / { print; exit }
  ' "$1"
}

# Prints the record file of entry $2 in record directory $1.
entry_file() {
  local file name index found=""
  for file in "$1"/[0-9]*-"$2".txt; do
    [ -e "$file" ] || continue
    name=${file##*/}
    index=${name%%-*}
    case "$index" in *[!0-9]*) continue ;; esac
    [ -z "$found" ] || fail "$1 holds more than one $2 entry"
    found=$file
  done
  [ -n "$found" ] || fail "$1 holds no $2 entry"
  printf '%s\n' "$found"
}

# Writes the wrapper, sudo, and tool stubs of the validation roots into
# validation-stubs, once per test root at the first validation case: they
# hold the marker, which no file may hold before. The roots link them,
# since a macOS host checks each new executable file the first time it
# runs; the stubs read their root from their own path, and edit_file gives
# a root its own copy of a stub before it changes it.
write_validation_stubs() {
  local stubs="$WORK/validation-stubs.new"
  rm -rf "$stubs"
  mkdir "$stubs"
  write_validation_wrapper "$stubs/wrapper"
  cat >"$stubs/sudo" <<'STUB'
#!/bin/bash -p
ACCOUNT=stellar-agent
printf '%s\n' "$*" >>"${0%/stubs/*}/sudo.log"
if [ "${1-}" != -n ] || [ "${2-}" != -u ] || [ "${3-}" != "$ACCOUNT" ]; then
  echo "sudo stub: not a wrapper call" >&2
  exit 1
fi
shift 3
exec "$@"
STUB
  write_validation_tools "$stubs"
  chmod 755 "$stubs"/*
  mv "$stubs" "$WORK/validation-stubs"
}

# Prepares validation root $2 for platform $1: links of the wrapper, tool,
# and sudo stubs, and the input files. Its copy of the validation script
# has the fixed paths pointing into the root. Sets VALIDATION_SCRIPT.
prepare_validation() {
  local platform=$1 root=$2 name script data stub
  [ -d "$WORK/validation-stubs" ] || write_validation_stubs
  mkdir -p "$root/prefix/bin" "$root/home" "$root/stubs"
  for name in mcp-launch cli-launch provision; do
    ln -f "$WORK/validation-stubs/wrapper" "$root/prefix/$name"
  done
  for stub in "$WORK/validation-stubs"/*; do
    [ "${stub##*/}" = wrapper ] || ln -f "$stub" "$root/stubs/${stub##*/}"
  done
  echo equal >"$root/hash-mode"
  : >"$root/conf"
  echo stellar-agent >"$root/groups"
  # The installed executable under both names, as bootstrap leaves it. Run
  # directly, as the approval-uid probe runs it, it answers as the conf's
  # uid key says: approved exits 0, other refuses with another code, and
  # by default the UID check refuses.
  {
    printf '#!/bin/bash\n# installed executable fixture\nCONF=%q\n' "$root/conf"
    cat <<'STUB'
case "$(sed -n 's/^uid=//p' "$CONF")" in
  approved) exit 0 ;;
  other) echo '{"ok":false,"error":{"code":"profile.keyring_unavailable","message":"stub"}}' ;;
  *) echo '{"ok":false,"error":{"code":"approval.user_mismatch","message":"stub"}}' ;;
esac
exit 1
STUB
  } >"$root/prefix/bin/stellar-agent"
  cp "$root/prefix/bin/stellar-agent" "$root/prefix/bin/stellar-agent-mcp"
  printf 'deploy-test-project\n' >"$root/project"
  printf 'sudoers\n' >"$root/sudoers"
  chmod 755 "$root/prefix" "$root/prefix/bin" "$root/prefix/bin/stellar-agent" "$root/prefix/bin/stellar-agent-mcp"
  chmod 644 "$root/project"
  chmod 440 "$root/sudoers"
  # The profile of the data root, which the operator cannot read.
  case "$platform" in
    macos) data="$root/home/Library/Application Support/Soneso.stellar-agent" ;;
    linux) data="$root/home/.local/share/stellar-agent" ;;
  esac
  mkdir -p "$data/profiles"
  printf 'network = "mainnet"\n' >"$data/profiles/mainnet.toml"
  chmod 000 "$data/profiles/mainnet.toml"
  VALIDATION_PROFILE="$data/profiles/mainnet.toml"
  script="$root/validate-$platform.sh"
  cp "$DEPLOY/validate-$platform.sh" "$script"
  cp "$DEPLOY/validation-common.sh" "$root/validation-common.sh"
  replace_line "$script" "PREFIX=/usr/local/libexec/stellar-agent" "PREFIX='$root/prefix'"
  case "$platform" in
    macos) replace_line "$script" "HOME_DIR=/Users/stellar-agent" "HOME_DIR='$root/home'" ;;
    linux) replace_line "$script" "HOME_DIR=/var/lib/stellar-agent" "HOME_DIR='$root/home'" ;;
  esac
  replace_line "$script" "PROJECT_FILE=/usr/local/etc/stellar-agent/project" "PROJECT_FILE='$root/project'"
  replace_line "$script" "SUDOERS_FILE=/etc/sudoers.d/stellar-agent" "SUDOERS_FILE='$root/sudoers'"
  replace_line "$script" "SUDO=/usr/bin/sudo" "SUDO='$root/stubs/sudo'"
  if [ "$platform" = macos ]; then
    replace_line "$script" "SECURITY=/usr/bin/security" "SECURITY='$root/stubs/security'"
  fi
  replace_line "$script" "TTY_PATH=/dev/tty" "TTY_PATH='$root/tty'"
  replace_line "$script" "ROOT_UID=0" "ROOT_UID=$ACCOUNT_UID"
  replace_line "$script" "SETTLE_SECONDS=3" "SETTLE_SECONDS=$VALIDATION_SETTLE_SECONDS"
  replace_line "$script" "RESPONSE_SECONDS=5" "RESPONSE_SECONDS=2"
  replace_line "$script" "CLIENT_SECONDS=5" "CLIENT_SECONDS=1"
  replace_line "$script" "MCP_RELEASE_SECONDS=60" "MCP_RELEASE_SECONDS=2"
  printf '%s' "$CERT_PEM" >"$root/cert.pem"
  printf '%s' "$POLICY_TEXT" >"$root/policy.toml"
  printf '%s' "$FRAGMENT" >"$root/providers.toml"
  VALIDATION_SCRIPT=$script
}

# The observations a record must hold, with their platforms and phases,
# specified apart from validation-common.sh and the record page.
REQUIRED_OBSERVATIONS="account both both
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

# Prints the required observations of platform $1 and phase $2, sorted.
required_observations() {
  local id platforms phases
  while read -r id platforms phases; do
    case "$platforms" in both | "$1") ;; *) continue ;; esac
    case "$phases" in both | "$2") ;; *) continue ;; esac
    printf '%s\n' "$id"
  done <<<"$REQUIRED_OBSERVATIONS" | sort
}

# Prints the assessment of entry $2 in record directory $1.
assessment_of() {
  local file line
  file=$(entry_file "$1" "$2")
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in 'assessment: '*) printf '%s\n' "${line#assessment: }" ;; esac
  done <"$file"
}

# Fails unless entry $2 of record directory $1 has assessment $3.
expect_assessment() {
  local got
  got=$(assessment_of "$1" "$2")
  [ "$got" = "$3" ] || fail "$2 has assessment '$got', expected '$3': $(cat "$(entry_file "$1" "$2")")"
}

# Fails unless record directory $1 holds exactly one entry for each
# required observation of platform $2 and phase $3 and the binary-identity
# entry, each with its header and one assessment as its last line.
expect_record_complete() {
  local record=$1 got want name field line fields phase_seen assessments last
  got=$(names_in "$record" | sed -E 's/^[0-9]+-//; s/\.txt$//' | grep -vx binary-identity | sort)
  want=$(required_observations "$2" "$3")
  [ "$got" = "$want" ] || fail "$2 $3 entries:
$got
expected:
$want"
  names_in "$record" | grep -qE '^[0-9]+-binary-identity\.txt$' || fail "$2 $3 has no binary-identity entry"
  for name in $(names_in "$record"); do
    fields="" phase_seen=no assessments=0 last=""
    while IFS= read -r line || [ -n "$line" ]; do
      case "$line" in
        'observation: '?* | 'phase: '?* | 'platform: '?* | 'executable-sha256: '?*) fields="$fields ${line%%:*}" ;;
      esac
      [ "$line" != "phase: $3" ] || phase_seen=yes
      case "$line" in 'assessment: '*) assessments=$((assessments + 1)) ;; esac
      last=$line
    done <"$record/$name"
    for field in observation phase platform executable-sha256; do
      case " $fields " in
        *" $field "*) ;;
        *) fail "$2 $3 $name has no $field line" ;;
      esac
    done
    [ "$phase_seen" = yes ] || fail "$2 $3 $name names another phase"
    [ "$assessments" -eq 1 ] || fail "$2 $3 $name has no single assessment"
    case "$last" in
      'assessment: ok' | 'assessment: failed' | 'assessment: incomplete' | 'assessment: not applicable') ;;
      *) fail "$2 $3 $name does not end with its assessment" ;;
    esac
  done
}

# Fails unless every entry of record directory $1 is ok except the IDs $2...,
# whose assessments the case checks itself.
expect_others_ok() {
  local record=$1 name id index
  shift
  for name in $(names_in "$record"); do
    id=$name
    index=${id%%-*}
    case "$index" in '' | *[!0-9]*) ;; *) id=${id#*-} ;; esac
    id=${id%.txt}
    case " $* " in
      *" $id "*) continue ;;
    esac
    [ "$(assessment_of "$record" "$id")" = ok ] || fail "$id is not ok: $(cat "$record/$name")"
  done
}

# Fails when a file below the record, output, and log files of validation
# root $1 holds the marker.
expect_marker_unsaved() {
  if grep -rqF -- "$MARKER" "$1"/record-* "$1"/out-* "$1"/err-* "$1/calls.log" "$1/sudo.log" "$1/tools.log"; then
    fail "a record, output, or log file of $1 holds the marker: $(grep -rlF -- "$MARKER" "$1"/record-* "$1"/out-* "$1"/err-* "$1"/*.log)"
  fi
}

case_validation_scripts_record_every_item() {
  local platform script root phase record file sudo_line presence_line
  for platform in $PLATFORMS; do
    root="$WORK/validate-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    presence_line="$root/stubs/sudo -n -u stellar-agent $root/prefix/cli-launch keychain-access-lists"
    echo o >"$root/mode"
    for phase in local signed-origin; do
      # The commit result as the MCP client shows it, over several lines.
      REPLIES=("ending with its closing brace:=${COMMIT_OK//$'\n'/|}")
      run_validation "$script" "$root" "$phase" "$phase"
      unset REPLIES
      record="$root/record-$phase"
      [ "$RC" -eq 0 ] || fail "validate-$platform.sh $phase exited $RC: $(cat "$root/out-$phase" "$root/err-$phase")"
      [ "$(host_facts "$record")" = "$ACCOUNT_UID 700" ] || fail "the record directory is not mode 0700"
      expect_record_complete "$record" "$platform" "$phase"
      expect_others_ok "$record"
      while IFS= read -r sudo_line; do
        case "$sudo_line" in
          "-n -u stellar-agent $root/prefix/mcp-launch" | "-n -u stellar-agent $root/prefix/cli-launch "* | \
            "-n -u stellar-agent $root/prefix/provision "*) ;;
          *) fail "validate-$platform.sh called sudo outside the wrappers: $sudo_line" ;;
        esac
      done <"$root/sudo.log"
      if [ "$phase" = local ]; then
        grep -qxF "cli-launch${TAB}approve${TAB}--id${TAB}probe-approval${TAB}--open-by-operator" "$root/calls.log" ||
          fail "validate-$platform.sh did not run the operator-open approval"
      else
        grep -qxF "cli-launch${TAB}approve${TAB}--id${TAB}probe-approval" "$root/calls.log" ||
          fail "validate-$platform.sh did not run the signed-origin approval"
        grep -qxF "provision${TAB}remote-key" "$root/calls.log" || fail "validate-$platform.sh did not run remote-key"
      fi
      # The enrollment ceremony keeps its exported entry.
      grep -qxF '  [[credentials]]' "$(entry_file "$record" "provisioning-$phase")" ||
        fail "no exported entry: $(cat "$(entry_file "$record" "provisioning-$phase")")"
      file=$(entry_file "$record" integrated-interfaces)
      if [ "$phase" = signed-origin ]; then
        grep -qx "step enroll: ok (entry provisioning-$phase)" "$file" || fail "no installed-origin enrollment: $(cat "$file")"
      elif grep -q '^step enroll:' "$file"; then
        fail "the local phase references an installed-origin enrollment"
      fi
      # The operator's listing of the home names the home.
      grep -A1 -x 'home listing:' "$(entry_file "$record" private-directories)" | grep -qF "$root/home" ||
        fail "no home listing: $(cat "$(entry_file "$record" private-directories)")"
      # The writer lock evidence keeps the subcode alone.
      file=$(entry_file "$record" audit-writer-race)
      grep -qx 'token: audit.writer_locked' "$file" || fail "no writer lock token: $(cat "$file")"
      grep -qx 'contender exit: 1' "$file" || fail "no contender exit: $(cat "$file")"
      grep -qx 'holder pid: 999' "$file" || fail "no holder pid: $(cat "$file")"
      if grep -qF 'cannot be audited' "$file"; then
        fail "the writer lock entry copies the message text"
      fi
      # The commit result keeps its hash and ledger, marked operator-entered.
      file=$(entry_file "$record" approval-commit)
      grep -qx "tx_hash: $(printf 'ab%.0s' $(seq 32)) (operator-entered)" "$file" || fail "no commit hash: $(cat "$file")"
      grep -qx 'ledger: 4242 (operator-entered)' "$file" || fail "no commit ledger: $(cat "$file")"
      file=$(entry_file "$record" approval-uid)
      grep -qx 'wallet account uid: 4321' "$file" || fail "no wallet account uid: $(cat "$file")"
      grep -qx 'error codes: approval.user_mismatch' "$file" || fail "no UID refusal code: $(cat "$file")"
      # The keyring read attempt of the operator account is refused with the
      # access-denial text for a signer item that exists, which is a denial.
      file=$(entry_file "$record" keyring-denial)
      if [ "$platform" = macos ]; then
        [ "$(status_after "$file" "$presence_line")" = "status: ok (the dump holds the stellar-agent-signer-mainnet item)" ] ||
          fail "macos records no signer item before the keychain read: $(cat "$file")"
        [ "$(status_after "$file" "$root/stubs/security find-generic-password -s stellar-agent-signer-mainnet $root/home/Library/Keychains/login.keychain-db")" = "status: denied" ] ||
          fail "macos records no denied keychain read: $(cat "$file")"
        grep -qx 'exit: 36' "$file" || fail "macos records no exit code of the keychain read"
        grep -qF 'User interaction is not allowed.' "$file" || fail "macos records no error of the keychain read"
        # The access lists keep the wallet's item only, read without -d, -g, or -w.
        file=$(entry_file "$record" access-lists)
        grep -qx 'status: ok (1 wallet items)' "$file" || fail "macos access lists: $(cat "$file")"
        grep -qF '"svce"<blob>="stellar-agent-signer-mainnet"' "$file" || fail "macos access lists miss the wallet item"
        grep -qF 'authorizations (1): decrypt' "$file" || fail "macos access lists miss the wallet item's access list"
        if grep -qF 'com.example.other' "$file"; then
          fail "macos access lists record another item"
        fi
        if grep -E '^security ' "$root/tools.log" | grep -qE ' -(d|g|w)( |$)'; then
          fail "macos called security with -d, -g, or -w: $(cat "$root/tools.log")"
        fi
        grep -E '^log show --style compact --start ' "$root/tools.log" | grep -qF ' --end ' ||
          fail "macos read the log without a bounded window: $(cat "$root/tools.log")"
      else
        grep -qx 'signer item: present (provision profile enroll-signer exited 0 in this run)' "$file" ||
          fail "linux records no signer item before the keyring read: $(cat "$file")"
        [ "$(status_after "$file" "env DBUS_SESSION_BUS_ADDRESS=unix:path=$root/home/run/bus secret-tool lookup service stellar-agent-signer-mainnet")" = "status: denied" ] ||
          fail "linux records no denied keyring read: $(cat "$file")"
        grep -qx 'exit: 1' "$file" || fail "linux records no exit code of the keyring read"
        grep -qF 'Could not connect: Permission denied' "$file" || fail "linux records no error of the keyring read"
        grep -qxF "secret-tool lookup service stellar-agent-signer-mainnet bus=unix:path=$root/home/run/bus" "$root/tools.log" ||
          fail "linux did not ask the wallet account's session bus"
      fi
      expect_marker_unsaved "$root"
    done
    if [ "$platform" = macos ]; then
      # Mode a: the dialog counts tell the item-access prompt from the
      # others, and the failed dialog observation fails the record.
      echo a >"$root/mode"
      run_validation "$script" "$root" local mode-a
      [ "$RC" -eq 1 ] || fail "validate-macos.sh with an item-access prompt exited $RC"
      file=$(entry_file "$root/record-mode-a" dialog-counts)
      grep -qx 'item-access prompts: 1' "$file" || fail "macos dialog counts: $(cat "$file")"
      grep -qx 'password prompts: 1' "$file" || fail "macos password prompts: $(cat "$file")"
      grep -qx 'other SecurityAgent lines: 1' "$file" || fail "macos other lines: $(cat "$file")"
      grep -qx 'status: failed (item-access prompts appeared)' "$file" ||
        fail "macos dialog counts with an item-access prompt: $(cat "$file")"
      expect_assessment "$root/record-mode-a" dialog-counts failed
      expect_others_ok "$root/record-mode-a" dialog-counts
    fi
    if names_in "$root/tmp" | grep -q '^stellar-agent-uid\.'; then
      fail "validate-$platform.sh left a UID fixture"
    fi
  done
}

# A failed read attempt is a denial only with the platform's access-denial
# text for a signer item that exists. The dialog counts are ok only on
# readable SecurityAgent event records. Each of these records
# inconclusive: a missing keychain, a D-Bus autolaunch or authentication
# error, an absent signer item, an empty or banner-only log, and a
# redacted record.
case_validation_read_needs_denial_evidence() {
  local platform script root record file read_line presence_line
  for platform in $PLATFORMS; do
    root="$WORK/evidence-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    presence_line="$root/stubs/sudo -n -u stellar-agent $root/prefix/cli-launch keychain-access-lists"
    case "$platform" in
      macos) read_line="$root/stubs/security find-generic-password -s stellar-agent-signer-mainnet $root/home/Library/Keychains/login.keychain-db" ;;
      linux) read_line="env DBUS_SESSION_BUS_ADDRESS=unix:path=$root/home/run/bus secret-tool lookup service stellar-agent-signer-mainnet" ;;
    esac

    # Each mode's exit code follows from its assessments: an inconclusive
    # read or dialog count is incomplete (2), a failed provisioning step or
    # an item-access prompt is failed (1).
    echo c >"$root/mode"
    run_validation "$script" "$root" local c
    record="$root/record-c"
    [ "$RC" -eq 2 ] || fail "validate-$platform.sh in mode c exited $RC: $(cat "$root/err-c")"
    expect_assessment "$record" keyring-denial incomplete
    file=$(entry_file "$record" keyring-denial)
    [ "$(status_after "$file" "$read_line")" = "status: inconclusive (no access-denial text in standard error)" ] ||
      fail "validate-$platform.sh records a read without denial text as: $(cat "$file")"
    if grep -qx 'status: denied' "$file"; then
      fail "validate-$platform.sh records a read without denial text as denied"
    fi
    if [ "$platform" = macos ]; then
      grep -qx 'exit: 50' "$file" || fail "macos records no exit code of the missing keychain"
      grep -qF 'The specified keychain could not be found.' "$file" || fail "macos drops the missing keychain text"
      file=$(entry_file "$record" dialog-counts)
      grep -qx 'output lines: 0' "$file" || fail "macos empty log line count: $(cat "$file")"
      grep -qx 'readable SecurityAgent lines: 0' "$file" || fail "macos empty log readable lines: $(cat "$file")"
      grep -qx 'status: inconclusive (no dialog lines observed)' "$file" ||
        fail "macos records an empty log as: $(cat "$file")"
      grep -qE "^command: log show --style compact --start '.*' --end '.*' --predicate 'process == \"SecurityAgent\"'$" "$file" ||
        fail "macos records no log query for an empty log: $(cat "$file")"
    else
      grep -qx 'exit: 1' "$file" || fail "linux records no exit code of the autolaunch failure"
      grep -qF 'Cannot autolaunch D-Bus without X11' "$file" || fail "linux drops the autolaunch text"
    fi

    echo d >"$root/mode"
    run_validation "$script" "$root" local d
    record="$root/record-d"
    [ "$RC" -eq 1 ] || fail "validate-$platform.sh in mode d exited $RC: $(cat "$root/err-d")"
    expect_assessment "$record" provisioning-local failed
    expect_assessment "$record" keyring-denial incomplete
    file=$(entry_file "$record" keyring-denial)
    [ "$(status_after "$file" "$read_line")" = "status: inconclusive (the signer item is not shown present)" ] ||
      fail "validate-$platform.sh records a refused read of an absent item as: $(cat "$file")"
    if [ "$platform" = macos ]; then
      [ "$(status_after "$file" "$presence_line")" = "status: failed (the dump holds no stellar-agent-signer-mainnet item)" ] ||
        fail "macos records an absent signer item as: $(cat "$file")"
      grep -qF 'User interaction is not allowed.' "$file" || fail "macos drops the refusal text"
      file=$(entry_file "$record" dialog-counts)
      grep -qx 'redacted SecurityAgent lines: 1' "$file" || fail "macos redacted lines: $(cat "$file")"
      grep -qx 'item-access prompts: 0' "$file" || fail "macos item prompts in a redacted log: $(cat "$file")"
      grep -qx 'status: inconclusive (redacted dialog lines observed)' "$file" ||
        fail "macos records a redacted log as: $(cat "$file")"
    else
      grep -qx 'signer item: not shown present (provision profile enroll-signer: unexpected (exit 1))' "$file" ||
        fail "linux records a failed enrollment as: $(cat "$file")"
      grep -qF 'Could not connect: Permission denied' "$file" || fail "linux drops the refusal text"
    fi

    echo e >"$root/mode"
    run_validation "$script" "$root" local e
    record="$root/record-e"
    [ "$RC" -eq 2 ] || fail "validate-$platform.sh in mode e exited $RC: $(cat "$root/err-e")"
    if [ "$platform" = macos ]; then
      file=$(entry_file "$record" dialog-counts)
      grep -qx 'output lines: 2' "$file" || fail "macos banner-only log line count: $(cat "$file")"
      grep -qx 'readable SecurityAgent lines: 0' "$file" || fail "macos counts the banner as a record: $(cat "$file")"
      grep -qx 'status: inconclusive (no dialog lines observed)' "$file" ||
        fail "macos records a banner-only log as: $(cat "$file")"
    else
      file=$(entry_file "$record" keyring-denial)
      grep -qx 'signer item: present (provision profile enroll-signer exited 0 in this run)' "$file" ||
        fail "linux records no signer item before the AuthFailed read: $(cat "$file")"
      [ "$(status_after "$file" "$read_line")" = "status: inconclusive (authentication error without an access denial)" ] ||
        fail "linux records an AuthFailed read as: $(cat "$file")"
      grep -qF 'org.freedesktop.DBus.Error.AuthFailed' "$file" || fail "linux drops the AuthFailed text"
    fi

    echo f >"$root/mode"
    run_validation "$script" "$root" local f
    record="$root/record-f"
    if [ "$platform" = macos ]; then
      [ "$RC" -eq 0 ] || fail "validate-macos.sh in mode f exited $RC: $(cat "$root/err-f")"
    else
      [ "$RC" -eq 2 ] || fail "validate-linux.sh in mode f exited $RC: $(cat "$root/err-f")"
    fi
    if [ "$platform" = macos ]; then
      file=$(entry_file "$record" dialog-counts)
      grep -qx 'readable SecurityAgent lines: 1' "$file" || fail "macos records beside the banner: $(cat "$file")"
      grep -qx 'password prompts: 1' "$file" || fail "macos password prompt beside the banner: $(cat "$file")"
      grep -qx 'other SecurityAgent lines: 0' "$file" || fail "macos counts the banner as another line: $(cat "$file")"
      grep -qx 'status: ok (no item-access prompt)' "$file" ||
        fail "macos records one password event beside the banner as: $(cat "$file")"

      # A hexadecimal thread id is part of an event record.
      echo g >"$root/mode"
      run_validation "$script" "$root" local g
      record="$root/record-g"
      [ "$RC" -eq 1 ] || fail "validate-macos.sh in mode g exited $RC: $(cat "$root/err-g")"
      file=$(entry_file "$record" dialog-counts)
      grep -qx 'readable SecurityAgent lines: 2' "$file" || fail "macos drops a hexadecimal thread id: $(cat "$file")"
      grep -qx 'password prompts: 1' "$file" || fail "macos password prompt in mode g: $(cat "$file")"
      grep -qx 'item-access prompts: 1' "$file" || fail "macos item-access prompt in mode g: $(cat "$file")"
      grep -qx 'status: failed (item-access prompts appeared)' "$file" ||
        fail "macos records an item-access event with a hexadecimal thread id as: $(cat "$file")"
      if grep -rqF -- "$MARKER" "$record" "$root/out-g" "$root/err-g"; then
        fail "validate-macos.sh recorded the key material or the keyring secret in mode g"
      fi

      echo h >"$root/mode"
      run_validation "$script" "$root" local h
      record="$root/record-h"
      [ "$RC" -eq 0 ] || fail "validate-macos.sh in mode h exited $RC: $(cat "$root/err-h")"
      file=$(entry_file "$record" mcp-stdio)
      grep -qx '  mcp-startup-status-marker (OS status -25293)' "$file" ||
        fail "macos drops MCP startup stderr: $(cat "$file")"
      expect_assessment "$record" mcp-stdio ok
    else
      file=$(entry_file "$record" keyring-denial)
      [ "$(status_after "$file" "$read_line")" = "status: inconclusive (authentication error without an access denial)" ] ||
        fail "linux records an exhausted authentication as: $(cat "$file")"
      grep -qF 'Exhausted all available authentication mechanisms' "$file" ||
        fail "linux drops the exhausted authentication text"
    fi
    expect_marker_unsaved "$root"
  done
}

# The binary-identity entry is ok only for two present, byte-equal files,
# and on macOS only when codesign succeeds for each with one nonempty,
# equal CDHash. Every other outcome records failed.
case_validation_records_binary_identity() {
  local platform script root file bin label mode
  for platform in $PLATFORMS; do
    root="$WORK/identity-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    bin="$root/prefix/bin"
    echo o >"$root/mode"

    run_validation "$script" "$root" local equal
    [ "$RC" -eq 0 ] || fail "validate-$platform.sh with equal files exited $RC: $(cat "$root/err-equal")"
    file=$(entry_file "$root/record-equal" binary-identity)
    [ "$(status_after "$file" "cmp $bin/stellar-agent $bin/stellar-agent-mcp")" = "status: ok (equal bytes)" ] ||
      fail "validate-$platform.sh records equal files as: $(cat "$file")"
    grep -qx 'identity: ok' "$file" || fail "validate-$platform.sh records no identity for equal files: $(cat "$file")"
    if [ "$platform" = macos ]; then
      [ "$(grep -c '^status: ok (CDHash 0123456789abcdef0123456789abcdef01234567)$' "$file")" -eq 2 ] ||
        fail "macos records no CDHash for both names: $(cat "$file")"
      grep -qxF "codesign -dvvv $bin/stellar-agent" "$root/tools.log" || fail "macos did not ask codesign for stellar-agent"
      grep -qxF "codesign -dvvv $bin/stellar-agent-mcp" "$root/tools.log" || fail "macos did not ask codesign for the alias"
    fi

    printf '# other bytes\n' >>"$bin/stellar-agent-mcp"
    run_validation "$script" "$root" local unequal-bytes
    [ "$RC" -eq 1 ] || fail "validate-$platform.sh with unequal files exited $RC"
    grep -qF "are not one executable; run bootstrap again with the same --cli source" "$root/err-unequal-bytes" ||
      fail "validate-$platform.sh with unequal files printed: $(cat "$root/err-unequal-bytes")"
    file=$(entry_file "$root/record-unequal-bytes" binary-identity)
    [ "$(status_after "$file" "cmp $bin/stellar-agent $bin/stellar-agent-mcp")" = "status: failed (the installed names differ or cmp failed)" ] ||
      fail "validate-$platform.sh records unequal files as: $(cat "$file")"
    grep -qx 'identity: failed' "$file" || fail "validate-$platform.sh unequal files identity: $(cat "$file")"

    mv "$bin/stellar-agent-mcp" "$root/alias.saved"
    run_validation "$script" "$root" local missing-alias
    [ "$RC" -eq 1 ] || fail "validate-$platform.sh without the alias exited $RC"
    file=$(entry_file "$root/record-missing-alias" binary-identity)
    [ "$(status_after "$file" "cmp $bin/stellar-agent $bin/stellar-agent-mcp")" = "status: failed (an installed name is missing)" ] ||
      fail "validate-$platform.sh records a missing alias as: $(cat "$file")"
    grep -qx 'identity: failed' "$file" || fail "validate-$platform.sh missing alias identity: $(cat "$file")"
    expect_assessment "$root/record-missing-alias" installed-ownership incomplete
    cp "$bin/stellar-agent" "$bin/stellar-agent-mcp"

    if [ "$platform" = macos ]; then
      for mode in failed absent empty duplicate unequal; do
        case "$mode" in
          failed) label="status: failed (codesign exited 1)" ;;
          unequal) label="status: failed (the CDHash values differ)" ;;
          *) label="status: failed (no single nonempty CDHash)" ;;
        esac
        echo "$mode" >"$root/hash-mode"
        run_validation "$script" "$root" local "hash-$mode"
        [ "$RC" -eq 1 ] || fail "validate-macos.sh in hash mode $mode exited $RC"
        file=$(entry_file "$root/record-hash-$mode" binary-identity)
        grep -qxF "$label" "$file" || fail "macos hash mode $mode records: $(cat "$file")"
        grep -qx 'identity: failed' "$file" || fail "macos hash mode $mode identity: $(cat "$file")"
        if grep -qx 'identity: ok' "$file"; then
          fail "macos hash mode $mode records an identity"
        fi
      done
      echo equal >"$root/hash-mode"
    fi
  done
}

# Prints the 1-based line numbers of the wrapper calls of validation root
# $1 whose logged words, joined by tabs, equal $2.
call_lines() {
  grep -nxF -- "$2" "$1/calls.log" | cut -d: -f1 | tr '\n' ' ' | sed 's/ $//'
}

# The trace steps of each phase, in recipe order.
LOCAL_STEPS="unlock init rotate-audit-key enroll-owner-key enroll-signer bind-signer rotate-nonce-key rotate-attestation-key providers enroll policy-edit policy-install sign-policy enable-mainnet sign-policy-again state check"
SIGNED_STEPS="unlock init rotate-audit-key enroll-owner-key enroll-signer bind-signer rotate-nonce-key rotate-attestation-key providers remote-config remote-cert remote-key origin-policy-install enroll policy-edit policy-install sign-policy enable-mainnet sign-policy-again state check"

case_validation_recipe_orders() {
  local platform root script phase record steps want lock check signs enable installs digest before_digest
  for platform in $PLATFORMS; do
    root="$WORK/orders-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    for phase in local signed-origin; do
      before_digest="stdin${TAB}$(file_sha "$root/policy.toml")"
      REPLIES=("then press Enter:=<APPEND:$root/policy.toml>|")
      run_validation "$script" "$root" "$phase" "$phase"
      unset REPLIES
      record="$root/record-$phase"
      [ "$RC" -eq 0 ] || fail "validate-$platform.sh $phase exited $RC: $(cat "$root/out-$phase")"
      expect_assessment "$record" "provisioning-$phase" ok
      # Every trace step is recorded ok, in recipe order: the unlock in
      # its own entry, the others in the phase's entry.
      steps=$(cat "$(entry_file "$record" keychain-unlock)" "$(entry_file "$record" "provisioning-$phase")" |
        sed -n 's/^step \([a-z-]*\): ok$/\1/p' | tr '\n' ' ' | sed 's/ $//')
      want=$LOCAL_STEPS
      [ "$phase" = local ] || want=$SIGNED_STEPS
      [ "$steps" = "$want" ] || fail "$platform $phase trace: $steps"
      case "$TTY_OUTPUT" in
        *"Add the exported entry to $root/policy.toml, then press Enter:"*) ;;
        *) fail "$platform $phase did not pause for the policy edit" ;;
      esac
      # The lock runs only after the final check, and the second
      # signature follows enablement.
      lock=$(call_lines "$root" "cli-launch${TAB}keychain-lock")
      check=$(call_lines "$root" "cli-launch${TAB}profile${TAB}enable-mainnet${TAB}--check")
      [ -n "$lock" ] && [ -n "$check" ] && [ "${lock%% *}" -gt "$check" ] ||
        fail "$platform $phase locked at lines '$lock', checked at '$check'"
      signs=$(call_lines "$root" "provision${TAB}profile${TAB}sign-policy")
      enable=$(call_lines "$root" "provision${TAB}profile${TAB}enable-mainnet")
      [ "$(wc -w <<<"$signs" | tr -d ' ')" -eq 2 ] && [ "${signs%% *}" -lt "$enable" ] &&
        [ "${signs##* }" -gt "$enable" ] || fail "$platform $phase signed at '$signs', enabled at '$enable'"
      # Each policy-install opens the policy file again: the signed-origin
      # phase installs it twice, before and after the enrollment.
      installs=$(call_lines "$root" "provision${TAB}policy-install")
      digest="stdin${TAB}$(file_sha "$root/policy.toml")"
      [ "$digest" != "$before_digest" ] || fail "the policy edit did not change its bytes"
      [ "$(grep -cxF "$digest" "$root/calls.log")" -eq 1 ] || fail "$platform $phase did not install the edited policy"
      if [ "$phase" = local ]; then
        [ "$(wc -w <<<"$installs" | tr -d ' ')" -eq 1 ] || fail "$platform local installed at '$installs'"
      else
        [ "$(wc -w <<<"$installs" | tr -d ' ')" -eq 2 ] || fail "$platform signed-origin installed at '$installs'"
        [ "$(grep -cxF "$before_digest" "$root/calls.log")" -eq 1 ] || fail "$platform signed-origin did not install the original policy"
        [ "${installs%% *}" -lt "$(call_lines "$root" "cli-launch${TAB}approve${TAB}credential${TAB}enroll${TAB}--origin-from-installed")" ] ||
          fail "$platform signed-origin enrolled before the origin policy"
      fi
    done
  done
}

case_validation_prerequisite_failure() {
  local platform root script record id dependent
  for platform in $PLATFORMS; do
    root="$WORK/prerequisite-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    printf 'fail=provision profile enroll-signer\n' >"$root/conf"
    run_validation "$script" "$root" local failed
    record="$root/record-failed"
    [ "$RC" -eq 1 ] || fail "validate-$platform.sh with a failed step exited $RC"
    expect_record_complete "$record" "$platform" local
    expect_assessment "$record" provisioning-local failed
    grep -qx 'step enroll-signer: unexpected (exit 1)' "$(entry_file "$record" provisioning-local)" ||
      fail "no unexpected enroll-signer step: $(cat "$(entry_file "$record" provisioning-local)")"
    for id in bind-signer providers enroll policy-edit sign-policy check; do
      grep -qx "step $id: blocked" "$(entry_file "$record" provisioning-local)" || fail "step $id is not blocked"
    done
    dependent="keychain-lock platform-read platform-write private-directories profile-integrity acl-refusal
      ownership-eligibility-refusal process-refusal mcp-stdio file-denial approval-uid approval-commit
      audit-writer-race integrated-interfaces"
    if [ "$platform" = macos ]; then
      dependent="$dependent access-lists"
    fi
    for id in $dependent; do
      expect_assessment "$record" "$id" incomplete
      grep -qx 'reason: blocked: the provisioning trace of this phase did not complete' "$(entry_file "$record" "$id")" ||
        fail "$id records no blocked reason"
    done
    # No dependent action ran.
    if grep -E "^(cli-launch${TAB}approve|cli-launch${TAB}keychain-lock|mcp-launch|provision${TAB}profile${TAB}bind-signer)" \
      "$root/calls.log"; then
      fail "validate-$platform.sh ran a step after the failed one"
    fi
    case "$TTY_OUTPUT" in
      *"enter its approval id"* | *"press Enter after"*) fail "validate-$platform.sh asked for a dependent action" ;;
    esac
    # An unlock before init that fails blocks the whole trace.
    printf 'fail=cli-launch keychain-unlock\n' >"$root/conf"
    run_validation "$script" "$root" local locked
    [ "$RC" -eq 1 ] || fail "validate-$platform.sh with a failed unlock exited $RC"
    expect_assessment "$root/record-locked" keychain-unlock failed
    expect_assessment "$root/record-locked" provisioning-local failed
    grep -qx 'step init: blocked' "$(entry_file "$root/record-locked" provisioning-local)" || fail "init is not blocked"
    if grep -q "^provision${TAB}" "$root/calls.log"; then
      fail "validate-$platform.sh ran a provision form after a failed unlock"
    fi
    # A verb the binary does not know is recorded as not available.
    printf 'unknown=cli-launch profile enable-mainnet --state\n' >"$root/conf"
    run_validation "$script" "$root" local unknown
    [ "$RC" -eq 1 ] || fail "validate-$platform.sh with an unknown verb exited $RC"
    grep -qx 'not available: a command, verb, or option is missing' "$(entry_file "$root/record-unknown" provisioning-local)" ||
      fail "the unknown verb is not recorded as not available"
    grep -qx 'step state: unexpected (exit 2)' "$(entry_file "$root/record-unknown" provisioning-local)" ||
      fail "the unknown verb is no unexpected step"
  done
}

# Prints the observation IDs and platforms of the record table of the
# validation page, as "<id> <platforms>" lines: the rows whose first cell
# is a backticked ID.
documented_observations() {
  # shellcheck disable=SC2016 # The backticks are the Markdown code marks of the table.
  sed -n 's/^| `\([a-z-]*\)` | \([a-zA-Z]*\) |.*/\1 \2/p' "$DEPLOY/../../docs/maintainers/dedicated-user-validation.md" |
    sed 's/ macOS$/ macos/; s/ Linux$/ linux/' | sort
}

case_validation_table_coverage() {
  local documented declared required platform root
  documented=$(documented_observations)
  declared=$(sed -n '/^OBSERVATIONS="/,/"$/p' "$DEPLOY/validation-common.sh" | sed 's/^OBSERVATIONS="//; s/"$//' |
    awk '{ print $1, $2 }' | sort)
  required=$(printf '%s\n' "$REQUIRED_OBSERVATIONS" | awk '{ print $1, $2 }' | sort)
  [ -n "$documented" ] || fail "the record table holds no observation ID"
  [ "$documented" = "$required" ] || fail "the record table differs from the required observations:
$documented
expected:
$required"
  [ "$declared" = "$required" ] || fail "validation-common.sh differs from the required observations:
$declared
expected:
$required"
  [ "$(sed -n '/^OBSERVATIONS="/,/"$/p' "$DEPLOY/validation-common.sh" | sed 's/^OBSERVATIONS="//; s/"$//' |
    sort)" = "$(printf '%s\n' "$REQUIRED_OBSERVATIONS" | sort)" ] ||
    fail "validation-common.sh assigns other phases than the required observations"
  # A validator that lost one collector names the missing entry and exits
  # 2, though the ID stays in the declared list.
  for platform in $PLATFORMS; do
    root="$WORK/coverage-$platform"
    prepare_validation "$platform" "$root"
    echo o >"$root/mode"
    replace_line "$VALIDATION_SCRIPT" observe_file_denial ":"
    run_validation "$VALIDATION_SCRIPT" "$root" local lost
    [ "$RC" -eq 2 ] || fail "validate-$platform.sh without a collector exited $RC"
    grep -qxF "validate-$platform.sh: the record holds no file-denial entry" "$root/err-lost" ||
      fail "validate-$platform.sh does not name the missing entry: $(cat "$root/err-lost")"
  done
}

case_validation_guided_evidence() {
  local platform root script record file tries
  for platform in $PLATFORMS; do
    root="$WORK/guided-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    run_validation "$script" "$root" local restored
    record="$root/record-restored"
    [ "$RC" -eq 0 ] || fail "validate-$platform.sh exited $RC: $(cat "$root/out-restored")"
    # Every drift was put in place and removed, each restore was followed by
    # a control that exited 0, and the commands quote their paths.
    for file in symlink acl owner holder; do
      [ ! -e "$root/state/$file" ] || fail "the drift $file was not restored"
    done
    for file in profile-integrity acl-refusal ownership-eligibility-refusal; do
      [ "$(grep -c '^root step .*: run by the operator$' "$(entry_file "$record" "$file")")" -eq 2 ] ||
        fail "$file records no root step and restore: $(cat "$(entry_file "$record" "$file")")"
      [ "$(tail -n 3 "$(entry_file "$record" "$file")" | grep -c '^exit: 0$')" -eq 1 ] ||
        fail "$file records no control after the restore: $(cat "$(entry_file "$record" "$file")")"
    done
    grep -qF "root command: chown 0 '$root/home/" "$(entry_file "$record" ownership-eligibility-refusal)" ||
      fail "the ownership command does not quote the profile path"
    # An answer without the root action is no evidence: the wrapper does
    # not refuse, and the observation fails.
    REPLIES=("profile-integrity: press Enter=<ENTER>" "acl-refusal: press Enter=<ENTER>" "ownership: press Enter=<ENTER>")
    run_validation "$script" "$root" local unproven
    unset REPLIES
    record="$root/record-unproven"
    [ "$RC" -eq 1 ] || fail "validate-$platform.sh with unproven root steps exited $RC"
    expect_assessment "$record" profile-integrity failed
    expect_assessment "$record" acl-refusal failed
    expect_assessment "$record" ownership-eligibility-refusal failed
    # A refusal with the reason of another drift is no evidence either.
    REPLIES=("profile-integrity: press Enter=<TOUCH:$root/state/acl>|" \
      "profile-integrity restore: press Enter=<REMOVE:$root/state/acl>|")
    run_validation "$script" "$root" local other-drift
    unset REPLIES
    [ "$RC" -eq 1 ] || fail "validate-$platform.sh with another drift exited $RC"
    expect_assessment "$root/record-other-drift" profile-integrity failed
    # TERM while the UID fixture waits for its root step removes the
    # fixture directory.
    REPLIES=("approval-uid: press Enter=")
    start_validation "$script" "$root" local uid-term
    unset REPLIES
    tries=0
    until grep -qF "approval-uid: press Enter" "$root/tty-output" 2>/dev/null; do
      tries=$((tries + 1))
      [ "$tries" -le 600 ] || fail "validate-$platform.sh never asked for the UID fixture"
      sleep 0.1
    done
    names_in "$root/tmp" | grep -q '^stellar-agent-uid\.' || fail "validate-$platform.sh made no UID fixture"
    kill -TERM "$VALIDATION_PID"
    finish_validation "$root"
    [ "$RC" -eq 143 ] || fail "validate-$platform.sh under TERM exited $RC"
    if names_in "$root/tmp" | grep -q '^stellar-agent-uid\.'; then
      fail "validate-$platform.sh left the UID fixture after TERM"
    fi
  done
}

case_validation_missing_observation() {
  local platform root script record platforms entry reply label index id invalid_commit='}|<EOF>'
  # EOF ends the malformed paste. The line-bound case exercises 200 lines.
  for platform in $PLATFORMS; do
    root="$WORK/missing-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    index=0
    # Each guided observation, withheld in turn: the platforms that ask for
    # it, the entries it leaves incomplete, and the reply that withholds it.
    while IFS='|' read -r platforms entry reply; do
      case "$platforms" in
        both | "$platform") ;;
        *) continue ;;
      esac
      index=$((index + 1))
      label="missing-$index"
      REPLIES=("$reply")
      run_validation "$script" "$root" local "$label"
      unset REPLIES
      record="$root/record-$label"
      [ "$RC" -eq 2 ] || fail "validate-$platform.sh without $entry exited $RC: $(cat "$root/out-$label")"
      expect_record_complete "$record" "$platform" local
      # shellcheck disable=SC2086 # The entry list splits on spaces by design.
      for id in $entry; do
        expect_assessment "$record" "$id" incomplete
      done
      # shellcheck disable=SC2086 # The entry list splits on spaces by design.
      expect_others_ok "$record" $entry
    done <<WITHHELD
linux|account|account: enter the second field=skip
both|profile-integrity|profile-integrity: press Enter=skip
both|acl-refusal|acl-refusal: press Enter=skip
both|ownership-eligibility-refusal|ownership: press Enter=skip
both|approval-uid approval-commit audit-writer-race|enter its approval id:=<ENTER>
both|approval-uid approval-commit audit-writer-race|enter its approval id:=probe/approval
both|approval-uid|approval-uid: press Enter=skip
both|approval-commit audit-writer-race|ending with its closing brace:=$invalid_commit
both|audit-writer-race|Stop the MCP client now=<ENTER>
both|profile-integrity|profile-integrity restore: press Enter=<REMOVE:$root/state/symlink>|skip
both|acl-refusal|acl-refusal restore: press Enter=<REMOVE:$root/state/acl>|skip
macos|signed-upgrade|signed-upgrade: rerun=skip
WITHHELD
  done
}

case_validation_evidence_not_exit_code() {
  local platform root script record id answer
  for platform in $PLATFORMS; do
    root="$WORK/exit-code-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    # Run A, failures: a wrong refusal code, a lock that fails, a read of the
    # profile that succeeds, an MCP error response that still is JSON-RPC,
    # a serve form that starts beside a server, a pre-enablement form that
    # runs after enablement, an operator copy that approves, an approval
    # that fails, a prefix with another mode, missing Linux daemons, a GUI
    # session, and an upgrade that leaves the executable as it was.
    printf '%s\n' argument=65 "fail=cli-launch keychain-lock" mcp=error serve=allow eligibility=open uid=approved \
      "fail=cli-launch approve --id probe-approval --open-by-operator" daemons=none gui=present >"$root/conf"
    chmod 600 "$VALIDATION_PROFILE"
    chmod 750 "$root/prefix/bin"
    REPLIES=("signed-upgrade: rerun=<ENTER>")
    run_validation "$script" "$root" local failures
    unset REPLIES
    chmod 755 "$root/prefix/bin"
    chmod 000 "$VALIDATION_PROFILE"
    record="$root/record-failures"
    [ "$RC" -eq 1 ] || fail "validate-$platform.sh with failing evidence exited $RC"
    for id in installed-ownership argument-refusal keychain-lock file-denial mcp-stdio process-refusal \
      ownership-eligibility-refusal approval-uid; do
      expect_assessment "$record" "$id" failed
    done
    expect_assessment "$record" platform-read incomplete
    expect_assessment "$record" audit-writer-race incomplete
    grep -qx 'reason: the approval did not exit 0' "$(entry_file "$record" approval-commit)" ||
      fail "the failed approval is not named: $(cat "$(entry_file "$record" approval-commit)")"
    if [ "$platform" = linux ]; then
      expect_assessment "$record" daemon-reuse failed
      expect_assessment "$record" platform-write incomplete
    else
      expect_assessment "$record" no-desktop-session failed
      expect_assessment "$record" signed-upgrade failed
    fi
    # Run B, substitutes: a contender stopped by the wrapper, a UID probe
    # answered by another check, a held server that pgrep cannot see, and a
    # profile read that fails without an access denial are incomplete.
    printf '%s\n' race=refused uid=other pgrep=no-server >"$root/conf"
    mv "$VALIDATION_PROFILE" "$VALIDATION_PROFILE.aside"
    run_validation "$script" "$root" local substitutes
    mv "$VALIDATION_PROFILE.aside" "$VALIDATION_PROFILE"
    record="$root/record-substitutes"
    [ "$RC" -eq 2 ] || fail "validate-$platform.sh with substituted evidence exited $RC"
    expect_assessment "$record" audit-writer-race incomplete
    grep -qx 'reason: the wrapper refused before the native verb' "$(entry_file "$record" audit-writer-race)" ||
      fail "the wrapper refusal is not named: $(cat "$(entry_file "$record" audit-writer-race)")"
    expect_assessment "$record" approval-uid incomplete
    grep -qx 'reason: another check answered first: profile.keyring_unavailable' "$(entry_file "$record" approval-uid)" ||
      fail "the other code is not named: $(cat "$(entry_file "$record" approval-uid)")"
    expect_assessment "$record" process-refusal incomplete
    expect_assessment "$record" file-denial incomplete
    expect_others_ok "$record" audit-writer-race approval-uid process-refusal file-denial
    # Run C: a contender that rotates the key shows no held writer, and a
    # wallet account with the operator's UID proves no UID binding.
    printf '%s\n' race=rotated walletuid=same >"$root/conf"
    run_validation "$script" "$root" local rotated
    [ "$RC" -eq 2 ] || fail "validate-$platform.sh with a rotated key exited $RC"
    grep -qx 'reason: the server did not hold the audit writer; the audit key was rotated' \
      "$(entry_file "$root/record-rotated" audit-writer-race)" || fail "the rotation is not named"
    expect_assessment "$root/record-rotated" approval-uid incomplete
    expect_others_ok "$root/record-rotated" audit-writer-race approval-uid
    # Run D: an audit verify that fails fails the read and the control after
    # the writer lock, though the contender met the held writer.
    printf '%s\n' "fail=cli-launch audit verify" >"$root/conf"
    run_validation "$script" "$root" local verify
    [ "$RC" -eq 1 ] || fail "validate-$platform.sh with a failing audit verify exited $RC"
    expect_assessment "$root/record-verify" platform-read failed
    expect_assessment "$root/record-verify" audit-writer-race failed
    grep -qx 'reason: a control after the release did not exit 0' "$(entry_file "$root/record-verify" audit-writer-race)" ||
      fail "the failed control is not named"
    if [ "$platform" = linux ]; then
      grep -qx 'reason: the repeated unlock or audit verify did not exit 0' "$(entry_file "$root/record-verify" daemon-reuse)" ||
        fail "the failed audit verify of daemon-reuse is not named"
    fi
    # Runs E and F: an answer for another id, an answer without a result, a
    # contender that fails with another error, and replaced Linux daemons
    # fail.
    for answer in id2 noresult both; do
      printf '%s\n' "mcp=$answer" daemons=replaced >"$root/conf"
      [ "$answer" != id2 ] || echo race=other >>"$root/conf"
      run_validation "$script" "$root" local "mcp-$answer"
      [ "$RC" -eq 1 ] || fail "validate-$platform.sh with the MCP answer $answer exited $RC"
      expect_assessment "$root/record-mcp-$answer" mcp-stdio failed
      if [ "$answer" = id2 ]; then
        grep -qx 'reason: the contender failed with another error: stub.chain_broken' \
          "$(entry_file "$root/record-mcp-$answer" audit-writer-race)" || fail "the other contender error is not named"
      fi
      if [ "$platform" = linux ]; then
        expect_assessment "$root/record-mcp-$answer" daemon-reuse failed
        expect_others_ok "$root/record-mcp-$answer" mcp-stdio daemon-reuse audit-writer-race
      else
        expect_others_ok "$root/record-mcp-$answer" mcp-stdio audit-writer-race
      fi
    done
    expect_assessment "$root/record-mcp-noresult" audit-writer-race ok
  done
}

case_validation_initialize_json() {
  local platform root script answer expected
  for platform in $PLATFORMS; do
    root="$WORK/json-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    for answer in whitespace truncated nested-id nested-result boolean-id array id2 noresult both; do
      printf 'mcp=%s\n' "$answer" >"$root/conf"
      run_validation "$script" "$root" local "$answer"
      expected=failed
      [ "$answer" != whitespace ] || expected=ok
      expect_assessment "$root/record-$answer" mcp-stdio "$expected"
    done
  done
}

case_validation_commit_json() {
  local platform root script lines expected hash ledger index
  hash=$(printf 'cd%.0s' $(seq 32))
  for platform in $PLATFORMS; do
    root="$WORK/commit-json-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    index=0
    while IFS='~' read -r expected ledger lines; do
      index=$((index + 1))
      REPLIES=("ending with its closing brace:=$lines")
      run_validation "$script" "$root" local "commit-$index"
      unset REPLIES
      expect_assessment "$root/record-commit-$index" approval-commit "$expected"
      if [ "$expected" = ok ]; then
        grep -qx "tx_hash: $hash (operator-entered)" "$(entry_file "$root/record-commit-$index" approval-commit)" || fail "the parsed hash differs"
        grep -qx "ledger: $ledger (operator-entered)" "$(entry_file "$root/record-commit-$index" approval-commit)" || fail "the parsed ledger differs"
      elif grep -qF "$hash" "$(entry_file "$root/record-commit-$index" approval-commit)"; then
        fail "an invalid envelope recorded its hash"
      fi
      expect_marker_unsaved "$root"
    done <<JSON
ok~4242~{ "ok" : true , "data" : { "tx_hash" : "$hash", "ledger":4242}, "extra":"$MARKER" }
ok~0~{"ok":true,"data":{"tx_hash":"$hash","ledger":0}}
ok~none~{|"ok": true,|"data": {|"tx_hash":"$hash"|}|}
ok~none~{"ok":true,"data":{"tx_hash":"$hash","ledger":"$MARKER"}}
ok~none~{"ok":true,"data":{"tx_hash":"$hash","ledger":true}}
ok~none~{"ok":true,"data":{"tx_hash":"$hash","ledger":-1}}
incomplete~-~{"nested":{"ok":true},"data":{"tx_hash":"$hash"}}
incomplete~-~{"ok":true,"tx_hash":"$hash"}
incomplete~-~{"ok":true,"data":{"nested":{"tx_hash":"$hash"}}}
incomplete~-~{"ok":1,"data":{"tx_hash":"$hash"}}
incomplete~-~{"ok":true,"data":{"tx_hash":123}}
incomplete~-~[{"ok":true,"data":{"tx_hash":"$hash"}}]
JSON
  done
}

case_validation_commit_line_bound() {
  local platform root script lines hash index
  hash=$(printf 'cd%.0s' $(seq 32))
  for platform in $PLATFORMS; do
    root="$WORK/commit-bound-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    # The closing brace is line 201. At 200 lines the evidence is incomplete.
    lines="{\"ok\":true,\"data\":{\"tx_hash\":\"$hash\"}"
    for index in $(seq 199); do lines="$lines| "; done
    REPLIES=("ending with its closing brace:=$lines|}")
    run_validation "$script" "$root" local bounded
    unset REPLIES
    expect_assessment "$root/record-bounded" approval-commit incomplete
    # Nonfinite literals are parser extensions, not valid JSON evidence.
    lines="{\"ok\":true,\"data\":{\"tx_hash\":\"$hash\"},\"extra\":NaN}"
    for index in $(seq 199); do lines="$lines| "; done
    REPLIES=("ending with its closing brace:=$lines")
    run_validation "$script" "$root" local invalid-number
    unset REPLIES
    expect_assessment "$root/record-invalid-number" approval-commit incomplete
  done
}

case_validation_commit_result_needs_success() {
  local platform root script record lines hash
  hash=$(printf 'cd%.0s' $(seq 32))
  for platform in $PLATFORMS; do
    root="$WORK/commit-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    # An unknown outcome carries a real hash in its details; a plain error
    # carries none; a success result without a full hash proves no commit.
    # Each leaves the round trip incomplete.
    for lines in "{|  \"ok\": false,|  \"error\": {|    \"code\": \"submission.tx_timeout\",|    \"details\": {|      \"tx_hash\": \"$hash\",|      \"outcome\": \"unknown\"|    }|  }|}" \
      "{|  \"ok\": false,|  \"error\": {|    \"code\": \"policy.denied\"|  }|}" \
      "{|  \"ok\": true,|  \"data\": {|    \"tx_hash\": \"cdcd\"|  }|}"; do
      REPLIES=("ending with its closing brace:=$lines")
      run_validation "$script" "$root" local unsettled
      unset REPLIES
      record="$root/record-unsettled"
      [ "$RC" -eq 2 ] || fail "validate-$platform.sh with an unsettled commit exited $RC"
      expect_assessment "$record" approval-commit incomplete
      expect_assessment "$record" audit-writer-race incomplete
      if grep -qF "$hash" "$(entry_file "$record" approval-commit)"; then
        fail "an unsettled commit recorded its hash"
      fi
      mv "$record" "$root/record-unsettled-$((RANDOM))"
    done
  done
}

case_validation_sensitive_output_never_saved() {
  local platform root script phase
  for platform in $PLATFORMS; do
    root="$WORK/sensitive-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    for phase in local signed-origin; do
      run_validation "$script" "$root" "$phase" "$phase"
      [ "$RC" -eq 0 ] || fail "validate-$platform.sh $phase exited $RC"
      # The single-use URLs of the ceremonies reach the terminal and no file.
      case "$TTY_OUTPUT" in
        *"approve/$MARKER"*) ;;
        *) fail "validate-$platform.sh $phase showed no approval URL on the terminal" ;;
      esac
      case "$TTY_OUTPUT" in
        *"enroll/$MARKER"*) ;;
        *) fail "validate-$platform.sh $phase showed no enrollment URL on the terminal" ;;
      esac
      expect_marker_unsaved "$root"
      if [ -n "$(find "$root/record-$phase" -name '.*')" ]; then
        fail "validate-$platform.sh $phase left a transient file: $(find "$root/record-$phase" -name '.*')"
      fi
    done
  done
}

case_validation_refuses_a_provisioned_host() {
  local platform root script record
  for platform in $PLATFORMS; do
    root="$WORK/provisioned-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    PRESTATE=profile run_validation "$script" "$root" local provisioned
    record="$root/record-provisioned"
    [ "$RC" -eq 2 ] || fail "validate-$platform.sh on a provisioned host exited $RC"
    expect_record_complete "$record" "$platform" local
    expect_assessment "$record" provisioning-local incomplete
    grep -qx 'reason: the installation is not fresh' "$(entry_file "$record" provisioning-local)" ||
      fail "the provisioned host is not named"
    if [ "$platform" = macos ]; then
      expect_assessment "$record" access-lists incomplete
    fi
    if grep -q "^provision${TAB}" "$root/calls.log"; then
      fail "validate-$platform.sh ran a provision form on a provisioned host: $(grep "^provision" "$root/calls.log")"
    fi
  done
}

case_validation_joins_its_clients() {
  local platform root script record signal tries child leaked
  for platform in $PLATFORMS; do
    root="$WORK/clients-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    run_validation "$script" "$root" local normal
    record="$root/record-normal"
    expect_assessment "$record" process-refusal ok
    expect_assessment "$record" mcp-stdio ok
    grep -qx 'server end: joined' "$(entry_file "$record" mcp-stdio)" || fail "the server was not joined"
    # Reset inherited SIGINT handling before exec so a background fixture
    # can exercise the same INT trap as an interactive collector.
    # shellcheck disable=SC2016 # The launcher expands its arguments.
    printf '#!/bin/bash\nexec %q -c %q %q "$@"\n' "$PYTHON" \
      'import os, signal, sys; signal.signal(signal.SIGINT, signal.SIG_DFL); os.execv("/bin/bash", ["bash", *sys.argv[1:]])' \
      "$script" >"$root/signal-launcher"
    for signal in TERM HUP INT EXIT; do
      : >"$root/conf"
      edit_file "$root/validation-common.sh" 'SERVER_PID=""' "SERVER_PID=\"\"
wait() { printf '%s\\n' \"wait \$* tracked=\$SERVER_PID\" >>'$root/join-$signal'; builtin wait \"\$@\"; }"
      if [ "$signal" = EXIT ]; then
        # shellcheck disable=SC2016 # Match the source expression literally.
        edit_file "$root/validation-common.sh" '  sleep "$SETTLE_SECONDS"' '  exit 9'
      else
        # shellcheck disable=SC2016 # Match the source expression literally.
        edit_file "$root/validation-common.sh" '  sleep "$SETTLE_SECONDS"' '  while :; do sleep 0.1; done'
      fi
      start_validation "$root/signal-launcher" "$root" local "interrupted-$signal"
      if [ "$signal" != EXIT ]; then
        tries=0
        until [ -s "$root/state/procs" ]; do
          tries=$((tries + 1))
          [ "$tries" -lt 200 ] || fail "the client never started"
          sleep 0.05
        done
        kill -s "$signal" "$VALIDATION_PID"
      fi
      finish_validation "$root"
      leaked=no
      # Stop any surviving fixture before asserting, including under a mutant.
      while IFS=$'\t' read -r child _; do
        if kill -0 "$child" 2>/dev/null; then
          leaked=yes
          kill -TERM "$child" 2>/dev/null || true
        fi
      done <"$root/state/procs"
      tries=0
      while pgrep -f -- "$root/prefix/mcp-launch" >/dev/null; do
        tries=$((tries + 1))
        [ "$tries" -lt 200 ] || fail "the fixture cleanup did not finish"
        sleep 0.05
      done
      [ "$leaked" = no ] || fail "$signal left a collector-owned client"
      ! grep -q '^assessment: failed' "$(entry_file "$root/record-interrupted-$signal" process-refusal)" || fail "$signal recorded a timeout after a successful join"
      grep -Eq '^wait ([0-9]+) tracked=\1$' "$root/join-$signal" || fail "$signal did not join the tracked child"
      [ ! -e "$root/record-interrupted-$signal/.server-input" ] || fail "$signal left the server FIFO"
      restore_edits
    done
  done
}

# Stops the timeout fixtures even when an assertion or mutation fails.
stop_timeout_servers() {
  local child tries
  while IFS=$'\t' read -r child _; do
    kill -TERM "$child" 2>/dev/null || true
    tries=0
    while pgrep -f -- "$root/prefix/mcp-launch" | grep -qx "$child"; do
      tries=$((tries + 1))
      [ "$tries" -lt 100 ] || break
      sleep 0.05
    done
  done <"$root/state/procs"
}

case_validation_unreachable_server() {
  local platform root script variant record started elapsed escaped_root intervals expected_rc monitor entry
  for platform in $PLATFORMS; do
    for variant in monitor detached exit exit-tty; do
      root="$WORK/unreachable-$platform-$variant"
      escaped_root=${root//./\\.}
      prepare_validation "$platform" "$root"
      script=$VALIDATION_SCRIPT
      intervals=20 expected_rc=1
      if [[ "$variant" = exit* ]]; then
        intervals=10 expected_rc=9
        # shellcheck disable=SC2016 # Match the source expression literally.
        edit_file "$root/validation-common.sh" '  sleep "$SETTLE_SECONDS"' '  sleep "$SETTLE_SECONDS"; exit 9'
        if [ "$variant" = exit-tty ]; then
          # A terminal that cannot be written must not prevent cleanup.
          # shellcheck disable=SC2016 # The validator expands RECORD.
          edit_file "$root/validation-common.sh" '; exit 9' '; TTY_PATH="$RECORD"; exit 9'
        fi
      fi
      echo o >"$root/mode"
      printf 'mcp=deaf\n' >"$root/conf"
      # Exercise monitor liveness independently of wallet-side discovery.
      [ "$variant" != monitor ] || printf 'pgrep=no-server\n' >>"$root/conf"
      if [ "$variant" = detached ]; then
        # The tracked sudo exits while its server keeps the FIFO open.
        # kill -0 on that tracked PID fails although the server lives.
        # shellcheck disable=SC2016 # The sudo stub expands its arguments.
        edit_file "$root/stubs/sudo" 'exec "$@"' 'case "$1" in
  */mcp-launch) "$@" <&0 & exit 0 ;;
  *) exec "$@" ;;
esac'
      fi
      # Model EPERM on a live sudo monitor. Refuse an unsafe wait before
      # it can hang the harness, and log the call for an independent assertion.
      edit_file "$root/validation-common.sh" 'SERVER_PID=""' "SERVER_PID=\"\"
kill() { printf '%s\\n' \"signal \$*\" >>'$root/lifecycle'; return 1; }
sleep() {
  if [ \"\${FUNCNAME[1]}\" = wait_gone ]; then printf '%s\\n' \"\$*\" >>'$root/join-sleeps'; fi
  command sleep \"\$@\"
}
wait() {
  if ps -p \"\$1\" >/dev/null 2>&1; then
    echo live-wait >>'$root/lifecycle'; return 9
  fi
  printf '%s\\n' \"wait \$* tracked=\$SERVER_PID\" >>'$root/lifecycle'
  builtin wait \"\$@\" || true
  return 7
}"
      # shellcheck disable=SC2016 # Capture the monitor in the validator.
      edit_file "$root/validation-common.sh" '  SERVER_PID=$!' "  SERVER_PID=\$!
  printf '%s\\n' \"\$SERVER_PID\" >>'$root/monitors'"
      trap 'stop_timeout_servers; restore_edits' EXIT
      started=$SECONDS
      run_validation "$script" "$root" local "$variant"
      elapsed=$((SECONDS - started))
      stop_timeout_servers
      record="$root/record-$variant"
      [ "$elapsed" -lt 15 ] || fail "the $variant collector exceeded the shutdown bound: $elapsed seconds"
      [ "$(grep -cx '0.1' "$root/join-sleeps")" -eq "$intervals" ] || fail "the $variant join did not wait ten intervals per server"
      [ "$RC" -eq "$expected_rc" ] || fail "the $variant collector exited $RC"
      expect_assessment "$record" process-refusal failed
      grep -qx 'server end: running' "$(entry_file "$record" process-refusal)" || fail "the $variant timeout was not recorded"
      if [[ "$variant" != exit* ]]; then
        expect_assessment "$record" mcp-stdio failed
        grep -qx 'server end: running' "$(entry_file "$record" mcp-stdio)" || fail "the $variant stdio timeout was not recorded"
      fi
      for entry in "$record"/[0-9]*.txt; do
        [ "$(grep -c '^assessment:' "$entry")" -eq 1 ] || fail "the $variant cleanup duplicated or omitted an assessment"
      done
      if [ "$variant" != exit-tty ]; then
        case "$TTY_OUTPUT" in
          *"pkill -TERM -u stellar-agent -f -- '^$escaped_root/prefix/bin/stellar-agent-mcp( |$)'"*) ;;
          *) fail "the $variant timeout omitted the root cleanup command" ;;
        esac
        while read -r monitor; do
          case "$TTY_OUTPUT" in
            *"sudo monitor (PID $monitor)"*) ;;
            *) fail "the $variant timeout omitted the monitor PID" ;;
          esac
        done <"$root/monitors"
      fi
      if [ -e "$root/lifecycle" ]; then
        ! grep -Eq '^(live-wait|signal)' "$root/lifecycle" || fail "the $variant collector tried an unsafe wait or signal"
      fi
      if [ "$variant" = detached ]; then
        [ "$(grep -c '^wait ' "$root/lifecycle")" -eq 2 ] || fail "detached monitors were not reaped exactly once"
        grep -Eq '^wait ([0-9]+) tracked=\1$' "$root/lifecycle" || fail "a detached monitor lost its identity before wait"
      else
        [ ! -e "$root/lifecycle" ] || fail "a live monitor was reaped"
      fi
      [ ! -e "$record/.server-input" ] || fail "the timeout left its FIFO"
      restore_edits
      trap restore_edits EXIT
    done
  done
}

case_validation_json_isolated() {
  local platform root script module
  for platform in $PLATFORMS; do
    root="$WORK/isolated-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    for module in json re; do
      printf 'raise RuntimeError("local module must not load")\n' >"$root/$module.py"
    done
    # Keep both the working directory and PYTHONPATH hostile to imports.
    (
      cd "$root"
      export PYTHONPATH="$root"
      REPLIES=("enter its approval id:=<ENTER>")
      run_validation "$script" "$root" local isolated
      expect_assessment "$root/record-isolated" mcp-stdio ok
    )
  done
}

case_validation_refuses_key_option() {
  local platform root script arguments option value omitted
  local -a options
  for platform in $PLATFORMS; do
    root="$WORK/options-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    while IFS= read -r arguments; do
      RC=0
      # shellcheck disable=SC2086 # The argument words split on spaces by design.
      PATH="$root/stubs:$PATH" bash "$script" --record "$root/record-usage" $arguments \
        </dev/null >"$root/out-usage" 2>"$root/err-usage" || RC=$?
      [ "$RC" -eq 64 ] || fail "validate-$platform.sh '$arguments' exited $RC"
      [ ! -e "$root/record-usage" ] || fail "validate-$platform.sh '$arguments' created the record directory"
    done <<USAGE
--phase local --rpc-url https://rpc.example --providers $root/providers.toml --policy $root/policy.toml --key $root/cert.pem
--rpc-url https://rpc.example --providers $root/providers.toml --policy $root/policy.toml
--phase both --rpc-url https://rpc.example --providers $root/providers.toml --policy $root/policy.toml
--phase local --providers $root/providers.toml --policy $root/policy.toml
--phase local --rpc-url https://rpc.example --providers $root/providers.toml --policy $root/policy.toml --bind 127.0.0.1:8443
--phase local --rpc-url https://rpc.example --providers
USAGE
    for option in --bind --rp-id --cert; do
      for value in '' supplied; do
        RC=0
        PATH="$root/stubs:$PATH" bash "$script" --record "$root/record-usage" --phase local \
          --rpc-url https://rpc.example --providers "$root/providers.toml" --policy "$root/policy.toml" \
          "$option" "$value" </dev/null >"$root/out-usage" 2>"$root/err-usage" || RC=$?
        [ "$RC" -eq 64 ] || fail "$platform local $option '$value' exited $RC"
        [ ! -e "$root/record-usage" ] || fail "$platform local $option created a record"
      done
    done
    for omitted in --bind --rp-id --cert; do
      options=(--record "$root/record-usage" --phase signed-origin --rpc-url https://rpc.example
        --providers "$root/providers.toml" --policy "$root/policy.toml")
      [ "$omitted" = --bind ] || options+=(--bind 127.0.0.1:8443)
      [ "$omitted" = --rp-id ] || options+=(--rp-id wallet.example)
      [ "$omitted" = --cert ] || options+=(--cert "$root/cert.pem")
      RC=0
      PATH="$root/stubs:$PATH" bash "$script" "${options[@]}" \
        </dev/null >"$root/out-usage" 2>"$root/err-usage" || RC=$?
      [ "$RC" -eq 64 ] || fail "$platform signed-origin without $omitted exited $RC"
      [ ! -e "$root/record-usage" ] || fail "$platform signed-origin without $omitted created a record"
    done
    for omitted in --record --providers --policy; do
      options=(--phase local --rpc-url https://rpc.example)
      [ "$omitted" = --record ] || options+=(--record "$root/record-usage")
      [ "$omitted" = --providers ] || options+=(--providers "$root/providers.toml")
      [ "$omitted" = --policy ] || options+=(--policy "$root/policy.toml")
      RC=0
      PATH="$root/stubs:$PATH" bash "$script" "${options[@]}" \
        </dev/null >"$root/out-usage" 2>"$root/err-usage" || RC=$?
      [ "$RC" -eq 64 ] || fail "$platform without $omitted exited $RC"
      [ ! -e "$root/record-usage" ] || fail "$platform without $omitted created a record"
    done
    # An existing record directory refuses and stays as it is.
    mkdir "$root/record-usage"
    RC=0
    PATH="$root/stubs:$PATH" bash "$script" --record "$root/record-usage" --phase local --rpc-url https://rpc.example \
      --providers "$root/providers.toml" --policy "$root/policy.toml" </dev/null >"$root/out-usage" 2>"$root/err-usage" || RC=$?
    [ "$RC" -eq 64 ] || fail "validate-$platform.sh into an existing record exited $RC"
    [ -z "$(names_in "$root/record-usage")" ] || fail "validate-$platform.sh wrote into an existing record"
    rmdir "$root/record-usage"
  done
}

case_validation_acl_measurements() {
  local platform root script variant side result tool output other original
  for platform in $PLATFORMS; do
    other="$WORK/measurement-$platform-other"
    prepare_validation "$platform" "$other"
    tool=getfacl
    [ "$platform" != macos ] || tool='ls'
    original="$WORK/measurement-$platform-original"
    cp "$other/stubs/$tool" "$original"
    for variant in before-failed after-failed both-failed before-empty after-empty; do
      root="$WORK/measurement-$platform-$variant"
      prepare_validation "$platform" "$root"
      script=$VALIDATION_SCRIPT
      echo o >"$root/mode"
      side=${variant%-*}
      result=${variant#*-}
      output='exit 0'
      [ "$result" != failed ] || output='echo inspection-failed; exit 1'
      edit_file "$root/stubs/$tool" '#!/bin/bash' "#!/bin/bash
stage=before
[ ! -e '$root/state/acl-restored' ] || stage=after
if [ '$side' = both ] || [ \"\$stage\" = '$side' ]; then $output; fi"
      cmp -s "$original" "$other/stubs/$tool" || fail "$platform ACL stub edit changed the other root"
      REPLIES=("acl-refusal restore: press Enter=<REMOVE:$root/state/acl>|<TOUCH:$root/state/acl-restored>|")
      run_validation "$script" "$root" local missing
      unset REPLIES
      expect_assessment "$root/record-missing" acl-refusal incomplete
      grep -qx 'reason: an ACL listing failed or was empty' "$(entry_file "$root/record-missing" acl-refusal)" || fail "the missing ACL measurement is not named"
      grep -qx 'exit: 0' "$(entry_file "$root/record-missing" acl-refusal)" || fail "the ACL restore control did not run"
      [ -e "$root/state/acl-restored" ] && [ ! -e "$root/state/acl" ] || fail "the ACL fixture was not restored"
      restore_edits
    done
  done
}

case_validation_upgrade_measurements() {
  local root script variant side result output
  for variant in before-failed after-failed before-invalid after-invalid; do
    root="$WORK/digest-$variant"
    prepare_validation macos "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    side=${variant%-*}
    result=${variant#*-}
    output='echo invalid; exit 0'
    [ "$result" != failed ] || output='exit 1'
    edit_file "$root/stubs/shasum" '#!/bin/sh' "#!/bin/sh
stage=before
[ ! -e '$root/state/upgraded' ] || stage=after
if [ \"\$stage\" = '$side' ]; then $output; fi"
    REPLIES=("signed-upgrade: rerun=<APPEND:$root/prefix/bin/stellar-agent>|<APPEND:$root/prefix/bin/stellar-agent-mcp>|<TOUCH:$root/state/upgraded>|")
    run_validation "$script" "$root" local missing
    unset REPLIES
    expect_assessment "$root/record-missing" signed-upgrade incomplete
    grep -qx 'exit: 0' "$(entry_file "$root/record-missing" signed-upgrade)" || fail "the upgrade audit control did not run"
    restore_edits
  done
}

case_validation_acl_fixture_restores_the_home() {
  local platform root script record file tries
  for platform in $PLATFORMS; do
    root="$WORK/acl-fixture-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    if [ "$platform" = macos ]; then
      # A deny entry of the user template stays: the restore removes the
      # injected entry alone, and no command removes every entry.
      printf 'home_acl=deny\n' >"$root/conf"
      run_validation "$script" "$root" local deny
      [ "$RC" -eq 0 ] || fail "validate-macos.sh with a deny-only home exited $RC"
      file=$(entry_file "$root/record-deny" acl-refusal)
      expect_assessment "$root/record-deny" acl-refusal ok
      [ "$(grep -c '^   0: group:everyone deny delete$' "$file")" -eq 2 ] || fail "the deny entry is not in both listings: $(cat "$file")"
      grep -qF "root command: chmod -a \"everyone allow read\" '$root/home'" "$file" || fail "no single-entry restore: $(cat "$file")"
      case "$TTY_OUTPUT" in
        *"chmod -N"*) fail "validate-macos.sh printed chmod -N" ;;
      esac
      : >"$root/conf"
    fi
    if [ "$platform" = linux ]; then
      run_validation "$script" "$root" local commands
      file=$(entry_file "$root/record-commands" acl-refusal)
      grep -qxF "root command: setfacl -m u:$(id -u):r-x,m::--- '$root/home'" "$file" || fail "no Linux inject command: $(cat "$file")"
      grep -qxF "root command: setfacl -b '$root/home'" "$file" || fail "no Linux restore command: $(cat "$file")"
      grep -qF "  user:1000:r-x" "$file" && fail "the listing before holds the injected entry"
      expect_assessment "$root/record-commands" acl-refusal ok
    fi
    # A restore that leaves the listing changed fails the observation.
    REPLIES=("acl-refusal restore: press Enter=<ENTER>")
    run_validation "$script" "$root" local changed
    unset REPLIES
    expect_assessment "$root/record-changed" acl-refusal failed
    grep -qx 'reason: the listing after the restore differs from the one before' \
      "$(entry_file "$root/record-changed" acl-refusal)" || fail "the changed listing is not named"
    # TERM before the restore is confirmed prints the restore command and
    # records the observation incomplete.
    REPLIES=("acl-refusal restore: press Enter=")
    start_validation "$script" "$root" local interrupted
    unset REPLIES
    tries=0
    until grep -qF "acl-refusal restore: press Enter" "$root/tty-output" 2>/dev/null; do
      tries=$((tries + 1))
      [ "$tries" -le 600 ] || fail "validate-$platform.sh never asked for the restore"
      sleep 0.1
    done
    kill -TERM "$VALIDATION_PID"
    finish_validation "$root"
    [ "$RC" -eq 143 ] || fail "validate-$platform.sh under TERM exited $RC"
    file=$(entry_file "$root/record-interrupted" acl-refusal)
    [ "$(tail -n 2 "$file")" = "reason: interrupted before the restore was confirmed
assessment: incomplete" ] || fail "the interrupted fixture records: $(cat "$file")"
    case "$TTY_OUTPUT" in
      *"The home still carries the injected entry. As root, run:"*) ;;
      *) fail "validate-$platform.sh printed no restore command under TERM" ;;
    esac
  done
}

# Runs the validation of root $2 with script $1 in the local phase under
# label $3 and fails unless it exits $4 and entry $5 has assessment $6.
expect_run_assessment() {
  run_validation "$1" "$2" local "$3"
  [ "$RC" -eq "$4" ] || fail "validation $3 exited $RC, expected $4"
  expect_assessment "$2/record-$3" "$5" "$6"
}

case_validation_account_assessment() {
  local platform root script
  for platform in $PLATFORMS; do
    root="$WORK/account-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    case "$platform" in
      linux) echo "stellar-agent sudo" >"$root/groups" ;;
      macos) echo "staff admin" >"$root/groups" ;;
    esac
    expect_run_assessment "$script" "$root" admin 1 account failed
    echo stellar-agent >"$root/groups"
    printf 'home=/elsewhere\n' >"$root/conf"
    expect_run_assessment "$script" "$root" home 1 account failed
    printf 'shell=/bin/bash\n' >"$root/conf"
    expect_run_assessment "$script" "$root" shell 1 account failed
    if [ "$platform" = linux ]; then
      : >"$root/conf"
      REPLIES=("account: enter the second field=P")
      expect_run_assessment "$script" "$root" unlocked 1 account failed
      unset REPLIES
    else
      printf 'auth=present\n' >"$root/conf"
      expect_run_assessment "$script" "$root" authority 1 account failed
    fi
    # Mode b: the user database tool is missing, the read attempt
    # succeeds, and the keychain dump holds no wallet item.
    : >"$root/conf"
    echo b >"$root/mode"
    expect_run_assessment "$script" "$root" mode-b 1 account incomplete
    grep -qx 'not available: '"$([ "$platform" = linux ] && echo getent || echo dscl)"' is missing' \
      "$(entry_file "$root/record-mode-b" account)" || fail "the missing tool is not named"
    expect_assessment "$root/record-mode-b" keyring-denial failed
    if [ "$platform" = macos ]; then
      expect_assessment "$root/record-mode-b" platform-write incomplete
      expect_assessment "$root/record-mode-b" access-lists failed
    fi
  done
}

# Failed prerequisites and controls stay negative evidence. UID lookup and
# path matching use the public validators on both platform renderings.
case_validation_review_evidence() {
  local platform root script
  for platform in $PLATFORMS; do
    root="$WORK/evidence+[x](y)-$platform"
    prepare_validation "$platform" "$root"
    script=$VALIDATION_SCRIPT
    echo o >"$root/mode"
    printf 'show=fail-once\n' >"$root/conf"
    run_validation "$script" "$root" local show
    expect_assessment "$root/record-show" private-directories failed
    expect_assessment "$root/record-show" profile-integrity failed
    expect_assessment "$root/record-show" file-denial incomplete
    expect_assessment "$root/record-show" process-refusal ok
    printf 'rotation=fail-control\n' >"$root/conf"
    run_validation "$script" "$root" local rotation
    expect_assessment "$root/record-rotation" audit-writer-race failed
    grep -qx 'control rotate-audit-key exit: 1' "$(entry_file "$root/record-rotation" audit-writer-race)" || fail "the rotation control did not fail"
    grep -qx 'control audit verify exit: 0' "$(entry_file "$root/record-rotation" audit-writer-race)" || fail "the audit control did not pass"
    printf 'walletuid=unavailable\n' >"$root/conf"
    run_validation "$script" "$root" local uid
    expect_assessment "$root/record-uid" approval-uid incomplete
    if [ "$platform" = macos ]; then
      expect_assessment "$root/record-uid" no-desktop-session incomplete
    fi
  done
}

case_validation_macos_probe_failures() {
  local root="$WORK/macos-probes" script missing
  prepare_validation macos "$root"
  script=$VALIDATION_SCRIPT
  echo o >"$root/mode"
  echo requirement-differs >"$root/hash-mode"
  expect_run_assessment "$script" "$root" requirement 1 designated-requirement failed
  echo equal >"$root/hash-mode"
  echo requirement-failed >"$root/hash-mode"
  expect_run_assessment "$script" "$root" requirement-failed 1 designated-requirement failed
  for missing in stellar-agent stellar-agent-mcp both; do
    echo "requirement-missing-$missing" >"$root/hash-mode"
    expect_run_assessment "$script" "$root" "missing-$missing" 1 designated-requirement failed
    grep -qx 'reason: codesign reported no designated requirement' \
      "$(entry_file "$root/record-missing-$missing" designated-requirement)" ||
      fail "the missing requirement of $missing is not named"
  done
  echo requirement-adhoc >"$root/hash-mode"
  run_validation "$script" "$root" local adhoc
  expect_assessment "$root/record-adhoc" designated-requirement ok
  echo equal >"$root/hash-mode"
  echo l >"$root/mode"
  run_validation "$script" "$root" local log
  expect_assessment "$root/record-log" dialog-counts incomplete
  grep -qx 'reason: log show exited 1' "$(entry_file "$root/record-log" dialog-counts)" ||
    fail "the failed log is not named: $(cat "$(entry_file "$root/record-log" dialog-counts)")"
  echo o >"$root/mode"
  REPLIES=("signed-upgrade: rerun=<APPEND:$root/prefix/bin/stellar-agent>|")
  expect_run_assessment "$script" "$root" one-name 1 signed-upgrade failed
  unset REPLIES
  grep -qx 'identity: failed' "$(entry_file "$root/record-one-name" signed-upgrade)" ||
    fail "the upgrade of one name records no failed identity"
  cp "$root/prefix/bin/stellar-agent" "$root/prefix/bin/stellar-agent-mcp"
  printf 'fail=cli-launch keychain-access-lists\n' >"$root/conf"
  expect_run_assessment "$script" "$root" dump 1 access-lists failed
  grep -qx 'reason: keychain-access-lists did not exit 0' "$(entry_file "$root/record-dump" access-lists)" ||
    fail "the failed dump is not named"
  expect_assessment "$root/record-dump" platform-write incomplete
  expect_assessment "$root/record-dump" keyring-denial incomplete
}

CASES="wrapper_refuses_unlisted_verb
wrapper_refuses_foreign_home_owner
wrapper_eligibility_follows_nonce
predicate_exempt_forms_run_with_unreadable_nonce
unreadable_nonce_refuses_every_other_form
wrapper_environment
secret_appears_in_no_argv_env_dump_log_or_file
keychain_unlock_password_reaches_only_stdin
keychain_access_lists_form
serve_refuses_running_mcp
signed_origin_classification
signed_origin_operator_open_refused_at_launch
approve_id_local_only_bare_refused
approve_id_signed_origin_form
policy_install_stdin
remote_pem_writes_land_0600
stdin_destinations_refuse_directories
rename_refuses_a_directory_after_the_check
providers_fragment_accepted
providers_fragment_refused
providers_force_replaces_credential
provider_credential_form
remote_config_fragment_is_exact
refusal_lines_echo_no_caller_token
native_diagnostics_stay_behind_refusals
wrappers_write_no_stdout
wrappers_handle_the_space_in_the_macos_data_root
wrappers_share_identical_checks
bootstrap_refuses_without_root
bootstrap_renders_exact_sudoers
bootstrap_refuses_test_helpers_binary
bootstrap_single_source_installs_one_executable
bootstrap_lock_and_pair_checks
bootstrap_reports_lock_failures
mcp_launch_requires_one_executable
mcp_launch_reports_pair_refusals
mcp_launch_then_bootstrap
mcp_launch_refuses_an_interrupted_upgrade
bootstrap_refuses_directory_destinations
bootstrap_takes_no_secret
bootstrap_rerun_converges
bootstrap_rerun_refuses_admin_account
private_path_drift_all_wrappers
acl_inspection_error_refuses
helper_directory_drift_before_wallet
private_directory_recheck_after_creation
tier_b_existing_profile_private
bootstrap_acl_postcondition
bootstrap_renders_acl_helper
remote_key_terminal_only
remote_key_prompt_refusals
remote_key_terminal_errors
remote_key_signal_restores_terminal
terminal_ready_deadline
validation_settle_deadline
validation_scripts_record_every_item
validation_read_needs_denial_evidence
validation_records_binary_identity
validation_recipe_orders
validation_prerequisite_failure
validation_table_coverage
validation_guided_evidence
validation_missing_observation
validation_evidence_not_exit_code
validation_commit_result_needs_success
validation_initialize_json
validation_commit_json
validation_commit_line_bound
validation_sensitive_output_never_saved
validation_refuses_a_provisioned_host
validation_joins_its_clients
validation_unreachable_server
validation_json_isolated
validation_refuses_key_option
validation_acl_fixture_restores_the_home
validation_acl_measurements
validation_upgrade_measurements
validation_account_assessment
validation_macos_probe_failures
validation_review_evidence"

main() {
  local selected=$CASES name passed=0 total=0 failures="" rc platform
  if [ "$#" -gt 0 ]; then
    if [ "$#" -ne 2 ] || [ "$1" != --case ]; then
      echo "usage: test-deploy.sh [--case <name>]" >&2
      exit 2
    fi
    case " $(printf '%s' "$CASES" | tr '\n' ' ') " in
      *" $2 "*) selected=$2 ;;
      *)
        echo "usage: test-deploy.sh [--case <name>]" >&2
        exit 2
        ;;
    esac
  fi
  write_native_body
  write_tty_fixture
  write_getfacl_failures
  for platform in $PLATFORMS; do
    install_platform "$platform"
  done
  mkdir -p "$WORK/logs"
  for name in $selected; do
    total=$((total + 1))
    set +e
    (
      set -e
      "case_$name"
    ) >"$WORK/logs/$name.log" 2>&1
    rc=$?
    set -e
    if [ "$rc" -eq 0 ]; then
      passed=$((passed + 1))
    else
      failures="$failures $name"
    fi
  done
  for name in $failures; do
    echo "FAILED $name"
    sed 's/^/  /' "$WORK/logs/$name.log"
  done
  echo "deploy test: $passed of $total passed"
  if [ -n "$failures" ]; then
    exit 1
  fi
}

main "$@"
