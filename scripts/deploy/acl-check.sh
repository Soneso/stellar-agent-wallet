# Reads the access control list of one path for the private-path rule of
# the deployment scripts. bootstrap.sh sources this file for its own
# directory checks and installs each wrapper with the text of this file in
# place of the wrapper's marked acl-check block, so an installed wrapper
# sources nothing.
#
# The caller sets PLATFORM to macos or linux and, on Linux, GETFACL to the
# absolute path of getfacl. A symlink is never passed here: every caller
# refuses a symlink first.

# One line of getfacl output after its comment is dropped: an optional
# default: prefix, the entry type, an empty or numeric qualifier, and the
# three permission characters.
ACL_LINE='^(default:)?(user|group|mask|other):[^:[:space:]]*:[r-][w-][x-]$'
# One entry line of ls -lde on macOS: the index, the principal, the mark
# of an inherited entry, allow or deny, and the permission list.
ACL_ENTRY='^ *[0-9]+: [^[:space:]]+ (inherited )?(allow|deny) [a-z_,]+$'

# Returns 0 when path $1 carries no access control entry that grants
# access, 1 when it carries one, and 2 when it cannot be inspected.
acl_state() {
  if [ "$PLATFORM" = linux ]; then
    linux_acl_state "$1"
  else
    macos_acl_state "$1"
  fi
}

# Linux homes carry no ACL by default, and an ACL can grant access only
# through an entry beyond the three base entries. So the path is clean
# only with exactly user::, group::, and other::; a named user or group, a
# mask, or any default entry grants access. A failed or empty getfacl, a
# missing tool, and a line outside the grammar cannot be inspected.
linux_acl_state() {
  local listing line base=0 extended=0
  listing=$(LC_ALL=C "$GETFACL" --absolute-names --omit-header --numeric -- "$1" 2>/dev/null) || return 2
  while IFS= read -r line; do
    line=${line%%#*}
    line=${line%"${line##*[![:space:]]}"}
    [ -n "$line" ] || continue
    [[ "$line" =~ $ACL_LINE ]] || return 2
    case "$line" in
      user::* | group::* | other::*) base=$((base + 1)) ;;
      *) extended=1 ;;
    esac
  done <<<"$listing"
  [ "$extended" -eq 0 ] || return 1
  [ "$base" -eq 3 ] || return 2
}

# A macOS deny entry only removes rights, and a home built from the user
# template may carry one, so the path is clean with no entry or with deny
# entries only; any allow entry grants access. A failed or empty ls, an
# entry line outside the grammar, and a first field whose ACL marker
# disagrees with the entry lines cannot be inspected. An @ marks extended
# attributes and can hide +; the entry lines still decide access.
macos_acl_state() {
  local listing first line entries=0 allow=0
  listing=$(ls -lde "$1" 2>/dev/null) || return 2
  [ -n "$listing" ] || return 2
  first=${listing%%$'\n'*}
  if [ "$listing" != "$first" ]; then
    while IFS= read -r line; do
      [[ "$line" =~ $ACL_ENTRY ]] || return 2
      entries=$((entries + 1))
      [ "${BASH_REMATCH[2]}" = deny ] || allow=1
    done <<<"${listing#*$'\n'}"
  fi
  first=${first%% *}
  case "$first" in
    *+*) [ "$entries" -gt 0 ] || return 2 ;;
    *@*) ;;
    *) [ "$entries" -eq 0 ] || return 2 ;;
  esac
  [ "$allow" -eq 0 ] || return 1
}
