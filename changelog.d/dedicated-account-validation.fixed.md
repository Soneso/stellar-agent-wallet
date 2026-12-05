- The dedicated-account wrappers check access control lists on Linux
  with `getfacl`: an entry beyond the three base entries refuses with exit 65.
  On macOS every allow entry refuses and deny entries alone are accepted,
  including paths with extended attributes. A path whose list cannot be
  read refuses on both platforms. `provision` checks an existing remote or
  policy directory before the mainnet state check, and `cli-launch
  keychain-unlock` checks an existing keyring control directory before it
  reuses live daemons. The bootstrap tier refuses an existing profile that is
  not private: `keychain-unlock`, `profile enable-mainnet --state`,
  `keychain-access-lists`, and `profile init` refuse a profile with another
  mode, owner, a symlink, or an access control entry that grants access.
  `provision remote-key` reads the PEM private key from the operator's
  terminal with echo off, up to its matching END line, at most 200 lines and
  65,536 bytes. `bootstrap.sh` requires the
  `acl` package on Linux and refuses a home, `run`, `tmp`, or data root with an
  access control entry that grants access, naming the repair. The validation
  scripts take a required `--phase local|signed-origin`, follow the recipe's
  provisioning order once per run, record one entry per observation ID with an
  assessment, exit 1 for a failed, 2 for an incomplete, and 0 for a complete
  record, and refuse `--key`. No real-host run is recorded.
- Deployment validators require Python 3 for complete JSON evidence parsing,
  require successful ACL measurements and valid upgrade digests, and bound server
  shutdown waits on exit or interruption. A shutdown timeout requires root cleanup
  and fails the server observation. The local phase refuses signed-origin options
  even when their values are empty.
