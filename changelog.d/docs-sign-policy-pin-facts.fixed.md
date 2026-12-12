- The getting-started guide states that `profile sign-policy` advances the
  installation pin before it writes the file. The `profile sign-policy`
  reference names the keyring pin write and the directory and lock file a
  refused signing can create. It lists `policy.state_lock_busy` from a reader,
  `policy.pin_unusable` for a pin that cannot be written, and
  `policy.sequence_rollback` and `policy.sequence_fork` from a pin that moved
  before the publication.
