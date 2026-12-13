- Add `publish_signed_policy` and its `PublishError` to
  `stellar_agent_core::policy::v1::verified`. It advances an existing policy
  pin to a signed policy text under the exclusive policy-state lock, then
  replaces the policy file. The module also adds `advance_pin_to_signed`,
  which refuses a version 1 text over a present pin with
  `PolicyError::SequenceRollback`. `acquire_publication_lock` creates a
  missing window-state directory only when the keyring holds a pin entry.
  It creates a missing lock file with a pin entry, and without one when the
  directory exists. `read_pin_for_publication` creates the directory and the
  lock file only when the keyring holds a pin entry.
