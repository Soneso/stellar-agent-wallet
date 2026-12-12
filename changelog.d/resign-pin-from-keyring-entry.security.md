- `profile sign-policy` and the signed path of `profile policy add-counterparty`
  decide from the keyring whether a policy pin exists. With a pin entry,
  `profile sign-policy` recreates a missing window-state directory and lock
  file, then advances the pin. `profile policy add-counterparty` refuses with
  `policy.pin_absent` when they are missing at the pin read of its start or of
  a recheck. The body preparation after each such pin read, and the
  publication, recreate them when they go missing after that read. A directory
  moved away during a re-sign no longer leaves the earlier signed file
  loadable.
