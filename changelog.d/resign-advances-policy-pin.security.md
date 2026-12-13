- `profile sign-policy` and the signed path of `profile policy add-counterparty`
  advance an existing policy pin to the signed sequence and digest under the
  policy-state lock, then replace the policy file. A restored earlier signed
  file then refuses every load. A compare-only load, such as `profile
  enable-mainnet --check`, refuses with `policy.pin_absent` when the pin entry
  exists without its lock file or window-state directory. Every authorization
  minted under the earlier sequence refuses at its signing claim and
  consumption. A signature at a `--file` path advances the pin too.
