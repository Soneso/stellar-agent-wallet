- The SEP-43 transaction and auth-entry tools refuse a protected testnet
  profile with `profile.protected_writes_unavailable` before any effect, also
  when no transport latch runs. The SEP-43 library's `sign_transaction` and
  `sign_auth_entry` refuse such a profile before key access.
- A wrong `address` or `network_passphrase` on the SEP-43 transaction and
  auth-entry tools refuses before the policy windows are charged, and before
  every effects and approval error. The answer names the signer account only
  when that account is a G-strkey. With any other signer account, every given
  `address` refuses.
- `stellar_sep43_sign_and_submit_transaction` sends the profile's primary RPC
  credential with its submission. A missing credential refuses with its own
  code before anything is charged or signed.
