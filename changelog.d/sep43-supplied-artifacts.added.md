- `stellar_agent_sep43::signing::check_network_passphrase` checks a caller
  passphrase against the profile's without a signer.
- `Sep43Error::ProtectedSigningForbidden`, wire code
  `sep43.protected_signing_forbidden`, reports a signing request on a testnet
  profile with mainnet-equivalent protections.
