- `stellar-agent profile enable-mainnet --rotate` writes the full installation
  binding whenever the policy table lacks `profile`, `endpoint_host`, or
  `oracle_host`. Retrying after an interrupted first enablement leaves a policy
  that `profile sign-policy` accepts.
