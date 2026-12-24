- `smart-account timelock` commands wait up to 20 seconds for an RPC endpoint
  that is a ledger behind before they report `network.rpc_divergence`. Once a
  signed request has left the wallet, an error of `timelock schedule` carries
  `operation_id_full_hex` and `salt` in `details`.
- `stellar_agent_smart_account::timelock::schedule_upgrade` returns
  `TimelockScheduleError`, which carries the operation after a signed request.
