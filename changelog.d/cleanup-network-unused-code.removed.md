- Breaking (`stellar-agent-network` API): the modules `fee_bump` and
  `fee_bump_retry` are removed with `build_and_sign_fee_bump`,
  `submit_fee_bump_idempotent` and `FeeBumpError`. No wallet command built a
  fee bump of its own; the checks of fee-bump envelopes stay.
- Breaking (`stellar-agent-network` API): `policy_state::BudgetProjection` and
  its types are removed; no command showed the report.
- Breaking (`stellar-agent-network` API): items that only the crate itself
  or its tests use are removed or no longer public, and code that imports
  one of them no longer compiles. A caller of `redact_rpc_error_display(&err)`
  calls `redact_rpc_error(&err.to_string())`. At the crate root these items
  are `RetryPolicy`, `CATCHUP_MAX_POLLS`, `CATCHUP_POLL_INTERVAL`,
  `redact_rpc_error_display`, `fetch_account_observed`, `ObservedTransaction`,
  `MainnetOracle`, `MUXED_CONTRACT_MIN_PROTOCOL`, `check_protocol_version` and
  `ALLOWED_FRIENDBOT_HOSTS`; `build_bounded_https_client` and
  `intent_xdr_hash` stay public only with the `test-helpers` feature. The
  `provenance` fields of `StatusTarget` and `OperationProjection` and
  `OperationProjection::business_id` are internal to the crate.
