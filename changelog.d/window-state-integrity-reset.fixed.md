- Protected profiles report window-state integrity defects in either build.
  Inspection preserves the observed defect, and reset verifies its snapshot
  under the window lock. Standard profiles keep generic integrity errors.
  Budget projection keeps its distinct unavailable results.
  Missing authenticated chain scope retains `policy.window_chain_unverifiable`.
- Window-state reset refuses effective open or claimed authorizations on both
  networks, including after protections are disabled. Successful reset preserves
  total-budget accounting, authorization obligations, operation provenance, and
  mainnet approval history.
- CLI reset preserves `policy.window_state_unverifiable`,
  `profile.reset_window_state_open_authorizations`, `reset.operations_open`, and
  `reset.approvals_pending` in either build. Integrity messages describe protected
  profiles and include the recovery notice once. Transient failures retain their
  existing diagnostics.
