- `stellar-agent-network` adds versioned `OperationProvenance` on operation
  records, tombstones, handles, views, `StatusTarget`, and
  `OperationProjection`, preserving each
  operation's opening chain and protection requirements across profile setting
  changes. Legacy mainnet records without explicit provenance normalize in
  memory to version 0 (`stellar:mainnet`, `mainnet-equivalent`) when
  authenticated under mainnet scope.
- Window state format version advances to 20 whenever explicit operation
  provenance is written, and a committed version-20 floor never decreases
  across compaction, pruning, reset, or prepared successors. Older wallet
  binaries refuse newly written version-20 window files with
  `UnsupportedVersion`; legacy files without explicit provenance keep their
  existing version selection.
- `OperationRecorder::new` retains operations for a supplied `BusinessId` on
  mainnet, protected testnet, and standard testnet under actual chain and
  passphrase validation. `entry_business_id` now requires a business id for
  every protected profile, mainnet or protected testnet.
- `stellar-agent-network` adds process-local `EphemeralOperations` with
  `OperationRecorder::ephemeral` and `OperationStatus::ephemeral` for
  standard-testnet operations without a business id through the same session
  engine. `business_id` on `OpenRequest`, `OperationHandle`, `OperationView`,
  `OperationProjection`, and `CommittedTransition` is now `Option<BusinessId>`.
  Public CLI and MCP execution routing remains unchanged in this change.
