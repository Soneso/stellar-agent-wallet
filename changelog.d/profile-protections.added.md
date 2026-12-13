- Profile files support a top-level `protections` setting (`"standard"` or
  `"mainnet-equivalent"`). Mainnet profiles always carry mainnet protections and
  refuse `protections = "standard"`. Testnet profiles with
  `protections = "mainnet-equivalent"` use schema version 3, refuse
  standard-testnet overlays, and load only with `--profile <name>`.
- `stellar-agent profile init` accepts `--protections <standard|mainnet-equivalent>`,
  reports the effective `protections` level in its output, and refuses
  `--network mainnet --protections standard`. `profile show` reports the
  effective `protections` level, and `profile migrate` treats version 3 profiles
  as a no-op.
- Protected testnet profiles refuse every CLI verb that signs or submits, and
  every MCP tool that is not read-only, with
  `profile.protected_writes_unavailable` after the halt check, while reads and
  operator ceremonies stay usable.
- `stellar-agent-core` adds `ProtectionSetting`, `ProtectionRequirements`,
  `Profile::protection_requirements`, `read_protections_on_disk`,
  `check_explicit_selection` (replacing `check_mainnet_selection`),
  `ValidationError::ProtectedWritesUnavailable`, and the `ProfileLoadError`
  variants `MainnetRequiresProtections` and `ProtectionsVersionMismatch`.
- The profile loader recognizes schema versions 2 and 3, and
  `ProfileLoadError::VersionUnsupported` reports `supported: 3` for any other
  version. The stored chain and `protections` setting decide the required
  version separately, refused with `ProtectionsVersionMismatch`.
  The loader's private `SUPPORTED_VERSION` constant is removed, so
  `supported` no longer names the only version the loader reads.
