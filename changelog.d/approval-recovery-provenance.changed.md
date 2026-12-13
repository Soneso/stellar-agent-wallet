- `PaymentRecoveryContext` requires `ProtectionRequirements` derived from the
  stored profile. Rust callers must supply that field for recovery and binding.
  Protected contexts require a retained operation on either chain.
  Durable approval origin uses window version 21, which older readers refuse.
  Its committed version floor survives compaction, empty sections and reset.
