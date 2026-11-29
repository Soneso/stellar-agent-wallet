- `deny.toml` accepts RUSTSEC-2026-0620 on `curve25519-dalek` 4.1.3 with its
  rationale: its AVX-512 backend can compute a wrong scalar multiplication with
  an attacker-chosen point. That backend exists only in a build with a nightly
  compiler and runs only on a CPU with AVX-512 IFMA, where signature
  verification is affected. The pinned toolchain and the release builds use
  stable compilers. The fix needs `ed25519-dalek` 3, and the workspace pins
  2.2.0. For a source install with a nightly default toolchain, install
  with a stable toolchain, or build with
  `RUSTFLAGS='--cfg curve25519_dalek_backend="serial"'`.
