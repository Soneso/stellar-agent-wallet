- The workspace uses `ed25519-dalek` 3.0.0. The root lockfile resolves
  `curve25519-dalek` 5.1.0, which fixes RUSTSEC-2026-0620, and `deny.toml` no
  longer accepts that advisory.
