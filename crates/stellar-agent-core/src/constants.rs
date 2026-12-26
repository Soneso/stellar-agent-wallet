//! Values that several wallet crates share.

/// The all-zero account, as source of a read-only simulation when the caller
/// names no account. It needs no account lookup, and nothing is signed for it.
pub const SIMULATE_SENTINEL_G: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

/// Unix mode of a directory that only the wallet's user may enter.
pub const PRIVATE_DIR_MODE: u32 = 0o700;

/// Unix mode of a file that only the wallet's user may read or write.
pub const PRIVATE_FILE_MODE: u32 = 0o600;
