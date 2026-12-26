use thiserror::Error;

/// Failure of a SEP-5 derivation. No variant carries key material.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum DeriveError {
    /// The account index is `2^31` or higher.
    ///
    /// Hardening sets the high bit of the index. An index that already has it
    /// would derive the key of `index - 2^31`.
    #[error("account index {index} is out of range; must be < 2^31 (2_147_483_648)")]
    IndexOutOfRange {
        /// The unhardened index the caller supplied.
        index: u32,
    },
}
