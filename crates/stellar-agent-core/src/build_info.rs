//! Reports whether the `mainnet-write` Cargo feature is compiled in.
//!
//! The feature is off by default in this crate and on by default in the CLI and
//! MCP crates. Features of the same name in the other wallet crates forward to
//! this one, and together they gate the authorized mainnet write paths.
//!
//! Cargo unifies the features of one core instance. If one crate enables
//! `mainnet-write` on it, every consumer of that core instance sees these
//! constants on. The gates in the other crates still follow their own features.

/// Line of the version output that the binary marker check of a release reads.
#[cfg(feature = "mainnet-write")]
pub const MAINNET_WRITE_MARKER: &str = "STELLAR_AGENT_BUILD_MAINNET_WRITE=on";

/// Line of the version output that the binary marker check of a release reads.
#[cfg(not(feature = "mainnet-write"))]
pub const MAINNET_WRITE_MARKER: &str = "STELLAR_AGENT_BUILD_MAINNET_WRITE=off";

/// Whether this build of core has the `mainnet-write` feature.
#[cfg(feature = "mainnet-write")]
pub const MAINNET_WRITE: bool = true;

/// Whether this build of core has the `mainnet-write` feature.
#[cfg(not(feature = "mainnet-write"))]
pub const MAINNET_WRITE: bool = false;

#[cfg(test)]
mod tests {
    use super::{MAINNET_WRITE, MAINNET_WRITE_MARKER};

    #[test]
    fn marker_matches_feature() {
        let suffix = if cfg!(feature = "mainnet-write") {
            "on"
        } else {
            "off"
        };
        let expected = format!("{}{}{}", "STELLAR_AGENT_BUILD_", "MAINNET_WRITE=", suffix);
        assert_eq!(MAINNET_WRITE_MARKER, expected);
    }

    #[test]
    fn boolean_matches_feature() {
        assert_eq!(MAINNET_WRITE, cfg!(feature = "mainnet-write"));
    }
}
