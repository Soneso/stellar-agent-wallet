//! Source admission for profile-aware rule enumeration and enriched rule reads.
//!
//! The caller supplies effective protection requirements before opening read state.
//! Standard testnet permits an omitted source; protected profiles require one.

use stellar_agent_core::profile::protections::ProtectionRequirements;

const DEFAULT_STANDARD_RULE_READ_SOURCE: &str =
    "GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N";

/// A missing protected source or an invalid supplied G-strkey.
///
/// Diagnostics contain no submitted account text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RuleReadSourceError {
    /// Protected enumeration needs an explicit simulation source.
    #[error(
        " is required for protected rule enumeration; pass a funded G-strkey (no signing is performed against it)"
    )]
    Missing,
    /// The supplied string is not exactly an Ed25519 public-key strkey.
    #[error(": invalid G-strkey")]
    Invalid,
}

/// Selects a simulation source without opening state or performing network work.
///
/// A supplied G-strkey is validated and returned unchanged. An omitted source
/// uses the interop deployer only when the effective requirements are standard.
/// No signing or debit authority is granted by this selection.
///
/// # Errors
///
/// Returns [`RuleReadSourceError::Missing`] for an absent protected source, or
/// [`RuleReadSourceError::Invalid`] for any supplied string other than a G-strkey.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::profile::{caip2::Caip2, protections::ProtectionRequirements};
/// use stellar_agent_smart_account::managers::read_source::resolve_rule_read_source;
/// let requirements = ProtectionRequirements::derive(Caip2::Testnet, None)?;
/// let source = resolve_rule_read_source(requirements, None)?;
/// assert!(source.starts_with('G'));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn resolve_rule_read_source(
    requirements: ProtectionRequirements,
    source: Option<&str>,
) -> Result<String, RuleReadSourceError> {
    match source {
        Some(source) => {
            stellar_strkey::ed25519::PublicKey::from_string(source)
                .map_err(|_| RuleReadSourceError::Invalid)?;
            Ok(source.to_owned())
        }
        None if requirements.is_protected() => Err(RuleReadSourceError::Missing),
        None => Ok(DEFAULT_STANDARD_RULE_READ_SOURCE.to_owned()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]
    use super::*;
    use stellar_agent_core::profile::{caip2::Caip2, protections::ProtectionSetting};

    #[test]
    fn rule_read_source_presence_uses_effective_protection() {
        for (chain, setting, protected) in [
            (Caip2::Testnet, None, false),
            (Caip2::Testnet, Some(ProtectionSetting::Standard), false),
            (
                Caip2::Testnet,
                Some(ProtectionSetting::MainnetEquivalent),
                true,
            ),
            (Caip2::Mainnet, None, true),
            (
                Caip2::Mainnet,
                Some(ProtectionSetting::MainnetEquivalent),
                true,
            ),
        ] {
            let requirements = ProtectionRequirements::derive(chain, setting).unwrap();
            assert_eq!(
                resolve_rule_read_source(requirements, None),
                if protected {
                    Err(RuleReadSourceError::Missing)
                } else {
                    Ok("GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N".to_owned())
                }
            );
        }
    }

    #[test]
    fn rule_read_source_rejects_non_g_strings_without_echo() {
        let requirements = ProtectionRequirements::derive(Caip2::Testnet, None).unwrap();
        let g = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        let contract = stellar_strkey::Contract([7; 32]).to_string();
        let muxed = stellar_strkey::ed25519::MuxedAccount {
            ed25519: [7; 32],
            id: 1,
        }
        .to_string();
        for source in [
            "",
            " ",
            "distinctive-invalid-source",
            &format!(" {g}"),
            &format!("{g} "),
            &format!("{}A", &g[..55]),
            &contract,
            &muxed,
        ] {
            let error = resolve_rule_read_source(requirements, Some(source)).unwrap_err();
            assert_eq!(error, RuleReadSourceError::Invalid);
            assert_eq!(error.to_string(), ": invalid G-strkey");
        }
        assert_eq!(
            RuleReadSourceError::Missing.to_string(),
            " is required for protected rule enumeration; pass a funded G-strkey (no signing is performed against it)"
        );
    }

    #[test]
    fn rule_read_source_preserves_supplied_g() {
        let g = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            let requirements = ProtectionRequirements::derive(chain, None).unwrap();
            assert_eq!(
                resolve_rule_read_source(requirements, Some(&g)),
                Ok(g.as_str().to_owned())
            );
        }
    }
}
