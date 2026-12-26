//! The address that the wallet reports, and the check of an address from a caller.

use stellar_agent_core::profile::schema::Profile;
use stellar_strkey::Strkey;

use crate::error::Sep43Error;

/// The kind of an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveAddressType {
    /// An ed25519 account (`G...`).
    ClassicG,
    /// A contract account (`C...`).
    SmartAccountC,
    /// A muxed account (`M...`).
    MuxedM,
}

/// Returns the address of the profile's default signer, and its kind.
///
/// The address is `mcp_signer_default.account` and can be a G, C or M strkey. This
/// function does not compare it with the signing key.
///
/// # Errors
///
/// - [`Sep43Error::MissingAddress`]: the account is empty.
/// - [`Sep43Error::InvalidAddress`]: the account is not a G, C or M strkey.
pub fn resolve_active_address(
    profile: &Profile,
) -> Result<(String, ActiveAddressType), Sep43Error> {
    let account = profile.mcp_signer_default.account.as_str();
    if account.is_empty() {
        return Err(Sep43Error::MissingAddress);
    }
    let kind = validate_strkey(account)?;
    Ok((account.to_owned(), kind))
}

/// Returns the kind of a G, C or M strkey.
///
/// # Errors
///
/// [`Sep43Error::InvalidAddress`] for any other input, such as a secret key or a
/// muxed contract address (`W...`). The error does not repeat the input.
pub fn validate_strkey(addr: &str) -> Result<ActiveAddressType, Sep43Error> {
    match Strkey::from_string(addr) {
        Ok(Strkey::PublicKeyEd25519(_)) => Ok(ActiveAddressType::ClassicG),
        Ok(Strkey::Contract(_)) => Ok(ActiveAddressType::SmartAccountC),
        Ok(Strkey::MuxedAccountEd25519(_)) => Ok(ActiveAddressType::MuxedM),
        Ok(Strkey::MuxedContract(_)) => Err(Sep43Error::InvalidAddress {
            detail: "a muxed contract address (W) is not a signer".to_owned(),
            expected_type: "G-strkey, C-strkey, or M-strkey",
        }),
        Ok(_) => Err(Sep43Error::InvalidAddress {
            detail: "address kind is not a valid signing address (expected G, C, or M strkey)"
                .to_owned(),
            expected_type: "G-strkey, C-strkey, or M-strkey",
        }),
        Err(e) => Err(Sep43Error::InvalidAddress {
            detail: format!("strkey parse failed: {e}"),
            expected_type: "G-strkey, C-strkey, or M-strkey",
        }),
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[test]
    fn muxed_contract_is_not_a_signer() {
        let w = stellar_strkey::MuxedContract {
            contract_id: [3; 32],
            id: 7,
        }
        .to_string();
        let error = validate_strkey(w.as_str()).unwrap_err();
        assert!(
            matches!(error, Sep43Error::InvalidAddress { ref detail, .. } if detail == "a muxed contract address (W) is not a signer")
        );
    }

    /// A well-known testnet G-strkey fixture (public, non-secret).
    const TESTNET_G_STRKEY: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

    #[test]
    fn validate_strkey_g_key_returns_classic_g() {
        let result = validate_strkey(TESTNET_G_STRKEY).unwrap();
        assert_eq!(result, ActiveAddressType::ClassicG);
    }

    #[test]
    fn validate_strkey_invalid_string_returns_invalid_address() {
        let err = validate_strkey("not-a-strkey").unwrap_err();
        assert!(matches!(err, Sep43Error::InvalidAddress { .. }));
        assert_eq!(err.sep43_code(), -3);
    }

    #[test]
    fn validate_strkey_empty_returns_invalid_address() {
        let err = validate_strkey("").unwrap_err();
        assert!(matches!(err, Sep43Error::InvalidAddress { .. }));
    }

    #[test]
    fn validate_strkey_short_prefix_returns_invalid_address() {
        let err = validate_strkey("GAAAA").unwrap_err();
        assert!(matches!(err, Sep43Error::InvalidAddress { .. }));
    }

    #[test]
    fn validate_strkey_has_correct_sep43_code_for_invalid() {
        let err = validate_strkey("bad").unwrap_err();
        assert_eq!(err.sep43_code(), -3);
    }

    #[test]
    #[serial_test::serial]
    fn resolve_active_address_returns_g_strkey_for_classic_account() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::Profile;

        // Build a G-strkey deterministically from fixed bytes so the expected
        // value is an independent oracle (not derived from the code under test).
        let g_strkey: String = stellar_strkey::ed25519::PublicKey([0x11u8; 32])
            .to_string()
            .to_string();
        let profile =
            Profile::builder_testnet("svc", g_strkey.as_str(), "nonce-svc", "nonce-acct").build();

        let (addr, kind) = resolve_active_address(&profile)
            .expect("resolve_active_address must succeed for a valid G-strkey account");

        assert_eq!(kind, ActiveAddressType::ClassicG, "kind must be ClassicG");
        assert!(addr.starts_with('G'), "address must start with 'G': {addr}");
        assert_eq!(addr, g_strkey, "address must equal the enrolled G-strkey");
    }

    #[test]
    fn active_address_type_is_copy() {
        let a = ActiveAddressType::ClassicG;
        let b = a;
        assert_eq!(a, b);
    }

    #[test]
    fn active_address_type_debug() {
        let s = format!("{:?}", ActiveAddressType::SmartAccountC);
        assert_eq!(s, "SmartAccountC");
    }

    // ── validate_strkey: C-strkey and M-strkey branches ──────────────────────

    #[test]
    fn validate_strkey_c_strkey_returns_smart_account_c() {
        // Encode a contract C-strkey from 32 bytes.
        // Double to_string(): first returns heapless string, second gives String.
        let c_strkey: String = stellar_strkey::Contract([0x01u8; 32])
            .to_string()
            .to_string();
        let result = validate_strkey(&c_strkey).unwrap();
        assert_eq!(result, ActiveAddressType::SmartAccountC);
    }

    #[test]
    fn validate_strkey_m_strkey_returns_muxed_m() {
        // Build a valid M-strkey using stellar_strkey::ed25519::MuxedAccount.
        let m_strkey: String = stellar_strkey::ed25519::MuxedAccount {
            id: 1234u64,
            ed25519: [0x04u8; 32],
        }
        .to_string()
        .to_string();
        assert!(
            m_strkey.starts_with('M'),
            "M-strkey must start with 'M': {m_strkey}"
        );
        let result = validate_strkey(&m_strkey).unwrap();
        assert_eq!(result, ActiveAddressType::MuxedM);
    }

    #[test]
    fn validate_strkey_unexpected_kind_returns_invalid_address() {
        // A PreAuthTx `T`-strkey is a valid Stellar strkey but is not a valid
        // signing address type (not G, C, or M). It falls into the `Ok(_)` catch-all
        // arm of validate_strkey, exercising the "unexpected kind" branch.
        use crate::error::Sep43Error;

        let t_strkey: String = stellar_strkey::PreAuthTx([0xABu8; 32])
            .to_string()
            .to_string();
        assert!(
            t_strkey.starts_with('T'),
            "PreAuthTx strkey must start with 'T': {t_strkey}"
        );

        let err = validate_strkey(&t_strkey).unwrap_err();
        assert!(
            matches!(err, Sep43Error::InvalidAddress { .. }),
            "T-strkey must return InvalidAddress, got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -3);
        let Sep43Error::InvalidAddress {
            ref detail,
            ref expected_type,
        } = err
        else {
            panic!("expected InvalidAddress");
        };
        assert!(
            detail.contains("not a valid signing address"),
            "detail must mention signing address: {detail}"
        );
        assert!(
            expected_type.contains("G-strkey"),
            "expected_type: {expected_type}"
        );
    }

    // ── resolve_active_address: C-strkey and M-strkey ─────────────────────────

    #[test]
    #[serial_test::serial]
    fn resolve_active_address_c_strkey_returns_smart_account_c() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::Profile;

        let c_strkey: String = stellar_strkey::Contract([0x02u8; 32])
            .to_string()
            .to_string();
        let profile =
            Profile::builder_testnet("svc", c_strkey.as_str(), "nonce-svc", "nonce-acct").build();
        let (addr, kind) = resolve_active_address(&profile).unwrap();
        assert_eq!(kind, ActiveAddressType::SmartAccountC);
        assert_eq!(addr, c_strkey);
    }

    #[test]
    #[serial_test::serial]
    fn resolve_active_address_m_strkey_returns_muxed_m() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::Profile;

        let m_strkey: String = stellar_strkey::ed25519::MuxedAccount {
            id: 9999u64,
            ed25519: [0x05u8; 32],
        }
        .to_string()
        .to_string();
        let profile =
            Profile::builder_testnet("svc", m_strkey.as_str(), "nonce-svc", "nonce-acct").build();
        let (addr, kind) = resolve_active_address(&profile).unwrap();
        assert_eq!(kind, ActiveAddressType::MuxedM);
        assert_eq!(addr, m_strkey);
    }

    #[test]
    #[serial_test::serial]
    fn resolve_active_address_empty_account_returns_missing_address() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::Profile;

        let profile = Profile::builder_testnet("svc", "", "nonce-svc", "nonce-acct").build();
        let err = resolve_active_address(&profile).unwrap_err();
        assert!(
            matches!(err, crate::error::Sep43Error::MissingAddress),
            "empty account must return MissingAddress, got: {err:?}"
        );
        assert_eq!(err.sep43_code(), -3);
    }
}
