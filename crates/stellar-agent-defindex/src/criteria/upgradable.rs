//! Refuses a vault whose code can be replaced by someone else.

/// Refusal of [`UpgradableEvalExt::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UpgradableDenialReason {
    /// The vault is upgradable, the user does not manage it alone, and did not
    /// accept that.
    VaultUpgradable,
}

impl std::fmt::Display for UpgradableDenialReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UpgradableDenialReason::VaultUpgradable => {
                write!(
                    f,
                    "vault.upgradable_refused: vault is marked upgradable=true (use override_upgradable=true to proceed)"
                )
            }
        }
    }
}

/// Holds the rule for upgradable vaults.
pub struct UpgradableEvalExt;

impl UpgradableEvalExt {
    /// Refuses an upgradable vault, because an upgrade can take the deposit.
    ///
    /// A vault under [`crate::roles::VaultManagementMode::SelfManaged`] passes:
    /// no other party can use a role that affects its funds. For the other modes
    /// `override_upgradable` accepts the risk and logs one warning. Only the
    /// submission passes the override, so one call logs one warning.
    ///
    /// # Errors
    ///
    /// [`UpgradableDenialReason::VaultUpgradable`] in every other case.
    pub fn evaluate(
        is_upgradable: bool,
        override_upgradable: bool,
        management_mode: &crate::roles::VaultManagementMode,
    ) -> Result<(), UpgradableDenialReason> {
        if !is_upgradable {
            return Ok(());
        }

        if matches!(
            management_mode,
            crate::roles::VaultManagementMode::SelfManaged
        ) {
            return Ok(());
        }

        if override_upgradable {
            tracing::warn!(
                event = "vault.upgradable_override",
                "vault upgradable override: proceeding with upgradable=true vault (operator override)"
            );
            Ok(())
        } else {
            Err(UpgradableDenialReason::VaultUpgradable)
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use super::*;
    use crate::roles::VaultManagementMode;

    fn not_manager() -> VaultManagementMode {
        VaultManagementMode::NotManager
    }

    fn self_managed() -> VaultManagementMode {
        VaultManagementMode::SelfManaged
    }

    fn delegated() -> VaultManagementMode {
        VaultManagementMode::Delegated {
            third_party_emergency_manager: true,
            third_party_rebalance_manager: false,
        }
    }

    // ── Non-upgradable vault always passes ───────────────────────────────────

    #[test]
    fn non_upgradable_vault_passes() {
        let result = UpgradableEvalExt::evaluate(false, false, &not_manager());
        assert!(result.is_ok(), "upgradable=false must pass: {result:?}");
    }

    #[test]
    fn non_upgradable_vault_passes_even_with_override_false() {
        let result = UpgradableEvalExt::evaluate(false, false, &delegated());
        assert!(result.is_ok());
    }

    // ── Upgradable delegated vault refuses without override ──────────────────

    #[test]
    fn upgradable_delegated_vault_refuses_without_override() {
        let result = UpgradableEvalExt::evaluate(true, false, &delegated());
        assert!(
            matches!(result, Err(UpgradableDenialReason::VaultUpgradable)),
            "upgradable=true delegated without override must refuse: {result:?}"
        );
    }

    // ── Upgradable not-manager vault refuses without override ────────────────

    #[test]
    fn upgradable_not_manager_vault_refuses_without_override() {
        let result = UpgradableEvalExt::evaluate(true, false, &not_manager());
        assert!(
            matches!(result, Err(UpgradableDenialReason::VaultUpgradable)),
            "upgradable=true not-manager without override must refuse: {result:?}"
        );
    }

    // ── Upgradable self-managed vault is EXEMPT ──────────────────────────────

    #[test]
    fn upgradable_self_managed_vault_exempt() {
        let result = UpgradableEvalExt::evaluate(true, false, &self_managed());
        assert!(
            result.is_ok(),
            "upgradable=true self-managed must pass without override (self-managed exemption): {result:?}"
        );
    }

    // ── Upgradable vault with override logs a warning and proceeds ─────────────

    #[test]
    fn upgradable_vault_with_override_proceeds() {
        let result = UpgradableEvalExt::evaluate(true, true, &delegated());
        assert!(
            result.is_ok(),
            "upgradable=true with override must proceed: {result:?}"
        );
    }

    // ── Display carries no vault address ─────────────────────────────────────

    #[test]
    fn upgradable_denial_display_contains_posture_code() {
        let reason = UpgradableDenialReason::VaultUpgradable;
        let display = reason.to_string();
        assert!(
            display.contains("vault.upgradable_refused"),
            "must contain error code: {display}"
        );
        assert!(
            display.contains("override_upgradable"),
            "must reference the override option: {display}"
        );
    }
}
