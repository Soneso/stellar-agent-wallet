//! Closed-set typed error variants for toolset capability enforcement.
//!
//! Each variant corresponds to exactly one failure mode in the four-part
//! enforcement check. No variant leaks filesystem paths, private keys, or
//! internal implementation details.

use thiserror::Error;

/// Typed refusal errors for toolset capability enforcement.
///
/// Closed set: one variant per failure mode in the four-part check.
/// All author-controlled string fields are pre-sanitised by callers via
/// [`stellar_agent_toolsets::sanitise_display`] before being stored here.
///
/// # Variants
///
/// | Variant | Four-part step | Description |
/// |---------|---------------|-------------|
/// | [`ToolsetRuntimeError::UnknownToolsetAction`] | (a) | Action not in matrix. |
/// | [`ToolsetRuntimeError::CapabilityNotDeclared`] | (c) | Granting capability not in toolset's `CapabilitySet`. |
/// | [`ToolsetRuntimeError::ToolNotAllowed`] | (d) | Tool excluded by toolset's `allowed_tools` narrowing. |
/// | [`ToolsetRuntimeError::ToolsetNotInstalled`] | pre-check | Toolset name has no pin record. |
/// | [`ToolsetRuntimeError::Io`] | pre-check | I/O error reading the pin. |
/// | [`ToolsetRuntimeError::Clock`] | grant recheck | The clock cannot be read. |
/// | [`ToolsetRuntimeError::ContentDigestMismatch`] | pre-check | On-disk `TOOLSET.md` hash differs from install-time digest. |
/// | [`ToolsetRuntimeError::PinUnverifiable`] | pre-check | The install record does not verify under the installation's pin key. |
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ToolsetRuntimeError {
    /// Part (a): the action name is not in the capability→tool matrix.
    ///
    /// The action is either a signing/key/policy tool (explicitly excluded),
    /// a dispatcher tool (`stellar_toolset_list` / `stellar_toolset_invoke`), or
    /// simply not a recognised wallet tool name.
    ///
    /// ## Security note
    ///
    /// This variant fires before any capability check — a toolset cannot probe
    /// whether a signing tool "would be allowed" by its capabilities.
    #[error("toolset.unknown_action: the requested action is not in the capability-to-tool matrix")]
    UnknownToolsetAction,

    /// Part (c): the action's granting capability is not in the toolset's
    /// declared [`stellar_agent_toolsets::CapabilitySet`].
    ///
    /// The toolset would need to declare the named capability to invoke this action.
    #[error(
        "toolset.capability_not_declared: action '{action}' requires capability \
         '{capability}' which this toolset did not declare"
    )]
    CapabilityNotDeclared {
        /// Sanitised action name.
        action: String,
        /// Display token of the required capability (e.g. `"read-balance"`).
        capability: String,
    },

    /// Part (d): the resolved tool is not in the toolset's `allowed_tools` list.
    ///
    /// The toolset's `allowed_tools` narrows the capability grant — it can only
    /// subtract, never add. The tool is grantable by the toolset's declared
    /// capabilities but has been excluded by the intersective narrowing.
    #[error(
        "toolset.tool_not_allowed: tool '{tool}' is not in this toolset's allowed_tools list \
         (action '{action}')"
    )]
    ToolNotAllowed {
        /// Sanitised registry tool name.
        tool: String,
        /// Sanitised action name.
        action: String,
    },

    /// Pre-check: the toolset name has no pin record in the toolsets directory.
    ///
    /// The toolset is not installed, or has been uninstalled since the invocation
    /// was queued.
    #[error("toolset.not_installed: the requested toolset is not installed")]
    ToolsetNotInstalled,

    /// Pre-check: an I/O error occurred while reading the pin record.
    #[error("toolset.io_error: {0}")]
    Io(String),

    /// Grant recheck: the clock cannot be read. Consumers can render the
    /// original error through their typed wallet error channel.
    /// Its Display is the library clock result
    /// `toolset.io_error: clock_unavailable`; the source carries the clock
    /// error.
    #[error("toolset.io_error: clock_unavailable")]
    Clock(#[source] stellar_agent_core::wallet::WalletLifecycleError),

    /// Pre-check: the on-disk `TOOLSET.md` SHA-256 digest does not match the
    /// digest recorded in the pin at install time.
    ///
    /// Fires when the current file's hash differs from the pin's
    /// `toolset_md_shasum`, or when the file cannot be read. This indicates
    /// post-install modification or removal of the manifest file.
    ///
    /// ## Recovery
    ///
    /// Reinstall the toolset from the signed package:
    /// ```text
    /// stellar-agent toolsets install <PKG@VERSION> --file <PATH> --shasum <HEX> \
    ///     --signature <HEX> --publisher <G-STRKEY> --force
    /// ```
    ///
    /// ## Security note
    ///
    /// The capability-source invariant (capabilities are read from the pin,
    /// never re-parsed from the on-disk `TOOLSET.md`) ensures that a tampered
    /// manifest CANNOT escalate capabilities even before this check fires.
    /// This check adds tamper-evidence for the manifest text and refuses
    /// dispatch to surface the incident rather than silently continuing with
    /// stale metadata.
    #[error(
        "toolset.content_digest_mismatch: TOOLSET.md for '{name}' has been modified since install \
         (dispatch-time content digest check failed; reinstall the toolset to resolve)"
    )]
    ContentDigestMismatch {
        /// Sanitised toolset package name.
        name: String,
    },

    /// Pre-check: the install record exists but does not verify.
    ///
    /// Fires when no pin key is available, when the record does not use the
    /// current format, or when its tag does not
    /// verify under the installation's pin key (the record was edited or
    /// written under another key). Nothing the record states is trusted.
    ///
    /// ## Recovery
    ///
    /// Uninstall the toolset (uninstall reads no record) and install it again
    /// from the signed package, which re-verifies the publisher signature and
    /// the attestation.
    #[error(
        "toolset.pin_unverifiable: the install record of '{name}' does not verify; \
         uninstall the toolset and install it again"
    )]
    PinUnverifiable {
        /// Sanitised toolset package name.
        name: String,
    },

    /// Gated path: the first-invoke gate requires out-of-band approval.
    ///
    /// The gated resolver (`resolve_toolset_sign_payment_gated`) returns
    /// `Ok(GatedResolveOutcome::FirstInvokeApprovalRequired { .. })` when the
    /// gate fires. Production never constructs this error variant; the MCP
    /// match arm must fail closed.
    ///
    /// # Recovery
    ///
    /// 1. The operator reviews the wallet-rendered summary.
    /// 2. `stellar-agent approve --id <approval_nonce> --profile <name>` is run.
    /// 3. The toolset re-invokes the same `sign-payment` action.
    #[error(
        "toolset.first_invoke_approval_required: first-invoke gate requires operator approval \
         (approval_nonce={approval_nonce}; run `stellar-agent approve --id {approval_nonce}` \
         then re-invoke)"
    )]
    FirstInvokeApprovalRequired {
        /// Nonce of the queued `ToolsetFirstInvokeGate` pending approval.
        ///
        /// The MCP response MUST surface this nonce so the agent can pass it
        /// to `stellar-agent approve --id <nonce> --profile <name>`.
        approval_nonce: String,

        /// Sanitised toolset name (for the human-readable message).
        toolset_name: String,

        /// Capability token (e.g. `"sign-payment"`).
        capability: String,
    },

    /// The binding and the call must name the same profile, and the binding's
    /// chain must be the chain of the call's protection requirements, before
    /// any lock, store, or clock is read.
    #[error(
        "toolset.binding_mismatch: the attestation binding and the toolset call name different profiles or chains; the call was refused"
    )]
    BindingMismatch,

    /// Gated path: an I/O error occurred accessing the toolset grant store.
    #[error("toolset.grant_store_error: {detail}")]
    GrantStoreError {
        /// Non-secret diagnostic detail.
        detail: String,
    },

    /// Gated path: the authoritative payment amount is not positive.
    ///
    /// `authoritative_amount_stroops` must be greater than zero. A zero or
    /// negative value from the decoded envelope is rejected here before any
    /// grant-store lookup or approval queuing occurs.
    #[error("toolset.invalid_authoritative_amount: authoritative_amount_stroops must be > 0")]
    InvalidAuthoritativeAmount,

    /// Gated path: an install, uninstall, or grant write holds the lock the
    /// call needs, or a grant lease excludes the grant write it needs.
    #[error(
        "toolset.coordination_busy: the toolset installation or its grants are being changed; retry"
    )]
    CoordinationBusy,

    /// Grant recheck: the toolsets lock file or the grant lock file is
    /// absent. A recheck creates neither; a new gated resolution does.
    #[error(
        "toolset.coordination_unavailable: a toolset or grant lock file is absent; resolve the invocation again"
    )]
    CoordinationUnavailable,

    /// Grant recheck: the invocation differs from the one the grant was
    /// verified for. A new gated resolution checks the new invocation.
    #[error(
        "toolset.grant_invocation_mismatch: the verified grant covers another invocation; resolve this invocation"
    )]
    GrantInvocationMismatch,

    /// Grant recheck: the verified installation changed, or its grant was
    /// revoked, replaced, or no longer verifies.
    #[error(
        "toolset.grant_changed: the verified grant or its installation changed; resolve the invocation again"
    )]
    GrantChanged,

    /// Grant recheck: the verified grant's stored expiry has passed.
    #[error(
        "toolset.grant_expired: the verified grant has expired; the first-invoke approval is required again"
    )]
    GrantExpired,
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only; panics acceptable in unit tests"
)]
mod tests {
    use super::*;

    // Representative diagnostics stay distinct. Clock and an `Io` holding
    // `clock_unavailable` share a Display; consumers distinguish them by
    // variant.

    #[test]
    fn representative_variants_have_distinct_display() {
        let variants = [
            ToolsetRuntimeError::UnknownToolsetAction,
            ToolsetRuntimeError::CapabilityNotDeclared {
                action: "test-action".to_owned(),
                capability: "read-balance".to_owned(),
            },
            ToolsetRuntimeError::ToolNotAllowed {
                tool: "stellar_balances".to_owned(),
                action: "test-action".to_owned(),
            },
            ToolsetRuntimeError::ToolsetNotInstalled,
            ToolsetRuntimeError::Io("disk error".to_owned()),
            ToolsetRuntimeError::Clock(
                stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                    detail: "scripted clock failure".to_owned(),
                    source: None,
                },
            ),
            ToolsetRuntimeError::ContentDigestMismatch {
                name: "test-toolset".to_owned(),
            },
            ToolsetRuntimeError::PinUnverifiable {
                name: "test-toolset".to_owned(),
            },
            ToolsetRuntimeError::FirstInvokeApprovalRequired {
                approval_nonce: "AbCdEfGhIjKlMnOpQrStUv".to_owned(),
                toolset_name: "test-toolset".to_owned(),
                capability: "sign-payment".to_owned(),
            },
            ToolsetRuntimeError::GrantStoreError {
                detail: "test error".to_owned(),
            },
            ToolsetRuntimeError::InvalidAuthoritativeAmount,
            ToolsetRuntimeError::BindingMismatch,
            ToolsetRuntimeError::CoordinationBusy,
            ToolsetRuntimeError::CoordinationUnavailable,
            ToolsetRuntimeError::GrantInvocationMismatch,
            ToolsetRuntimeError::GrantChanged,
            ToolsetRuntimeError::GrantExpired,
        ];

        // Collect display strings and verify they are all distinct.
        let displays: Vec<String> = variants.iter().map(|v| v.to_string()).collect();
        let unique: std::collections::HashSet<&str> = displays.iter().map(String::as_str).collect();
        assert_eq!(
            unique.len(),
            variants.len(),
            "variant Display strings must all be distinct (closed-set parity): {displays:?}"
        );
    }

    // Error codes appear in Display output for wire-code matching.

    #[test]
    fn error_code_prefixes_present() {
        let e = ToolsetRuntimeError::UnknownToolsetAction;
        assert!(e.to_string().contains("toolset.unknown_action"));

        let e = ToolsetRuntimeError::CapabilityNotDeclared {
            action: "x".to_owned(),
            capability: "y".to_owned(),
        };
        assert!(e.to_string().contains("toolset.capability_not_declared"));

        let e = ToolsetRuntimeError::ToolNotAllowed {
            tool: "t".to_owned(),
            action: "x".to_owned(),
        };
        assert!(e.to_string().contains("toolset.tool_not_allowed"));

        let e = ToolsetRuntimeError::ToolsetNotInstalled;
        assert!(e.to_string().contains("toolset.not_installed"));

        let e = ToolsetRuntimeError::Io("err".to_owned());
        assert!(e.to_string().contains("toolset.io_error"));

        let e = ToolsetRuntimeError::ContentDigestMismatch {
            name: "my-distinct-toolset".to_owned(),
        };
        assert!(e.to_string().contains("toolset.content_digest_mismatch"));
        assert!(
            e.to_string().contains("my-distinct-toolset"),
            "toolset name must appear in message"
        );

        let e = ToolsetRuntimeError::PinUnverifiable {
            name: "my-distinct-toolset".to_owned(),
        };
        assert_eq!(
            e.to_string(),
            "toolset.pin_unverifiable: the install record of 'my-distinct-toolset' does not \
             verify; uninstall the toolset and install it again"
        );

        let e = ToolsetRuntimeError::FirstInvokeApprovalRequired {
            approval_nonce: "AbCdEfGhIjKlMnOpQrStUv".to_owned(),
            toolset_name: "s".to_owned(),
            capability: "sign-payment".to_owned(),
        };
        assert!(
            e.to_string()
                .contains("toolset.first_invoke_approval_required")
        );
        assert!(
            e.to_string().contains("AbCdEfGhIjKlMnOpQrStUv"),
            "approval_nonce must appear in the error message for agent recovery"
        );

        let e = ToolsetRuntimeError::GrantStoreError {
            detail: "test error".to_owned(),
        };
        assert!(e.to_string().contains("toolset.grant_store_error"));

        let e = ToolsetRuntimeError::InvalidAuthoritativeAmount;
        assert!(
            e.to_string()
                .contains("toolset.invalid_authoritative_amount")
        );
        assert!(
            !e.to_string().contains("-1"),
            "rejected amount must not appear in error message"
        );

        assert_eq!(
            ToolsetRuntimeError::BindingMismatch.to_string(),
            "toolset.binding_mismatch: the attestation binding and the toolset call name \
             different profiles or chains; the call was refused"
        );

        for (e, code) in [
            (
                ToolsetRuntimeError::CoordinationBusy,
                "toolset.coordination_busy",
            ),
            (
                ToolsetRuntimeError::CoordinationUnavailable,
                "toolset.coordination_unavailable",
            ),
            (
                ToolsetRuntimeError::GrantInvocationMismatch,
                "toolset.grant_invocation_mismatch",
            ),
            (ToolsetRuntimeError::GrantChanged, "toolset.grant_changed"),
            (ToolsetRuntimeError::GrantExpired, "toolset.grant_expired"),
        ] {
            let display = e.to_string();
            assert!(display.starts_with(code), "{display}");
            for leak in ["/", "\\", ".toml", ".lock", "attestation_blob"] {
                assert!(!display.contains(leak), "{display} leaks {leak}");
            }
        }
    }
}
