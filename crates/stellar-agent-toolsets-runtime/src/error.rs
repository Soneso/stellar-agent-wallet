//! Refusals of toolset enforcement.
//!
//! No message carries a file path or a key. Names and actions from a call or a
//! toolset pass through [`stellar_agent_toolsets::sanitise_display`] first.

use stellar_agent_toolsets_install::PIN_RECORD_REMEDY;
use thiserror::Error;

/// A reason a toolset call is refused.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ToolsetRuntimeError {
    /// The resolver that was called does not know the action.
    ///
    /// The ungated resolver returns this for gated actions too, and the gated
    /// resolver for ungated ones. It comes before the capability check, so it
    /// says nothing about the toolset's capabilities.
    #[error("toolset.unknown_action: the requested action is not in the capability-to-tool matrix")]
    UnknownToolsetAction,

    /// The toolset does not declare the capability that the action needs.
    #[error(
        "toolset.capability_not_declared: action '{action}' requires capability \
         '{capability}' which this toolset did not declare"
    )]
    CapabilityNotDeclared {
        /// The action, sanitized.
        action: String,
        /// The manifest token of the needed capability.
        capability: String,
    },

    /// The toolset's `allowed_tools` list does not contain the tool.
    #[error(
        "toolset.tool_not_allowed: tool '{tool}' is not in this toolset's allowed_tools list \
         (action '{action}')"
    )]
    ToolNotAllowed {
        /// The tool name.
        tool: String,
        /// The action, sanitized.
        action: String,
    },

    /// The toolset name is invalid or has no pin record.
    #[error("toolset.not_installed: the requested toolset is not installed")]
    ToolsetNotInstalled,

    /// The pin record, the toolsets lock or the pending-approval store cannot be
    /// used.
    ///
    /// This includes a malformed pin record and a pending-approval store that
    /// stays locked.
    #[error("toolset.io_error: {0}")]
    Io(String),

    /// The clock cannot be read while a grant is rechecked.
    ///
    /// The source is the original clock error, for a caller that reports it.
    #[error("toolset.io_error: clock_unavailable")]
    Clock(#[source] stellar_agent_core::wallet::WalletLifecycleError),

    /// The installed `TOOLSET.md` is unreadable or differs from the installed
    /// version.
    ///
    /// Such an edit adds no capability, because capabilities come from the pin
    /// record. The refusal makes the change visible. Reinstalling the signed
    /// package with `--force` repairs it.
    #[error(
        "toolset.content_digest_mismatch: TOOLSET.md for '{name}' has been modified since install \
         (dispatch-time content digest check failed; reinstall the toolset to resolve)"
    )]
    ContentDigestMismatch {
        /// The toolset name, sanitized.
        name: String,
    },

    /// The pin record does not verify, or no pin key is available.
    ///
    /// Nothing in the record is trusted. [`PIN_RECORD_REMEDY`] names the two ways
    /// out. Both install the package again, and neither can compare its version
    /// with the record.
    #[error(
        "toolset.pin_unverifiable: the install record of '{name}' does not verify; \
         {PIN_RECORD_REMEDY}"
    )]
    PinUnverifiable {
        /// The toolset name, sanitized.
        name: String,
    },

    /// The attestation binding names another profile or chain than the call.
    #[error(
        "toolset.binding_mismatch: the attestation binding and the toolset call name different profiles or chains; the call was refused"
    )]
    BindingMismatch,

    /// The grant store cannot be used, or a grant cannot be built.
    #[error("toolset.grant_store_error: {detail}")]
    GrantStoreError {
        /// The failed step and its error.
        detail: String,
    },

    /// The amount of a gated call is not positive.
    #[error("toolset.invalid_authoritative_amount: authoritative_amount_stroops must be > 0")]
    InvalidAuthoritativeAmount,

    /// Another handle holds the toolsets lock or the grant lock.
    ///
    /// The holder can be an install, an uninstall, a grant write, another gated
    /// call or a grant lease. The call did not wait.
    #[error(
        "toolset.coordination_busy: the toolset installation or its grants are being changed; retry"
    )]
    CoordinationBusy,

    /// The toolsets lock file or the grant lock file is absent.
    ///
    /// A recheck does not create them, so the call must be resolved again.
    #[error(
        "toolset.coordination_unavailable: a toolset or grant lock file is absent; resolve the invocation again"
    )]
    CoordinationUnavailable,

    /// The call differs from the one that the grant was verified for.
    #[error(
        "toolset.grant_invocation_mismatch: the verified grant covers another invocation; resolve this invocation"
    )]
    GrantInvocationMismatch,

    /// The installation changed, or its grant is gone or no longer verifies.
    #[error(
        "toolset.grant_changed: the verified grant or its installation changed; resolve the invocation again"
    )]
    GrantChanged,

    /// The grant expired after it was resolved.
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
             verify; uninstall the toolset and install it again, or install it with --force \
             --allow-downgrade"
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
