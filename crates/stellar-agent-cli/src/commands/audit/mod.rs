//! `stellar-agent audit`: checks and repairs the audit log.

mod acknowledge_outbox_loss;
mod bind_carriers;
pub mod reanchor;
pub(super) mod verify;

use clap::{Args, Subcommand};
use stellar_agent_core::audit_log::{TipAnchorStoreError, WriterError};
use stellar_agent_core::error::{InternalError, ValidationError, WalletError};

use crate::commands::approve::approval_store_open_error;

/// Loads the profile of an audit command and logs a refusal at debug level under `$target`. The
/// refusal keeps its cause, so a profile file of another name and a malformed one stay different
/// errors.
macro_rules! load_profile {
    ($profile_name:expr, $target:literal, $message:literal) => {
        $crate::common::profile_access::load_profile_reconciled(
            &stellar_agent_core::profile::ResolvedProfileName::from_flag($profile_name),
        )
        .map_err(|e| {
            tracing::debug!(target: $target, error = %e, $message);
            e.to_wallet_error()
        })
    };
}
use load_profile;

/// Whether `text` starts with a wire code such as `audit.io_error:`.
fn starts_with_audit_wire_code(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("audit.") else {
        return false;
    };
    let Some((subcode, _)) = rest.split_once(':') else {
        return false;
    };
    !subcode.is_empty()
        && subcode
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Maps an audit-writer failure to a wallet error.
///
/// A condition that the operator can fix gets an `audit.*` code, because the operator and the
/// troubleshooting guide go by the code. A held writer lock and a keyed log without its key share
/// `audit.chain_key_unavailable`, and the message names the condition, such as
/// `audit.writer_locked`. A keyring failure of the tip-anchor store keeps its `auth.*` code, and a
/// failed removal of approvals or grants its `approval.*` code. For every other failure, the
/// writer's error text gets the prefix `fallback_code`, unless it already starts with an `audit.*`
/// code.
pub(super) fn audit_writer_error(
    e: &WriterError,
    fallback_code: &str,
    profile_name: &str,
) -> WalletError {
    match e {
        WriterError::TipAnchorMismatch { reason, .. } => {
            WalletError::Validation(ValidationError::AuditTipAnchorMismatch {
                profile: profile_name.to_owned(),
                reason: (*reason).to_owned(),
            })
        }
        WriterError::TipAnchorMissing { evidence, .. } => {
            WalletError::Validation(ValidationError::AuditTipAnchorMissing {
                profile: profile_name.to_owned(),
                evidence: evidence.describe().to_owned(),
            })
        }
        WriterError::OutboxRowsMissing { .. } | WriterError::RetiredOutboxChanged { .. } => {
            WalletError::Validation(ValidationError::AuditOutboxRowsMissing {
                detail: e.to_string(),
            })
        }
        WriterError::OutboxLossNotFound => {
            WalletError::Validation(ValidationError::AuditOutboxLossNotFound {
                detail: e.to_string(),
            })
        }
        WriterError::CarrierReplaced { .. } | WriterError::CarrierGenerationChanged { .. } => {
            WalletError::Validation(ValidationError::AuditCarrierReplaced {
                detail: e.to_string(),
            })
        }
        WriterError::CarriersUnbound => {
            WalletError::Validation(ValidationError::AuditCarriersUnbound {
                detail: e.to_string(),
            })
        }
        WriterError::CarrierIdentityUnavailable => {
            WalletError::Validation(ValidationError::AuditCarrierIdentityUnavailable {
                detail: e.to_string(),
            })
        }
        WriterError::CarriersBusy => WalletError::Validation(ValidationError::AuditCarriersBusy {
            detail: e.to_string(),
        }),
        WriterError::CarrierBindingIncomplete => {
            WalletError::Validation(ValidationError::AuditCarrierBindingIncomplete {
                detail: e.to_string(),
            })
        }
        // The mapping of the other audited commands, so that one condition has one code.
        WriterError::FileLocked
        | WriterError::KeyedLogNeedsKey { .. }
        | WriterError::OutboxEvidenceUnusable { .. } => {
            stellar_agent_core::audit_log::audit_writer_refusal(profile_name, e)
        }
        WriterError::RevocationFailed(error) => approval_store_open_error(error),
        // A store error without a keyring cause, such as a corrupt value, keeps
        // `audit.tip_anchor_unavailable`.
        WriterError::TipAnchorStore(store_error) => tip_anchor_keyring_refusal(store_error)
            .unwrap_or_else(|| fallback_writer_error(e, fallback_code)),
        // A text that already starts with an `audit.*` code gets no second code, because an agent
        // reads the first one.
        _ => fallback_writer_error(e, fallback_code),
    }
}

/// The keyring refusal inside a tip-anchor store error. `None` means that the error has no keyring
/// cause, and the caller must report its own code.
pub(super) fn tip_anchor_keyring_refusal(e: &TipAnchorStoreError) -> Option<WalletError> {
    e.auth_error().cloned().map(WalletError::Auth)
}

/// Maps a tip-anchor store error that was read outside the writer.
fn tip_anchor_unavailable(e: &TipAnchorStoreError) -> WalletError {
    tip_anchor_keyring_refusal(e).unwrap_or_else(|| {
        WalletError::Internal(InternalError::UnexpectedState {
            detail: format!("audit.tip_anchor_unavailable: {e}"),
        })
    })
}

fn fallback_writer_error(e: &WriterError, fallback_code: &str) -> WalletError {
    let text = e.to_string();
    let detail = if starts_with_audit_wire_code(&text) {
        text
    } else {
        format!("{fallback_code}: {text}")
    };
    WalletError::Internal(InternalError::UnexpectedState { detail })
}

#[derive(Debug, Args)]
pub(crate) struct AuditArgs {
    #[command(subcommand)]
    subcommand: AuditSubcommand,
}

#[derive(Debug, Subcommand)]
enum AuditSubcommand {
    /// Check that nobody changed an audit log.
    ///
    /// Without `--profile` only the chain of entries is checked, which a person who rewrote the
    /// whole file can pass. With `--profile` the wallet also checks its own signatures and, for the
    /// profile's own log, the last recorded entry. Older files of the same log are included.
    Verify(verify::VerifyArgs),

    /// Accept an audit log that no longer matches what the wallet remembers.
    ///
    /// The wallet remembers the last entry, the path and the key of the log, and refuses to
    /// write when they do not match. That happens after a restored backup or an edited profile,
    /// but also after tampering, and the wallet cannot tell which. Find the cause first, and
    /// stop the MCP server.
    ///
    /// Confirm what you accept: `--acknowledge-rollback`, `--acknowledge-binding-change`,
    /// `--acknowledge-unauthenticated-tail`, or several of them. When one is missing, the command
    /// says so, changes nothing and exits with code 1.
    Reanchor(reanchor::ReanchorArgs),
    /// Accept that waiting audit entries were lost.
    ///
    /// The wallet no longer knows what those entries approved. So this removes every decided
    /// approval that has not expired and every permission given to a toolset; approve again what
    /// you still need. It refuses when nothing was lost.
    AcknowledgeOutboxLoss(acknowledge_outbox_loss::AcknowledgeOutboxLossArgs),
    /// Record which lock files belong to the audit log.
    ///
    /// Run it when the wallet reports that these files are not recorded or were replaced. Stop
    /// every wallet process of the profile first, the MCP server too. After an interruption,
    /// run the command again.
    BindCarriers(bind_carriers::BindCarriersArgs),
}

/// Runs the selected subcommand and returns the exit code.
pub(crate) async fn run(args: &AuditArgs) -> i32 {
    match &args.subcommand {
        AuditSubcommand::Verify(a) => verify::run(a).await,
        AuditSubcommand::BindCarriers(a) => bind_carriers::run(a).await,
        AuditSubcommand::Reanchor(a) => reanchor::run(a),
        AuditSubcommand::AcknowledgeOutboxLoss(a) => acknowledge_outbox_loss::run(a).await,
    }
}

impl AuditArgs {
    /// The value of `--profile`. `audit verify` without it uses no profile at all, but the startup
    /// advisory then scans the fallback profile.
    pub(crate) fn profile_flag(&self) -> Option<&str> {
        match &self.subcommand {
            AuditSubcommand::Verify(a) => a.profile.as_deref(),
            AuditSubcommand::Reanchor(a) => Some(a.profile.as_str()),
            AuditSubcommand::BindCarriers(a) => Some(a.profile.as_str()),
            AuditSubcommand::AcknowledgeOutboxLoss(a) => Some(a.profile.as_str()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "test-only")]
    use super::*;

    #[test]
    fn a_held_writer_lock_carries_the_documented_code() {
        let err = audit_writer_error(&WriterError::FileLocked, "audit.reanchor_failed", "default");
        assert_eq!(err.code(), "audit.chain_key_unavailable");
        assert!(
            err.message().contains("audit.writer_locked"),
            "a held lock must name the code the docs and the skill key on: {}",
            err.message()
        );
        assert!(
            !err.message().contains("audit.reanchor_failed"),
            "the generic fallback must not mask it: {}",
            err.message()
        );
    }

    #[test]
    fn a_tip_anchor_mismatch_keeps_the_pre_flight_wire_code() {
        let err = audit_writer_error(
            &WriterError::TipAnchorMismatch {
                expected_count: 12,
                expected_offset: 3400,
                actual_len: 2600,
                reason: "test",
            },
            "audit.reanchor_failed",
            "acme",
        );
        assert_eq!(err.code(), "audit.tip_anchor_mismatch");
    }

    #[test]
    fn a_missing_tip_anchor_keeps_its_wire_code_and_names_the_evidence() {
        let err = audit_writer_error(
            &WriterError::TipAnchorMissing {
                evidence: stellar_agent_core::audit_log::PriorAnchoring::ChainRootSidecar,
                entry_count: 9,
                actual_len: 2600,
            },
            "audit.writer_unavailable",
            "acme",
        );
        assert_eq!(err.code(), "audit.tip_anchor_missing");
        let message = err.to_string();
        assert!(message.contains("chain-root sidecar"), "{message}");
        assert!(
            message.contains("audit reanchor --profile acme --acknowledge-rollback"),
            "{message}"
        );
    }

    #[test]
    fn a_variant_with_its_own_code_does_not_get_a_second_one() {
        let cases = [
            (
                WriterError::OutboxRowsMissing {
                    recorded: 2,
                    found: 1,
                },
                "audit.outbox_rows_missing",
            ),
            (
                WriterError::RetainedHistoryUnverified(
                    stellar_agent_core::audit_log::VerifyError::HmacMismatch {
                        file: "audit.jsonl.pruned".to_owned(),
                    },
                ),
                "audit.history_unverified",
            ),
            (
                WriterError::RetiredOutboxChanged { generation: 1 },
                "audit.outbox_rows_missing",
            ),
            (
                WriterError::CarrierGenerationChanged {
                    held: 1,
                    current: 2,
                },
                "audit.carrier_replaced",
            ),
            (
                WriterError::OutboxLossNotFound,
                "audit.outbox_loss_not_found",
            ),
            (
                WriterError::RotationBridgeUnusable {
                    archive_name: "audit.jsonl.20260913T120000000".to_owned(),
                    reason: "test",
                },
                "audit.rotation_bridge_unusable",
            ),
            (
                WriterError::RowTooLarge {
                    bytes: 2_000_000,
                    cap: 1_048_576,
                },
                "audit.row_too_large",
            ),
        ];
        for (writer_error, own_code) in &cases {
            let err = audit_writer_error(writer_error, "audit.reanchor_failed", "default");
            if matches!(
                writer_error,
                WriterError::OutboxRowsMissing { .. }
                    | WriterError::RetiredOutboxChanged { .. }
                    | WriterError::OutboxLossNotFound
                    | WriterError::CarrierGenerationChanged { .. }
            ) {
                assert_eq!(err.code(), *own_code);
            }
            assert!(
                err.message().contains(own_code),
                "message: {}",
                err.message()
            );
            assert!(
                !err.message().contains("audit.reanchor_failed"),
                "two codes in one detail: {}",
                err.message()
            );
        }
    }

    #[test]
    fn other_failures_carry_the_callers_fallback_code() {
        let err = audit_writer_error(
            &WriterError::TipAnchorUnavailable,
            "audit.writer_unavailable",
            "default",
        );
        assert!(
            err.message().contains("audit.writer_unavailable"),
            "message: {}",
            err.message()
        );
    }

    #[test]
    fn carrier_refusals_report_their_own_audit_codes() {
        use stellar_agent_core::audit_log::{Carrier, audit_writer_refusal};

        let cases = [
            (
                WriterError::CarrierReplaced {
                    carrier: Carrier::Writer,
                },
                "audit.carrier_replaced",
            ),
            (
                WriterError::CarrierGenerationChanged {
                    held: 1,
                    current: 2,
                },
                "audit.carrier_replaced",
            ),
            (WriterError::CarriersUnbound, "audit.carriers_unbound"),
            (
                WriterError::CarrierIdentityUnavailable,
                "audit.carrier_identity_unavailable",
            ),
            (WriterError::CarriersBusy, "audit.carriers_busy"),
            (
                WriterError::CarrierBindingIncomplete,
                "audit.carrier_binding_incomplete",
            ),
        ];
        for (writer_error, expected_code) in &cases {
            let err = audit_writer_error(writer_error, "audit.carrier_binding_failed", "default");
            assert_eq!(
                err.code(),
                *expected_code,
                "audit verb envelope code must be {expected_code}, got {} ({})",
                err.code(),
                err.message()
            );
            assert!(
                !err.code().starts_with("internal."),
                "carrier refusal must never use internal.*: {}",
                err.code()
            );
            assert!(
                err.message().starts_with(expected_code),
                "message must start with {expected_code}: {}",
                err.message()
            );
            assert!(
                !err.message().contains("audit.carrier_binding_failed"),
                "fallback code must not appear: {}",
                err.message()
            );

            // Value verbs keep `audit.chain_key_unavailable` with the carrier
            // code at the head of the detail.
            let value_err = audit_writer_refusal("default", writer_error);
            assert_eq!(value_err.code(), "audit.chain_key_unavailable");
            assert!(
                value_err
                    .message()
                    .contains(&format!("cannot be audited: {expected_code}:")),
                "value verb detail must lead with {expected_code}: {}",
                value_err.message()
            );
        }
    }

    #[test]
    fn tip_anchor_store_and_outbox_cap_errors_keep_single_code() {
        use stellar_agent_core::audit_log::TipAnchorStoreError;

        let cases = [
            (
                WriterError::TipAnchorStore(TipAnchorStoreError::new("anchor value is unusable")),
                "audit.tip_anchor_unavailable",
            ),
            (
                WriterError::OutboxFull {
                    queued: 64,
                    cap: 64,
                },
                "audit.outbox_full",
            ),
            (
                WriterError::OutboxRowTooLarge {
                    bytes: 2_000_000,
                    cap: 1_048_576,
                },
                "audit.outbox_row_too_large",
            ),
        ];
        for (writer_error, own_code) in &cases {
            let err = audit_writer_error(writer_error, "audit.reanchor_failed", "default");
            let message = err.message();
            assert!(
                message.contains(&format!("{own_code}: ")),
                "expected {own_code}: {message}"
            );
            assert_eq!(
                message.matches(own_code).count(),
                1,
                "wire code must appear once: {message}"
            );
            assert!(
                !message.contains("audit.reanchor_failed"),
                "fallback code must not prefix self-coded error: {message}"
            );
        }
    }

    /// Each audit verb's fallback code: a tip-anchor store error that carries
    /// a classified keyring refusal reports its `auth.*` code on every verb,
    /// and one without keeps `internal.unexpected_state` with the
    /// `audit.tip_anchor_unavailable` detail. The mapper for a store error
    /// read outside the writer follows the same rule.
    #[test]
    fn tip_anchor_store_auth_error_keeps_its_auth_code() {
        use stellar_agent_core::audit_log::TipAnchorStoreError;
        use stellar_agent_core::error::AuthError;

        let refusals = [
            (
                AuthError::KeyringPlatformError {
                    detail: "write Linux Secret Service: credential store operation failed"
                        .to_owned(),
                },
                "auth.keyring_platform_error",
                "credential store operation failed",
            ),
            (
                AuthError::KeyringInteractiveSessionRequired,
                "auth.keyring_interactive_session_required",
                "",
            ),
        ];
        let untyped = TipAnchorStoreError::new(
            "anchor value is unusable: expected three colon-separated fields",
        );
        // `profile rotate-audit-key`, `audit reanchor`, `audit bind-carriers`,
        // `audit acknowledge-outbox-loss`, and `audit verify`.
        for fallback_code in [
            "audit.writer_unavailable",
            "audit.reanchor_failed",
            "audit.carrier_binding_failed",
            "audit.outbox_acknowledgement_failed",
            "audit.tip_anchor_unavailable",
        ] {
            for (auth, code, text) in &refusals {
                let typed = WriterError::TipAnchorStore(TipAnchorStoreError::from_auth(
                    "carrier record write failed",
                    auth.clone(),
                ));
                let err = audit_writer_error(&typed, fallback_code, "default");
                assert_eq!(err.code(), *code, "{fallback_code}: {}", err.message());
                assert!(err.message().contains(text), "{}", err.message());
                assert!(!err.message().contains(fallback_code), "{}", err.message());
            }

            let err = audit_writer_error(
                &WriterError::TipAnchorStore(untyped.clone()),
                fallback_code,
                "default",
            );
            assert_eq!(err.code(), "internal.unexpected_state", "{fallback_code}");
            assert_eq!(
                err.message(),
                "unexpected internal state: audit.tip_anchor_unavailable: audit log tip anchor \
                 unavailable: audit tip anchor store: anchor value is unusable: expected three \
                 colon-separated fields",
                "{fallback_code}"
            );
        }

        for (auth, code, _) in &refusals {
            let typed = TipAnchorStoreError::from_auth("anchor read failed", auth.clone());
            assert_eq!(tip_anchor_unavailable(&typed).code(), *code);
            assert_eq!(
                tip_anchor_keyring_refusal(&typed).map(|e| e.code()),
                Some(*code)
            );
        }
        assert!(tip_anchor_keyring_refusal(&untyped).is_none());
        let err = tip_anchor_unavailable(&untyped);
        assert_eq!(err.code(), "internal.unexpected_state");
        assert_eq!(
            err.message(),
            "unexpected internal state: audit.tip_anchor_unavailable: audit tip anchor store: \
             anchor value is unusable: expected three colon-separated fields"
        );
    }

    #[test]
    fn starts_with_audit_wire_code_checks_code_grammar() {
        assert!(starts_with_audit_wire_code("audit.outbox_full: cap"));
        assert!(starts_with_audit_wire_code("audit.code_2: detail"));
        assert!(!starts_with_audit_wire_code("other: detail"));
        assert!(!starts_with_audit_wire_code("policy.pin_absent: detail"));
        assert!(!starts_with_audit_wire_code("audit.outbox_full"));
        assert!(!starts_with_audit_wire_code("audit.: detail"));
        assert!(!starts_with_audit_wire_code("audit.BadCode: detail"));
        assert!(!starts_with_audit_wire_code("audit.has space: detail"));
    }
}
